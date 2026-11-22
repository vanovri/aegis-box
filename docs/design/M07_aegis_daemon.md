# M07 Kernel Design & Threat Specification — `crates/aegis-daemon`

## 1. Scope & Multi-Tenant Control-Plane Architecture
`aegis-daemon` implements the async multi-tenant sandbox orchestrator (`aegisd`), the in-sandbox stateful guest agent (`aegis-guest-agent`), pre-warmed snapshot template pooling, MCTS execution-tree branching (`fork_sandbox`), automatic idle-TTL disk hibernation with transparent `< 15 ms` auto-wake, and Bearer-authenticated REST + NDJSON + WebSocket PTY endpoints.

`#![deny(unsafe_code)]` is strictly enforced across all library and binary targets in `aegis-daemon`.

## 2. Core Subsystems

### 2.1 In-Sandbox Stateful Guest Agent (`bin/aegis-guest-agent.rs`)
- Boots inside jailed `AegisBox` sandboxes (`CLONE_NEWUSER | NEWPID | NEWNS | NEWIPC | NEWUTS | NEWNET`, `pivot_root(".", ".")`, `CapEff == 0`, binary-search Seccomp-BPF) listening on a private host-mounted `AF_UNIX` control socket (`/workspace/.aegis-agent.sock`).
- Supports:
  1. **Rapid Stateless `ExecCommand`:** Executes sequential tool invocations inside the warm sandbox in `< 1 ms` without cold namespace re-creation, streaming `stdout`/`stderr` chunks in real time.
  2. **Stateful Code-Interpreter REPL (`EvalCell`):** Persists structured variables (`counter`, arrays, maps, strings) and sub-interpreter environment across turns, supporting deterministic checkpoint serialization (`ExportReplState` / `ImportReplState`) synchronized with `aegis-uffd` `.asnap` memory arenas.
  3. **Interactive PTY Sessions (`PtySession`):** Allocates isolated pseudo-terminals (`openpty` + `TIOCSWINSZ` resize) bridged over WebSocket `GET /v1/sandboxes/:id/pty`.

### 2.2 First-Class MCTS `ForkSandbox` Tree & Idle Hibernation (`orchestrator.rs`)
- **`fork_sandbox(tenant, parent_id) -> child_id`:**
  1. Quiesces `parent_id` over its private agent channel, captures an incremental `aegis-uffd` `.asnap` memory diff (`S_parent`), and clones `parent_id`'s `/workspace` CoW upperdir.
  2. Spawns `child_id` backed by `RestoredWorkspace::restore(..., &S_parent)` sharing clean parent pages CoW while isolating all subsequent file and heap mutations.
- **Idle TTL Hibernation & Transparent Auto-Wake:**
  1. When `idle_duration >= idle_ttl` (or upon explicit `POST /v1/sandboxes/:id/hibernate`), `orchestrator` serializes the `.asnap` memory image to disk, terminates the sandbox PID namespace (`live_pid = None`, `0` host processes/RAM), and transitions status to `Hibernated`.
  2. Any subsequent `exec`, `files`, or `fork` call transparently wakes the sandbox from its `.asnap` image + CoW upperdir in `< 15 ms` before servicing the request.

### 2.3 Multi-Tenant Isolation & Quotas (`auth.rs`, `server.rs`)
- API keys map deterministically to isolated `TenantId` namespaces; every sandbox lookup verifies `sandbox.tenant_id == caller.tenant_id` prior to acting (`403 Forbidden` on cross-tenant access).
- Enforces per-tenant `max_active_sandboxes`, `max_total_memory_mb`, and sliding-window `rate_limit_rps`.
- Host-guest file `PUT`/`GET /v1/sandboxes/:id/files` delegates exclusively to `aegis_fs::copy_into_sandbox` and `read_from_sandbox` (`SYS_openat2` with `RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS`).
