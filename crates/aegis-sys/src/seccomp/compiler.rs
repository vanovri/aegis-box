//! Balanced $O(\log_2 N)$ Binary-Search Classic BPF (`cBPF`) Seccomp Compiler.
//!
//! Compiles `SeccompPolicy` into verified `Vec<SockFilter>` programs with:
//! - Strict `AUDIT_ARCH_*` validation + `x86_64` `__X32_SYSCALL_BIT` (`0x40000000`) block
//! - Contiguous range coalescing for unconditional syscall rules
//! - Balanced binary-search dispatch tree (`BPF_JGE` internal pivots, zero redundant `LD [0]`)
//! - 32-bit & 64-bit argument predicates (`Eq`, `Ne`, `MaskedEq`, `AnyBitSet`, `Ge`, `Gt`, `Lt`, `Le`)
//! - Automatic `BPF_JA` 32-bit jump trampolines whenever branch offsets exceed `u8::MAX` (`255`)

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::{SysError, SysResult};
use crate::seccomp::bpf::{
    seccomp_arg_hi_offset, seccomp_arg_lo_offset, SeccompAction, SeccompArch, SockFilter, BPF_ABS,
    BPF_ALU, BPF_AND, BPF_JA, BPF_JEQ, BPF_JGE, BPF_JGT, BPF_JMP, BPF_JSET, BPF_K, BPF_LD,
    BPF_MAXINSNS, BPF_RET, BPF_W, SECCOMP_OFFSET_ARCH, SECCOMP_OFFSET_NR, X32_SYSCALL_BIT,
};

/// Argument comparison operators on 64-bit `seccomp_data.args[0..5]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArgCmpOp {
    /// `args[idx] == value` (full 64-bit equality)
    Eq(u64),
    /// `args[idx] != value` (full 64-bit inequality)
    Ne(u64),
    /// `(args[idx] as u32) == value` (low 32-bit equality, e.g., `ioctl` cmd or `socket` domain)
    Eq32(u32),
    /// `(args[idx] & mask) == value` (64-bit masked equality)
    MaskedEq { mask: u64, value: u64 },
    /// `(args[idx] & mask) != 0` (any bit in `mask` set, e.g., `CLONE_NEW*` flags)
    AnyBitSet(u64),
    /// `(args[idx] as u32) >= value`
    Ge32(u32),
    /// `(args[idx] as u32) <= value`
    Le32(u32),
}

/// A single argument predicate evaluated in order when `syscall_nr` matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgClause {
    /// All conditions in `all_of` must hold (`AND` conjunction) for `action` to trigger.
    pub all_of: Vec<(u8, ArgCmpOp)>,
    pub action: SeccompAction,
}

impl ArgClause {
    pub fn single(arg_index: u8, op: ArgCmpOp, action: SeccompAction) -> Self {
        Self {
            all_of: vec![(arg_index, op)],
            action,
        }
    }
}

/// Policy rule for a single syscall number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyscallRule {
    pub nr: u32,
    /// Optional ordered argument clauses; first matching clause wins.
    pub clauses: Vec<ArgClause>,
    /// Action taken if `clauses` is empty or none of the `clauses` matched.
    pub fallback_action: SeccompAction,
}

impl SyscallRule {
    pub const fn allow(nr: u32) -> Self {
        Self {
            nr,
            clauses: Vec::new(),
            fallback_action: SeccompAction::Allow,
        }
    }

    pub const fn action(nr: u32, action: SeccompAction) -> Self {
        Self {
            nr,
            clauses: Vec::new(),
            fallback_action: action,
        }
    }

    pub fn conditional(nr: u32, clauses: Vec<ArgClause>, fallback_action: SeccompAction) -> Self {
        Self {
            nr,
            clauses,
            fallback_action,
        }
    }
}

/// Complete high-level Seccomp-BPF policy specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeccompPolicy {
    pub arch: SeccompArch,
    pub default_action: SeccompAction,
    pub bad_arch_action: SeccompAction,
    pub coalesce_ranges: bool,
    pub rules: Vec<SyscallRule>,
}

impl SeccompPolicy {
    pub fn new(arch: SeccompArch, default_action: SeccompAction) -> Self {
        Self {
            arch,
            default_action,
            bad_arch_action: SeccompAction::KillProcess,
            coalesce_ranges: true,
            rules: Vec::new(),
        }
    }

    pub fn add_rule(&mut self, rule: SyscallRule) -> &mut Self {
        if let Some(existing) = self.rules.iter_mut().find(|r| r.nr == rule.nr) {
            *existing = rule;
        } else {
            self.rules.push(rule);
        }
        self
    }

    pub fn allow_many(&mut self, nrs: &[u32]) -> &mut Self {
        for &nr in nrs {
            self.add_rule(SyscallRule::allow(nr));
        }
        self
    }
}

/// Exported metadata for a node in the binary-search dispatch DAG (used by M09 Studio).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BpfTreeNodeMeta {
    pub node_id: usize,
    pub pc: usize,
    pub kind: String,
    pub pivot_or_start: u32,
    pub range_end: u32,
    pub left_child: Option<usize>,
    pub right_child: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledSeccompProgram {
    pub arch: SeccompArch,
    pub filters: Vec<SockFilter>,
    pub tree_nodes: Vec<BpfTreeNodeMeta>,
    pub distinct_syscalls: usize,
    pub dispatch_leaves: usize,
}

#[derive(Debug, Clone)]
enum LeafTarget {
    Unconditional(SeccompAction),
    Predicated {
        clauses: Vec<ArgClause>,
        fallback: SeccompAction,
    },
}

#[derive(Debug, Clone)]
struct DispatchInterval {
    nr_start: u32,
    nr_end: u32,
    target: LeafTarget,
}

#[derive(Debug, Clone)]
struct RawTreeMeta {
    node_id: usize,
    rev_pos: usize,
    kind: String,
    pivot_or_start: u32,
    range_end: u32,
    left_child: Option<usize>,
    right_child: Option<usize>,
}

struct ReverseEmitter {
    /// Instructions stored in reverse PC order (`rev[0]` is final instruction at `len - 1`).
    rev: Vec<SockFilter>,
    ret_sinks: BTreeMap<SeccompAction, usize>,
    tree_meta: Vec<RawTreeMeta>,
}

impl ReverseEmitter {
    fn new() -> Self {
        Self {
            rev: Vec::with_capacity(256),
            ret_sinks: BTreeMap::new(),
            tree_meta: Vec::new(),
        }
    }

    fn push_stmt(&mut self, code: u16, k: u32) -> usize {
        let pos = self.rev.len();
        self.rev.push(SockFilter::stmt(code, k));
        pos
    }

    fn get_or_emit_ret(&mut self, action: SeccompAction) -> usize {
        if let Some(&pos) = self.ret_sinks.get(&action) {
            return pos;
        }
        let pos = self.push_stmt(BPF_RET | BPF_K, action.to_ret_k());
        self.ret_sinks.insert(action, pos);
        pos
    }

    fn emit_ja(&mut self, target_rev: usize) -> usize {
        let pos = self.rev.len();
        debug_assert!(pos > target_rev);
        let dist = (pos - 1 - target_rev) as u32;
        self.rev.push(SockFilter::stmt(BPF_JMP | BPF_JA, dist));
        pos
    }

    /// Emits a conditional jump `(jmp_op, k)` jumping to `t_rev` if true and `f_rev` if false,
    /// automatically inserting `BPF_JA` trampolines whenever relative distance exceeds 255.
    /// Always pushes the jump at the top of `self.rev` so preceding `LD`/`ALU` instructions fall through directly to it.
    fn emit_cond(&mut self, jmp_op: u16, k: u32, mut t_rev: usize, mut f_rev: usize) -> usize {
        // Even if `f_rev` also receives a trampoline (`+1`), `L0 + 1 - t_rev <= 255` guarantees `jt <= 255`.
        if self.rev.len() + 1 - t_rev > 255 {
            t_rev = self.emit_ja(t_rev);
        }
        if self.rev.len() - f_rev > 255 {
            f_rev = self.emit_ja(f_rev);
        }
        let pos = self.rev.len();
        let jt = pos - 1 - t_rev;
        let jf = pos - 1 - f_rev;
        debug_assert!(jt <= 255 && jf <= 255);
        self.rev.push(SockFilter::jump(
            BPF_JMP | jmp_op | BPF_K,
            k,
            jt as u8,
            jf as u8,
        ));
        pos
    }

    /// Emits a single `(arg_idx, ArgCmpOp)` check jumping to `pass_rev` when true or `fail_rev` when false.
    fn emit_single_arg_cond(
        &mut self,
        arg_idx: u8,
        op: ArgCmpOp,
        pass_rev: usize,
        fail_rev: usize,
    ) -> SysResult<usize> {
        if arg_idx >= 6 {
            return Err(SysError::Bpf(format!(
                "invalid syscall arg index {arg_idx} (expected 0..5)"
            )));
        }
        let lo_off = seccomp_arg_lo_offset(usize::from(arg_idx));
        let hi_off = seccomp_arg_hi_offset(usize::from(arg_idx));

        let entry = match op {
            ArgCmpOp::Eq32(val) => {
                let cmp = self.emit_cond(BPF_JEQ, val, pass_rev, fail_rev);
                self.push_stmt(BPF_LD | BPF_W | BPF_ABS, lo_off);
                let _ = cmp;
                self.rev.len() - 1
            }
            ArgCmpOp::Ge32(val) => {
                let cmp = self.emit_cond(BPF_JGE, val, pass_rev, fail_rev);
                let _ = cmp;
                self.push_stmt(BPF_LD | BPF_W | BPF_ABS, lo_off)
            }
            ArgCmpOp::Le32(val) => {
                let cmp = self.emit_cond(BPF_JGT, val, fail_rev, pass_rev);
                let _ = cmp;
                self.push_stmt(BPF_LD | BPF_W | BPF_ABS, lo_off)
            }
            ArgCmpOp::Eq(val64) => {
                let lo = (val64 & 0xFFFF_FFFF) as u32;
                let hi = (val64 >> 32) as u32;
                // Second check: hi32 == hi ? pass : fail
                let _hi_cmp = self.emit_cond(BPF_JEQ, hi, pass_rev, fail_rev);
                let hi_entry = self.push_stmt(BPF_LD | BPF_W | BPF_ABS, hi_off);
                // First check: lo32 == lo ? hi_entry : fail
                let _lo_cmp = self.emit_cond(BPF_JEQ, lo, hi_entry, fail_rev);
                self.push_stmt(BPF_LD | BPF_W | BPF_ABS, lo_off)
            }
            ArgCmpOp::Ne(val64) => {
                let lo = (val64 & 0xFFFF_FFFF) as u32;
                let hi = (val64 >> 32) as u32;
                // Equal only if BOTH lo == lo AND hi == hi; otherwise pass (`!=`)!
                let _hi_cmp = self.emit_cond(BPF_JEQ, hi, fail_rev, pass_rev);
                let hi_entry = self.push_stmt(BPF_LD | BPF_W | BPF_ABS, hi_off);
                let _lo_cmp = self.emit_cond(BPF_JEQ, lo, hi_entry, pass_rev);
                self.push_stmt(BPF_LD | BPF_W | BPF_ABS, lo_off)
            }
            ArgCmpOp::MaskedEq { mask, value } => {
                if (value & !mask) != 0 {
                    // Impossible predicate `(x & mask) == value` when `value` has bits outside `mask`.
                    return Ok(fail_rev);
                }
                let mask_lo = (mask & 0xFFFF_FFFF) as u32;
                let mask_hi = (mask >> 32) as u32;
                let val_lo = (value & 0xFFFF_FFFF) as u32;
                let val_hi = (value >> 32) as u32;

                let mut next_pass = pass_rev;
                if mask_hi != 0 {
                    let _cmp_hi = self.emit_cond(BPF_JEQ, val_hi, next_pass, fail_rev);
                    if mask_hi != 0xFFFF_FFFF {
                        self.push_stmt(BPF_ALU | BPF_AND | BPF_K, mask_hi);
                    }
                    next_pass = self.push_stmt(BPF_LD | BPF_W | BPF_ABS, hi_off);
                }
                if mask_lo != 0 || mask_hi == 0 {
                    let _cmp_lo = self.emit_cond(BPF_JEQ, val_lo, next_pass, fail_rev);
                    if mask_lo != 0xFFFF_FFFF {
                        self.push_stmt(BPF_ALU | BPF_AND | BPF_K, mask_lo);
                    }
                    next_pass = self.push_stmt(BPF_LD | BPF_W | BPF_ABS, lo_off);
                }
                next_pass
            }
            ArgCmpOp::AnyBitSet(mask) => {
                if mask == 0 {
                    return Ok(fail_rev);
                }
                let mask_lo = (mask & 0xFFFF_FFFF) as u32;
                let mask_hi = (mask >> 32) as u32;

                match (mask_lo != 0, mask_hi != 0) {
                    (true, false) => {
                        let _j = self.emit_cond(BPF_JSET, mask_lo, pass_rev, fail_rev);
                        self.push_stmt(BPF_LD | BPF_W | BPF_ABS, lo_off)
                    }
                    (false, true) => {
                        let _j = self.emit_cond(BPF_JSET, mask_hi, pass_rev, fail_rev);
                        self.push_stmt(BPF_LD | BPF_W | BPF_ABS, hi_off)
                    }
                    (true, true) => {
                        let _j_hi = self.emit_cond(BPF_JSET, mask_hi, pass_rev, fail_rev);
                        let hi_entry = self.push_stmt(BPF_LD | BPF_W | BPF_ABS, hi_off);
                        let _j_lo = self.emit_cond(BPF_JSET, mask_lo, pass_rev, hi_entry);
                        self.push_stmt(BPF_LD | BPF_W | BPF_ABS, lo_off)
                    }
                    (false, false) => fail_rev,
                }
            }
        };

        Ok(entry)
    }

    fn emit_leaf_target(&mut self, target: &LeafTarget) -> SysResult<usize> {
        match target {
            LeafTarget::Unconditional(act) => Ok(self.get_or_emit_ret(*act)),
            LeafTarget::Predicated { clauses, fallback } => {
                // Fast-path peephole: if all clauses are `Eq32` on the same `arg_idx`, load `args[arg_idx].lo32`
                // into `A` once and chain `JEQ` branches without redundant `LD` reloads.
                if clauses.len() >= 2 {
                    let first_arg = clauses[0].all_of.first().map(|&(idx, _)| idx);
                    let all_same_eq32 = first_arg.is_some_and(|idx| {
                        idx < 6
                            && clauses.iter().all(|c| {
                                c.all_of.len() == 1
                                    && matches!(c.all_of[0], (i, ArgCmpOp::Eq32(_)) if i == idx)
                            })
                    });
                    if let Some(arg_idx) = first_arg.filter(|_| all_same_eq32) {
                        let mut next_rev = self.get_or_emit_ret(*fallback);
                        for clause in clauses.iter().rev() {
                            let ArgCmpOp::Eq32(val) = clause.all_of[0].1 else {
                                unreachable!()
                            };
                            let pass_rev = self.get_or_emit_ret(clause.action);
                            next_rev = self.emit_cond(BPF_JEQ, val, pass_rev, next_rev);
                        }
                        let lo_off = seccomp_arg_lo_offset(usize::from(arg_idx));
                        return Ok(self.push_stmt(BPF_LD | BPF_W | BPF_ABS, lo_off));
                    }
                }

                let mut next_clause_rev = self.get_or_emit_ret(*fallback);
                for clause in clauses.iter().rev() {
                    let clause_pass_rev = self.get_or_emit_ret(clause.action);
                    let mut conj_rev = clause_pass_rev;
                    for &(arg_idx, op) in clause.all_of.iter().rev() {
                        conj_rev =
                            self.emit_single_arg_cond(arg_idx, op, conj_rev, next_clause_rev)?;
                    }
                    next_clause_rev = conj_rev;
                }
                Ok(next_clause_rev)
            }
        }
    }

    /// Recursively emits a balanced binary-search subtree over `intervals[lo..hi]`.
    /// Precondition: Accumulator `A` holds `seccomp_data.nr`.
    fn emit_bst(
        &mut self,
        intervals: &[DispatchInterval],
        lo: usize,
        hi: usize,
        leaf_targets: &[usize],
        default_rev: usize,
    ) -> (usize, usize) {
        let count = hi - lo;
        debug_assert!(count >= 1);

        if count == 1 {
            let item = &intervals[lo];
            let target_rev = leaf_targets[lo];
            let rev_pos = if item.nr_start == item.nr_end {
                self.emit_cond(BPF_JEQ, item.nr_start, target_rev, default_rev)
            } else {
                // Range `[nr_start..=nr_end]`: first check `A >= nr_start`, then `A > nr_end ? default : target`
                let upper = self.emit_cond(BPF_JGT, item.nr_end, default_rev, target_rev);
                self.emit_cond(BPF_JGE, item.nr_start, upper, default_rev)
            };
            let node_id = self.tree_meta.len();
            self.tree_meta.push(RawTreeMeta {
                node_id,
                rev_pos,
                kind: if item.nr_start == item.nr_end {
                    "leaf_exact".to_string()
                } else {
                    "leaf_range".to_string()
                },
                pivot_or_start: item.nr_start,
                range_end: item.nr_end,
                left_child: None,
                right_child: None,
            });
            return (rev_pos, node_id);
        }

        let mid = lo + count / 2;
        let pivot = intervals[mid].nr_start;
        // Emit right and left subtrees first so both targets exist in `self.rev`.
        let (right_rev, right_id) = self.emit_bst(intervals, mid, hi, leaf_targets, default_rev);
        let (left_rev, left_id) = self.emit_bst(intervals, lo, mid, leaf_targets, default_rev);

        let rev_pos = self.emit_cond(BPF_JGE, pivot, right_rev, left_rev);
        let node_id = self.tree_meta.len();
        self.tree_meta.push(RawTreeMeta {
            node_id,
            rev_pos,
            kind: "bst_pivot".to_string(),
            pivot_or_start: pivot,
            range_end: intervals[hi - 1].nr_end,
            left_child: Some(left_id),
            right_child: Some(right_id),
        });
        (rev_pos, node_id)
    }
}

/// Compiles a `SeccompPolicy` into a validated balanced binary-search `cBPF` filter program.
pub fn compile_seccomp_policy(policy: &SeccompPolicy) -> SysResult<CompiledSeccompProgram> {
    // 1. Deduplicate and sort rules by syscall number ascending.
    let mut sorted_map: BTreeMap<u32, SyscallRule> = BTreeMap::new();
    for rule in &policy.rules {
        if policy.arch == SeccompArch::X86_64 && rule.nr >= X32_SYSCALL_BIT {
            return Err(SysError::Bpf(format!(
                "rule nr {:#x} collides with forbidden x32 ABI bit",
                rule.nr
            )));
        }
        sorted_map.insert(rule.nr, rule.clone());
    }
    let distinct_syscalls = sorted_map.len();

    // 2. Build dispatch intervals (coalescing contiguous unconditional rules when enabled).
    let mut intervals: Vec<DispatchInterval> = Vec::with_capacity(distinct_syscalls);
    for (_, rule) in sorted_map {
        if rule.clauses.is_empty() {
            // Skip redundant unconditional rules identical to `default_action`.
            if rule.fallback_action == policy.default_action {
                continue;
            }
            if policy.coalesce_ranges {
                if let Some(prev) = intervals.last_mut() {
                    if let LeafTarget::Unconditional(prev_act) = prev.target {
                        if prev_act == rule.fallback_action
                            && prev.nr_end.checked_add(1) == Some(rule.nr)
                        {
                            prev.nr_end = rule.nr;
                            continue;
                        }
                    }
                }
            }
            intervals.push(DispatchInterval {
                nr_start: rule.nr,
                nr_end: rule.nr,
                target: LeafTarget::Unconditional(rule.fallback_action),
            });
        } else {
            intervals.push(DispatchInterval {
                nr_start: rule.nr,
                nr_end: rule.nr,
                target: LeafTarget::Predicated {
                    clauses: rule.clauses,
                    fallback: rule.fallback_action,
                },
            });
        }
    }

    let mut emitter = ReverseEmitter::new();
    let default_rev = emitter.get_or_emit_ret(policy.default_action);
    let bad_arch_rev = emitter.get_or_emit_ret(policy.bad_arch_action);

    // 3. Emit leaf predicate blocks & unconditional sinks.
    let mut leaf_targets = Vec::with_capacity(intervals.len());
    for item in &intervals {
        leaf_targets.push(emitter.emit_leaf_target(&item.target)?);
    }

    // 4. Emit balanced binary-search tree over `intervals`.
    let dispatch_entry_rev = if intervals.is_empty() {
        default_rev
    } else {
        let (bst_root_rev, _root_id) =
            emitter.emit_bst(&intervals, 0, intervals.len(), &leaf_targets, default_rev);
        bst_root_rev
    };

    // 5. Emit x32 ABI check (on x86_64) + `LD [0]` (`seccomp_data.nr`) + `AUDIT_ARCH_*` check!
    let after_nr_load_rev = if policy.arch == SeccompArch::X86_64 {
        emitter.emit_cond(BPF_JGE, X32_SYSCALL_BIT, bad_arch_rev, dispatch_entry_rev)
    } else {
        dispatch_entry_rev
    };
    let nr_load_rev = emitter.push_stmt(BPF_LD | BPF_W | BPF_ABS, SECCOMP_OFFSET_NR);
    debug_assert_eq!(nr_load_rev, after_nr_load_rev + 1);

    let _arch_check_rev = emitter.emit_cond(
        BPF_JEQ,
        policy.arch.audit_arch_id(),
        nr_load_rev,
        bad_arch_rev,
    );
    let _entry_rev = emitter.push_stmt(BPF_LD | BPF_W | BPF_ABS, SECCOMP_OFFSET_ARCH);

    let total_len = emitter.rev.len();
    if total_len > BPF_MAXINSNS {
        return Err(SysError::Bpf(format!(
            "compiled cBPF program length {total_len} exceeds BPF_MAXINSNS ({BPF_MAXINSNS})"
        )));
    }

    let mut filters = emitter.rev;
    filters.reverse();

    let mut tree_nodes: Vec<BpfTreeNodeMeta> = emitter
        .tree_meta
        .into_iter()
        .map(|m| BpfTreeNodeMeta {
            node_id: m.node_id,
            pc: (total_len - 1) - m.rev_pos,
            kind: m.kind,
            pivot_or_start: m.pivot_or_start,
            range_end: m.range_end,
            left_child: m.left_child,
            right_child: m.right_child,
        })
        .collect();
    tree_nodes.sort_by_key(|n| n.pc);

    // Self-verify every compiled program through the pure-Rust cBPF verifier before returning!
    crate::seccomp::vm::validate_program(&filters)?;

    Ok(CompiledSeccompProgram {
        arch: policy.arch,
        filters,
        tree_nodes,
        distinct_syscalls,
        dispatch_leaves: intervals.len(),
    })
}
