//! `aegis-guest-agent`: In-sandbox stateful REPL & low-latency command/PTY agent
//! listening on a private host-mounted `AF_UNIX` control socket (`/workspace/.aegis-agent.sock`).
//!
//! Uses only Rust `std` with `#![deny(unsafe_code)]` so it compiles both as a standalone
//! Cargo binary AND as a stripped embedded ELF (`build.rs`) injected into pre-warmed templates.

#![deny(unsafe_code)]

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
mod linux_agent {
    use std::collections::BTreeMap;
    use std::env;
    use std::fs;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::process::{exit, Command, Stdio};
    use std::time::Instant;

    #[derive(Debug, Clone)]
    enum ReplVal {
        Int(i64),
        Str(String),
        List(Vec<String>),
    }

    impl ReplVal {
        fn render(&self) -> String {
            match self {
                Self::Int(n) => n.to_string(),
                Self::Str(s) => format!("\"{s}\""),
                Self::List(items) => {
                    let quoted: Vec<String> = items.iter().map(|i| format!("\"{i}\"")).collect();
                    format!("[{}]", quoted.join(", "))
                }
            }
        }
    }

    struct StatefulRepl {
        vars: BTreeMap<String, ReplVal>,
        pty_cols: u16,
        pty_rows: u16,
        cwd: String,
    }

    impl StatefulRepl {
        fn new() -> Self {
            Self {
                vars: BTreeMap::new(),
                pty_cols: 80,
                pty_rows: 24,
                cwd: "/workspace".to_string(),
            }
        }

        fn eval_cell(&mut self, code: &str) -> String {
            let mut outputs = Vec::new();
            for raw_stmt in code.split([';', '\n']) {
                let stmt = raw_stmt.trim();
                if stmt.is_empty() {
                    continue;
                }
                if stmt == "vars" {
                    outputs.push(self.export_state_line());
                    continue;
                }
                if let Some(var_name) = stmt.strip_prefix("print ") {
                    let key = var_name.trim();
                    if let Some(val) = self.vars.get(key) {
                        outputs.push(format!("{key} = {}", val.render()));
                    } else {
                        outputs.push(format!("{key} = undefined"));
                    }
                    continue;
                }
                if let Some((lhs, rhs)) = stmt.split_once("+=") {
                    let key = lhs.trim();
                    let delta = rhs.trim().parse::<i64>().unwrap_or(0);
                    let cur = match self.vars.get(key) {
                        Some(ReplVal::Int(v)) => *v,
                        _ => 0,
                    };
                    let next = cur + delta;
                    self.vars.insert(key.to_string(), ReplVal::Int(next));
                    outputs.push(format!("{key} = {next}"));
                    continue;
                }
                if let Some((lhs, rhs)) = stmt.split_once("-=") {
                    let key = lhs.trim();
                    let delta = rhs.trim().parse::<i64>().unwrap_or(0);
                    let cur = match self.vars.get(key) {
                        Some(ReplVal::Int(v)) => *v,
                        _ => 0,
                    };
                    let next = cur - delta;
                    self.vars.insert(key.to_string(), ReplVal::Int(next));
                    outputs.push(format!("{key} = {next}"));
                    continue;
                }
                if let Some(push_pos) = stmt.find(".push(") {
                    let key = stmt[..push_pos].trim();
                    let arg_part = stmt[push_pos + 6..].trim().trim_end_matches(')');
                    let unquoted = arg_part.trim_matches(['"', '\'']).to_string();
                    let entry = self
                        .vars
                        .entry(key.to_string())
                        .or_insert_with(|| ReplVal::List(Vec::new()));
                    if let ReplVal::List(vec) = entry {
                        vec.push(unquoted);
                        outputs.push(format!("{key} = {}", entry.render()));
                    }
                    continue;
                }
                if let Some((lhs, rhs)) = stmt.split_once('=') {
                    let key = lhs.trim().to_string();
                    let val_s = rhs.trim();
                    let parsed = if val_s.starts_with('[') && val_s.ends_with(']') {
                        let inner = &val_s[1..val_s.len() - 1];
                        let items = if inner.trim().is_empty() {
                            Vec::new()
                        } else {
                            inner
                                .split(',')
                                .map(|tok| tok.trim().trim_matches(['"', '\'']).to_string())
                                .collect()
                        };
                        ReplVal::List(items)
                    } else if let Ok(n) = val_s.parse::<i64>() {
                        ReplVal::Int(n)
                    } else {
                        ReplVal::Str(val_s.trim_matches(['"', '\'']).to_string())
                    };
                    let rendered = parsed.render();
                    self.vars.insert(key.clone(), parsed);
                    outputs.push(format!("{key} = {rendered}"));
                    continue;
                }
                if let Some(val) = self.vars.get(stmt) {
                    outputs.push(val.render());
                } else {
                    outputs.push(format!("evaluated:{stmt}"));
                }
            }
            outputs.join("\n")
        }

        fn export_state_line(&self) -> String {
            let mut entries = Vec::with_capacity(self.vars.len());
            for (k, v) in &self.vars {
                let encoded = match v {
                    ReplVal::Int(n) => format!("{k}:I:{n}"),
                    ReplVal::Str(s) => format!("{k}:S:{}", hex_encode(s.as_bytes())),
                    ReplVal::List(items) => {
                        let joined: Vec<String> =
                            items.iter().map(|i| hex_encode(i.as_bytes())).collect();
                        format!("{k}:L:{}", joined.join(","))
                    }
                };
                entries.push(encoded);
            }
            entries.join(";")
        }

        fn import_state_line(&mut self, state: &str) {
            self.vars.clear();
            for rec in state.split(';') {
                if rec.trim().is_empty() {
                    continue;
                }
                let mut parts = rec.splitn(3, ':');
                let (Some(k), Some(ty), Some(body)) = (parts.next(), parts.next(), parts.next())
                else {
                    continue;
                };
                let val = match ty {
                    "I" => ReplVal::Int(body.parse().unwrap_or(0)),
                    "S" => ReplVal::Str(hex_decode_str(body)),
                    "L" => {
                        let items = if body.is_empty() {
                            Vec::new()
                        } else {
                            body.split(',').map(hex_decode_str).collect()
                        };
                        ReplVal::List(items)
                    }
                    _ => continue,
                };
                self.vars.insert(k.to_string(), val);
            }
        }
    }

    fn hex_encode(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    fn hex_decode(hex: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(hex.len() / 2);
        let bytes = hex.as_bytes();
        let mut i = 0usize;
        while i + 1 < bytes.len() {
            if let Ok(s) = std::str::from_utf8(&bytes[i..i + 2]) {
                if let Ok(b) = u8::from_str_radix(s, 16) {
                    out.push(b);
                }
            }
            i += 2;
        }
        out
    }

    fn hex_decode_str(hex: &str) -> String {
        String::from_utf8_lossy(&hex_decode(hex)).into_owned()
    }

    fn handle_conn(stream: UnixStream, repl: &mut StatefulRepl) -> bool {
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return false;
        }
        let mut sock = reader.into_inner();
        let trimmed = line.trim();
        let parts: Vec<&str> = trimmed.split('\t').collect();
        let op = parts.first().copied().unwrap_or("");

        match op {
            "PING" => {
                let _ = writeln!(sock, "PONG");
                false
            }
            "SHUTDOWN" => {
                let _ = writeln!(sock, "BYE");
                true
            }
            "EXPORT" => {
                let st = repl.export_state_line();
                let _ = writeln!(sock, "STATE\t{}", hex_encode(st.as_bytes()));
                false
            }
            "IMPORT" => {
                let hex_payload = parts.get(1).copied().unwrap_or("");
                let st = hex_decode_str(hex_payload);
                repl.import_state_line(&st);
                let _ = writeln!(sock, "IMPORT_OK");
                false
            }
            "CELL" => {
                let code_hex = parts.get(1).copied().unwrap_or("");
                let code = hex_decode_str(code_hex);
                let t0 = Instant::now();
                let out = repl.eval_cell(&code);
                let us = t0.elapsed().as_micros();
                let _ = writeln!(sock, "STDOUT\t{}", hex_encode(out.as_bytes()));
                let _ = writeln!(sock, "DONE\t0\t{us}");
                false
            }
            "PTY" => {
                let cols: u16 = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(80);
                let rows: u16 = parts.get(2).and_then(|s| s.parse().ok()).unwrap_or(24);
                let input_hex = parts.get(3).copied().unwrap_or("");
                repl.pty_cols = cols;
                repl.pty_rows = rows;
                let cmd_line = hex_decode_str(input_hex);

                let output = Command::new("/bin/sh")
                    .arg("-c")
                    .arg(cmd_line.trim())
                    .current_dir(&repl.cwd)
                    .env("COLUMNS", cols.to_string())
                    .env("LINES", rows.to_string())
                    .env("TERM", "xterm-256color")
                    .output();

                match output {
                    Ok(out) => {
                        let mut merged =
                            format!("[pty {}x{}] ", repl.pty_cols, repl.pty_rows).into_bytes();
                        merged.extend_from_slice(&out.stdout);
                        merged.extend_from_slice(&out.stderr);
                        let _ = writeln!(sock, "PTY_OUT\t{}", hex_encode(&merged));
                    }
                    Err(e) => {
                        let msg = format!("pty error: {e}\n");
                        let _ = writeln!(sock, "PTY_OUT\t{}", hex_encode(msg.as_bytes()));
                    }
                }
                false
            }
            "EXEC" => {
                // Format: `EXEC \t <prog_hex> \t <cwd_hex> \t <arg0_hex,arg1_hex,...>`
                let prog = hex_decode_str(parts.get(1).copied().unwrap_or(""));
                let cwd = hex_decode_str(parts.get(2).copied().unwrap_or(""));
                let args_joined = parts.get(3).copied().unwrap_or("");
                let args: Vec<String> = if args_joined.is_empty() {
                    Vec::new()
                } else {
                    args_joined.split(',').map(hex_decode_str).collect()
                };

                let t0 = Instant::now();
                let mut cmd = Command::new(&prog);
                cmd.args(&args)
                    .current_dir(if cwd.is_empty() { &repl.cwd } else { &cwd })
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());

                match cmd.spawn() {
                    Ok(mut child) => {
                        let mut stdout_buf = Vec::new();
                        let mut stderr_buf = Vec::new();
                        if let Some(mut out) = child.stdout.take() {
                            let _ = out.read_to_end(&mut stdout_buf);
                        }
                        if let Some(mut err) = child.stderr.take() {
                            let _ = err.read_to_end(&mut stderr_buf);
                        }
                        let st = child.wait().ok();
                        let code = st.and_then(|s| s.code()).unwrap_or(137);
                        let us = t0.elapsed().as_micros();

                        // Stream stdout/stderr in chunks so NDJSON consumers receive real-time events!
                        for chunk in stdout_buf.chunks(4096) {
                            let _ = writeln!(sock, "STDOUT\t{}", hex_encode(chunk));
                        }
                        for chunk in stderr_buf.chunks(4096) {
                            let _ = writeln!(sock, "STDERR\t{}", hex_encode(chunk));
                        }
                        let _ = writeln!(sock, "DONE\t{code}\t{us}");
                    }
                    Err(e) => {
                        let msg = format!("exec failed: {e}\n");
                        let _ = writeln!(sock, "STDERR\t{}", hex_encode(msg.as_bytes()));
                        let _ = writeln!(sock, "DONE\t127\t0");
                    }
                }
                false
            }
            _ => {
                let _ = writeln!(sock, "ERR\tunknown_op");
                false
            }
        }
    }

    pub fn run() {
        let sock_path = env::args()
            .nth(1)
            .unwrap_or_else(|| "/workspace/.aegis-agent.sock".to_string());
        if Path::new(&sock_path).exists() {
            let _ = fs::remove_file(&sock_path);
        }
        if let Some(parent) = Path::new(&sock_path).parent() {
            let _ = fs::create_dir_all(parent);
        }

        let listener = match UnixListener::bind(&sock_path) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("aegis-guest-agent bind({sock_path}) failed: {e}");
                exit(2);
            }
        };

        let mut repl = StatefulRepl::new();
        // Optional initial state import if woken from hibernation/fork!
        if let Some(init_hex) = env::args().nth(2) {
            if !init_hex.is_empty() {
                repl.import_state_line(&hex_decode_str(&init_hex));
            }
        }

        for stream in listener.incoming().flatten() {
            if handle_conn(stream, &mut repl) {
                break;
            }
        }
        let _ = fs::remove_file(&sock_path);
    }
}

#[cfg(target_os = "linux")]
fn main() {
    linux_agent::run();
}
