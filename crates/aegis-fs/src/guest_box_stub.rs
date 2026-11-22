//! `aegis-guest-box`: Self-contained multi-call guest userland (`sh`, `echo`, `cat`, `ls`, `env`,
//! `sleep`, `mkdir`, `rm`, `stat`, `ln`, `pwd`, `id`, `true`, `false`, `yes`, `touch`).
//!
//! Enables offline sandbox execution without pulling external OCI / Docker Hub images.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::Path;
use std::process::{Command, exit};
use std::thread;
use std::time::Duration;

extern "C" {
    fn getuid() -> u32;
    fn getgid() -> u32;
    fn getpid() -> i32;
}

fn run_builtin(words: &[String], out: &mut dyn Write) -> i32 {
    if words.is_empty() {
        return 0;
    }
    let cmd = Path::new(&words[0])
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&words[0]);
    let args = &words[1..];

    match cmd {
        "true" | ":" => 0,
        "false" => 1,
        "pwd" => {
            if let Ok(cwd) = env::current_dir() {
                let _ = writeln!(out, "{}", cwd.display());
                0
            } else {
                1
            }
        }
        "id" => {
            // SAFETY: Pure credential getters.
            let (uid, gid, pid) = unsafe { (getuid(), getgid(), getpid()) };
            let _ = writeln!(out, "uid={uid} gid={gid} pid={pid}");
            0
        }
        "echo" => {
            let mut no_nl = false;
            let start = if args.first().is_some_and(|a| a == "-n") {
                no_nl = true;
                1
            } else {
                0
            };
            let line = args[start..].join(" ");
            if no_nl {
                let _ = write!(out, "{line}");
            } else {
                let _ = writeln!(out, "{line}");
            }
            0
        }
        "env" => {
            for (k, v) in env::vars() {
                let _ = writeln!(out, "{k}={v}");
            }
            0
        }
        "cat" => {
            if args.is_empty() {
                let mut stdin = io::stdin();
                if io::copy(&mut stdin, out).is_ok() { 0 } else { 1 }
            } else {
                let mut rc = 0;
                for p in args {
                    match fs::read(p) {
                        Ok(bytes) => {
                            let _ = out.write_all(&bytes);
                        }
                        Err(e) => {
                            eprintln!("cat: {p}: {e}");
                            rc = 1;
                        }
                    }
                }
                rc
            }
        }
        "ls" => {
            let target = args
                .iter()
                .find(|a| !a.starts_with('-'))
                .map_or(".", String::as_str);
            match fs::read_dir(target) {
                Ok(rd) => {
                    let mut names: Vec<String> = rd
                        .flatten()
                        .map(|e| e.file_name().to_string_lossy().into_owned())
                        .collect();
                    names.sort();
                    for n in names {
                        let _ = writeln!(out, "{n}");
                    }
                    0
                }
                Err(e) => {
                    eprintln!("ls: {target}: {e}");
                    1
                }
            }
        }
        "mkdir" => {
            let parents = args.iter().any(|a| a.starts_with('-') && a.contains('p'));
            let mut rc = 0;
            for dir in args.iter().filter(|a| !a.starts_with('-')) {
                let res = if parents {
                    fs::create_dir_all(dir)
                } else {
                    fs::create_dir(dir)
                };
                if let Err(e) = res {
                    eprintln!("mkdir: {dir}: {e}");
                    rc = 1;
                }
            }
            rc
        }
        "rm" => {
            let recursive = args
                .iter()
                .any(|a| a.starts_with('-') && (a.contains('r') || a.contains('R')));
            let force = args.iter().any(|a| a.starts_with('-') && a.contains('f'));
            let mut rc = 0;
            for p in args.iter().filter(|a| !a.starts_with('-')) {
                let path = Path::new(p);
                let meta = fs::symlink_metadata(path);
                let res = match meta {
                    Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {
                        if recursive {
                            fs::remove_dir_all(path)
                        } else {
                            fs::remove_dir(path)
                        }
                    }
                    Ok(_) => fs::remove_file(path),
                    Err(_) if force => Ok(()),
                    Err(e) => Err(e),
                };
                if let Err(e) = res {
                    if !force {
                        eprintln!("rm: {p}: {e}");
                        rc = 1;
                    }
                }
            }
            rc
        }
        "ln" => {
            let sym = args.iter().any(|a| a.starts_with('-') && a.contains('s'));
            let force = args.iter().any(|a| a.starts_with('-') && a.contains('f'));
            let pos: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
            if pos.len() != 2 {
                return 1;
            }
            if force {
                let _ = fs::remove_file(pos[1]);
            }
            let res = if sym {
                symlink(pos[0], pos[1])
            } else {
                fs::hard_link(pos[0], pos[1])
            };
            if res.is_ok() { 0 } else { 1 }
        }
        "touch" => {
            let mut rc = 0;
            for p in args.iter().filter(|a| !a.starts_with('-')) {
                if OpenOptions::new().create(true).write(true).open(p).is_err() {
                    rc = 1;
                }
            }
            rc
        }
        "stat" => {
            let mut rc = 0;
            for p in args.iter().filter(|a| !a.starts_with('-')) {
                match fs::symlink_metadata(p) {
                    Ok(m) => {
                        let _ = writeln!(
                            out,
                            "path={p} size={} mode={:o} ino={}",
                            m.len(),
                            m.mode(),
                            m.ino()
                        );
                    }
                    Err(e) => {
                        eprintln!("stat: {p}: {e}");
                        rc = 1;
                    }
                }
            }
            rc
        }
        "sleep" => {
            if let Some(s) = args.first() {
                if let Ok(secs) = s.parse::<f64>() {
                    if secs > 0.0 {
                        thread::sleep(Duration::from_secs_f64(secs));
                    }
                    return 0;
                }
            }
            1
        }
        "yes" => {
            let payload = if args.is_empty() {
                "y\n".to_string()
            } else {
                format!("{}\n", args.join(" "))
            };
            let chunk = payload.repeat(512);
            while out.write_all(chunk.as_bytes()).is_ok() {}
            0
        }
        "cd" => {
            let dst = args.first().map_or("/", String::as_str);
            if env::set_current_dir(dst).is_ok() { 0 } else { 1 }
        }
        "exit" => {
            let code = args
                .first()
                .and_then(|s| s.parse::<i32>().ok())
                .unwrap_or(0);
            exit(code);
        }
        _ => match Command::new(&words[0]).args(args).status() {
            Ok(st) => st.code().unwrap_or(128),
            Err(e) => {
                eprintln!("{}: {e}", words[0]);
                127
            }
        },
    }
}

fn tokenize_simple(stmt: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = stmt.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '$' if !in_single => {
                let mut var = String::new();
                if chars.peek() == Some(&'$') {
                    let _ = chars.next();
                    // SAFETY: Pure `getpid` call.
                    cur.push_str(&unsafe { getpid() }.to_string());
                } else {
                    while let Some(&c) = chars.peek() {
                        if c.is_ascii_alphanumeric() || c == '_' {
                            var.push(c);
                            let _ = chars.next();
                        } else {
                            break;
                        }
                    }
                    if var.is_empty() {
                        cur.push('$');
                    } else if let Ok(val) = env::var(&var) {
                        cur.push_str(&val);
                    }
                }
            }
            c if c.is_whitespace() && !in_single && !in_double => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            other => cur.push(other),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn exec_single_statement(stmt: &str) -> i32 {
    let trimmed = stmt.trim();
    if trimmed.is_empty() {
        return 0;
    }

    // Handle `while true; do <body>; done` tight loops in-process!
    if let Some(rest) = trimmed.strip_prefix("while true;") {
        let rest = rest.trim();
        if let Some(inner) = rest.strip_prefix("do ").and_then(|s| s.strip_suffix("done")) {
            loop {
                let _ = exec_script(inner.trim().trim_end_matches(';'));
            }
        }
    }

    // Strip `2>/dev/null` stderr suppression token if present, then parse `>` / `>>` stdout redirection.
    let cleaned_err = trimmed.replace("2>/dev/null", "");
    let trimmed_clean = cleaned_err.trim();

    let (cmd_part, redirect): (&str, Option<(bool, &str)>) =
        if let Some((l, r)) = trimmed_clean.split_once(">>") {
            (l, Some((true, r.trim())))
        } else if let Some((l, r)) = trimmed_clean.split_once('>') {
            (l, Some((false, r.trim())))
        } else {
            (trimmed_clean, None)
        };

    let words = tokenize_simple(cmd_part);
    if words.is_empty() {
        return 0;
    }

    if let Some((append, path)) = redirect {
        let mut opts = OpenOptions::new();
        opts.create(true).write(true);
        if append {
            opts.append(true);
        } else {
            opts.truncate(true);
        }
        match opts.open(path) {
            Ok(mut file) => run_builtin(&words, &mut file),
            Err(e) => {
                eprintln!("redirect {path}: {e}");
                1
            }
        }
    } else {
        let mut stdout = io::stdout();
        let rc = run_builtin(&words, &mut stdout);
        let _ = stdout.flush();
        rc
    }
}

fn exec_script(script: &str) -> i32 {
    let trimmed = script.trim();
    if trimmed.starts_with("while true;") {
        return exec_single_statement(trimmed);
    }

    let mut last_rc = 0;
    for semi_part in trimmed.split(';') {
        let part = semi_part.trim();
        if part.is_empty() {
            continue;
        }
        if part.contains("&&") || part.contains("||") {
            last_rc = eval_and_or_chain(part);
        } else {
            last_rc = exec_single_statement(part);
        }
    }
    last_rc
}

fn eval_and_or_chain(expr: &str) -> i32 {
    // Left-to-right `&&` and `||` operator evaluation.
    let mut rc = 0;
    let mut rest = expr;
    let mut next_op: Option<&str> = None;

    loop {
        let and_pos = rest.find("&&");
        let or_pos = rest.find("||");
        let (seg, found_op, tail) = match (and_pos, or_pos) {
            (Some(a), Some(o)) if a < o => (&rest[..a], Some("&&"), &rest[a + 2..]),
            (Some(_), Some(o)) => (&rest[..o], Some("||"), &rest[o + 2..]),
            (Some(a), None) => (&rest[..a], Some("&&"), &rest[a + 2..]),
            (None, Some(o)) => (&rest[..o], Some("||"), &rest[o + 2..]),
            (None, None) => (rest, None, ""),
        };

        let should_run = match next_op {
            None => true,
            Some("&&") => rc == 0,
            Some("||") => rc != 0,
            _ => true,
        };
        if should_run {
            rc = exec_single_statement(seg);
        }

        if let Some(op) = found_op {
            next_op = Some(op);
            rest = tail;
        } else {
            break;
        }
    }
    rc
}

fn main() {
    let raw_args: Vec<String> = env::args().collect();
    if raw_args.is_empty() {
        exit(0);
    }

    let prog_name = Path::new(&raw_args[0])
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("sh");

    if prog_name == "aegis-guest-box" {
        if raw_args.len() < 2 {
            exit(0);
        }
        let sub = &raw_args[1..];
        if sub[0] == "sh" {
            if sub.len() >= 3 && sub[1] == "-c" {
                exit(exec_script(&sub[2]));
            }
            exit(0);
        }
        let mut stdout = io::stdout();
        exit(run_builtin(sub, &mut stdout));
    }

    if prog_name == "sh" {
        if raw_args.len() >= 3 && raw_args[1] == "-c" {
            exit(exec_script(&raw_args[2]));
        }
        if raw_args.len() >= 2 {
            if let Ok(script) = fs::read_to_string(&raw_args[1]) {
                exit(exec_script(&script));
            }
            exit(1);
        }
        exit(0);
    }

    let mut stdout = io::stdout();
    exit(run_builtin(&raw_args, &mut stdout));
}
