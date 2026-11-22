//! Pure-Rust Classic BPF (`cBPF`) Static Verifier & Instruction-Level Simulator.
//!
//! Enforces Linux kernel `seccomp_check_filter()` invariants:
//! - Instruction count within `1..=BPF_MAXINSNS` (`4096`)
//! - Strict DAG acyclicity (forward-only jumps within bounds)
//! - Valid 4-byte aligned `seccomp_data` offsets (`0..64`)
//! - Guaranteed termination in `BPF_RET` along every reachable path
//! - Exact step-by-step register & branch execution trace (reused in M09 WASM Studio!)

use serde::{Deserialize, Serialize};

use crate::error::{SysError, SysResult};
use crate::seccomp::bpf::{
    SeccompAction, SeccompData, SockFilter, BPF_A, BPF_ABS, BPF_ADD, BPF_ALU, BPF_AND, BPF_DIV,
    BPF_JA, BPF_JEQ, BPF_JGE, BPF_JGT, BPF_JMP, BPF_JSET, BPF_K, BPF_LD, BPF_LDX, BPF_LSH,
    BPF_MAXINSNS, BPF_MEM, BPF_MISC, BPF_MUL, BPF_OR, BPF_RET, BPF_RSH, BPF_ST, BPF_STX, BPF_SUB,
    BPF_W, BPF_X, BPF_XOR,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationSummary {
    pub instruction_count: usize,
    pub max_path_instructions: usize,
    pub min_path_instructions: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceStep {
    pub pc: usize,
    pub asm: String,
    pub acc_before: u32,
    pub acc_after: u32,
    pub branch_taken: Option<bool>,
    pub next_pc: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmExecutionTrace {
    pub action: SeccompAction,
    pub raw_return: u32,
    pub steps_executed: usize,
    pub steps: Vec<TraceStep>,
}

/// Validates a `cBPF` Seccomp program for acyclicity, valid offsets, bounds, and worst-case path length.
pub fn validate_program(prog: &[SockFilter]) -> SysResult<ValidationSummary> {
    if prog.is_empty() {
        return Err(SysError::Bpf("empty cBPF program".to_string()));
    }
    if prog.len() > BPF_MAXINSNS {
        return Err(SysError::Bpf(format!(
            "cBPF program length {} exceeds limit {}",
            prog.len(),
            BPF_MAXINSNS
        )));
    }

    let n = prog.len();
    // Compute min/max path lengths backward from `n - 1` down to `0` (works in single pass because DAG is forward-only!).
    let mut max_from = vec![0usize; n];
    let mut min_from = vec![usize::MAX; n];

    for pc in (0..n).rev() {
        let insn = &prog[pc];
        let code = insn.code;

        let check_target = |dst: usize| -> SysResult<()> {
            if dst >= n {
                Err(SysError::Bpf(format!(
                    "out-of-bounds jump at pc={pc} -> dst={dst} (len={n})"
                )))
            } else {
                Ok(())
            }
        };

        if code == (BPF_RET | BPF_K) || code == (BPF_RET | BPF_A) {
            if code == (BPF_RET | BPF_K) && SeccompAction::from_ret_k(insn.k).is_none() {
                return Err(SysError::Bpf(format!(
                    "invalid SECCOMP_RET action {:#x} at pc={pc}",
                    insn.k
                )));
            }
            max_from[pc] = 1;
            min_from[pc] = 1;
        } else if code == (BPF_JMP | BPF_JA) {
            let dst = pc
                .checked_add(1)
                .and_then(|v| v.checked_add(insn.k as usize))
                .ok_or_else(|| SysError::Bpf(format!("JA overflow at pc={pc}")))?;
            check_target(dst)?;
            max_from[pc] = 1 + max_from[dst];
            min_from[pc] = 1 + min_from[dst];
        } else if (code & 0x07) == BPF_JMP {
            let op = code & 0xf0;
            let src = code & 0x08;
            if !matches!(op, BPF_JEQ | BPF_JGT | BPF_JGE | BPF_JSET)
                || !matches!(src, BPF_K | BPF_X)
            {
                return Err(SysError::Bpf(format!(
                    "invalid JMP opcode {code:#06x} at pc={pc}"
                )));
            }
            let dst_t = pc + 1 + usize::from(insn.jt);
            let dst_f = pc + 1 + usize::from(insn.jf);
            check_target(dst_t)?;
            check_target(dst_f)?;
            max_from[pc] = 1 + max_from[dst_t].max(max_from[dst_f]);
            min_from[pc] = 1 + min_from[dst_t].min(min_from[dst_f]);
        } else {
            // Sequential non-branching instruction: must NOT be the final instruction (else fall off end!).
            let next_pc = pc + 1;
            check_target(next_pc)?;

            validate_non_branch_insn(insn, pc)?;
            max_from[pc] = 1 + max_from[next_pc];
            min_from[pc] = 1 + min_from[next_pc];
        }
    }

    Ok(ValidationSummary {
        instruction_count: n,
        max_path_instructions: max_from[0],
        min_path_instructions: min_from[0],
    })
}

fn validate_non_branch_insn(insn: &SockFilter, pc: usize) -> SysResult<()> {
    let code = insn.code;
    match code {
        c if c == (BPF_LD | BPF_W | BPF_ABS) => {
            if insn.k >= 64 || !insn.k.is_multiple_of(4) {
                return Err(SysError::Bpf(format!(
                    "invalid seccomp_data load offset {} at pc={pc}",
                    insn.k
                )));
            }
        }
        c if c == (BPF_LD | BPF_W | BPF_MEM)
            || c == (BPF_LDX | BPF_W | BPF_MEM)
            || c == BPF_ST
            || c == BPF_STX =>
        {
            if insn.k >= 16 {
                return Err(SysError::Bpf(format!(
                    "scratch memory index {} >= 16 at pc={pc}",
                    insn.k
                )));
            }
        }
        c if c == (BPF_LD | BPF_K) || c == (BPF_LDX | BPF_K) => {}
        c if (c & 0x07) == BPF_ALU => {
            let op = c & 0xf0;
            let src = c & 0x08;
            if !matches!(
                op,
                BPF_ADD
                    | BPF_SUB
                    | BPF_MUL
                    | BPF_DIV
                    | BPF_OR
                    | BPF_AND
                    | BPF_LSH
                    | BPF_RSH
                    | BPF_XOR
            ) || !matches!(src, BPF_K | BPF_X)
            {
                return Err(SysError::Bpf(format!(
                    "invalid ALU opcode {c:#06x} at pc={pc}"
                )));
            }
            if op == BPF_DIV && src == BPF_K && insn.k == 0 {
                return Err(SysError::Bpf(format!("division by zero at pc={pc}")));
            }
        }
        c if (c & 0x07) == BPF_MISC => {
            if c != BPF_MISC && c != (BPF_MISC | 0x80) {
                return Err(SysError::Bpf(format!(
                    "invalid MISC opcode {c:#06x} at pc={pc}"
                )));
            }
        }
        other => {
            return Err(SysError::Bpf(format!(
                "unsupported cBPF opcode {other:#06x} at pc={pc}"
            )));
        }
    }
    Ok(())
}

/// Fast non-allocating evaluation of a validated `cBPF` Seccomp program returning `(SeccompAction, steps_executed)`.
pub fn evaluate_program(
    prog: &[SockFilter],
    data: &SeccompData,
) -> SysResult<(SeccompAction, usize)> {
    if prog.is_empty() {
        return Err(SysError::Bpf("empty program".to_string()));
    }
    let mut a: u32 = 0;
    let mut x: u32 = 0;
    let mut mem = [0u32; 16];
    let mut pc: usize = 0;
    let mut steps: usize = 0;

    while pc < prog.len() {
        steps += 1;
        if steps > BPF_MAXINSNS {
            return Err(SysError::Bpf("execution exceeded BPF_MAXINSNS".to_string()));
        }
        let insn = &prog[pc];
        let code = insn.code;

        if code == (BPF_RET | BPF_K) {
            let act = SeccompAction::from_ret_k(insn.k)
                .ok_or_else(|| SysError::Bpf(format!("invalid SECCOMP_RET {:#x}", insn.k)))?;
            return Ok((act, steps));
        }
        if code == (BPF_RET | BPF_A) {
            let act = SeccompAction::from_ret_k(a)
                .ok_or_else(|| SysError::Bpf(format!("invalid SECCOMP_RET {a:#x}")))?;
            return Ok((act, steps));
        }
        if code == (BPF_JMP | BPF_JA) {
            pc = pc + 1 + (insn.k as usize);
            continue;
        }
        if (code & 0x07) == BPF_JMP {
            let rhs = if (code & 0x08) == BPF_X { x } else { insn.k };
            let cond = match code & 0xf0 {
                BPF_JEQ => a == rhs,
                BPF_JGT => a > rhs,
                BPF_JGE => a >= rhs,
                BPF_JSET => (a & rhs) != 0,
                _ => return Err(SysError::Bpf(format!("invalid JMP {code:#x}"))),
            };
            pc = pc + 1 + usize::from(if cond { insn.jt } else { insn.jf });
            continue;
        }

        step_non_branch(insn, data, &mut a, &mut x, &mut mem)?;
        pc += 1;
    }

    Err(SysError::Bpf("fell off end of cBPF program".to_string()))
}

/// Full instruction-by-instruction trace of a `cBPF` Seccomp program for debugging & M09 WASM Studio.
pub fn execute_and_trace(prog: &[SockFilter], data: &SeccompData) -> SysResult<VmExecutionTrace> {
    validate_program(prog)?;
    let mut a: u32 = 0;
    let mut x: u32 = 0;
    let mut mem = [0u32; 16];
    let mut pc: usize = 0;
    let mut steps = Vec::with_capacity(24);

    while pc < prog.len() {
        let insn = &prog[pc];
        let acc_before = a;
        let asm = insn.disassemble(pc);
        let code = insn.code;

        if code == (BPF_RET | BPF_K) || code == (BPF_RET | BPF_A) {
            let raw_return = if code == (BPF_RET | BPF_K) { insn.k } else { a };
            let action = SeccompAction::from_ret_k(raw_return)
                .ok_or_else(|| SysError::Bpf(format!("invalid SECCOMP_RET {raw_return:#x}")))?;
            steps.push(TraceStep {
                pc,
                asm,
                acc_before,
                acc_after: a,
                branch_taken: None,
                next_pc: None,
            });
            return Ok(VmExecutionTrace {
                action,
                raw_return,
                steps_executed: steps.len(),
                steps,
            });
        }

        if code == (BPF_JMP | BPF_JA) {
            let next_pc = pc + 1 + (insn.k as usize);
            steps.push(TraceStep {
                pc,
                asm,
                acc_before,
                acc_after: a,
                branch_taken: Some(true),
                next_pc: Some(next_pc),
            });
            pc = next_pc;
            continue;
        }

        if (code & 0x07) == BPF_JMP {
            let rhs = if (code & 0x08) == BPF_X { x } else { insn.k };
            let cond = match code & 0xf0 {
                BPF_JEQ => a == rhs,
                BPF_JGT => a > rhs,
                BPF_JGE => a >= rhs,
                BPF_JSET => (a & rhs) != 0,
                _ => false,
            };
            let next_pc = pc + 1 + usize::from(if cond { insn.jt } else { insn.jf });
            steps.push(TraceStep {
                pc,
                asm,
                acc_before,
                acc_after: a,
                branch_taken: Some(cond),
                next_pc: Some(next_pc),
            });
            pc = next_pc;
            continue;
        }

        step_non_branch(insn, data, &mut a, &mut x, &mut mem)?;
        let next_pc = pc + 1;
        steps.push(TraceStep {
            pc,
            asm,
            acc_before,
            acc_after: a,
            branch_taken: None,
            next_pc: Some(next_pc),
        });
        pc = next_pc;
    }

    Err(SysError::Bpf("fell off end of cBPF program".to_string()))
}

fn step_non_branch(
    insn: &SockFilter,
    data: &SeccompData,
    a: &mut u32,
    x: &mut u32,
    mem: &mut [u32; 16],
) -> SysResult<()> {
    match insn.code {
        c if c == (BPF_LD | BPF_W | BPF_ABS) => {
            *a = data
                .read_word_le(insn.k)
                .ok_or_else(|| SysError::Bpf(format!("invalid seccomp_data offset {}", insn.k)))?;
        }
        c if c == (BPF_LD | BPF_W | BPF_MEM) => {
            *a = mem[insn.k as usize];
        }
        c if c == (BPF_LDX | BPF_W | BPF_MEM) => {
            *x = mem[insn.k as usize];
        }
        c if c == (BPF_LD | BPF_K) => {
            *a = insn.k;
        }
        c if c == (BPF_LDX | BPF_K) => {
            *x = insn.k;
        }
        BPF_ST => {
            mem[insn.k as usize] = *a;
        }
        BPF_STX => {
            mem[insn.k as usize] = *x;
        }
        c if (c & 0x07) == BPF_ALU => {
            let rhs = if (c & 0x08) == BPF_X { *x } else { insn.k };
            *a = match c & 0xf0 {
                BPF_ADD => a.wrapping_add(rhs),
                BPF_SUB => a.wrapping_sub(rhs),
                BPF_MUL => a.wrapping_mul(rhs),
                BPF_DIV => {
                    if rhs == 0 {
                        return Err(SysError::Bpf("division by zero".to_string()));
                    }
                    *a / rhs
                }
                BPF_OR => *a | rhs,
                BPF_AND => *a & rhs,
                BPF_LSH => a.wrapping_shl(rhs),
                BPF_RSH => a.wrapping_shr(rhs),
                BPF_XOR => *a ^ rhs,
                _ => return Err(SysError::Bpf(format!("invalid ALU {c:#x}"))),
            };
        }
        BPF_MISC => {
            *x = *a;
        }
        c if c == (BPF_MISC | 0x80) => {
            *a = *x;
        }
        other => {
            return Err(SysError::Bpf(format!("unsupported opcode {other:#x}")));
        }
    }
    Ok(())
}
