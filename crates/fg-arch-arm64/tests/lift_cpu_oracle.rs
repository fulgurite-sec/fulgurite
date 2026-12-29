// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Differential oracle and structural tests for the AArch64 LIR lifter.
//!
//! Zero `unsafe` Rust: executes instructions via `tools/lift-oracle/runner_aarch64.c`
//! (native `ptrace` on real ARM64 Linux, or in-process `sigaction` trampoline
//! under `qemu-aarch64` when `ptrace` returns `ENOSYS`) and compares every
//! defined GPR, SP, PC, V-register, NZCV flag, memory byte, and trap against
//! `fg_ir::eval_lifted_insn`.

#![forbid(unsafe_code)]
#![allow(missing_docs, clippy::too_many_arguments)]

use fg_arch_arm64::{ARM64, ARM64_CONVS, FLAG_C, FLAG_N, FLAG_V, FLAG_Z};
use fg_core::Va;
use fg_ir::{
    AddrSpace, Arch, DecodeError, EvalError, EvalState, EvalStop, EvalVal, FlagId, LirBuilder,
    Mode, Op, Reg, Width, eval_lifted_insn, verify_lifted_insn,
};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

const CODE_BASE: u64 = 0x1000_0000;
const DATA_BASE: u64 = 0x2000_0000;
const MEM_CAP: usize = 256;
const REQ_SIZE: usize = 4 + 4 + 31 * 8 + 8 + 8 + 32 * 16 + 4 + 4 + MEM_CAP; // 1048
const RESP_SIZE: usize = 31 * 8 + 8 + 8 + 8 + 32 * 16 + 4 + 4 + MEM_CAP; // 1048

const FEAT_LSE: u64 = 1 << 0;
const FEAT_CSSC: u64 = 1 << 1;
const FEAT_FLAGM: u64 = 1 << 2;
const FEAT_LRCPC: u64 = 1 << 4;
const FEAT_LRCPC2: u64 = 1 << 5;
const MODE_PTRACE: u64 = 1 << 63;

const SIGILL: u32 = 4;
const SIGTRAP: u32 = 5;

const FLAG_BITS: &[(FlagId, u64)] = &[
    (FLAG_N, 1 << 31),
    (FLAG_Z, 1 << 30),
    (FLAG_C, 1 << 29),
    (FLAG_V, 1 << 28),
];

struct TestCase {
    name: &'static str,
    word: u32,
    regs: [u64; 31],
    sp: u64,
    pstate: u64,
    vregs: [u128; 32],
    mem_off: u32,
    mem: Vec<u8>,
}

impl TestCase {
    fn new(name: &'static str, word: u32) -> Self {
        Self {
            name,
            word,
            regs: [0u64; 31],
            sp: DATA_BASE + 0x0800,
            pstate: 0,
            vregs: [0u128; 32],
            mem_off: 0x0780,
            mem: vec![0u8; MEM_CAP],
        }
    }

    fn with_x(mut self, idx: usize, val: u64) -> Self {
        if idx < 31 {
            self.regs[idx] = val;
        }
        self
    }

    fn with_sp(mut self, sp: u64) -> Self {
        self.sp = sp;
        self
    }

    fn with_nzcv(mut self, nzcv: u64) -> Self {
        self.pstate = nzcv << 28;
        self
    }

    fn with_v(mut self, idx: usize, val: u128) -> Self {
        if idx < 32 {
            self.vregs[idx] = val;
        }
        self
    }

    fn with_mem(mut self, off: u32, bytes: &[u8]) -> Self {
        assert!(bytes.len() <= MEM_CAP);
        self.mem_off = off;
        self.mem = bytes.to_vec();
        self
    }
}

struct OracleResp {
    regs: [u64; 31],
    sp: u64,
    pc: u64,
    pstate: u64,
    vregs: [u128; 32],
    sig: u32,
    mem: Vec<u8>,
}

struct OracleClient {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
    bin_path: PathBuf,
    features: u64,
}

impl Drop for OracleClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.bin_path);
    }
}

fn try_start_oracle() -> Result<Option<OracleClient>, String> {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let src = manifest.join("../../tools/lift-oracle/runner_aarch64.c");
    if !src.exists() {
        return Err(format!("missing oracle source: {}", src.display()));
    }
    let bin = std::env::temp_dir().join(format!("fg_arm64_oracle_{}", std::process::id()));

    #[cfg(target_arch = "aarch64")]
    let (cc, use_qemu) = ("gcc", false);
    #[cfg(not(target_arch = "aarch64"))]
    let (cc, use_qemu) = ("aarch64-linux-gnu-gcc", true);

    let required =
        cfg!(target_arch = "aarch64") || std::env::var_os("FG_REQUIRE_ARM64_ORACLE").is_some();

    let status = Command::new(cc)
        .args(["-O2", "-Wall", "-Wextra", "-Werror"])
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .stderr(Stdio::piped())
        .status();

    match status {
        Ok(st) if st.success() => {}
        Ok(st) => {
            if required {
                return Err(format!("{cc} failed compiling runner_aarch64.c: {st}"));
            }
            return Ok(None);
        }
        Err(e) => {
            if required {
                return Err(format!("failed spawning {cc}: {e}"));
            }
            return Ok(None);
        }
    }

    let mut cmd = if use_qemu {
        let mut c = Command::new("qemu-aarch64");
        c.args([
            "-cpu",
            "max,sve=off,sme=off",
            "-L",
            "/usr/aarch64-linux-gnu",
        ])
        .arg(&bin);
        c
    } else {
        let mut c = Command::new(&bin);
        c.env("FG_ARM64_REQUIRE_PTRACE", "1");
        c
    };

    let mut child = match cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            let _ = std::fs::remove_file(&bin);
            if required {
                return Err(format!("failed spawning arm64 oracle: {e}"));
            }
            return Ok(None);
        }
    };

    let stdin = child.stdin.take().ok_or("missing child stdin")?;
    let mut stdout = child.stdout.take().ok_or("missing child stdout")?;
    let mut feat_buf = [0u8; 8];
    stdout
        .read_exact(&mut feat_buf)
        .map_err(|e| format!("oracle handshake failed: {e}"))?;
    let features = u64::from_le_bytes(feat_buf);
    #[cfg(target_arch = "aarch64")]
    if (features & MODE_PTRACE) == 0 {
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&bin);
        return Err("expected native ptrace mode on aarch64 host".into());
    }

    Ok(Some(OracleClient {
        child,
        stdin,
        stdout,
        bin_path: bin,
        features,
    }))
}

impl OracleClient {
    fn run(&mut self, tc: &TestCase) -> OracleResp {
        let mut req = Vec::with_capacity(REQ_SIZE);
        req.extend_from_slice(&tc.word.to_le_bytes());
        req.extend_from_slice(&0u32.to_le_bytes());
        for &r in &tc.regs {
            req.extend_from_slice(&r.to_le_bytes());
        }
        req.extend_from_slice(&tc.sp.to_le_bytes());
        req.extend_from_slice(&tc.pstate.to_le_bytes());
        for &v in &tc.vregs {
            req.extend_from_slice(&v.to_le_bytes());
        }
        req.extend_from_slice(&tc.mem_off.to_le_bytes());
        req.extend_from_slice(&(tc.mem.len() as u32).to_le_bytes());
        req.extend_from_slice(&tc.mem);
        req.resize(REQ_SIZE, 0);

        self.stdin.write_all(&req).expect("write req");
        self.stdin.flush().expect("flush req");

        let mut resp = vec![0u8; RESP_SIZE];
        self.stdout.read_exact(&mut resp).expect("read resp");

        let mut regs = [0u64; 31];
        for (i, slot) in regs.iter_mut().enumerate() {
            let off = i * 8;
            *slot = u64::from_le_bytes(resp[off..off + 8].try_into().unwrap());
        }
        let sp = u64::from_le_bytes(resp[248..256].try_into().unwrap());
        let pc = u64::from_le_bytes(resp[256..264].try_into().unwrap());
        let pstate = u64::from_le_bytes(resp[264..272].try_into().unwrap());
        let mut vregs = [0u128; 32];
        for (i, slot) in vregs.iter_mut().enumerate() {
            let off = 272 + i * 16;
            *slot = u128::from_le_bytes(resp[off..off + 16].try_into().unwrap());
        }
        let sig = u32::from_le_bytes(resp[784..788].try_into().unwrap());
        let mem = resp[792..792 + tc.mem.len()].to_vec();

        OracleResp {
            regs,
            sp,
            pc,
            pstate,
            vregs,
            sig,
            mem,
        }
    }
}

fn check_case(client: &mut OracleClient, tc: &TestCase) {
    let bytes = tc.word.to_le_bytes();
    let va = Va(CODE_BASE);
    let insn = ARM64
        .decode(&bytes, va, Mode::Native)
        .unwrap_or_else(|e| panic!("{}: decode failed for 0x{:08x}: {e:?}", tc.name, tc.word));
    let rf = ARM64.registers();
    let mut b = LirBuilder::new(va, rf.ptr_width, rf.endian);
    assert!(
        ARM64.lift(&insn, &mut b),
        "{}: lift returned false",
        tc.name
    );
    let lifted = b.finish();
    verify_lifted_insn(&lifted)
        .unwrap_or_else(|errs| panic!("{}: verify failed: {errs:?}", tc.name));

    let mut state = EvalState::new(rf);
    state.step_limit = 512;
    for (i, &val) in tc.regs.iter().enumerate() {
        state
            .set_reg(
                rf,
                Reg(i as u16),
                EvalVal::defined(Width::W64, u128::from(val)),
            )
            .unwrap();
    }
    state
        .set_reg(rf, Reg(31), EvalVal::defined(Width::W64, u128::from(tc.sp)))
        .unwrap();
    for &(fid, bit) in FLAG_BITS {
        state.set_flag(fid, EvalVal::from_bool((tc.pstate & bit) != 0));
    }
    for (i, &val) in tc.vregs.iter().enumerate() {
        state
            .set_reg(rf, Reg(32 + i as u16), EvalVal::defined(Width::W128, val))
            .unwrap();
    }
    if !tc.mem.is_empty() {
        state
            .mem
            .write_bytes(AddrSpace::Ram, DATA_BASE + u64::from(tc.mem_off), &tc.mem)
            .unwrap();
    }
    if tc.name.starts_with("loadlit") {
        // CODE_BASE page is filled with BRK_ZERO (0xD420_0000) words past code[0].
        let brk = 0xD420_0000u32.to_le_bytes();
        let mut lit = Vec::with_capacity(32);
        for _ in 0..8 {
            lit.extend_from_slice(&brk);
        }
        state
            .mem
            .write_bytes(AddrSpace::Ram, CODE_BASE + 8, &lit)
            .unwrap();
    }

    let hw = client.run(tc);
    let eval_res = eval_lifted_insn(&lifted, rf, &mut state)
        .unwrap_or_else(|e| panic!("{}: eval failed: {e:?}", tc.name));

    if hw.sig != 0 {
        let ok = match eval_res {
            EvalStop::Trap(fg_ir::TrapKind::Breakpoint) => hw.sig == SIGTRAP,
            EvalStop::Trap(fg_ir::TrapKind::Illegal) => hw.sig == SIGILL,
            _ => false,
        };
        assert!(
            ok,
            "{}: signal mismatch: hw sig={} eval={eval_res:?} word=0x{:08x}",
            tc.name, hw.sig, tc.word
        );
        return;
    }

    let expected_pc = match eval_res {
        EvalStop::Fallthrough => CODE_BASE + 4,
        EvalStop::JumpVa(v) | EvalStop::CallDirect(v) => v.0,
        EvalStop::IndirectJump(a) | EvalStop::CallIndirect(a) => a,
        EvalStop::Ret => tc.regs[30],
        other => panic!(
            "{}: unexpected eval stop {other:?} (word=0x{:08x})",
            tc.name, tc.word
        ),
    };
    assert_eq!(
        expected_pc, hw.pc,
        "{}: PC mismatch (word=0x{:08x}): lir=0x{expected_pc:x} hw=0x{:x}",
        tc.name, tc.word, hw.pc
    );

    for (i, &hw_reg) in hw.regs.iter().enumerate() {
        let got = state.get_reg(rf, Reg(i as u16)).unwrap();
        assert!(
            got.matches_defined_bits(u128::from(hw_reg)),
            "{}: x{i} mismatch (word=0x{:08x}): lir={got:?} hw=0x{hw_reg:016x}",
            tc.name,
            tc.word,
        );
    }
    let got_sp = state.get_reg(rf, Reg(31)).unwrap();
    assert!(
        got_sp.matches_defined_bits(u128::from(hw.sp)),
        "{}: sp mismatch (word=0x{:08x}): lir={got_sp:?} hw=0x{:016x}",
        tc.name,
        tc.word,
        hw.sp
    );
    for &(fid, bit) in FLAG_BITS {
        let got = state.get_flag(fid).unwrap();
        let hw_bit = u128::from((hw.pstate & bit) != 0);
        assert!(
            got.matches_defined_bits(hw_bit),
            "{}: flag {fid:?} mismatch (word=0x{:08x}): lir={got:?} hw={hw_bit} pstate=0x{:x}",
            tc.name,
            tc.word,
            hw.pstate
        );
    }
    for (i, &hw_vreg) in hw.vregs.iter().enumerate() {
        let got = state.get_reg(rf, Reg(32 + i as u16)).unwrap();
        assert!(
            got.matches_defined_bits(hw_vreg),
            "{}: v{i} mismatch (word=0x{:08x}): lir=0x{:032x} (u=0x{:x}) hw=0x{hw_vreg:032x}",
            tc.name,
            tc.word,
            got.bits,
            got.undef,
        );
    }
    if !tc.mem.is_empty() {
        let (data, undef) = state
            .mem
            .read_bytes(
                AddrSpace::Ram,
                DATA_BASE + u64::from(tc.mem_off),
                tc.mem.len(),
            )
            .unwrap();
        for (idx, ((&gb, &gu), &hb)) in data.iter().zip(undef.iter()).zip(hw.mem.iter()).enumerate()
        {
            let care = !gu;
            assert_eq!(
                gb & care,
                hb & care,
                "{}: mem[+{idx}] mismatch (word=0x{:08x}): lir=0x{gb:02x} (u=0x{gu:02x}) hw=0x{hb:02x}",
                tc.name,
                tc.word
            );
        }
    }
}

// --- A64 word encoders ---

fn enc_addsub_imm(sf: u32, op: u32, s: u32, sh: u32, imm12: u32, rn: u32, rd: u32) -> u32 {
    (sf << 31) | (op << 30) | (s << 29) | (0x22 << 23) | (sh << 22) | (imm12 << 10) | (rn << 5) | rd
}
fn enc_addsub_shift(
    sf: u32,
    op: u32,
    s: u32,
    shift: u32,
    rm: u32,
    imm6: u32,
    rn: u32,
    rd: u32,
) -> u32 {
    (sf << 31)
        | (op << 30)
        | (s << 29)
        | (0x0B << 24)
        | (shift << 22)
        | (rm << 16)
        | (imm6 << 10)
        | (rn << 5)
        | rd
}
fn enc_addsub_ext(sf: u32, op: u32, s: u32, rm: u32, opt: u32, imm3: u32, rn: u32, rd: u32) -> u32 {
    (sf << 31)
        | (op << 30)
        | (s << 29)
        | (0x0B << 24)
        | (1 << 21)
        | (rm << 16)
        | (opt << 13)
        | (imm3 << 10)
        | (rn << 5)
        | rd
}
fn enc_addsub_carry(sf: u32, op: u32, s: u32, rm: u32, rn: u32, rd: u32) -> u32 {
    (sf << 31) | (op << 30) | (s << 29) | (0x1A00_0000) | (rm << 16) | (rn << 5) | rd
}
fn enc_log_imm(sf: u32, opc: u32, n: u32, immr: u32, imms: u32, rn: u32, rd: u32) -> u32 {
    (sf << 31)
        | (opc << 29)
        | (0x24 << 23)
        | (n << 22)
        | (immr << 16)
        | (imms << 10)
        | (rn << 5)
        | rd
}
fn enc_log_shift(
    sf: u32,
    opc: u32,
    shift: u32,
    n: u32,
    rm: u32,
    imm6: u32,
    rn: u32,
    rd: u32,
) -> u32 {
    (sf << 31)
        | (opc << 29)
        | (0x0A << 24)
        | (shift << 22)
        | (n << 21)
        | (rm << 16)
        | (imm6 << 10)
        | (rn << 5)
        | rd
}
fn enc_movewide(sf: u32, opc: u32, hw: u32, imm16: u32, rd: u32) -> u32 {
    (sf << 31) | (opc << 29) | (0x25 << 23) | (hw << 21) | (imm16 << 5) | rd
}
fn enc_bitfield(sf: u32, opc: u32, n: u32, immr: u32, imms: u32, rn: u32, rd: u32) -> u32 {
    (sf << 31)
        | (opc << 29)
        | (0x26 << 23)
        | (n << 22)
        | (immr << 16)
        | (imms << 10)
        | (rn << 5)
        | rd
}
fn enc_extr(sf: u32, n: u32, rm: u32, imms: u32, rn: u32, rd: u32) -> u32 {
    (sf << 31) | (0x27 << 23) | (n << 22) | (rm << 16) | (imms << 10) | (rn << 5) | rd
}
fn enc_condsel(sf: u32, op: u32, rm: u32, cond: u32, op2: u32, rn: u32, rd: u32) -> u32 {
    (sf << 31) | (op << 30) | 0x1A80_0000 | (rm << 16) | (cond << 12) | (op2 << 10) | (rn << 5) | rd
}
fn enc_condcmp_imm(sf: u32, op: u32, imm5: u32, cond: u32, rn: u32, nzcv: u32) -> u32 {
    (sf << 31) | (op << 30) | 0x3A40_0800 | (imm5 << 16) | (cond << 12) | (rn << 5) | nzcv
}
fn enc_condcmp_reg(sf: u32, op: u32, rm: u32, cond: u32, rn: u32, nzcv: u32) -> u32 {
    (sf << 31) | (op << 30) | 0x3A40_0000 | (rm << 16) | (cond << 12) | (rn << 5) | nzcv
}
fn enc_dp1(sf: u32, opc: u32, rn: u32, rd: u32) -> u32 {
    (sf << 31) | 0x5AC0_0000 | (opc << 10) | (rn << 5) | rd
}
fn enc_dp2(sf: u32, opcode: u32, rm: u32, rn: u32, rd: u32) -> u32 {
    (sf << 31) | 0x1AC0_0000 | (rm << 16) | (opcode << 10) | (rn << 5) | rd
}
fn enc_dp3(sf: u32, op54: u32, op31: u32, rm: u32, o0: u32, ra: u32, rn: u32, rd: u32) -> u32 {
    (sf << 31)
        | (op54 << 29)
        | (0x1B << 24)
        | (op31 << 21)
        | (rm << 16)
        | (o0 << 15)
        | (ra << 10)
        | (rn << 5)
        | rd
}
fn enc_minmax_imm(sf: u32, opc: u32, imm8: u32, rn: u32, rd: u32) -> u32 {
    (sf << 31) | 0x11C0_0000 | (opc << 18) | ((imm8 & 0xFF) << 10) | (rn << 5) | rd
}
fn enc_b_cond(imm19_words: i32, cond: u32) -> u32 {
    0x5400_0000 | (((imm19_words as u32) & 0x7_FFFF) << 5) | (cond & 0xF)
}
fn enc_cbz(sf: u32, op: u32, imm19_words: i32, rt: u32) -> u32 {
    (sf << 31) | (0x34 << 24) | (op << 24) | (((imm19_words as u32) & 0x7_FFFF) << 5) | rt
}
fn enc_tbz(op: u32, bit: u32, imm14_words: i32, rt: u32) -> u32 {
    ((bit >> 5) << 31)
        | (0x36 << 24)
        | (op << 24)
        | ((bit & 31) << 19)
        | (((imm14_words as u32) & 0x3FFF) << 5)
        | rt
}
fn enc_ldst_pos(size: u32, v: u32, opc: u32, imm12: u32, rn: u32, rt: u32) -> u32 {
    (size << 30) | (0x39 << 24) | (v << 26) | (opc << 22) | (imm12 << 10) | (rn << 5) | rt
}
fn enc_ldst_unscaled(size: u32, v: u32, opc: u32, imm9: i32, mode: u32, rn: u32, rt: u32) -> u32 {
    (size << 30)
        | (0x38 << 24)
        | (v << 26)
        | (opc << 22)
        | (((imm9 as u32) & 0x1FF) << 12)
        | (mode << 10)
        | (rn << 5)
        | rt
}
fn enc_ldst_regoff(
    size: u32,
    v: u32,
    opc: u32,
    rm: u32,
    opt: u32,
    s: u32,
    rn: u32,
    rt: u32,
) -> u32 {
    (size << 30)
        | (0x38 << 24)
        | (v << 26)
        | (opc << 22)
        | (1 << 21)
        | (rm << 16)
        | (opt << 13)
        | (s << 12)
        | (2 << 10)
        | (rn << 5)
        | rt
}
fn enc_ldstpair(opc: u32, v: u32, mode: u32, l: u32, imm7: i32, rt2: u32, rn: u32, rt: u32) -> u32 {
    (opc << 30)
        | (0x28 << 24)
        | (v << 26)
        | (mode << 23)
        | (l << 22)
        | (((imm7 as u32) & 0x7F) << 15)
        | (rt2 << 10)
        | (rn << 5)
        | rt
}
fn enc_ldstord(size: u32, l: u32, o0: u32, rn: u32, rt: u32) -> u32 {
    (size << 30) | 0x089F_7C00 | (l << 22) | (o0 << 15) | (rn << 5) | rt
}
fn enc_atomic(size: u32, a: u32, r: u32, rs: u32, opc: u32, rn: u32, rt: u32) -> u32 {
    (size << 30) | 0x3820_0000 | (a << 23) | (r << 22) | (rs << 16) | (opc << 12) | (rn << 5) | rt
}
fn enc_cas(size: u32, l: u32, o0: u32, rs: u32, rn: u32, rt: u32) -> u32 {
    (size << 30) | 0x08A0_7C00 | (l << 22) | (o0 << 15) | (rs << 16) | (rn << 5) | rt
}
fn enc_casp(sz: u32, l: u32, o0: u32, rs: u32, rn: u32, rt: u32) -> u32 {
    (sz << 30) | 0x0820_7C00 | (l << 22) | (o0 << 15) | (rs << 16) | (rn << 5) | rt
}
fn enc_fp1(ftype: u32, opcode: u32, rn: u32, rd: u32) -> u32 {
    0x1E20_4000 | (ftype << 22) | (opcode << 15) | (rn << 5) | rd
}
fn enc_fp2(ftype: u32, rm: u32, opcode: u32, rn: u32, rd: u32) -> u32 {
    0x1E20_0800 | (ftype << 22) | (rm << 16) | (opcode << 12) | (rn << 5) | rd
}
fn enc_fp3(ftype: u32, o1: u32, rm: u32, o0: u32, ra: u32, rn: u32, rd: u32) -> u32 {
    0x1F00_0000 | (ftype << 22) | (o1 << 21) | (rm << 16) | (o0 << 15) | (ra << 10) | (rn << 5) | rd
}
fn enc_fmov_imm(ftype: u32, imm8: u32, rd: u32) -> u32 {
    0x1E20_1000 | (ftype << 22) | ((imm8 & 0xFF) << 13) | rd
}
fn enc_fcmp(ftype: u32, rm: u32, rn: u32, opc: u32) -> u32 {
    0x1E20_2000 | (ftype << 22) | (rm << 16) | (rn << 5) | opc
}
fn enc_fccmp(ftype: u32, rm: u32, cond: u32, rn: u32, op: u32, nzcv: u32) -> u32 {
    0x1E20_0400 | (ftype << 22) | (rm << 16) | (cond << 12) | (rn << 5) | (op << 4) | nzcv
}
fn enc_fcsel(ftype: u32, rm: u32, cond: u32, rn: u32, rd: u32) -> u32 {
    0x1E20_0C00 | (ftype << 22) | (rm << 16) | (cond << 12) | (rn << 5) | rd
}
fn enc_f2i(sf: u32, ftype: u32, rmode: u32, opcode: u32, rn: u32, rd: u32) -> u32 {
    (sf << 31) | 0x1E20_0000 | (ftype << 22) | (rmode << 19) | (opcode << 16) | (rn << 5) | rd
}
fn enc_f2fix(sf: u32, ftype: u32, rmode: u32, opcode: u32, scale: u32, rn: u32, rd: u32) -> u32 {
    (sf << 31)
        | 0x1E00_0000
        | (ftype << 22)
        | (rmode << 19)
        | (opcode << 16)
        | (scale << 10)
        | (rn << 5)
        | rd
}

#[test]
fn arm64_metadata_fallbacks_and_block_lift() {
    let rf = ARM64.registers();
    assert_eq!(rf.reg_count(), 64);
    assert_eq!(rf.flag_count(), 4);
    assert_eq!(rf.slot_of(Reg(0)), Some(0));
    assert_eq!(rf.slot_of(Reg(31)), Some(31));
    assert_eq!(rf.reg_name(Reg(31)), Some("sp"));
    assert_eq!(rf.slot_of(Reg(32)), Some(32));
    assert_eq!(rf.reg_name(Reg(63)), Some("v31"));
    assert_eq!(rf.info_of(Reg(29)).map(|r| r.name), Some("x29"));
    assert_eq!(rf.info_of(Reg(99)), None);
    assert_eq!(ARM64_CONVS.len(), 5);
    assert_eq!(ARM64_CONVS[0].name, "aapcs64");
    assert_eq!(ARM64_CONVS[1].name, "darwin-arm64");
    assert_eq!(ARM64_CONVS[1].red_zone, 128);
    assert_eq!(ARM64_CONVS[2].name, "win64-arm64");
    assert_eq!(ARM64_CONVS[3].name, "go-abi-internal");
    assert_eq!(ARM64_CONVS[4].name, "go-abi0");

    // Strictly 1 Op::Intrinsic for unpredictable, PAC, f16, AdvSIMD, and exclusive loads.
    let single_intrinsics = [
        ("unpred_ldp_same_rt", enc_ldstpair(2, 0, 2, 1, 0, 0, 1, 0)), // ldp x0, x0, [x1]
        ("unpred_ldr_wb_same", enc_ldst_unscaled(3, 0, 1, 8, 3, 0, 0)), // ldr x0, [x0, #8]!
        ("paciasp", 0xD503_233F),
        ("autiasp", 0xD503_23BF),
        ("xpaclri", 0xD503_20FF),
        ("pacia_x0_x1", 0xDAC1_0020),
        ("autia_x0_x1", 0xDAC1_1020),
        ("xpaci_x0", 0xDAC1_43E0),
        ("f16_fadd", enc_fp2(3, 1, 2, 0, 0)), // fadd h0, h0, h1
        ("asimd_add", 0x4E21_8400),           // add v0.4s, v0.4s, v1.4s
        ("ldxr_x0_x1", 0xC85F_7C20),          // ldxr x0, [x1]
        ("dmb_ish", 0xD503_3BBF),             // dmb ish
        ("frint32z_s", 0x1E28_4000),          // frint32z s0, s0
        ("fmaxmg_s", 0x1E21_C800),            // fmaxmg s0, s0, s1
        ("crc32b", 0x1AC1_4000),              // crc32b w0, w0, w1
        ("pacga_x0_x1_x2", 0x9AC2_3020),      // pacga x0, x1, x2
        ("stgp_x0_x1", 0x6900_0420),          // stgp x0, x1, [x1]
    ];
    for (name, word) in single_intrinsics {
        let va = Va(0x4000);
        let insn = ARM64
            .decode(&word.to_le_bytes(), va, Mode::Native)
            .unwrap_or_else(|e| panic!("{name}: decode failed: {e:?}"));
        let mut b = LirBuilder::new(va, rf.ptr_width, rf.endian);
        assert!(ARM64.lift(&insn, &mut b), "{name}: lift failed");
        let lifted = b.finish();
        verify_lifted_insn(&lifted).unwrap();
        let intr_count = lifted.blocks[0]
            .insts
            .iter()
            .filter(|&&id| matches!(lifted.arena.inst(id).map(|i| i.op), Some(Op::Intrinsic(_))))
            .count();
        assert_eq!(intr_count, 1, "{name}: expected 1 intrinsic");
        // Verify no stray pure/write IR leaked on non-PAC fallbacks.
        if !name.starts_with("pac") && !name.starts_with("aut") && !name.starts_with("xpac") {
            assert_eq!(
                lifted.blocks[0].insts.len(),
                1,
                "{name}: expected strictly 1 IR node on fallback, got {}",
                lifted.blocks[0].insts.len()
            );
        }
    }

    // PAC branch-with-auth emits intrinsic + exact terminator.
    for (name, word, is_ret, is_call) in [
        ("retaa", 0xD65F_0BFFu32, true, false),
        ("braa", 0xD71F_0822u32, false, false),
        ("blraa", 0xD73F_0822u32, false, true),
    ] {
        let va = Va(0x5000);
        let insn = ARM64.decode(&word.to_le_bytes(), va, Mode::Native).unwrap();
        let mut b = LirBuilder::new(va, rf.ptr_width, rf.endian);
        assert!(ARM64.lift(&insn, &mut b), "{name}");
        let lifted = b.finish();
        verify_lifted_insn(&lifted).unwrap();
        let last = lifted
            .arena
            .inst(*lifted.blocks[0].insts.last().unwrap())
            .unwrap();
        if is_ret {
            assert!(matches!(last.op, Op::Ret), "{name}");
        } else if is_call {
            assert!(matches!(last.op, Op::Call(_)), "{name}");
        } else {
            assert!(matches!(last.op, Op::Jump(_)), "{name}");
        }
    }

    // LDRAA x0, [x1, #2048] (s=0, imm9=0x100): must add +0x800, not -0x800.
    {
        let va = Va(0x6000);
        let word = 0xF830_0420u32;
        let insn = ARM64.decode(&word.to_le_bytes(), va, Mode::Native).unwrap();
        let mut b = LirBuilder::new(va, rf.ptr_width, rf.endian);
        assert!(ARM64.lift(&insn, &mut b));
        let lifted = b.finish();
        verify_lifted_insn(&lifted).unwrap();
        let has_pos_800 = lifted.blocks[0]
            .insts
            .iter()
            .any(|&id| matches!(lifted.arena.inst(id).map(|i| i.op), Some(Op::Const(0x800))));
        assert!(has_pos_800, "LDRAA x0, [x1, #2048] must use offset +0x800");
    }

    // STLR_32S_ldapstl_writeback (w0, [x1, #-4]!): must use 32-bit store and -4 writeback.
    {
        let va = Va(0x6100);
        let word = 0x9980_0820u32;
        let insn = ARM64.decode(&word.to_le_bytes(), va, Mode::Native).unwrap();
        let mut b = LirBuilder::new(va, rf.ptr_width, rf.endian);
        assert!(ARM64.lift(&insn, &mut b));
        let lifted = b.finish();
        verify_lifted_insn(&lifted).unwrap();
        let mut state = EvalState::new(rf);
        state
            .set_reg(
                rf,
                Reg(0),
                EvalVal::defined(Width::W64, 0xFFFF_FFFF_1122_3344),
            )
            .unwrap();
        state
            .set_reg(
                rf,
                Reg(1),
                EvalVal::defined(Width::W64, u128::from(DATA_BASE + 0x100)),
            )
            .unwrap();
        state
            .mem
            .write_bytes(AddrSpace::Ram, DATA_BASE + 0xF8, &[0xAA; 16])
            .unwrap();
        eval_lifted_insn(&lifted, rf, &mut state).unwrap();
        assert_eq!(
            state.get_reg(rf, Reg(1)).unwrap().as_u64(),
            Some(DATA_BASE + 0xFC)
        );
        let (bytes, _) = state
            .mem
            .read_bytes(AddrSpace::Ram, DATA_BASE + 0xF8, 12)
            .unwrap();
        assert_eq!(&bytes[0..4], &[0xAA; 4]);
        assert_eq!(&bytes[4..8], &0x1122_3344u32.to_le_bytes());
        assert_eq!(&bytes[8..12], &[0xAA; 4]);
    }

    // lift_bytes_into matches per-insn decode+lift and rejects reserved words.
    let stream = [
        enc_addsub_imm(1, 0, 0, 0, 42, 0, 0),
        enc_log_shift(1, 1, 0, 0, 0, 0, 31, 1),
        0xD503_201F, // nop
        0xD65F_03C0, // ret
    ];
    let mut bytes = Vec::new();
    for w in stream {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    let mut b_bulk = LirBuilder::new(Va(0x8000), rf.ptr_width, rf.endian);
    assert_eq!(
        ARM64.lift_bytes_into(&bytes, Va(0x8000), &mut b_bulk),
        Ok(16)
    );
    let bulk = b_bulk.finish();
    verify_lifted_insn(&bulk).unwrap();

    let mut b_one = LirBuilder::new(Va(0x8000), rf.ptr_width, rf.endian);
    for (i, w) in stream.iter().enumerate() {
        let va = Va(0x8000 + (i as u64) * 4);
        let insn = ARM64.decode(&w.to_le_bytes(), va, Mode::Native).unwrap();
        assert!(ARM64.lift(&insn, &mut b_one));
    }
    let one = b_one.finish();
    assert_eq!(bulk.blocks[0].insts.len(), one.blocks[0].insts.len());

    // Invalid encoding word is rejected by lift_bytes_into.
    let bad = 0x0000_0000u32.to_le_bytes(); // UDF #0 is valid, pick unallocated 0x0001_0000?
    let mut b_udf = LirBuilder::new(Va(0x9000), rf.ptr_width, rf.endian);
    assert_eq!(ARM64.lift_bytes_into(&bad, Va(0x9000), &mut b_udf), Ok(4));
    let mut b_bad = LirBuilder::new(Va(0x9000), rf.ptr_width, rf.endian);
    let invalid = 0x0100_0000u32.to_le_bytes();
    assert_eq!(
        ARM64.lift_bytes_into(&invalid, Va(0x9000), &mut b_bad),
        Err(DecodeError::Invalid { len: 4 })
    );
}

#[test]
fn arm64_differential_oracle() {
    let Some(mut client) = try_start_oracle().expect("oracle startup error") else {
        eprintln!("skipping arm64_differential_oracle (cross-compiler / qemu-aarch64 unavailable)");
        return;
    };
    let feat = client.features;
    let mode = if (feat & MODE_PTRACE) != 0 {
        "ptrace"
    } else {
        "trampoline"
    };
    let mut checks = 0usize;
    let mut run = |tc: &TestCase| {
        check_case(&mut client, tc);
        checks += 1;
    };

    let int_vals: &[u64] = &[
        0,
        1,
        2,
        7,
        31,
        32,
        63,
        64,
        65,
        0x7FFF_FFFF,
        0x8000_0000,
        0xFFFF_FFFF,
        0x7FFF_FFFF_FFFF_FFFF,
        0x8000_0000_0000_0000,
        0xFFFF_FFFF_FFFF_FFFF,
        0x0123_4567_89AB_CDEF,
        0xFEDC_BA98_7654_3210,
    ];

    // 1. Data processing immediate: ADR, ADRP, ADD/ADDS/SUB/SUBS, AND/ORR/EOR/ANDS, MOVZ/N/K.
    run(&TestCase::new("adr", 0x1000_0100));
    run(&TestCase::new("adr_neg", 0x10FF_FFE0));
    run(&TestCase::new("adrp", 0x9000_0020));
    run(&TestCase::new("adrp_neg", 0xB0FF_FFE1));
    for &a in &[
        0u64,
        1,
        0xFFF,
        0x7FFF_FFFF,
        0x8000_0000,
        0x7FFF_FFFF_FFFF_FFFF,
        0x8000_0000_0000_0000,
        u64::MAX,
    ] {
        for sf in [0u32, 1] {
            for (op, s, sh, imm) in [
                (0, 0, 0, 1),
                (0, 1, 0, 1),
                (0, 1, 1, 1),
                (1, 0, 0, 1),
                (1, 1, 0, 1),
                (1, 1, 1, 2),
                (0, 0, 0, 0xFFF),
                (1, 1, 0, 0),
            ] {
                run(
                    &TestCase::new("addsub_imm", enc_addsub_imm(sf, op, s, sh, imm, 1, 0))
                        .with_x(1, a),
                );
            }
        }
    }
    // SP destination/source variants.
    run(
        &TestCase::new("add_sp_imm", enc_addsub_imm(1, 0, 0, 0, 16, 31, 31))
            .with_sp(DATA_BASE + 0x400),
    );
    run(
        &TestCase::new("sub_sp_imm", enc_addsub_imm(1, 1, 0, 0, 32, 31, 31))
            .with_sp(DATA_BASE + 0x400),
    );
    run(
        &TestCase::new("and_sp_imm", enc_log_imm(1, 0, 1, 0, 0x3B, 31, 31))
            .with_sp(DATA_BASE + 0x41F),
    );
    run(
        &TestCase::new("cmp_imm_sp", enc_addsub_imm(1, 1, 1, 0, 0x800, 31, 31))
            .with_sp(DATA_BASE + 0x800),
    );

    // Logical immediate.
    for &a in &[0u64, 0x1234_5678_9ABC_DEF0, u64::MAX, 0x5555_AAAA_3333_CCCC] {
        for opc in 0..4u32 {
            run(&TestCase::new("log_imm64", enc_log_imm(1, opc, 1, 0, 7, 1, 0)).with_x(1, a));
            run(
                &TestCase::new("log_imm64_rot", enc_log_imm(1, opc, 0, 1, 0x3C, 1, 0)).with_x(1, a),
            );
            run(&TestCase::new("log_imm32", enc_log_imm(0, opc, 0, 1, 0, 1, 0)).with_x(1, a));
        }
    }
    // Move wide.
    for hw in 0..4u32 {
        run(&TestCase::new("movz64", enc_movewide(1, 2, hw, 0xABCD, 0)).with_x(0, u64::MAX));
        run(&TestCase::new("movn64", enc_movewide(1, 0, hw, 0x1234, 0)).with_x(0, 0));
        run(&TestCase::new("movk64", enc_movewide(1, 3, hw, 0x5678, 0))
            .with_x(0, 0xDEAD_BEEF_CAFE_BABE));
    }
    for hw in 0..2u32 {
        run(&TestCase::new("movz32", enc_movewide(0, 2, hw, 0xABCD, 0)).with_x(0, u64::MAX));
        run(&TestCase::new("movn32", enc_movewide(0, 0, hw, 0x1234, 0)).with_x(0, u64::MAX));
        run(&TestCase::new("movk32", enc_movewide(0, 3, hw, 0x5678, 0))
            .with_x(0, 0xFFFF_FFFF_CAFE_BABE));
    }

    // Bitfields: SBFM, BFM, UBFM (lsl, lsr, asr, ubfx, ubfiz, sbfx, sbfiz, bfi, bfxil, sxt*, uxt*).
    let bf_cases = [
        (1, 1, 0, 7),   // sxtb x0, w1
        (1, 1, 0, 15),  // sxth x0, w1
        (1, 1, 0, 31),  // sxtw x0, w1
        (1, 1, 4, 63),  // asr x0, x1, #4
        (1, 1, 60, 7),  // sbfiz x0, x1, #4, #8
        (1, 1, 8, 19),  // sbfx x0, x1, #8, #12
        (1, 1, 4, 63),  // lsr x0, x1, #4 (with opc=2)
        (1, 1, 60, 59), // lsl x0, x1, #4 (with opc=2)
        (1, 1, 4, 11),  // ubfx / bfxil
        (1, 1, 56, 15), // ubfiz / bfi
        (0, 0, 0, 7),   // w sxtb/uxtb
        (0, 0, 0, 15),  // w sxth/uxth
        (0, 0, 28, 7),  // w sbfiz/bfi/ubfiz
        (0, 0, 4, 15),  // w sbfx/bfxil/ubfx
        (0, 0, 5, 31),  // w asr/lsr
        (0, 0, 27, 26), // w lsl
    ];
    for &(sf, n, immr, imms) in &bf_cases {
        for opc in 0..3u32 {
            for &x in &[
                0u64,
                0x80,
                0x8080_8080_8080_8080,
                0x0123_4567_89AB_CDEF,
                u64::MAX,
            ] {
                run(
                    &TestCase::new("bitfield", enc_bitfield(sf, opc, n, immr, imms, 1, 0))
                        .with_x(0, 0xAAAA_BBBB_CCCC_DDDD)
                        .with_x(1, x),
                );
            }
        }
    }
    // EXTR / ROR.
    for lsb in [0u32, 1, 7, 15, 31] {
        run(&TestCase::new("extr32", enc_extr(0, 0, 2, lsb, 1, 0))
            .with_x(1, 0x1122_3344)
            .with_x(2, 0xAABB_CCDD));
        run(&TestCase::new("extr64", enc_extr(1, 1, 2, lsb, 1, 0))
            .with_x(1, 0x0123_4567_89AB_CDEF)
            .with_x(2, 0xFEDC_BA98_7654_3210));
    }
    run(&TestCase::new("extr64_hi", enc_extr(1, 1, 2, 63, 1, 0))
        .with_x(1, 0x8000_0000_0000_0001)
        .with_x(2, 0xAAAA_BBBB_CCCC_DDDD));

    // 2. Data processing register: shifted, extended, carry, log_shift, condsel, condcmp.
    for sf in [0u32, 1] {
        for op in [0u32, 1] {
            for s in [0u32, 1] {
                for shift in 0..3u32 {
                    run(&TestCase::new(
                        "addsub_shift",
                        enc_addsub_shift(sf, op, s, shift, 2, 5, 1, 0),
                    )
                    .with_x(1, 0x8000_0000_1234_5678)
                    .with_x(2, 0xFEDC_BA98_7654_3210));
                }
                for opt in 0..8u32 {
                    run(
                        &TestCase::new("addsub_ext", enc_addsub_ext(sf, op, s, 2, opt, 2, 1, 0))
                            .with_x(1, 0x7FFF_FFFF_8000_0001)
                            .with_x(2, 0x0000_0000_FFFF_FF80),
                    );
                }
                for c_in in [0u64, 2] {
                    run(
                        &TestCase::new("addsub_carry", enc_addsub_carry(sf, op, s, 2, 1, 0))
                            .with_x(1, u64::MAX)
                            .with_x(2, 0)
                            .with_nzcv(c_in),
                    );
                }
            }
        }
        for opc in 0..4u32 {
            for n in [0u32, 1] {
                for shift in 0..4u32 {
                    run(
                        &TestCase::new("log_shift", enc_log_shift(sf, opc, shift, n, 2, 7, 1, 0))
                            .with_x(1, 0x0123_4567_89AB_CDEF)
                            .with_x(2, 0xF0E1_D2C3_B4A5_9687),
                    );
                }
            }
        }
    }
    // All 16 condition codes on CSEL/CSINC/CSINV/CSNEG and CCMP/CCMN.
    for cond in 0..16u32 {
        for nzcv in [0u64, 0b0010, 0b0100, 0b0110, 0b1000, 0b1001, 0b1111] {
            for (op, op2) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
                run(
                    &TestCase::new("condsel", enc_condsel(1, op, 2, cond, op2, 1, 0))
                        .with_x(1, 0x1111_2222_3333_4444)
                        .with_x(2, 0xFFFF_FFFF_FFFF_FFFE)
                        .with_nzcv(nzcv),
                );
            }
            run(
                &TestCase::new("ccmp_imm", enc_condcmp_imm(1, 1, 5, cond, 1, 0xA))
                    .with_x(1, 5)
                    .with_nzcv(nzcv),
            );
            run(
                &TestCase::new("ccmn_reg", enc_condcmp_reg(0, 0, 2, cond, 1, 0x5))
                    .with_x(1, 0x7FFF_FFFF)
                    .with_x(2, 1)
                    .with_nzcv(nzcv),
            );
        }
    }

    // 3. dp_1src, dp_2src, dp_3src (+ CSSC).
    for &x in &[
        0u64,
        1,
        0x7FFF_FFFF,
        0x8000_0000,
        0xE000_0000,
        0x0123_4567_89AB_CDEF,
        u64::MAX,
        i64::MIN as u64,
    ] {
        for (opc, is64) in [
            (0, 0),
            (1, 0),
            (2, 0),
            (4, 0),
            (5, 0),
            (0, 1),
            (1, 1),
            (2, 1),
            (3, 1),
            (4, 1),
            (5, 1),
        ] {
            run(&TestCase::new("dp1", enc_dp1(is64, opc, 1, 0)).with_x(1, x));
        }
        if (feat & FEAT_CSSC) != 0 {
            for (opc, is64) in [(6, 0), (7, 0), (8, 0), (6, 1), (7, 1), (8, 1)] {
                run(&TestCase::new("cssc_dp1", enc_dp1(is64, opc, 1, 0)).with_x(1, x));
            }
        }
    }
    // UDIV / SDIV incl. div-by-zero and INT_MIN / -1.
    for sf in [0u32, 1] {
        for opcode in [2u32, 3, 8, 9, 10, 11] {
            for &a in &[0u64, 7, 0x8000_0000, 0x8000_0000_0000_0000, u64::MAX] {
                for &m in &[0u64, 1, 3, 31, 32, 63, 64, 65, u64::MAX] {
                    run(&TestCase::new("dp2", enc_dp2(sf, opcode, 2, 1, 0))
                        .with_x(1, a)
                        .with_x(2, m));
                }
            }
        }
        if (feat & FEAT_CSSC) != 0 {
            for opcode in [0x18u32, 0x19, 0x1A, 0x1B] {
                for &a in &[0u64, 5, 0x8000_0000, u64::MAX] {
                    for &m in &[0u64, 5, 0x7FFF_FFFF, 0x8000_0000_0000_0000] {
                        run(&TestCase::new("cssc_dp2", enc_dp2(sf, opcode, 2, 1, 0))
                            .with_x(1, a)
                            .with_x(2, m));
                    }
                }
            }
            for opc in 0..4u32 {
                for &a in &[0u64, 127, 128, 0xFFFF_FFFF_FFFF_FF80] {
                    run(
                        &TestCase::new("cssc_imm", enc_minmax_imm(sf, opc, 0x85, 1, 0))
                            .with_x(1, a),
                    );
                }
            }
        }
    }
    // dp_3src: MADD, MSUB, SMADDL, SMSUBL, UMADDL, UMSUBL, SMULH, UMULH.
    for &(sf, op31, o0) in &[
        (0, 0, 0),
        (0, 0, 1),
        (1, 0, 0),
        (1, 0, 1),
        (1, 1, 0),
        (1, 1, 1),
        (1, 5, 0),
        (1, 5, 1),
        (1, 2, 0),
        (1, 6, 0),
    ] {
        let ra = if op31 == 2 || op31 == 6 { 31 } else { 3 };
        run(&TestCase::new("dp3", enc_dp3(sf, 0, op31, 2, o0, ra, 1, 0))
            .with_x(1, 0xFFFF_FFFF_8000_0003)
            .with_x(2, 0x0000_0000_7FFF_FFFD)
            .with_x(3, 0x1234_5678_9ABC_DEF0));
    }

    // 4. Branches, exceptions, hints, FlagM.
    run(&TestCase::new("b_fwd", 0x1400_0004));
    run(&TestCase::new("bl_fwd", 0x9400_0004));
    for cond in 0..16u32 {
        for nzcv in [0u64, 0b0110, 0b1000, 0b0010, 0b1001] {
            run(&TestCase::new("b_cond", enc_b_cond(4, cond)).with_nzcv(nzcv));
        }
    }
    run(&TestCase::new("cbz_taken", enc_cbz(1, 0, 4, 0)).with_x(0, 0));
    run(&TestCase::new("cbz_not", enc_cbz(1, 0, 4, 0)).with_x(0, 1));
    run(&TestCase::new("cbnz_w_taken", enc_cbz(0, 1, 4, 0)).with_x(0, 0x1_0000_0000));
    run(&TestCase::new("cbnz_w_go", enc_cbz(0, 1, 4, 0)).with_x(0, 0x10));
    run(&TestCase::new("tbz_0", enc_tbz(0, 33, 4, 0)).with_x(0, 1 << 32));
    run(&TestCase::new("tbnz_1", enc_tbz(1, 63, 4, 0)).with_x(0, 1 << 63));
    run(&TestCase::new("br", 0xD61F_0040).with_x(2, CODE_BASE + 0x20));
    run(&TestCase::new("blr_x30", 0xD63F_03C0).with_x(30, CODE_BASE + 0x20));
    run(&TestCase::new("ret", 0xD65F_03C0).with_x(30, CODE_BASE + 0x20));
    run(&TestCase::new("ret_x10", 0xD65F_0140).with_x(10, CODE_BASE + 0x20));
    run(&TestCase::new("nop", 0xD503_201F));
    run(&TestCase::new("bti_c", 0xD503_245F));
    run(&TestCase::new("brk", 0xD420_0000));
    run(&TestCase::new("udf", 0x0000_0000));
    if (feat & FEAT_FLAGM) != 0 {
        run(&TestCase::new("cfinv_0", 0xD500_401F).with_nzcv(0));
        run(&TestCase::new("cfinv_1", 0xD500_401F).with_nzcv(2));
        for &v in &[
            0u64, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF, 0x1_0000,
        ] {
            run(&TestCase::new("setf8", 0x3A00_082D).with_x(1, v));
            run(&TestCase::new("setf16", 0x3A00_482D).with_x(1, v));
        }
        run(&TestCase::new("rmif", 0xBA00_042F | (3 << 15)).with_x(1, 0x5A));
    }

    // 5. Loads & stores (single pos/unscaled/pre/post/regoff, FP S/D/Q, pairs, ordered, literal).
    let init_mem: Vec<u8> = (0u8..=255).collect();
    let base = DATA_BASE + 0x07C0;
    for &(size, opc) in &[
        (0u32, 1u32),
        (0, 2),
        (0, 3),
        (0, 0), // ldrb, ldrsb64, ldrsb32, strb
        (1, 1),
        (1, 2),
        (1, 3),
        (1, 0), // ldrh, ldrsh64, ldrsh32, strh
        (2, 1),
        (2, 2),
        (2, 0), // ldr32, ldrsw, str32
        (3, 1),
        (3, 0), // ldr64, str64
    ] {
        run(
            &TestCase::new("ldst_pos", enc_ldst_pos(size, 0, opc, 2, 1, 0))
                .with_x(1, base)
                .with_x(0, 0x1234_5678_9ABC_DEF0)
                .with_mem(0x780, &init_mem),
        );
        run(&TestCase::new(
            "ldst_unscaled",
            enc_ldst_unscaled(size, 0, opc, -8, 0, 1, 0),
        )
        .with_x(1, base)
        .with_x(0, 0xFEDC_BA98_7654_3210)
        .with_mem(0x780, &init_mem));
        run(
            &TestCase::new("ldst_pre", enc_ldst_unscaled(size, 0, opc, 8, 3, 1, 0))
                .with_x(1, base)
                .with_x(0, 0xCAFE_BABE_DEAD_BEEF)
                .with_mem(0x780, &init_mem),
        );
        run(
            &TestCase::new("ldst_post", enc_ldst_unscaled(size, 0, opc, -8, 1, 1, 0))
                .with_x(1, base)
                .with_x(0, 0x0F1E_2D3C_4B5A_6978)
                .with_mem(0x780, &init_mem),
        );
        run(
            &TestCase::new("ldst_regoff", enc_ldst_regoff(size, 0, opc, 2, 3, 0, 1, 0))
                .with_x(1, base)
                .with_x(2, 5)
                .with_x(0, 0xABCD)
                .with_mem(0x780, &init_mem),
        );
        run(&TestCase::new(
            "ldst_regoff_s",
            enc_ldst_regoff(size, 0, opc, 2, 6, 1, 1, 0),
        )
        .with_x(1, base)
        .with_x(2, 0xFFFF_FFFE)
        .with_x(0, 0x1357)
        .with_mem(0x780, &init_mem));
    }
    // FP scalar B/H/S/D/Q loads & stores.
    for &(size, opc) in &[
        (0u32, 1u32),
        (0, 0),
        (1, 1),
        (1, 0),
        (2, 1),
        (2, 0),
        (3, 1),
        (3, 0),
        (0, 3),
        (0, 2),
    ] {
        run(
            &TestCase::new("ldst_fp_pos", enc_ldst_pos(size, 1, opc, 1, 1, 0))
                .with_x(1, base)
                .with_v(0, 0x0102_0304_0506_0708_090A_0B0C_0D0E_0F10)
                .with_mem(0x780, &init_mem),
        );
    }
    // Pairs: STP/LDP/LDPSW/STNP/LDNP (32/64/S/D/Q).
    for &(opc, v, mode, l) in &[
        (0u32, 0u32, 2u32, 0u32),
        (0, 0, 2, 1),
        (0, 0, 3, 1),
        (0, 0, 1, 0),
        (1, 0, 2, 1),
        (2, 0, 2, 0),
        (2, 0, 2, 1),
        (2, 0, 3, 0),
        (2, 0, 1, 1),
        (2, 0, 0, 0),
        (2, 0, 0, 1),
        (0, 1, 2, 0),
        (0, 1, 2, 1),
        (1, 1, 2, 0),
        (1, 1, 2, 1),
        (2, 1, 2, 0),
        (2, 1, 2, 1),
    ] {
        run(
            &TestCase::new("ldstpair", enc_ldstpair(opc, v, mode, l, 2, 3, 1, 0))
                .with_x(1, base)
                .with_x(0, 0x1111_2222_3333_4444)
                .with_x(3, 0x5555_6666_7777_8888)
                .with_v(0, 0xAAA1_BBB2_CCC3_DDD4_EEE5_FFF6_0007_1118)
                .with_v(3, 0x2221_3332_4443_5554_6665_7776_8887_9998)
                .with_mem(0x780, &init_mem),
        );
    }
    // Ordered LDAR/STLR.
    for size in 0..4u32 {
        run(&TestCase::new("ldar", enc_ldstord(size, 1, 1, 1, 0))
            .with_x(1, base)
            .with_mem(0x780, &init_mem));
        run(&TestCase::new("stlr", enc_ldstord(size, 0, 1, 1, 0))
            .with_x(1, base)
            .with_x(0, 0xDEAD_BEEF_CAFE_BABE)
            .with_mem(0x780, &init_mem));
    }
    // Literal loads reading CODE_BASE + 8 (filled with BRK_ZERO words).
    for (name, word) in [
        ("loadlit_w", 0x1800_0040u32),  // ldr w0, #8
        ("loadlit_x", 0x5800_0040u32),  // ldr x0, #8
        ("loadlit_sw", 0x9800_0040u32), // ldrsw x0, #8
        ("loadlit_s", 0x1C00_0040u32),  // ldr s0, #8
        ("loadlit_d", 0x5C00_0040u32),  // ldr d0, #8
    ] {
        run(&TestCase::new(name, word));
    }
    // LDAPR (_memop) and LDAPUR / STLUR (_ldapstl_unscaled), gated by HWCAP.
    if (feat & FEAT_LRCPC) != 0 {
        for word in [
            0x38BF_C020u32, // ldaprb w0, [x1]
            0x78BF_C020u32, // ldaprh w0, [x1]
            0xB8BF_C020u32, // ldapr w0, [x1]
            0xF8BF_C020u32, // ldapr x0, [x1]
        ] {
            run(&TestCase::new("ldapr", word)
                .with_x(1, base)
                .with_mem(0x780, &init_mem));
        }
    }
    if (feat & FEAT_LRCPC2) != 0 {
        for word in [
            0x1940_4020u32, // ldapurb w0, [x1, #4]
            0x5940_4020u32, // ldapurh w0, [x1, #4]
            0x9940_4020u32, // ldapur w0, [x1, #4]
            0xD940_8020u32, // ldapur x0, [x1, #8]
            0x9900_4020u32, // stlur w0, [x1, #4]
            0xD900_8020u32, // stlur x0, [x1, #8]
        ] {
            run(&TestCase::new("ldapstl_unscaled", word)
                .with_x(1, base)
                .with_x(0, 0x0123_4567_89AB_CDEF)
                .with_mem(0x780, &init_mem));
        }
    }

    // 6. ARMv8.1 LSE atomics + CAS + CASP.
    if (feat & FEAT_LSE) != 0 {
        for size in 0..4u32 {
            for opc in [0u32, 1, 2, 3, 4, 5, 6, 7, 8] {
                run(
                    &TestCase::new("lse_atomic", enc_atomic(size, 1, 1, 2, opc, 1, 0))
                        .with_x(1, base)
                        .with_x(2, 0x8000_0000_0000_0005)
                        .with_mem(0x780, &init_mem),
                );
            }
            let eq_val = match size {
                0 => init_mem[0x40] as u64,
                1 => u16::from_le_bytes(init_mem[0x40..0x42].try_into().unwrap()) as u64,
                2 => u32::from_le_bytes(init_mem[0x40..0x44].try_into().unwrap()) as u64,
                _ => u64::from_le_bytes(init_mem[0x40..0x48].try_into().unwrap()),
            };
            run(&TestCase::new("cas_eq", enc_cas(size, 1, 1, 2, 1, 3))
                .with_x(1, base)
                .with_x(2, eq_val)
                .with_x(3, 0x1122_3344_5566_7788)
                .with_mem(0x780, &init_mem));
            run(&TestCase::new("cas_ne", enc_cas(size, 1, 1, 2, 1, 3))
                .with_x(1, base)
                .with_x(2, eq_val ^ 1)
                .with_x(3, 0x1122_3344_5566_7788)
                .with_mem(0x780, &init_mem));
        }
        let lo64 = u64::from_le_bytes(init_mem[0x40..0x48].try_into().unwrap());
        let hi64 = u64::from_le_bytes(init_mem[0x48..0x50].try_into().unwrap());
        run(&TestCase::new("casp64_eq", enc_casp(1, 1, 1, 2, 1, 4))
            .with_x(1, base)
            .with_x(2, lo64)
            .with_x(3, hi64)
            .with_x(4, 0xAAAA)
            .with_x(5, 0xBBBB)
            .with_mem(0x780, &init_mem));
        run(&TestCase::new("casp64_ne", enc_casp(1, 1, 1, 2, 1, 4))
            .with_x(1, base)
            .with_x(2, lo64 ^ 1)
            .with_x(3, hi64)
            .with_x(4, 0xAAAA)
            .with_x(5, 0xBBBB)
            .with_mem(0x780, &init_mem));
        let lo32 = u32::from_le_bytes(init_mem[0x40..0x44].try_into().unwrap()) as u64;
        let hi32 = u32::from_le_bytes(init_mem[0x44..0x48].try_into().unwrap()) as u64;
        run(&TestCase::new("casp32_eq", enc_casp(0, 1, 1, 2, 1, 4))
            .with_x(1, base)
            .with_x(2, lo32)
            .with_x(3, hi32)
            .with_x(4, 0xCCCC)
            .with_x(5, 0xDDDD)
            .with_mem(0x780, &init_mem));
    }

    // 7. Scalar IEEE-754 floating-point (S & D).
    let f32_vals: &[u32] = &[
        0.0f32.to_bits(),
        (-0.0f32).to_bits(),
        0.5f32.to_bits(),
        (-0.5f32).to_bits(),
        1.5f32.to_bits(),
        (-1.5f32).to_bits(),
        2.5f32.to_bits(),
        (-2.5f32).to_bits(),
        0x0040_0000, // subnormal
        0x7F80_0000, // +inf
        0xFF80_0000, // -inf
        0x7FC0_0042, // +qNaN
        0xFFC0_0099, // -qNaN
        0x7F80_0011, // +sNaN
        0xFF80_0022, // -sNaN
    ];
    let f64_vals: &[u64] = &[
        0.0f64.to_bits(),
        (-0.0f64).to_bits(),
        0.5f64.to_bits(),
        (-0.5f64).to_bits(),
        1.5f64.to_bits(),
        (-1.5f64).to_bits(),
        2.5f64.to_bits(),
        (-2.5f64).to_bits(),
        0x0008_0000_0000_0000, // subnormal
        0x7FF0_0000_0000_0000, // +inf
        0xFFF0_0000_0000_0000, // -inf
        0x7FF8_0000_0000_0042, // +qNaN
        0xFFF8_0000_0000_0099, // -qNaN
        0x7FF0_0000_0000_0011, // +sNaN
        0xFFF0_0000_0000_0022, // -sNaN
        2_147_483_648.0f64.to_bits(),
        (-9_223_372_036_854_775_808.0f64).to_bits(),
        9_223_372_036_854_775_808.0f64.to_bits(),
        18_446_744_073_709_551_616.0f64.to_bits(),
    ];

    // floatdp1: fmov, fabs, fneg, fsqrt, frint{n,p,m,z,a,x,i}.
    for &b in f32_vals {
        for opc in [0u32, 1, 2, 3, 8, 9, 10, 11, 12, 14, 15] {
            run(&TestCase::new("fp1_s", enc_fp1(0, opc, 1, 0))
                .with_v(1, u128::from(b))
                .with_v(0, u128::MAX));
        }
        run(&TestCase::new("fcvt_ds", enc_fp1(0, 5, 1, 0)).with_v(1, u128::from(b)));
    }
    for &b in f64_vals {
        for opc in [0u32, 1, 2, 3, 8, 9, 10, 11, 12, 14, 15] {
            run(&TestCase::new("fp1_d", enc_fp1(1, opc, 1, 0))
                .with_v(1, u128::from(b))
                .with_v(0, u128::MAX));
        }
        run(&TestCase::new("fcvt_sd", enc_fp1(1, 4, 1, 0)).with_v(1, u128::from(b)));
    }

    // floatdp2: fmul, fdiv, fadd, fsub, fmax, fmin, fmaxnm, fminnm, fnmul.
    let fp_pair_idx = [0usize, 1, 4, 9, 10, 11, 12, 13, 14];
    for &ia in &fp_pair_idx {
        for &ib in &fp_pair_idx {
            for opcode in 0..9u32 {
                run(&TestCase::new("fp2_s", enc_fp2(0, 2, opcode, 1, 0))
                    .with_v(1, u128::from(f32_vals[ia]))
                    .with_v(2, u128::from(f32_vals[ib])));
                run(&TestCase::new("fp2_d", enc_fp2(1, 2, opcode, 1, 0))
                    .with_v(1, u128::from(f64_vals[ia]))
                    .with_v(2, u128::from(f64_vals[ib])));
            }
        }
    }

    // floatdp3: fmadd, fmsub, fnmadd, fnmsub (numeric + NaN priority).
    let fma_vals_s = [
        0.0f32.to_bits(),
        (-0.0f32).to_bits(),
        1.5f32.to_bits(),
        (-2.5f32).to_bits(),
        0x7FC0_0042,
        0x7F80_0011,
        0xFF80_0022,
    ];
    for &(o1, o0) in &[(0u32, 0u32), (0, 1), (1, 0), (1, 1)] {
        for &n in &fma_vals_s {
            for &m in &[1.5f32.to_bits(), 0x7FC0_00AA, 0x7F80_00BB] {
                for &a in &[(-2.5f32).to_bits(), 0x7FC0_00CC, 0x7F80_00DD] {
                    run(&TestCase::new("fp3_s", enc_fp3(0, o1, 2, o0, 3, 1, 0))
                        .with_v(1, u128::from(n))
                        .with_v(2, u128::from(m))
                        .with_v(3, u128::from(a)));
                }
            }
        }
    }
    for &(o1, o0) in &[(0u32, 0u32), (0, 1), (1, 0), (1, 1)] {
        run(
            &TestCase::new("fp3_d_exact", enc_fp3(1, o1, 2, o0, 3, 1, 0))
                .with_v(1, u128::from((1.0f64 + f64::EPSILON).to_bits()))
                .with_v(2, u128::from((1.0f64 + f64::EPSILON).to_bits()))
                .with_v(3, u128::from((-(1.0f64 + 2.0 * f64::EPSILON)).to_bits())),
        );
    }

    // floatimm.
    for imm8 in [0x00u32, 0x70, 0xF0, 0x60, 0x3F, 0x40, 0xBF] {
        run(&TestCase::new("fmov_imm_s", enc_fmov_imm(0, imm8, 0)).with_v(0, u128::MAX));
        run(&TestCase::new("fmov_imm_d", enc_fmov_imm(1, imm8, 0)).with_v(0, u128::MAX));
    }

    // floatcmp, floatccmp, floatcsel.
    for &a in &[
        0.0f64.to_bits(),
        (-0.0f64).to_bits(),
        1.5f64.to_bits(),
        (-1.5f64).to_bits(),
        f64::NAN.to_bits(),
    ] {
        run(&TestCase::new("fcmp_dz", enc_fcmp(1, 0, 1, 8)).with_v(1, u128::from(a)));
        for &m in &[0.0f64.to_bits(), 1.5f64.to_bits(), f64::NAN.to_bits()] {
            run(&TestCase::new("fcmp_d", enc_fcmp(1, 2, 1, 0))
                .with_v(1, u128::from(a))
                .with_v(2, u128::from(m)));
            run(&TestCase::new("fccmp_d_eq", enc_fccmp(1, 2, 0, 1, 0, 0x5))
                .with_v(1, u128::from(a))
                .with_v(2, u128::from(m))
                .with_nzcv(4));
            run(&TestCase::new("fccmp_d_ne", enc_fccmp(1, 2, 0, 1, 0, 0x5))
                .with_v(1, u128::from(a))
                .with_v(2, u128::from(m))
                .with_nzcv(0));
        }
    }
    for cond in [0u32, 1, 10, 11, 14] {
        run(&TestCase::new("fcsel_d", enc_fcsel(1, 2, cond, 1, 0))
            .with_v(1, u128::from(1.5f64.to_bits()))
            .with_v(2, u128::from((-2.5f64).to_bits()))
            .with_nzcv(0b0100));
    }

    // float2int: FMOV (GPR <-> S/D/V.D[1]), SCVTF/UCVTF, FCVT{N,P,M,Z,A}{S,U}.
    run(&TestCase::new("fmov_w_s", enc_f2i(0, 0, 0, 6, 1, 0))
        .with_v(1, 0xDEAD_BEEF_1234_5678)
        .with_x(0, u64::MAX));
    run(&TestCase::new("fmov_s_w", enc_f2i(0, 0, 0, 7, 1, 0))
        .with_x(1, 0xFFFF_FFFF_1234_5678)
        .with_v(0, u128::MAX));
    run(&TestCase::new("fmov_x_d", enc_f2i(1, 1, 0, 6, 1, 0))
        .with_v(1, 0x1122_3344_5566_7788_99AA_BBCC_DDEE_FF00));
    run(&TestCase::new("fmov_d_x", enc_f2i(1, 1, 0, 7, 1, 0))
        .with_x(1, 0x0123_4567_89AB_CDEF)
        .with_v(0, u128::MAX));
    run(&TestCase::new("fmov_x_vd1", enc_f2i(1, 2, 1, 6, 1, 0))
        .with_v(1, 0x1122_3344_5566_7788_99AA_BBCC_DDEE_FF00));
    run(&TestCase::new("fmov_vd1_x", enc_f2i(1, 2, 1, 7, 1, 0))
        .with_x(1, 0xCAFE_BABE_DEAD_BEEF)
        .with_v(0, 0xFFFF_FFFF_FFFF_FFFF_0123_4567_89AB_CDEF));
    for &x in int_vals {
        for sf in [0u32, 1] {
            for ftype in [0u32, 1] {
                run(&TestCase::new("scvtf", enc_f2i(sf, ftype, 0, 2, 1, 0)).with_x(1, x));
                run(&TestCase::new("ucvtf", enc_f2i(sf, ftype, 0, 3, 1, 0)).with_x(1, x));
            }
        }
    }
    for &b in f64_vals {
        for sf in [0u32, 1] {
            for &(rmode, opcode) in &[
                (0u32, 0u32),
                (0, 1), // FCVTNS/U
                (1, 0),
                (1, 1), // FCVTPS/U
                (2, 0),
                (2, 1), // FCVTMS/U
                (3, 0),
                (3, 1), // FCVTZS/U
                (0, 4),
                (0, 5), // FCVTAS/U
            ] {
                run(
                    &TestCase::new("fcvt_d2i", enc_f2i(sf, 1, rmode, opcode, 1, 0))
                        .with_v(1, u128::from(b)),
                );
            }
        }
    }
    for &b in f32_vals {
        for sf in [0u32, 1] {
            for &(rmode, opcode) in &[(0u32, 0u32), (1, 0), (2, 0), (3, 0), (3, 1), (0, 4)] {
                run(
                    &TestCase::new("fcvt_s2i", enc_f2i(sf, 0, rmode, opcode, 1, 0))
                        .with_v(1, u128::from(b)),
                );
            }
        }
    }

    // 8. Fixed-point float2fix (#fbits = 1, 8, 16, 32, and 64 for 64-bit).
    for sf in [0u32, 1] {
        let fbits_list: &[u32] = if sf == 1 {
            &[1, 8, 16, 32, 64]
        } else {
            &[1, 8, 16, 32]
        };
        for &fbits in fbits_list {
            let scale = 64 - fbits;
            for ftype in [0u32, 1] {
                for &x in &[
                    0u64,
                    1,
                    12345,
                    0x7FFF_FFFF,
                    0x8000_0000,
                    0xFFFF_FFFF,
                    0x8000_0000_0000_0000,
                    u64::MAX,
                ] {
                    run(
                        &TestCase::new("fix_scvtf", enc_f2fix(sf, ftype, 0, 2, scale, 1, 0))
                            .with_x(1, x),
                    );
                    run(
                        &TestCase::new("fix_ucvtf", enc_f2fix(sf, ftype, 0, 3, scale, 1, 0))
                            .with_x(1, x),
                    );
                }
                for &fb in &[
                    0.0f64.to_bits(),
                    (-0.0f64).to_bits(),
                    1.5f64.to_bits(),
                    (-1.5f64).to_bits(),
                    0.001f64.to_bits(),
                    1e20f64.to_bits(),
                    f64::INFINITY.to_bits(),
                    f64::NEG_INFINITY.to_bits(),
                    f64::NAN.to_bits(),
                ] {
                    let vbits = if ftype == 0 {
                        u128::from((f64::from_bits(fb) as f32).to_bits())
                    } else {
                        u128::from(fb)
                    };
                    run(
                        &TestCase::new("fix_fcvtzs", enc_f2fix(sf, ftype, 3, 0, scale, 1, 0))
                            .with_v(1, vbits),
                    );
                    run(
                        &TestCase::new("fix_fcvtzu", enc_f2fix(sf, ftype, 3, 1, scale, 1, 0))
                            .with_v(1, vbits),
                    );
                }
            }
        }
    }

    // Smoke-check EvalError::InvalidIr never appears on any lifted case.
    let _ = EvalError::StepLimitExceeded;
    println!(
        "arm64_differential_oracle: {checks} checks passed (mode={mode}, features=0x{feat:x})"
    );
}

#[test]
fn fallback_intrinsic_metadata_deferred_fixes() {
    use fg_ir::Storage;

    let lift_one = |word: u32| {
        let bytes = word.to_le_bytes();
        let insn = ARM64.decode(&bytes, Va(CODE_BASE), Mode::Native).unwrap();
        let mut b = LirBuilder::new(Va(CODE_BASE), Width::W64, fg_core::Endian::Little);
        assert!(ARM64.lift(&insn, &mut b));
        let lifted = b.finish();
        lifted.verify().expect("lifted fallback must verify");
        lifted
    };

    let defs_uses = |lifted: &fg_ir::LiftedInsn| -> (Vec<Storage>, Vec<Storage>) {
        for &vid in &lifted.blocks[0].insts {
            if let Some(inst) = lifted.arena.inst(vid)
                && let Op::Intrinsic(id) = inst.op
            {
                let intr = lifted.arena.intrinsic(id).unwrap();
                return (
                    lifted.arena.storages(intr.defs).to_vec(),
                    lifted.arena.storages(intr.uses).to_vec(),
                );
            }
        }
        panic!("expected Op::Intrinsic in lifted instruction");
    };

    // FMOV_{32H,64H,H32,H64}_float2int GPR<->FP direction.
    let (defs, uses) = defs_uses(&lift_one(0x1ee6_0000 | (3 << 5) | 2)); // fmov w2, h3
    assert_eq!(defs, vec![Storage::Reg(Reg(2))]);
    assert_eq!(uses, vec![Storage::Reg(Reg(32 + 3))]);

    let (defs, uses) = defs_uses(&lift_one(0x9ee6_0000 | (4 << 5) | 5)); // fmov x5, h4
    assert_eq!(defs, vec![Storage::Reg(Reg(5))]);
    assert_eq!(uses, vec![Storage::Reg(Reg(32 + 4))]);

    let (defs, uses) = defs_uses(&lift_one(0x1ee7_0000 | (6 << 5) | 7)); // fmov h7, w6
    assert_eq!(defs, vec![Storage::Reg(Reg(32 + 7))]);
    assert_eq!(uses, vec![Storage::Reg(Reg(6))]);

    let (defs, uses) = defs_uses(&lift_one(0x9ee7_0000 | (8 << 5) | 9)); // fmov h9, x8
    assert_eq!(defs, vec![Storage::Reg(Reg(32 + 9))]);
    assert_eq!(uses, vec![Storage::Reg(Reg(8))]);

    // RPRFM_R_ldst_regoff is a no-op prefetch.
    let rprfm = lift_one(0xf8a0_4818 | (1 << 16) | (2 << 5));
    assert!(rprfm.blocks[0].insts.is_empty());

    // LDXP / STXP include rt2 (and STXP status reg rm).
    let (defs, uses) = defs_uses(&lift_one(
        0xc860_0000 | (31 << 16) | (4 << 10) | (5 << 5) | 2,
    ));
    assert_eq!(defs, vec![Storage::Reg(Reg(2)), Storage::Reg(Reg(4))]);
    assert_eq!(uses, vec![Storage::Reg(Reg(5))]);

    let (defs, uses) = defs_uses(&lift_one(
        0xc820_0000 | (6 << 16) | (4 << 10) | (5 << 5) | 2,
    ));
    assert_eq!(defs, vec![Storage::Reg(Reg(6))]);
    assert_eq!(
        uses,
        vec![
            Storage::Reg(Reg(5)),
            Storage::Reg(Reg(2)),
            Storage::Reg(Reg(4)),
        ]
    );

    // CASPT_CP64_comswappr_unpriv (fallback):
    // uses+defs (rs, rs+1), uses (rt, rt+1) and rn.
    let (defs, uses) = defs_uses(&lift_one(0x4980_7c00 | (2 << 16) | (5 << 5) | 6));
    assert_eq!(defs, vec![Storage::Reg(Reg(2)), Storage::Reg(Reg(3))]);
    assert_eq!(
        uses,
        vec![
            Storage::Reg(Reg(5)),
            Storage::Reg(Reg(2)),
            Storage::Reg(Reg(3)),
            Storage::Reg(Reg(6)),
            Storage::Reg(Reg(7)),
        ]
    );

    // RCWCASP_C64_rcwcomswappr (fallback): matches `comswap`/`comswappr` tags.
    let (defs, uses) = defs_uses(&lift_one(0x1920_0c00 | (2 << 16) | (5 << 5) | 6));
    assert_eq!(defs, vec![Storage::Reg(Reg(2)), Storage::Reg(Reg(3))]);
    assert_eq!(
        uses,
        vec![
            Storage::Reg(Reg(5)),
            Storage::Reg(Reg(2)),
            Storage::Reg(Reg(3)),
            Storage::Reg(Reg(6)),
            Storage::Reg(Reg(7)),
        ]
    );

    // LD64B / ST64B / ST64BV: 8 consecutive GPRs starting at rd (skipping >= 31).
    let (defs, uses) = defs_uses(&lift_one(0xf83f_d000 | (10 << 5) | 4));
    assert_eq!(
        defs,
        (4..12u16).map(|r| Storage::Reg(Reg(r))).collect::<Vec<_>>()
    );
    assert_eq!(uses, vec![Storage::Reg(Reg(10))]);

    let (defs, uses) = defs_uses(&lift_one(0xf83f_9000 | (10 << 5) | 4));
    assert!(defs.is_empty());
    let mut expected_uses = vec![Storage::Reg(Reg(10))];
    expected_uses.extend((4..12u16).map(|r| Storage::Reg(Reg(r))));
    assert_eq!(uses, expected_uses);

    let (defs, uses) = defs_uses(&lift_one(0xf820_b000 | (12 << 16) | (10 << 5) | 4));
    assert_eq!(defs, vec![Storage::Reg(Reg(12))]);
    assert_eq!(uses, expected_uses);
}
