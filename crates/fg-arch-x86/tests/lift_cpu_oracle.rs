// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Real-CPU differential oracle tests for the x86-64 and x86-32 LIR lifters.
//!
//! Zero `unsafe` Rust: executes real instructions on the host CPU via the
//! standalone C `ptrace` harnesses under `tools/lift-oracle/` and compares
//! every defined register bit, XMM lane, flag bit, memory byte, control-flow
//! target, and trap against `fg_ir::eval_lifted_insn`.

#![allow(missing_docs)]

use fg_arch_x86::{AF, CF, DF, OF, PF, SF, X86, X86_32, X86_64, ZF};
use fg_core::{Endian, Va};
use fg_ir::{
    AddrSpace, Arch, EvalError, EvalState, EvalStop, EvalVal, FlagId, LirBuilder, Mode, Reg,
    RegisterFile, Width, eval_lifted_insn,
};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

const CODE_BASE: u64 = 0x1000_0000;
const DATA_BASE: u64 = 0x2000_0000;
const MEM_CAP: usize = 256;
const REQ_SIZE: usize = 16 + 4 + 4 + 128 + 8 + 256 + 4 + 4 + MEM_CAP; // 680
const RESP_SIZE: usize = 128 + 8 + 8 + 256 + 4 + 4 + MEM_CAP; // 664

const FEAT_BMI1: u64 = 1 << 0;
const FEAT_BMI2: u64 = 1 << 1;
const FEAT_ADX: u64 = 1 << 2;
const FEAT_AVX: u64 = 1 << 3;
const FEAT_FMA: u64 = 1 << 4;
const FEAT_POPCNT: u64 = 1 << 5;
const FEAT_LZCNT: u64 = 1 << 6;
const FEAT_MOVBE: u64 = 1 << 7;

const SIGILL: u32 = 4;
const SIGTRAP: u32 = 5;
const SIGFPE: u32 = 8;

const FLAG_BITS: &[(FlagId, u64)] = &[
    (CF, 1 << 0),
    (PF, 1 << 2),
    (AF, 1 << 4),
    (ZF, 1 << 6),
    (SF, 1 << 7),
    (DF, 1 << 10),
    (OF, 1 << 11),
];

const GPR_ORDER_64: &[&str] = &[
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];

struct TestCase {
    name: &'static str,
    bytes: Vec<u8>,
    gprs: [u64; 16],
    rflags: u64,
    xmm: [u128; 16],
    mem_off: u32,
    mem: Vec<u8>,
    max_steps: u32,
}

impl TestCase {
    fn new(name: &'static str, bytes: &[u8]) -> Self {
        let mut gprs = [0u64; 16];
        gprs[4] = DATA_BASE + 0x0800; // rsp / esp inside writable DATA_BASE
        Self {
            name,
            bytes: bytes.to_vec(),
            gprs,
            rflags: 0x0002,
            xmm: [0u128; 16],
            mem_off: 0x0780,
            mem: vec![0u8; 256],
            max_steps: 1,
        }
    }

    fn with_gprs(mut self, vals: &[u64]) -> Self {
        for (i, &v) in vals.iter().enumerate().take(16) {
            self.gprs[i] = v;
        }
        self
    }

    fn with_flags(mut self, rflags: u64) -> Self {
        self.rflags = rflags;
        self
    }

    fn with_xmm(mut self, idx: usize, v: u128) -> Self {
        self.xmm[idx] = v;
        self
    }

    fn with_mem(mut self, off: u32, data: &[u8]) -> Self {
        assert!(data.len() <= MEM_CAP);
        self.mem_off = off;
        self.mem = data.to_vec();
        self
    }

    fn with_steps(mut self, max_steps: u32) -> Self {
        self.max_steps = max_steps;
        self
    }
}

struct OracleResp {
    gprs: [u64; 16],
    rip: u64,
    rflags: u64,
    xmm: [u128; 16],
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

fn compile_runner(src_rel: &str, tag: &str, m32: bool) -> Result<PathBuf, String> {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let src = manifest.join("../../").join(src_rel);
    let out = std::env::temp_dir().join(format!("fulg-oracle-{tag}-{}", std::process::id()));
    let compilers = if m32 {
        &["gcc", "clang"][..]
    } else {
        &["gcc", "clang", "cc"][..]
    };
    let mut last_err = String::new();
    for cc in compilers {
        let mut cmd = Command::new(cc);
        if m32 {
            cmd.arg("-m32");
        }
        cmd.arg("-O2").arg(&src).arg("-o").arg(&out);
        match cmd.output() {
            Ok(o) if o.status.success() => return Ok(out),
            Ok(o) => {
                last_err = format!("{cc}: {}", String::from_utf8_lossy(&o.stderr));
            }
            Err(e) => {
                last_err = format!("{cc}: {e}");
            }
        }
    }
    Err(last_err)
}

impl OracleClient {
    fn from_bin(bin_path: PathBuf) -> Result<Self, String> {
        let mut child = Command::new(&bin_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn oracle failed: {e}"))?;
        let stdin = child.stdin.take().ok_or("no stdin")?;
        let mut stdout = child.stdout.take().ok_or("no stdout")?;
        let mut feat_buf = [0u8; 8];
        stdout
            .read_exact(&mut feat_buf)
            .map_err(|e| format!("handshake failed: {e}"))?;
        Ok(Self {
            child,
            stdin,
            stdout,
            bin_path,
            features: u64::from_le_bytes(feat_buf),
        })
    }

    fn start(src_rel: &str, tag: &str, m32: bool) -> Result<Self, String> {
        let bin_path = compile_runner(src_rel, tag, m32)?;
        Self::from_bin(bin_path)
    }

    fn run(&mut self, tc: &TestCase) -> OracleResp {
        let mut buf = [0u8; REQ_SIZE];
        let ilen = tc.bytes.len().min(15);
        buf[..ilen].copy_from_slice(&tc.bytes[..ilen]);
        buf[16..20].copy_from_slice(&(ilen as u32).to_le_bytes());
        buf[20..24].copy_from_slice(&tc.max_steps.to_le_bytes());
        for (i, &g) in tc.gprs.iter().enumerate() {
            let off = 24 + i * 8;
            buf[off..off + 8].copy_from_slice(&g.to_le_bytes());
        }
        buf[152..160].copy_from_slice(&tc.rflags.to_le_bytes());
        for (i, &x) in tc.xmm.iter().enumerate() {
            let off = 160 + i * 16;
            buf[off..off + 16].copy_from_slice(&x.to_le_bytes());
        }
        buf[416..420].copy_from_slice(&tc.mem_off.to_le_bytes());
        let mlen = tc.mem.len().min(MEM_CAP);
        buf[420..424].copy_from_slice(&(mlen as u32).to_le_bytes());
        buf[424..424 + mlen].copy_from_slice(&tc.mem[..mlen]);

        self.stdin.write_all(&buf).expect("write oracle req");
        self.stdin.flush().expect("flush oracle req");

        let mut rbuf = [0u8; RESP_SIZE];
        self.stdout.read_exact(&mut rbuf).expect("read oracle resp");
        let mut gprs = [0u64; 16];
        for (i, g) in gprs.iter_mut().enumerate() {
            let off = i * 8;
            *g = u64::from_le_bytes(rbuf[off..off + 8].try_into().unwrap());
        }
        let rip = u64::from_le_bytes(rbuf[128..136].try_into().unwrap());
        let rflags = u64::from_le_bytes(rbuf[136..144].try_into().unwrap());
        let mut xmm = [0u128; 16];
        for (i, x) in xmm.iter_mut().enumerate() {
            let off = 144 + i * 16;
            *x = u128::from_le_bytes(rbuf[off..off + 16].try_into().unwrap());
        }
        let sig = u32::from_le_bytes(rbuf[400..404].try_into().unwrap());
        let mem = rbuf[408..408 + mlen].to_vec();
        OracleResp {
            gprs,
            rip,
            rflags,
            xmm,
            sig,
            mem,
        }
    }
}

fn check_case(oracle: &mut OracleClient, arch: &X86, mode: Mode, bitness: u32, tc: &TestCase) {
    let rf: &RegisterFile = arch.registers();
    let insn = arch
        .decode(&tc.bytes, Va(CODE_BASE), mode)
        .unwrap_or_else(|e| panic!("{}: decode failed: {e:?} bytes={:02x?}", tc.name, tc.bytes));
    let mut b = LirBuilder::new(Va(CODE_BASE), rf.ptr_width, Endian::Little);
    assert!(arch.lift(&insn, &mut b), "{}: lift returned false", tc.name);
    let lifted = b.finish();
    if let Err(errs) = lifted.verify() {
        panic!(
            "{}: IR verify failed for {:02x?}: {errs:?}",
            tc.name, tc.bytes
        );
    }

    let mut state = EvalState::new(rf);
    state.step_limit = 50_000;
    let gpr_count = if bitness == 64 { 16 } else { 8 };
    let xmm_count = if bitness == 64 { 16 } else { 8 };
    let gpr_mask = if bitness == 64 {
        u64::MAX
    } else {
        u32::MAX as u64
    };
    for i in 0..gpr_count {
        let info = &rf.regs[i];
        state
            .set_reg(
                rf,
                info.reg,
                EvalVal::defined(rf.ptr_width, u128::from(tc.gprs[i] & gpr_mask)),
            )
            .unwrap();
    }
    for i in 0..xmm_count {
        let info = &rf.regs[gpr_count + i];
        state
            .set_reg(rf, info.reg, EvalVal::defined(Width::W128, tc.xmm[i]))
            .unwrap();
    }
    for &(fid, bit) in FLAG_BITS {
        state.set_flag(fid, EvalVal::from_bool((tc.rflags & bit) != 0));
    }
    if !tc.mem.is_empty() {
        state
            .mem
            .write_bytes(AddrSpace::Ram, DATA_BASE + u64::from(tc.mem_off), &tc.mem)
            .unwrap();
    }

    let eval_res = eval_lifted_insn(&lifted, rf, &mut state);
    let hw = oracle.run(tc);

    // Check trap / signal consistency first.
    match (hw.sig, &eval_res) {
        (0, Ok(stop)) => {
            let expected_rip = match stop {
                EvalStop::Fallthrough => CODE_BASE + insn.len(),
                EvalStop::JumpVa(va) => va.0,
                EvalStop::IndirectJump(a) => *a,
                EvalStop::CallDirect(va) => va.0,
                EvalStop::CallIndirect(a) => *a,
                EvalStop::Ret => {
                    // ret pops rip from stack — skip rip check since DATA_BASE may hold arbitrary test target
                    hw.rip
                }
                other => panic!(
                    "{}: CPU succeeded (rip={:#x}) but eval stopped with {other:?}",
                    tc.name, hw.rip
                ),
            };
            if !matches!(stop, EvalStop::Ret) {
                assert_eq!(
                    expected_rip, hw.rip,
                    "{}: RIP mismatch (bytes={:02x?})",
                    tc.name, tc.bytes
                );
            }
        }
        (SIGFPE, Ok(EvalStop::Trap(fg_ir::TrapKind::DivError))) => return,
        (SIGILL, Ok(EvalStop::Trap(fg_ir::TrapKind::Illegal))) => return,
        (SIGTRAP, Ok(EvalStop::Trap(fg_ir::TrapKind::Breakpoint))) => return,
        (sig, res) => panic!(
            "{}: signal/trap mismatch: CPU sig={sig} rip={:#x}, eval={res:?} bytes={:02x?}",
            tc.name, hw.rip, tc.bytes
        ),
    }

    // Check GPRs (respecting per-bit undef).
    for i in 0..gpr_count {
        let info = &rf.regs[i];
        let got = state.get_reg(rf, info.reg).unwrap();
        let want = u128::from(hw.gprs[i] & gpr_mask);
        assert!(
            got.matches_defined_bits(want),
            "{}: GPR {} mismatch: ir_bits={:#x} ir_undef={:#x} cpu={:#x} (bytes={:02x?})",
            tc.name,
            GPR_ORDER_64[i],
            got.bits,
            got.undef,
            want,
            tc.bytes
        );
    }

    // Check XMMs (respecting per-bit undef).
    for i in 0..xmm_count {
        let info = &rf.regs[gpr_count + i];
        let got = state.get_reg(rf, info.reg).unwrap();
        let want = hw.xmm[i];
        assert!(
            got.matches_defined_bits(want),
            "{}: XMM{} mismatch: ir_bits={:#034x} ir_undef={:#034x} cpu={:#034x} (bytes={:02x?})",
            tc.name,
            i,
            got.bits,
            got.undef,
            want,
            tc.bytes
        );
    }

    // Check modelled flags (respecting undef flags).
    for &(fid, bit) in FLAG_BITS {
        let got = state.get_flag(fid).unwrap();
        let want = u128::from((hw.rflags & bit) != 0);
        assert!(
            got.matches_defined_bits(want),
            "{}: flag {fid:?} mismatch: ir_bits={} ir_undef={} cpu={} (in_flags={:#x} bytes={:02x?})",
            tc.name,
            got.bits,
            got.undef,
            want,
            tc.rflags,
            tc.bytes
        );
    }

    // Check scratch memory bytes (respecting byte-level undef).
    if !tc.mem.is_empty() {
        let (ir_data, ir_undef) = state
            .mem
            .read_bytes(
                AddrSpace::Ram,
                DATA_BASE + u64::from(tc.mem_off),
                tc.mem.len(),
            )
            .unwrap();
        for i in 0..tc.mem.len() {
            let care = !ir_undef[i];
            assert_eq!(
                ir_data[i] & care,
                hw.mem[i] & care,
                "{}: mem[+{i:#x}] mismatch: ir={:#04x} undef={:#04x} cpu={:#04x} (bytes={:02x?})",
                tc.name,
                ir_data[i],
                ir_undef[i],
                hw.mem[i],
                tc.bytes
            );
        }
    }
}

fn fp32_corners() -> Vec<u32> {
    vec![
        0x0000_0000, // +0.0
        0x8000_0000, // -0.0
        0x0000_0001, // +min subnormal
        0x8000_0001, // -min subnormal
        0x3F80_0000, // 1.0
        0xBF80_0000, // -1.0
        0x3FC0_0000, // 1.5
        0x4020_0000, // 2.5
        0x4F00_0000, // 2^31
        0xCF00_0000, // -2^31
        0x5F00_0000, // 2^63
        0xDF00_0000, // -2^63
        0x7F80_0000, // +Inf
        0xFF80_0000, // -Inf
        0x7FC0_0123, // +qNaN payload
        0xFFC0_0456, // -qNaN payload
        0x7F80_0789, // +sNaN payload
        0xFF80_0ABC, // -sNaN payload
    ]
}

fn fp64_corners() -> Vec<u64> {
    vec![
        0x0000_0000_0000_0000, // +0.0
        0x8000_0000_0000_0000, // -0.0
        0x0000_0000_0000_0001, // +min subnormal
        0x8000_0000_0000_0001, // -min subnormal
        0x3FF0_0000_0000_0000, // 1.0
        0xBFF0_0000_0000_0000, // -1.0
        0x3FF8_0000_0000_0000, // 1.5
        0x4004_0000_0000_0000, // 2.5
        0x41E0_0000_0000_0000, // 2^31
        0xC1E0_0000_0000_0000, // -2^31
        0x43E0_0000_0000_0000, // 2^63
        0xC3E0_0000_0000_0000, // -2^63
        0x7FF0_0000_0000_0000, // +Inf
        0xFFF0_0000_0000_0000, // -Inf
        0x7FF8_0000_0000_0123, // +qNaN payload
        0xFFF8_0000_0000_0456, // -qNaN payload
        0x7FF0_0000_0000_0789, // +sNaN payload
        0xFFF0_0000_0000_0ABC, // -sNaN payload
    ]
}

const INT_CORNERS: &[u64] = &[
    0,
    1,
    2,
    7,
    8,
    0x0F,
    0x10,
    0x7F,
    0x80,
    0xFF,
    0x7FFF,
    0x8000,
    0xFFFF,
    0x7FFF_FFFF,
    0x8000_0000,
    0xFFFF_FFFF,
    0x7FFF_FFFF_FFFF_FFFF,
    0x8000_0000_0000_0000,
    0xFFFF_FFFF_FFFF_FFFF,
    0x0123_4567_89AB_CDEF,
    0xFEDC_BA98_7654_3210,
];

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn x86_64_real_cpu_differential_oracle() {
    let mut oracle = OracleClient::start("tools/lift-oracle/runner_x86_64.c", "x86_64", false)
        .expect("x86-64 ptrace oracle must compile and start on Linux x86-64");
    let feat = oracle.features;
    let mut count = 0usize;
    let mut run = |tc: &TestCase| {
        check_case(&mut oracle, &X86_64, Mode::Native, 64, tc);
        count += 1;
    };

    // 1. No-ops & hints
    for (name, bytes) in [
        ("nop", &[0x90][..]),
        ("endbr64", &[0xF3, 0x0F, 0x1E, 0xFA]),
        ("pause", &[0xF3, 0x90]),
        ("clc", &[0xF8]),
        ("stc", &[0xF9]),
        ("cmc", &[0xF5]),
        ("cld", &[0xFC]),
        ("std", &[0xFD]),
    ] {
        for &fl in &[0x0002, 0x0DD5] {
            run(&TestCase::new(name, bytes).with_flags(fl));
        }
    }

    // 2. Integer ALU (add/adc/sub/sbb/cmp/and/or/xor/test/inc/dec/neg/not)
    let alu64: &[(&str, &[u8])] = &[
        ("add r64", &[0x48, 0x01, 0xC8]),
        ("adc r64", &[0x48, 0x11, 0xC8]),
        ("sub r64", &[0x48, 0x29, 0xC8]),
        ("sbb r64", &[0x48, 0x19, 0xC8]),
        ("cmp r64", &[0x48, 0x39, 0xC8]),
        ("and r64", &[0x48, 0x21, 0xC8]),
        ("or r64", &[0x48, 0x09, 0xC8]),
        ("xor r64", &[0x48, 0x31, 0xC8]),
        ("test r64", &[0x48, 0x85, 0xC8]),
        ("add r32", &[0x01, 0xC8]),
        ("sub r32", &[0x29, 0xC8]),
        ("add r16", &[0x66, 0x01, 0xC8]),
        ("add r8", &[0x00, 0xC8]),
        ("add ah,ch", &[0x00, 0xEC]),
    ];
    for &(name, bytes) in alu64 {
        for &a in &[
            0u64,
            1,
            0x0F,
            0x7F,
            0x80,
            0x7FFF_FFFF,
            0x8000_0000,
            0x7FFF_FFFF_FFFF_FFFF,
            0x8000_0000_0000_0000,
            u64::MAX,
        ] {
            for &c in &[
                0u64,
                1,
                0x0F,
                0x10,
                0x80,
                0x7FFF_FFFF,
                0x8000_0000,
                u64::MAX,
            ] {
                run(&TestCase::new(name, bytes)
                    .with_gprs(&[a, c])
                    .with_flags(0x0003));
                if name.starts_with("adc") || name.starts_with("sbb") {
                    run(&TestCase::new(name, bytes)
                        .with_gprs(&[a, c])
                        .with_flags(0x0002));
                }
            }
        }
    }
    for (name, bytes) in [
        ("inc rax", &[0x48, 0xFF, 0xC0][..]),
        ("dec rax", &[0x48, 0xFF, 0xC8]),
        ("inc eax", &[0xFF, 0xC0]),
        ("dec al", &[0xFE, 0xC8]),
        ("neg rax", &[0x48, 0xF7, 0xD8]),
        ("neg eax", &[0xF7, 0xD8]),
        ("neg al", &[0xF6, 0xD8]),
        ("not rax", &[0x48, 0xF7, 0xD0]),
        ("not ah", &[0xF6, 0xD4]),
    ] {
        for &a in INT_CORNERS {
            run(&TestCase::new(name, bytes)
                .with_gprs(&[a])
                .with_flags(0x0003));
            run(&TestCase::new(name, bytes)
                .with_gprs(&[a])
                .with_flags(0x0002));
        }
    }

    // 3. Data movement, cmov 32-bit zero-ext, xchg eax,eax, bswap, movbe, setcc, sign-ext
    for &fl in &[0x0002u64, 0x0003, 0x0042, 0x0082, 0x0802, 0x0882, 0x0043] {
        run(&TestCase::new("cmove eax,ecx (zext!)", &[0x0F, 0x44, 0xC1])
            .with_gprs(&[0xDEAD_BEEF_1111_2222, 0xCAFE_BABE_3333_4444])
            .with_flags(fl));
        run(&TestCase::new("cmovg rax,rcx", &[0x48, 0x0F, 0x4F, 0xC1])
            .with_gprs(&[0x1111, 0x2222])
            .with_flags(fl));
        run(&TestCase::new("cmovle r8d,r9d", &[0x45, 0x0F, 0x4E, 0xC1])
            .with_gprs(&[
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0xFFFF_FFFF_1234_5678,
                0xAAAA_BBBB_9999_8888,
            ])
            .with_flags(fl));
        run(&TestCase::new("setb al", &[0x0F, 0x92, 0xC0])
            .with_gprs(&[0xFFFF_FFFF_FFFF_FF55])
            .with_flags(fl));
        run(&TestCase::new("setg cl", &[0x0F, 0x9F, 0xC1])
            .with_gprs(&[0, 0xAA])
            .with_flags(fl));
    }
    run(&TestCase::new("xchg eax,eax", &[0x87, 0xC0]).with_gprs(&[0xFFFF_FFFF_1234_5678]));
    run(&TestCase::new("xchg rax,rcx", &[0x48, 0x87, 0xC1]).with_gprs(&[0x1122, 0x3344]));
    run(&TestCase::new("bswap rax", &[0x48, 0x0F, 0xC8]).with_gprs(&[0x0123_4567_89AB_CDEF]));
    run(&TestCase::new("bswap eax", &[0x0F, 0xC8]).with_gprs(&[0xDEAD_BEEF_1234_5678]));
    run(&TestCase::new("movsx rax,al", &[0x48, 0x0F, 0xBE, 0xC0]).with_gprs(&[0x80]));
    run(&TestCase::new("movzx rax,ah", &[0x48, 0x0F, 0xB6, 0xC4]).with_gprs(&[0xAB00]));
    run(&TestCase::new("movsxd rax,ecx", &[0x48, 0x63, 0xC1]).with_gprs(&[0, 0x8000_0001]));
    run(&TestCase::new("cbw", &[0x66, 0x98]).with_gprs(&[0x1234_5678_0000_00FE]));
    run(&TestCase::new("cwde", &[0x98]).with_gprs(&[0x1234_5678_0000_8001]));
    run(&TestCase::new("cdqe", &[0x48, 0x98]).with_gprs(&[0x8000_0001]));
    run(&TestCase::new("cwd", &[0x66, 0x99]).with_gprs(&[0x8001, 0, 0x5555_5555]));
    run(&TestCase::new("cdq", &[0x99]).with_gprs(&[0x8000_0001, 0, 0xFFFF_FFFF_5555_5555]));
    run(&TestCase::new("cqo", &[0x48, 0x99]).with_gprs(&[0x8000_0000_0000_0000, 0, 42]));
    run(
        &TestCase::new("lea rax,[rcx+rdx*4-0x10]", &[0x48, 0x8D, 0x44, 0x91, 0xF0])
            .with_gprs(&[0, 0x1000, 0x20]),
    );
    run(&TestCase::new(
        "lea rax,[rip+0x123]",
        &[0x48, 0x8D, 0x05, 0x23, 0x01, 0, 0],
    ));
    if feat & FEAT_MOVBE != 0 {
        let m = 0x0102_0304_0506_0708u64.to_le_bytes();
        run(
            &TestCase::new("movbe rax,[rsi]", &[0x48, 0x0F, 0x38, 0xF0, 0x06])
                .with_gprs(&[0, 0, 0, 0, DATA_BASE + 0x800, 0, DATA_BASE + 0x780])
                .with_mem(0x780, &m),
        );
        run(
            &TestCase::new("movbe [rsi],rax", &[0x48, 0x0F, 0x38, 0xF1, 0x06])
                .with_gprs(&[
                    0x1122_3344_5566_7788,
                    0,
                    0,
                    0,
                    DATA_BASE + 0x800,
                    0,
                    DATA_BASE + 0x780,
                ])
                .with_mem(0x780, &[0u8; 8]),
        );
    }

    // 4. Mul / Imul / Div / Idiv (including #DE zero & signed overflow)
    for &a in &[
        0u64,
        1,
        7,
        0x7F,
        0x80,
        0xFFFF,
        0x8000_0000,
        0x7FFF_FFFF_FFFF_FFFF,
        0x8000_0000_0000_0000,
        u64::MAX,
    ] {
        for &c in &[0u64, 1, 2, 3, 0x80, 0x8000_0000_0000_0000, u64::MAX] {
            run(&TestCase::new("mul rcx", &[0x48, 0xF7, 0xE1]).with_gprs(&[a, c]));
            run(&TestCase::new("imul rcx", &[0x48, 0xF7, 0xE9]).with_gprs(&[a, c]));
            run(&TestCase::new("imul rax,rcx", &[0x48, 0x0F, 0xAF, 0xC1]).with_gprs(&[a, c]));
            run(&TestCase::new("mul cl", &[0xF6, 0xE1]).with_gprs(&[a, c]));
            run(&TestCase::new("imul cl", &[0xF6, 0xE9]).with_gprs(&[a, c]));
        }
    }
    run(&TestCase::new("imul rax,rcx,42", &[0x48, 0x6B, 0xC1, 42])
        .with_gprs(&[0, 0x7FFF_FFFF_FFFF_FFFF]));
    // Normal div/idiv + traps
    run(&TestCase::new("div rcx ok", &[0x48, 0xF7, 0xF1]).with_gprs(&[100, 7, 0]));
    run(&TestCase::new("div rcx zero", &[0x48, 0xF7, 0xF1]).with_gprs(&[100, 0, 0]));
    run(&TestCase::new("div rcx ovf", &[0x48, 0xF7, 0xF1]).with_gprs(&[100, 5, 5]));
    run(
        &TestCase::new("idiv rcx ok", &[0x48, 0xF7, 0xF9]).with_gprs(&[
            (-100i64) as u64,
            7,
            u64::MAX,
        ]),
    );
    run(&TestCase::new("idiv rcx zero", &[0x48, 0xF7, 0xF9]).with_gprs(&[100, 0, 0]));
    run(
        &TestCase::new("idiv rcx INT_MIN/-1", &[0x48, 0xF7, 0xF9]).with_gprs(&[
            i64::MIN as u64,
            u64::MAX,
            u64::MAX,
        ]),
    );
    run(
        &TestCase::new("idiv ecx INT_MIN/-1", &[0xF7, 0xF9]).with_gprs(&[
            i32::MIN as u32 as u64,
            u32::MAX as u64,
            u32::MAX as u64,
        ]),
    );
    run(&TestCase::new("div cl ok", &[0xF6, 0xF1]).with_gprs(&[0x1234, 0x20]));
    run(&TestCase::new("idiv cl ovf", &[0xF6, 0xF9]).with_gprs(&[0x0080, 0xFF]));

    // 5. Shifts, rotates, RCL/RCR, SHLD/SHRD (all tricky counts)
    let shift_counts: &[u64] = &[0, 1, 2, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65];
    for &(name, bytes) in &[
        ("shl rax,cl", &[0x48, 0xD3, 0xE0][..]),
        ("shr rax,cl", &[0x48, 0xD3, 0xE8]),
        ("sar rax,cl", &[0x48, 0xD3, 0xF8]),
        ("rol rax,cl", &[0x48, 0xD3, 0xC0]),
        ("ror rax,cl", &[0x48, 0xD3, 0xC8]),
        ("rcl rax,cl", &[0x48, 0xD3, 0xD0]),
        ("rcr rax,cl", &[0x48, 0xD3, 0xD8]),
        ("shl eax,cl", &[0xD3, 0xE0]),
        ("shr eax,cl", &[0xD3, 0xE8]),
        ("sar eax,cl", &[0xD3, 0xF8]),
        ("rol al,cl", &[0xD2, 0xC0]),
        ("ror al,cl", &[0xD2, 0xC8]),
        ("rcl al,cl", &[0xD2, 0xD0]),
        ("rcr al,cl", &[0xD2, 0xD8]),
        ("shl al,cl", &[0xD2, 0xE0]),
        ("shr al,cl", &[0xD2, 0xE8]),
        ("sar al,cl", &[0xD2, 0xF8]),
        ("shld rax,rdx,cl", &[0x48, 0x0F, 0xA5, 0xD0]),
        ("shrd rax,rdx,cl", &[0x48, 0x0F, 0xAD, 0xD0]),
        ("shld eax,edx,cl", &[0x0F, 0xA5, 0xD0]),
        ("shrd eax,edx,cl", &[0x0F, 0xAD, 0xD0]),
    ] {
        for &a in &[
            0x8000_0000_0000_0001u64,
            0x7FFF_FFFF_8000_0081,
            0x0000_0000_0000_0080,
        ] {
            for &cnt in shift_counts {
                run(&TestCase::new(name, bytes)
                    .with_gprs(&[a, cnt, 0xFEDC_BA98_7654_3210])
                    .with_flags(0x0803));
                run(&TestCase::new(name, bytes)
                    .with_gprs(&[a, cnt, 0x0123_4567_89AB_CDEF])
                    .with_flags(0x0002));
            }
        }
    }

    // 6. Bit ops, signed negative memory bit-offset, BSF/BSR/TZCNT/LZCNT/POPCNT
    for &idx in &[-17i64 as u64, -1i64 as u64, 0, 1, 7, 8, 63, 64, 127] {
        let mut mem = [0u8; 64];
        mem[32] = 0xA5;
        mem[31] = 0x5A;
        mem[29] = 0x80;
        mem[40] = 0x01;
        for (name, bytes) in [
            ("bt [rsi],rcx", &[0x48, 0x0F, 0xA3, 0x0E][..]),
            ("bts [rsi],rcx", &[0x48, 0x0F, 0xAB, 0x0E]),
            ("btr [rsi],rcx", &[0x48, 0x0F, 0xB3, 0x0E]),
            ("btc [rsi],rcx", &[0x48, 0x0F, 0xBB, 0x0E]),
        ] {
            run(&TestCase::new(name, bytes)
                .with_gprs(&[0, idx, 0, 0, DATA_BASE + 0x800, 0, DATA_BASE + 0x780 + 32])
                .with_mem(0x780, &mem));
        }
    }
    for &v in INT_CORNERS {
        run(&TestCase::new("bsf rax,rcx", &[0x48, 0x0F, 0xBC, 0xC1]).with_gprs(&[0x55, v]));
        run(&TestCase::new("bsr rax,rcx", &[0x48, 0x0F, 0xBD, 0xC1]).with_gprs(&[0x55, v]));
        if feat & FEAT_LZCNT != 0 {
            run(
                &TestCase::new("lzcnt rax,rcx", &[0xF3, 0x48, 0x0F, 0xBD, 0xC1])
                    .with_gprs(&[0x55, v]),
            );
            run(
                &TestCase::new("tzcnt rax,rcx", &[0xF3, 0x48, 0x0F, 0xBC, 0xC1])
                    .with_gprs(&[0x55, v]),
            );
        }
        if feat & FEAT_POPCNT != 0 {
            run(
                &TestCase::new("popcnt rax,rcx", &[0xF3, 0x48, 0x0F, 0xB8, 0xC1])
                    .with_gprs(&[0x55, v]),
            );
        }
    }

    // 7. BMI1 / BMI2 / ADX (CPUID-gated)
    if feat & FEAT_BMI1 != 0 {
        for &a in &[
            0u64,
            1,
            0xFF,
            0x8000_0000_0000_0000,
            u64::MAX,
            0x0123_4567_89AB_CDEF,
        ] {
            for &c in &[0u64, 0x0401, 0x4004, 0xFF00, 0x8000_0000, u64::MAX] {
                run(
                    &TestCase::new("andn rax,rcx,rdx", &[0xC4, 0xE2, 0xF0, 0xF2, 0xC2])
                        .with_gprs(&[0, a, c]),
                );
                run(
                    &TestCase::new("bextr rax,rcx,rdx", &[0xC4, 0xE2, 0xE8, 0xF7, 0xC1])
                        .with_gprs(&[0, a, c]),
                );
                run(
                    &TestCase::new("blsi rax,rcx", &[0xC4, 0xE2, 0xF8, 0xF3, 0xD9])
                        .with_gprs(&[0, a]),
                );
                run(
                    &TestCase::new("blsmsk rax,rcx", &[0xC4, 0xE2, 0xF8, 0xF3, 0xD1])
                        .with_gprs(&[0, a]),
                );
                run(
                    &TestCase::new("blsr rax,rcx", &[0xC4, 0xE2, 0xF8, 0xF3, 0xC9])
                        .with_gprs(&[0, a]),
                );
            }
        }
    }
    if feat & FEAT_BMI2 != 0 {
        for &a in &[
            0u64,
            1,
            0x8000_0000_0000_0000,
            u64::MAX,
            0x0123_4567_89AB_CDEF,
        ] {
            for &c in &[0u64, 1, 15, 31, 63, 64, 255, 256] {
                run(
                    &TestCase::new("bzhi rax,rcx,rdx", &[0xC4, 0xE2, 0xE8, 0xF5, 0xC1])
                        .with_gprs(&[0, a, c]),
                );
                run(
                    &TestCase::new("shlx rax,rcx,rdx", &[0xC4, 0xE2, 0xE9, 0xF7, 0xC1])
                        .with_gprs(&[0, a, c]),
                );
                run(
                    &TestCase::new("shrx rax,rcx,rdx", &[0xC4, 0xE2, 0xEB, 0xF7, 0xC1])
                        .with_gprs(&[0, a, c]),
                );
                run(
                    &TestCase::new("sarx rax,rcx,rdx", &[0xC4, 0xE2, 0xEA, 0xF7, 0xC1])
                        .with_gprs(&[0, a, c]),
                );
                run(
                    &TestCase::new("mulx rax,rbx,rcx", &[0xC4, 0xE2, 0xE3, 0xF6, 0xC1])
                        .with_gprs(&[0, a, c, 0]),
                );
            }
            run(
                &TestCase::new("rorx rax,rcx,17", &[0xC4, 0xE3, 0xFB, 0xF0, 0xC1, 17])
                    .with_gprs(&[0, a]),
            );
        }
    }
    if feat & FEAT_ADX != 0 {
        for &fl in &[0x0002u64, 0x0003, 0x0802, 0x0803] {
            run(
                &TestCase::new("adcx rax,rcx", &[0x66, 0x48, 0x0F, 0x38, 0xF6, 0xC1])
                    .with_gprs(&[u64::MAX, 0])
                    .with_flags(fl),
            );
            run(
                &TestCase::new("adox rax,rcx", &[0xF3, 0x48, 0x0F, 0x38, 0xF6, 0xC1])
                    .with_gprs(&[u64::MAX, 0])
                    .with_flags(fl),
            );
        }
    }

    // 8. Stack, flags, atomics, control flow & traps
    run(&TestCase::new("push rax", &[0x50])
        .with_gprs(&[0x1234_5678_9ABC_DEF0])
        .with_mem(0x780, &[0u8; 128]));
    run(&TestCase::new("pop rax", &[0x58])
        .with_gprs(&[0, 0, 0, 0, DATA_BASE + 0x780])
        .with_mem(0x780, &0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes()));
    run(&TestCase::new("leave", &[0xC9])
        .with_gprs(&[0, 0, 0, 0, DATA_BASE + 0x790, DATA_BASE + 0x780])
        .with_mem(0x780, &0x4444_5555_6666_7777u64.to_le_bytes()));
    run(&TestCase::new("enter 0x10,0", &[0xC8, 0x10, 0x00, 0x00])
        .with_gprs(&[0, 0, 0, 0, DATA_BASE + 0x7C0, 0x9999])
        .with_mem(0x780, &[0u8; 128]));
    run(&TestCase::new("pushfq", &[0x9C])
        .with_flags(0x0CD5)
        .with_mem(0x780, &[0u8; 128]));
    run(&TestCase::new("popfq", &[0x9D])
        .with_gprs(&[0, 0, 0, 0, DATA_BASE + 0x780])
        .with_mem(0x780, &0x0CD7u64.to_le_bytes()));
    run(&TestCase::new("lahf", &[0x9F]).with_flags(0x00D5));
    run(&TestCase::new("sahf", &[0x9E])
        .with_gprs(&[0xD500])
        .with_flags(0x0802));
    run(&TestCase::new("xadd rax,rcx", &[0x48, 0x0F, 0xC1, 0xC8]).with_gprs(&[100, 200]));
    run(&TestCase::new("cmpxchg rcx,rdx eq", &[0x48, 0x0F, 0xB1, 0xD1]).with_gprs(&[50, 50, 99]));
    run(&TestCase::new("cmpxchg rcx,rdx ne", &[0x48, 0x0F, 0xB1, 0xD1]).with_gprs(&[50, 60, 99]));
    run(&TestCase::new("cmpxchg16b eq", &[0x48, 0x0F, 0xC7, 0x0E])
        .with_gprs(&[1, 0xAA, 2, 0xBB, DATA_BASE + 0x800, 0, DATA_BASE + 0x780])
        .with_mem(0x780, &((2u128 << 64) | 1u128).to_le_bytes()));
    run(&TestCase::new("cmpxchg16b ne", &[0x48, 0x0F, 0xC7, 0x0E])
        .with_gprs(&[1, 0xAA, 9, 0xBB, DATA_BASE + 0x800, 0, DATA_BASE + 0x780])
        .with_mem(0x780, &((2u128 << 64) | 1u128).to_le_bytes()));
    run(&TestCase::new("jmp +0x10", &[0xEB, 0x10]));
    run(&TestCase::new("je taken", &[0x74, 0x10]).with_flags(0x0042));
    run(&TestCase::new("je not taken", &[0x74, 0x10]).with_flags(0x0002));
    run(&TestCase::new("jrcxz taken", &[0xE3, 0x10]).with_gprs(&[0, 0]));
    run(&TestCase::new("jrcxz not taken", &[0xE3, 0x10]).with_gprs(&[0, 1]));
    run(&TestCase::new("loop taken", &[0xE2, 0x10]).with_gprs(&[0, 3]));
    run(&TestCase::new("loop exit", &[0xE2, 0x10]).with_gprs(&[0, 1]));
    run(&TestCase::new("call +0x10", &[0xE8, 0x10, 0, 0, 0]).with_mem(0x780, &[0u8; 128]));
    run(&TestCase::new("ret", &[0xC3])
        .with_gprs(&[0, 0, 0, 0, DATA_BASE + 0x780])
        .with_mem(0x780, &(CODE_BASE + 0x20).to_le_bytes()));
    run(&TestCase::new("ret 0x10", &[0xC2, 0x10, 0x00])
        .with_gprs(&[0, 0, 0, 0, DATA_BASE + 0x780])
        .with_mem(0x780, &(CODE_BASE + 0x20).to_le_bytes()));
    run(&TestCase::new("ud2", &[0x0F, 0x0B]));
    run(&TestCase::new("int3", &[0xCC]));

    // 9. String instructions (incl. rep loops & DF=0/1)
    let init_mem: Vec<u8> = (0..64u8)
        .map(|i| i.wrapping_mul(3).wrapping_add(1))
        .collect();
    for &df in &[0x0002u64, 0x0402u64] {
        let base_off = if df == 0x0002 { 0 } else { 15 };
        run(&TestCase::new("rep movsb", &[0xF3, 0xA4])
            .with_gprs(&[
                0,
                8,
                0,
                0,
                DATA_BASE + 0x800,
                0,
                DATA_BASE + 0x780 + base_off,
                DATA_BASE + 0x7A0 + base_off,
            ])
            .with_flags(df)
            .with_mem(0x780, &init_mem)
            .with_steps(64));
        run(&TestCase::new("rep stosd", &[0xF3, 0xAB])
            .with_gprs(&[
                0xDEAD_BEEF,
                4,
                0,
                0,
                DATA_BASE + 0x800,
                0,
                0,
                DATA_BASE + 0x780 + if df == 0x0002 { 0 } else { 16 },
            ])
            .with_flags(df)
            .with_mem(0x780, &[0u8; 64])
            .with_steps(64));
    }
    run(&TestCase::new("rep movsb rcx=0", &[0xF3, 0xA4])
        .with_gprs(&[
            0,
            0,
            0,
            0,
            DATA_BASE + 0x800,
            0,
            DATA_BASE + 0x780,
            DATA_BASE + 0x7A0,
        ])
        .with_mem(0x780, &init_mem)
        .with_steps(16));
    let mut cmp_mem = [0x41u8; 32];
    cmp_mem[5] = 0x42;
    cmp_mem[16 + 5] = 0x43;
    run(&TestCase::new("repe cmpsb", &[0xF3, 0xA6])
        .with_gprs(&[
            0,
            10,
            0,
            0,
            DATA_BASE + 0x800,
            0,
            DATA_BASE + 0x780,
            DATA_BASE + 0x790,
        ])
        .with_mem(0x780, &cmp_mem)
        .with_steps(64));
    run(&TestCase::new("repne scasb", &[0xF2, 0xAE])
        .with_gprs(&[0x42, 10, 0, 0, DATA_BASE + 0x800, 0, 0, DATA_BASE + 0x780])
        .with_mem(0x780, &cmp_mem)
        .with_steps(64));

    // 10. SSE/SSE2 scalar FP, 128-bit bitwise, VEX scalar FP, and ALL 12 FMA3 variants
    let upper = 0xDEAD_BEEF_CAFE_BABEu128 << 64;
    let f32s = fp32_corners();
    let f64s = fp64_corners();
    // 128-bit bitwise
    let x0 = 0x0123_4567_89AB_CDEF_FEDC_BA98_7654_3210u128;
    let x1 = 0xAAAA_5555_FFFF_0000_0F0F_F0F0_1234_5678u128;
    for (name, bytes) in [
        ("xorps xmm0,xmm1", &[0x0F, 0x57, 0xC1][..]),
        ("andps xmm0,xmm1", &[0x0F, 0x54, 0xC1]),
        ("andnps xmm0,xmm1", &[0x0F, 0x55, 0xC1]),
        ("orps xmm0,xmm1", &[0x0F, 0x56, 0xC1]),
        ("pxor xmm0,xmm1", &[0x66, 0x0F, 0xEF, 0xC1]),
        ("movaps xmm0,xmm1", &[0x0F, 0x28, 0xC1]),
        ("movd xmm0,eax", &[0x66, 0x0F, 0x6E, 0xC0]),
        ("movq xmm0,rax", &[0x66, 0x48, 0x0F, 0x6E, 0xC0]),
        ("movq xmm0,xmm1", &[0xF3, 0x0F, 0x7E, 0xC1]),
    ] {
        run(&TestCase::new(name, bytes)
            .with_gprs(&[0x1122_3344_5566_7788])
            .with_xmm(0, x0)
            .with_xmm(1, x1));
    }
    // Scalar f32 ops
    for &a in &f32s {
        for &bv in &[
            0x0000_0000u32,
            0x8000_0000,
            0x3FC0_0000,
            0xBF80_0000,
            0x7F80_0000,
            0x7FC0_0123,
            0x7F80_0789,
        ] {
            let xa = upper | 0x5555_0000_0000_0000u128 | u128::from(a);
            let xb = u128::from(bv);
            for (name, bytes) in [
                ("addss", &[0xF3, 0x0F, 0x58, 0xC1][..]),
                ("subss", &[0xF3, 0x0F, 0x5C, 0xC1]),
                ("mulss", &[0xF3, 0x0F, 0x59, 0xC1]),
                ("divss", &[0xF3, 0x0F, 0x5E, 0xC1]),
                ("minss", &[0xF3, 0x0F, 0x5D, 0xC1]),
                ("maxss", &[0xF3, 0x0F, 0x5F, 0xC1]),
                ("ucomiss", &[0x0F, 0x2E, 0xC1]),
                ("comiss", &[0x0F, 0x2F, 0xC1]),
                ("movss", &[0xF3, 0x0F, 0x10, 0xC1]),
            ] {
                run(&TestCase::new(name, bytes).with_xmm(0, xa).with_xmm(1, xb));
            }
            for imm in 0..8u8 {
                run(&TestCase::new("cmpss", &[0xF3, 0x0F, 0xC2, 0xC1, imm])
                    .with_xmm(0, xa)
                    .with_xmm(1, xb));
            }
        }
        let xa = upper | u128::from(a);
        run(&TestCase::new("sqrtss", &[0xF3, 0x0F, 0x51, 0xC0]).with_xmm(0, xa));
        run(&TestCase::new("cvtss2sd", &[0xF3, 0x0F, 0x5A, 0xC0]).with_xmm(0, xa));
        run(&TestCase::new("cvtss2si r32", &[0xF3, 0x0F, 0x2D, 0xC0]).with_xmm(0, xa));
        run(&TestCase::new("cvtss2si r64", &[0xF3, 0x48, 0x0F, 0x2D, 0xC0]).with_xmm(0, xa));
        run(&TestCase::new("cvttss2si r32", &[0xF3, 0x0F, 0x2C, 0xC0]).with_xmm(0, xa));
        run(&TestCase::new("cvttss2si r64", &[0xF3, 0x48, 0x0F, 0x2C, 0xC0]).with_xmm(0, xa));
    }
    // Scalar f64 ops
    for &a in &f64s {
        for &bv in &[
            0u64,
            0x8000_0000_0000_0000,
            0x3FF8_0000_0000_0000,
            0xBFF0_0000_0000_0000,
            0x7FF0_0000_0000_0000,
            0x7FF8_0000_0000_0123,
            0x7FF0_0000_0000_0789,
        ] {
            let xa = upper | u128::from(a);
            let xb = u128::from(bv);
            for (name, bytes) in [
                ("addsd", &[0xF2, 0x0F, 0x58, 0xC1][..]),
                ("subsd", &[0xF2, 0x0F, 0x5C, 0xC1]),
                ("mulsd", &[0xF2, 0x0F, 0x59, 0xC1]),
                ("divsd", &[0xF2, 0x0F, 0x5E, 0xC1]),
                ("minsd", &[0xF2, 0x0F, 0x5D, 0xC1]),
                ("maxsd", &[0xF2, 0x0F, 0x5F, 0xC1]),
                ("ucomisd", &[0x66, 0x0F, 0x2E, 0xC1]),
                ("movsd", &[0xF2, 0x0F, 0x10, 0xC1]),
            ] {
                run(&TestCase::new(name, bytes).with_xmm(0, xa).with_xmm(1, xb));
            }
        }
        let xa = upper | u128::from(a);
        run(&TestCase::new("sqrtsd", &[0xF2, 0x0F, 0x51, 0xC0]).with_xmm(0, xa));
        run(&TestCase::new("cvtsd2ss", &[0xF2, 0x0F, 0x5A, 0xC0]).with_xmm(0, xa));
        run(&TestCase::new("cvtsd2si r32", &[0xF2, 0x0F, 0x2D, 0xC0]).with_xmm(0, xa));
        run(&TestCase::new("cvtsd2si r64", &[0xF2, 0x48, 0x0F, 0x2D, 0xC0]).with_xmm(0, xa));
        run(&TestCase::new("cvttsd2si r32", &[0xF2, 0x0F, 0x2C, 0xC0]).with_xmm(0, xa));
        run(&TestCase::new("cvttsd2si r64", &[0xF2, 0x48, 0x0F, 0x2C, 0xC0]).with_xmm(0, xa));
    }
    for &i in INT_CORNERS {
        run(
            &TestCase::new("cvtsi2ss r64", &[0xF3, 0x48, 0x0F, 0x2A, 0xC0])
                .with_gprs(&[i])
                .with_xmm(0, upper),
        );
        run(
            &TestCase::new("cvtsi2sd r64", &[0xF2, 0x48, 0x0F, 0x2A, 0xC0])
                .with_gprs(&[i])
                .with_xmm(0, upper),
        );
    }
    // VEX scalar FP (3-op) + all 12 FMA3 scalar variants (NaN operand order!)
    if feat & FEAT_AVX != 0 {
        run(
            &TestCase::new("vaddsd xmm0,xmm1,xmm2", &[0xC5, 0xF3, 0x58, 0xC2])
                .with_xmm(1, upper | u128::from(1.5f64.to_bits()))
                .with_xmm(2, u128::from(2.25f64.to_bits())),
        );
        run(
            &TestCase::new("vmovss xmm0,xmm1,xmm2", &[0xC5, 0xF2, 0x10, 0xC2])
                .with_xmm(1, upper | u128::from(1.0f32.to_bits()))
                .with_xmm(2, u128::from(3.5f32.to_bits())),
        );
    }
    if feat & FEAT_FMA != 0 {
        let fma_ops: &[(&str, u8, bool)] = &[
            ("vfmadd132ss", 0x99, false),
            ("vfmadd213ss", 0xA9, false),
            ("vfmadd231ss", 0xB9, false),
            ("vfmsub132ss", 0x9B, false),
            ("vfmsub213ss", 0xAB, false),
            ("vfmsub231ss", 0xBB, false),
            ("vfnmadd132ss", 0x9D, false),
            ("vfnmadd213ss", 0xAD, false),
            ("vfnmadd231ss", 0xBD, false),
            ("vfnmsub132ss", 0x9F, false),
            ("vfnmsub213ss", 0xAF, false),
            ("vfnmsub231ss", 0xBF, false),
            ("vfmadd132sd", 0x99, true),
            ("vfmadd213sd", 0xA9, true),
            ("vfmadd231sd", 0xB9, true),
            ("vfmsub132sd", 0x9B, true),
            ("vfmsub213sd", 0xAB, true),
            ("vfmsub231sd", 0xBB, true),
            ("vfnmadd132sd", 0x9D, true),
            ("vfnmadd213sd", 0xAD, true),
            ("vfnmadd231sd", 0xBD, true),
            ("vfnmsub132sd", 0x9F, true),
            ("vfnmsub213sd", 0xAF, true),
            ("vfnmsub231sd", 0xBF, true),
        ];
        for &(name, opcode, is_f64) in fma_ops {
            let vex_w = if is_f64 { 0xF1 } else { 0x71 };
            let bytes = [0xC4, 0xE2, vex_w, opcode, 0xC2]; // xmm0, xmm1, xmm2
            let (q1, q2, s3, one, two, three) = if is_f64 {
                (
                    u128::from(0x7FF8_0000_0000_0111u64),
                    u128::from(0xFFF8_0000_0000_0222u64),
                    u128::from(0x7FF0_0000_0000_0333u64),
                    u128::from(1.5f64.to_bits()),
                    u128::from(2.25f64.to_bits()),
                    u128::from((-3.75f64).to_bits()),
                )
            } else {
                (
                    u128::from(0x7FC0_0111u32),
                    u128::from(0xFFC0_0222u32),
                    u128::from(0x7F80_0333u32),
                    u128::from(1.5f32.to_bits()),
                    u128::from(2.25f32.to_bits()),
                    u128::from((-3.75f32).to_bits()),
                )
            };
            run(&TestCase::new(name, &bytes)
                .with_xmm(0, upper | one)
                .with_xmm(1, two)
                .with_xmm(2, three));
            run(&TestCase::new(name, &bytes)
                .with_xmm(0, upper | q1)
                .with_xmm(1, q2)
                .with_xmm(2, s3));
            run(&TestCase::new(name, &bytes)
                .with_xmm(0, upper | one)
                .with_xmm(1, q2)
                .with_xmm(2, s3));
            run(&TestCase::new(name, &bytes)
                .with_xmm(0, upper | q1)
                .with_xmm(1, two)
                .with_xmm(2, s3));
            run(&TestCase::new(name, &bytes)
                .with_xmm(0, upper | one)
                .with_xmm(1, two)
                .with_xmm(2, s3));
        }
    }

    // Audit regressions: all 32 AVX vcmpss/vcmpsd predicates, 32-bit cmpxchg/cmpxchg8b
    // upper-32 preservation, 32-bit bsf/bsr with src==0, and 0x67-prefixed loop ecx in 64-bit.
    if feat & FEAT_AVX != 0 {
        for &(a, bv) in &[
            (1.0f32.to_bits(), 1.0f32.to_bits()),
            (1.0f32.to_bits(), 2.0f32.to_bits()),
            (2.0f32.to_bits(), 1.0f32.to_bits()),
            (f32::NAN.to_bits(), 1.0f32.to_bits()),
        ] {
            for imm in 0..32u8 {
                run(
                    &TestCase::new("vcmpss 0..32", &[0xC5, 0xF2, 0xC2, 0xC2, imm])
                        .with_xmm(1, upper | u128::from(a))
                        .with_xmm(2, u128::from(bv)),
                );
            }
        }
        for &(a, bv) in &[
            (1.0f64.to_bits(), 1.0f64.to_bits()),
            (1.0f64.to_bits(), 2.0f64.to_bits()),
            (2.0f64.to_bits(), 1.0f64.to_bits()),
            (f64::NAN.to_bits(), 1.0f64.to_bits()),
        ] {
            for imm in 0..32u8 {
                run(
                    &TestCase::new("vcmpsd 0..32", &[0xC5, 0xF3, 0xC2, 0xC2, imm])
                        .with_xmm(1, upper | u128::from(a))
                        .with_xmm(2, u128::from(bv)),
                );
            }
        }
    }
    // 32-bit cmpxchg / cmpxchg8b upper-32 preservation in 64-bit mode
    run(
        &TestCase::new("cmpxchg ecx,edx eq (64)", &[0x0F, 0xB1, 0xD1]).with_gprs(&[
            0xDEAD_BEEF_0000_0050,
            0xCAFE_BABE_0000_0050,
            0x1111_2222_0000_0099,
        ]),
    );
    run(
        &TestCase::new("cmpxchg ecx,edx ne (64)", &[0x0F, 0xB1, 0xD1]).with_gprs(&[
            0xDEAD_BEEF_0000_0050,
            0xCAFE_BABE_0000_0060,
            0x1111_2222_0000_0099,
        ]),
    );
    run(
        &TestCase::new("cmpxchg [rsi],edx eq (64)", &[0x0F, 0xB1, 0x16])
            .with_gprs(&[
                0xDEAD_BEEF_0000_0050,
                0,
                0x1111_2222_0000_0099,
                0,
                DATA_BASE + 0x800,
                0,
                DATA_BASE + 0x780,
            ])
            .with_mem(0x780, &0x0000_0050u32.to_le_bytes()),
    );
    run(
        &TestCase::new("cmpxchg [rsi],edx ne (64)", &[0x0F, 0xB1, 0x16])
            .with_gprs(&[
                0xDEAD_BEEF_0000_0050,
                0,
                0x1111_2222_0000_0099,
                0,
                DATA_BASE + 0x800,
                0,
                DATA_BASE + 0x780,
            ])
            .with_mem(0x780, &0x0000_0060u32.to_le_bytes()),
    );
    run(
        &TestCase::new("cmpxchg eax,edx (64)", &[0x0F, 0xB1, 0xD0]).with_gprs(&[
            0xDEAD_BEEF_0000_0050,
            0,
            0x1111_2222_0000_0099,
        ]),
    );
    run(
        &TestCase::new("cmpxchg8b [rsi] eq (64)", &[0x0F, 0xC7, 0x0E])
            .with_gprs(&[
                0xDEAD_BEEF_0000_0001,
                0xAA,
                0x1111_2222_0000_0002,
                0xBB,
                DATA_BASE + 0x800,
                0,
                DATA_BASE + 0x780,
            ])
            .with_mem(0x780, &((2u64 << 32) | 1u64).to_le_bytes()),
    );
    run(
        &TestCase::new("cmpxchg8b [rsi] ne (64)", &[0x0F, 0xC7, 0x0E])
            .with_gprs(&[
                0xDEAD_BEEF_0000_0001,
                0xAA,
                0x1111_2222_0000_0009,
                0xBB,
                DATA_BASE + 0x800,
                0,
                DATA_BASE + 0x780,
            ])
            .with_mem(0x780, &((2u64 << 32) | 1u64).to_le_bytes()),
    );
    // 32-bit bsf/bsr with src==0 leaves dst[63:32] unchanged (all 64 bits Undef)
    run(&TestCase::new("bsf eax,ecx zero (64)", &[0x0F, 0xBC, 0xC1])
        .with_gprs(&[0xDEAD_BEEF_1234_5678, 0]));
    run(&TestCase::new("bsr eax,ecx zero (64)", &[0x0F, 0xBD, 0xC1])
        .with_gprs(&[0xDEAD_BEEF_1234_5678, 0]));
    // 0x67-prefixed loop in 64-bit mode uses ecx (zero-extends rcx)
    run(&TestCase::new("loop ecx taken (64)", &[0x67, 0xE2, 0x10])
        .with_gprs(&[0, 0xDEAD_BEEF_0000_0002]));
    run(&TestCase::new("loop ecx exit (64)", &[0x67, 0xE2, 0x10])
        .with_gprs(&[0, 0xDEAD_BEEF_0000_0001]));

    println!("x86-64 real-CPU oracle: {count} checks passed (features={feat:#x})");
    assert!(
        count > 1000,
        "expected > 1000 real-CPU x86-64 checks, got {count}"
    );
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn x86_32_real_cpu_differential_oracle() {
    let bin_path = match compile_runner("tools/lift-oracle/runner_x86_32.c", "x86_32", true) {
        Ok(p) => p,
        Err(err) if std::env::var_os("FG_REQUIRE_M32_ORACLE").is_none() => {
            eprintln!("note: skipping x86-32 real-CPU oracle (32-bit multilib unavailable): {err}");
            return;
        }
        Err(err) => panic!("x86-32 ptrace oracle failed to compile: {err}"),
    };
    let mut oracle =
        OracleClient::from_bin(bin_path).expect("x86-32 ptrace oracle must start once compiled");
    let mut count = 0usize;
    let mut run = |tc: &TestCase| {
        check_case(&mut oracle, &X86_32, Mode::Native, 32, tc);
        count += 1;
    };

    // 32-bit-specific encodings: 1-byte inc/dec, salc, pushad/popad, endbr32, call/ret/push/pop
    run(&TestCase::new("endbr32", &[0xF3, 0x0F, 0x1E, 0xFB]));
    run(&TestCase::new("inc eax (0x40)", &[0x40])
        .with_gprs(&[0x7FFF_FFFF])
        .with_flags(0x0003));
    run(&TestCase::new("dec eax (0x48)", &[0x48])
        .with_gprs(&[0x8000_0000])
        .with_flags(0x0002));
    run(&TestCase::new("salc cf=0", &[0xD6])
        .with_gprs(&[0x1234_5678])
        .with_flags(0x0002));
    run(&TestCase::new("salc cf=1", &[0xD6])
        .with_gprs(&[0x1234_5678])
        .with_flags(0x0003));
    run(&TestCase::new("pushad", &[0x60])
        .with_gprs(&[1, 2, 3, 4, DATA_BASE + 0x7C0, 6, 7, 8])
        .with_mem(0x780, &[0u8; 128]));
    run(&TestCase::new("popad", &[0x61])
        .with_gprs(&[0, 0, 0, 0, DATA_BASE + 0x780, 0, 0, 0])
        .with_mem(
            0x780,
            &[
                8, 0, 0, 0, 7, 0, 0, 0, 6, 0, 0, 0, 99, 0, 0, 0, 4, 0, 0, 0, 3, 0, 0, 0, 2, 0, 0,
                0, 1, 0, 0, 0,
            ],
        ));
    run(&TestCase::new("pushfd", &[0x9C])
        .with_flags(0x0CD5)
        .with_mem(0x780, &[0u8; 128]));
    run(&TestCase::new("popfd", &[0x9D])
        .with_gprs(&[0, 0, 0, 0, DATA_BASE + 0x780])
        .with_mem(0x780, &0x0CD7u32.to_le_bytes()));
    run(&TestCase::new("call +0x10 (32)", &[0xE8, 0x10, 0, 0, 0]).with_mem(0x780, &[0u8; 128]));
    run(&TestCase::new("ret (32)", &[0xC3])
        .with_gprs(&[0, 0, 0, 0, DATA_BASE + 0x780])
        .with_mem(0x780, &(CODE_BASE as u32 + 0x20).to_le_bytes()));
    run(&TestCase::new("cmpxchg8b eq", &[0x0F, 0xC7, 0x0E])
        .with_gprs(&[1, 0xAA, 2, 0xBB, DATA_BASE + 0x800, 0, DATA_BASE + 0x780])
        .with_mem(0x780, &((2u64 << 32) | 1u64).to_le_bytes()));
    run(&TestCase::new("rep movsd (32)", &[0xF3, 0xA5])
        .with_gprs(&[
            0,
            4,
            0,
            0,
            DATA_BASE + 0x800,
            0,
            DATA_BASE + 0x780,
            DATA_BASE + 0x7A0,
        ])
        .with_mem(
            0x780,
            &[
                1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        )
        .with_steps(32));
    run(
        &TestCase::new("idiv ecx ovf (32)", &[0xF7, 0xF9]).with_gprs(&[
            i32::MIN as u32 as u64,
            u32::MAX as u64,
            u32::MAX as u64,
        ]),
    );
    run(&TestCase::new("addsd (32)", &[0xF2, 0x0F, 0x58, 0xC1])
        .with_xmm(0, u128::from(1.5f64.to_bits()))
        .with_xmm(1, u128::from(2.75f64.to_bits())));
    run(&TestCase::new("ucomisd (32)", &[0x66, 0x0F, 0x2E, 0xC1])
        .with_xmm(0, u128::from(f64::NAN.to_bits()))
        .with_xmm(1, u128::from(1.0f64.to_bits())));
    println!("x86-32 real-CPU oracle: {count} checks passed");
    assert!(count >= 15);
}

#[test]
fn non_128_evex_far_and_16bit_call_fall_back_to_intrinsic() {
    use fg_ir::Op;
    let check_intrinsic = |arch: &X86, mode: Mode, bytes: &[u8], label: &str| {
        let insn = arch.decode(bytes, Va(0x2000), mode).unwrap();
        let rf = arch.registers();
        let mut b = LirBuilder::new(Va(0x2000), rf.ptr_width, Endian::Little);
        assert!(arch.lift(&insn, &mut b), "{label}: lift returned false");
        let lifted = b.finish();
        lifted.verify().expect("intrinsic fallback IR must verify");
        let has_intrinsic = lifted.blocks.iter().any(|mb| {
            mb.insts
                .iter()
                .any(|&vid| matches!(lifted.arena.inst(vid).map(|i| i.op), Some(Op::Intrinsic(_))))
        });
        assert!(has_intrinsic, "{label}: expected Op::Intrinsic fallback");
    };
    // vmovaps ymm0, ymm1
    check_intrinsic(
        &X86_64,
        Mode::Native,
        &[0xC5, 0xFC, 0x28, 0xC1],
        "vmovaps ymm",
    );
    // EVEX masked vaddss xmm0{k1}{z}, xmm1, xmm2
    check_intrinsic(
        &X86_64,
        Mode::Native,
        &[0x62, 0xF1, 0x76, 0x89, 0x58, 0xC2],
        "evex vaddss masked",
    );
    // jmp far fword ptr [rax]
    check_intrinsic(&X86_64, Mode::Native, &[0xFF, 0x28], "jmp far [rax]");
    // 16-bit operand-size indirect call sp in 32-bit mode (found by libFuzzer)
    check_intrinsic(&X86_32, Mode::Native, &[0x66, 0xFF, 0xD4], "call sp (m32)");

    // Partial-IR leak regressions: every fallback must emit strictly ONE Op::Intrinsic
    // with zero preceding Load/Write instructions.
    for (arch, mode, bytes, label) in [
        (&X86_64, Mode::Native, &[0x0F, 0xA1][..], "pop fs"),
        (&X86_64, Mode::Native, &[0x0F, 0x22, 0xC0], "mov cr0, rax"),
        (&X86_64, Mode::Native, &[0x8E, 0xD8], "mov ds, ax"),
        (
            &X86_64,
            Mode::Native,
            &[0x0F, 0x6E, 0x00],
            "movd mm0, [rax]",
        ),
        (
            &X86_64,
            Mode::Native,
            &[0x67, 0xF3, 0xA4],
            "67 rep movsb (64)",
        ),
    ] {
        let insn = arch.decode(bytes, Va(0x3000), mode).unwrap();
        let rf = arch.registers();
        let mut b = LirBuilder::new(Va(0x3000), rf.ptr_width, Endian::Little);
        assert!(arch.lift(&insn, &mut b), "{label}: lift returned false");
        let lifted = b.finish();
        lifted.verify().expect("fallback IR must verify");
        assert_eq!(
            lifted.arena.len(),
            1,
            "{label}: expected strictly 1 Op::Intrinsic with zero leaked IR nodes, got {}",
            lifted.arena.len()
        );
        assert!(
            matches!(
                lifted.arena.inst(fg_ir::ValId(0)).map(|i| i.op),
                Some(Op::Intrinsic(_))
            ),
            "{label}: sole node must be Op::Intrinsic"
        );
    }
}

#[test]
fn mode_16_returns_false_and_block_lift_works() {
    let insn16 = X86_64
        .decode(&[0xB8, 0x34, 0x12], Va(0x1000), Mode::X86_16)
        .unwrap();
    let mut b16 = LirBuilder::new(Va(0x1000), Width::W16, Endian::Little);
    assert!(!X86_64.lift(&insn16, &mut b16));

    // Block helper lifts multiple instructions with one decoder and stops at branch.
    let code = [
        0x48, 0x89, 0xF8, // mov rax, rdi
        0x48, 0x01, 0xF0, // add rax, rsi
        0xC3, // ret
        0x90, // nop (past ret, must not be lifted)
    ];
    let mut b = LirBuilder::new(Va(0x4000), Width::W64, Endian::Little);
    let n = X86_64.lift_bytes_into(&code, Va(0x4000), Mode::Native, &mut b);
    assert_eq!(n, 3);
    let lifted = b.finish();
    lifted.verify().unwrap();
    let rf = X86_64.registers();
    let mut state = EvalState::new(rf);
    state
        .set_reg(rf, rf.regs[7].reg, EvalVal::defined(Width::W64, 19))
        .unwrap(); // rdi
    state
        .set_reg(rf, rf.regs[6].reg, EvalVal::defined(Width::W64, 23))
        .unwrap(); // rsi
    state
        .set_reg(rf, rf.regs[4].reg, EvalVal::defined(Width::W64, 0x10000))
        .unwrap(); // rsp
    state
        .mem
        .store(
            AddrSpace::Ram,
            0x10000,
            EvalVal::defined(Width::W64, 0x5000),
            Endian::Little,
        )
        .unwrap();
    let stop = eval_lifted_insn(&lifted, rf, &mut state).unwrap();
    assert_eq!(stop, EvalStop::Ret);
    assert_eq!(
        state.get_reg(rf, rf.regs[0].reg).unwrap().as_u64(),
        Some(42)
    );
}

#[test]
fn x86_32_register_ids_match_m1_and_random_bytes_verify() {
    assert_eq!(X86_32.stack_pointer(), X86_32.registers().sp);
    assert_eq!(X86_64.stack_pointer(), X86_64.registers().sp);
    for r in X86_32.callee_saved(false) {
        assert!(X86_32.registers().info_of(r).is_some());
    }
    for r in X86_64.callee_saved(false) {
        assert!(X86_64.registers().info_of(r).is_some());
    }
    assert_eq!(X86_64.registers().info_of(Reg(0)), None);
    assert_eq!(X86_32.calling_conventions().len(), 3);
    assert_eq!(X86_64.calling_conventions().len(), 2);

    // Random bytes must always lift cleanly into valid IR without panicking or InvalidIr.
    let mut seed = 0x517C_C1B7_2722_0A95u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for _ in 0..4000 {
        let len = (next() % 15) as usize + 1;
        let bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        for (arch, mode) in [(&X86_64, Mode::Native), (&X86_32, Mode::Native)] {
            if let Ok(insn) = arch.decode(&bytes, Va(0x10000), mode) {
                let rf = arch.registers();
                let mut b = LirBuilder::new(Va(0x10000), rf.ptr_width, Endian::Little);
                assert!(arch.lift(&insn, &mut b));
                let lifted = b.finish();
                lifted.verify().unwrap_or_else(|e| {
                    panic!("invalid IR for {bytes:02x?}: {e:?}");
                });
                let mut state = EvalState::new(rf);
                state.step_limit = 256;
                state.mem.unmapped_zero = true;
                let res = eval_lifted_insn(&lifted, rf, &mut state);
                assert!(
                    !matches!(res, Err(EvalError::InvalidIr(_))),
                    "InvalidIr for {bytes:02x?}: {res:?}"
                );
            }
        }
    }
}
