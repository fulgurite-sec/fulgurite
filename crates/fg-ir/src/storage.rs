// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Value widths, storage locations, address spaces, and register/ABI metadata.

use crate::effect::Reg;
use fg_core::Endian;
use serde::Serialize;
use std::fmt;

/// Bit width of an IR value (`0` for void statements, `1..=128` for values).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Width(pub u16);

impl Width {
    /// Void width for statements that produce no value.
    pub const VOID: Width = Width(0);
    /// 1-bit boolean/flag width.
    pub const W1: Width = Width(1);
    /// 8-bit byte width.
    pub const W8: Width = Width(8);
    /// 16-bit halfword width.
    pub const W16: Width = Width(16);
    /// 32-bit word / `f32` width.
    pub const W32: Width = Width(32);
    /// 64-bit doubleword / `f64` width.
    pub const W64: Width = Width(64);
    /// 128-bit quadword / XMM / Q-register width.
    pub const W128: Width = Width(128);

    /// Constructs a value width in `1..=128`, returning `None` otherwise.
    #[inline]
    pub const fn new(bits: u16) -> Option<Width> {
        if bits >= 1 && bits <= 128 {
            Some(Width(bits))
        } else {
            None
        }
    }

    /// Number of bits.
    #[inline]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Number of bytes when non-zero and a multiple of 8.
    #[inline]
    pub const fn bytes(self) -> Option<u16> {
        if self.0 >= 8 && self.0.is_multiple_of(8) {
            Some(self.0 / 8)
        } else {
            None
        }
    }

    /// True if this is [`Width::VOID`].
    #[inline]
    pub const fn is_void(self) -> bool {
        self.0 == 0
    }

    /// True if this is a valid value width (`1..=128`).
    #[inline]
    pub const fn is_value(self) -> bool {
        self.0 >= 1 && self.0 <= 128
    }

    /// Bitmask with the low `self.bits()` bits set (0 for void, `u128::MAX` for 128).
    #[inline]
    pub const fn mask_u128(self) -> u128 {
        match self.0 {
            0 => 0,
            128.. => u128::MAX,
            b => (1u128 << b) - 1,
        }
    }

    /// Mask with only the sign bit of this width set (0 for void).
    #[inline]
    pub const fn sign_bit_u128(self) -> u128 {
        match self.0 {
            0 => 0,
            128.. => 1u128 << 127,
            b => 1u128 << (b - 1),
        }
    }
}

impl fmt::Display for Width {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "i{}", self.0)
    }
}

/// Architecture-defined processor flag identifier (e.g. CF, ZF, SF, OF, NZCV).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct FlagId(pub u16);

/// Compact bitmask covering up to 64 processor flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FlagMask(pub u64);

impl FlagMask {
    /// Empty mask with no flags set.
    pub const EMPTY: FlagMask = FlagMask(0);

    /// Single-bit mask for `id`, or empty if `id.0 >= 64`.
    #[inline]
    pub const fn bit(id: FlagId) -> FlagMask {
        if id.0 < 64 {
            FlagMask(1u64 << id.0)
        } else {
            FlagMask(0)
        }
    }

    /// True if `id` is set in this mask.
    #[inline]
    pub const fn contains(self, id: FlagId) -> bool {
        id.0 < 64 && (self.0 & (1u64 << id.0)) != 0
    }

    /// Sets `id` in this mask (no-op if `id.0 >= 64`).
    #[inline]
    pub fn insert(&mut self, id: FlagId) {
        if id.0 < 64 {
            self.0 |= 1u64 << id.0;
        }
    }

    /// Clears `id` from this mask (no-op if `id.0 >= 64`).
    #[inline]
    pub fn remove(&mut self, id: FlagId) {
        if id.0 < 64 {
            self.0 &= !(1u64 << id.0);
        }
    }

    /// Union of two masks.
    #[inline]
    pub const fn union(self, other: FlagMask) -> FlagMask {
        FlagMask(self.0 | other.0)
    }

    /// True if no flag bit is set.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// Lifter-local temporary storage slot identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct TempId(pub u32);

/// Promoted stack-slot identifier used in MIR.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct StackSlotId(pub u32);

/// A named storage location referenced by LIR/MIR reads and writes.
///
/// Sub-register accesses are expressed explicitly with `Extract`, `Concat`,
/// and `ZExt` on the full-width register so SSA never encounters hidden
/// partial-register aliasing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum Storage {
    /// Full-width architectural register.
    Reg(Reg),
    /// Single processor flag bit.
    Flag(FlagId),
    /// Lifter-local scratch variable (not present after SSA construction).
    Temp(TempId),
    /// Stack frame slot (used in MIR after stack-pointer analysis).
    StackSlot(StackSlotId),
}

/// Memory address space for loads and stores.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AddrSpace {
    /// Normal flat virtual address space.
    #[default]
    Ram,
    /// x86 `fs:` segment base (Linux TLS / stack canary).
    Fs,
    /// x86 `gs:` segment base (Windows TEB / PEB / kernel per-CPU).
    Gs,
}

/// Register classification for display, ABI, and analysis passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RegClass {
    /// General-purpose integer register.
    Gpr,
    /// Floating-point / scalar vector register (XMM, V).
    Fp,
    /// Stack pointer register.
    Sp,
    /// Frame pointer register.
    FramePtr,
    /// Architectural flags register (e.g. RFLAGS, NZCV).
    Flags,
    /// Special or system register (instruction pointer, segment base, etc.).
    Special,
}

/// Metadata for one full-width architectural register, pairing its sparse
/// [`Reg`] ID with a dense `0..N` slot index for array-backed analyses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct RegInfo {
    /// Sparse architectural register ID.
    pub reg: Reg,
    /// Dense slot index (`0..RegisterFile::reg_count()`).
    pub slot: u16,
    /// Canonical lowercase display name (e.g. `"rax"`, `"x0"`).
    pub name: &'static str,
    /// Full bit width of this register.
    pub bits: u16,
    /// Functional class of the register.
    pub class: RegClass,
}

/// Metadata for one processor flag bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct FlagInfo {
    /// Flag identifier.
    pub id: FlagId,
    /// Short display name (e.g. `"CF"`, `"ZF"`).
    pub name: &'static str,
}

/// Sentinel stored in [`RegisterFile::slot_table`] for unmapped register IDs.
pub const NO_SLOT: u16 = u16::MAX;

/// Register and flag inventory provided by an architecture module.
#[derive(Clone, Copy, Debug)]
pub struct RegisterFile {
    /// Full-width registers with dense `slot` indices.
    pub regs: &'static [RegInfo],
    /// Optional O(1) lookup table mapping `Reg.0` to its dense `slot` index
    /// ([`NO_SLOT`] when absent). When empty, [`RegisterFile::slot_of`] falls
    /// back to scanning `regs`.
    pub slot_table: &'static [u16],
    /// Processor flag bits.
    pub flags: &'static [FlagInfo],
    /// Stack pointer register, if any.
    pub sp: Option<Reg>,
    /// Frame pointer register, if any.
    pub fp: Option<Reg>,
    /// Native pointer width.
    pub ptr_width: Width,
    /// Default byte order for memory accesses.
    pub endian: Endian,
    /// True if call instructions push the return address onto the stack (x86/x64),
    /// false if calls place it in a link register (AArch64).
    pub call_pushes_ret_addr: bool,
}

impl RegisterFile {
    /// Empty register file used by the default `Arch` trait implementation.
    pub const EMPTY: RegisterFile = RegisterFile {
        regs: &[],
        slot_table: &[],
        flags: &[],
        sp: None,
        fp: None,
        ptr_width: Width::W64,
        endian: Endian::Little,
        call_pushes_ret_addr: false,
    };

    /// Number of full-width registers in this file.
    #[inline]
    pub const fn reg_count(&self) -> usize {
        self.regs.len()
    }

    /// Number of flag bits in this file.
    #[inline]
    pub const fn flag_count(&self) -> usize {
        self.flags.len()
    }

    /// Looks up the dense slot index for `reg`.
    #[inline]
    pub fn slot_of(&self, reg: Reg) -> Option<usize> {
        if !self.slot_table.is_empty() {
            return self
                .slot_table
                .get(usize::from(reg.0))
                .copied()
                .filter(|&s| s != NO_SLOT)
                .map(usize::from);
        }
        self.regs
            .iter()
            .find(|r| r.reg == reg)
            .map(|r| usize::from(r.slot))
    }

    /// Looks up metadata for `reg`.
    #[inline]
    pub fn info_of(&self, reg: Reg) -> Option<&'static RegInfo> {
        if !self.slot_table.is_empty() {
            return self.slot_of(reg).and_then(|s| self.regs.get(s));
        }
        self.regs.iter().find(|r| r.reg == reg)
    }

    /// Returns the display name of `reg`, if registered.
    #[inline]
    pub fn reg_name(&self, reg: Reg) -> Option<&'static str> {
        self.info_of(reg).map(|r| r.name)
    }

    /// Returns the display name of `flag`, if registered.
    #[inline]
    pub fn flag_name(&self, flag: FlagId) -> Option<&'static str> {
        self.flags.iter().find(|f| f.id == flag).map(|f| f.name)
    }
}

/// Who cleans up stack arguments after a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StackCleanup {
    /// Caller adjusts the stack pointer after the call returns.
    Caller,
    /// Callee removes stacked arguments on return.
    Callee,
}

/// Platform calling convention descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct CallingConvention {
    /// Short stable name (e.g. `"sysv-amd64"`, `"win64"`, `"aapcs64"`).
    pub name: &'static str,
    /// Integer/pointer argument registers in order.
    pub int_args: &'static [Reg],
    /// Floating-point argument registers in order.
    pub fp_args: &'static [Reg],
    /// Integer/pointer return registers in order.
    pub int_ret: &'static [Reg],
    /// Floating-point return registers in order.
    pub fp_ret: &'static [Reg],
    /// Callee-saved registers preserved across calls.
    pub callee_saved: &'static [Reg],
    /// Registers whose low `bits` are callee-saved while upper bits are
    /// caller-clobbered (for example AAPCS64 `v8..v15` low 64 bits).
    pub callee_saved_low: &'static [(Reg, u16)],
    /// Required stack alignment in bytes at call entry.
    pub stack_align: u8,
    /// Caller-reserved shadow/home space in bytes (e.g. 32 on Win64).
    pub shadow_space: u16,
    /// Red zone size below the stack pointer in bytes (e.g. 128 on SysV AMD64).
    pub red_zone: u16,
    /// Who cleans up stack arguments.
    pub cleanup: StackCleanup,
}
