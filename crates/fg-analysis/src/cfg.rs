// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

//! Recursive-descent CFG recovery (design §8.1).
//!
//! Starting from every accepted `IsFunction` fact, each function's blocks are
//! decoded by following control flow. Direct call targets become new
//! functions; a direct jump to another function's entry is a tail call. The
//! entry set grows until it stops changing, and the CFGs are rebuilt against
//! the final set, so whether a jump is a tail call never depends on discovery
//! order.
//!
//! `.eh_frame` FDEs are code ranges, not function claims (see `seeds`). An FDE
//! whose unwind state at its start is not an entry state is a split-off part
//! (`.cold`) and is never a function. After the call graph settles, every
//! entry-state FDE is promoted to a function, at its first instruction after
//! leading padding, whether or not another function jumps to it (a tail call).
//! An FDE covering a whole PLT section is stubs, not a function.
//!
//! A jump that leaves its function's own FDE range, the only jump of a thunk,
//! or (when the caller has no unwind range) a jump immediately after a
//! frame-teardown epilogue is a tail call, and its target a function.
//!
//! Last of all, in executable sections that lack `.eh_frame` (or where only
//! CRT stubs carry FDEs), `.pdata`, and `.gopclntab` coverage, a post-CFG gap
//! sweep (`cfg.sweep`) scans uncovered gaps after alignment padding for
//! compiler entry prologues, landing pads, and PE import thunks. Each candidate
//! is speculatively decoded and rejected if it hits bad bytes, overlaps an
//! existing function, or looks like a `.cold` fragment. Direct calls inside
//! swept functions then feed back into `cfg.calls`.
//!
//! Code addresses taken without a call, by a relocated pointer in data or an
//! address computation (`lea`), that land on code no recovered function
//! contains are functions too. In a file loaded at a fixed address, absolute
//! addresses carry no relocation: immediates (`mov edi, offset main`) count,
//! and, last of all, aligned words of data that hold the address of clean code.
//!
//! An indirect jump through a jump table (design §8.3) is followed back along
//! the path into it ([`crate::track`]): when its target depends only on an
//! index the path bounds (`cmp eax, 7; ja`, or `and eax, 7`), every entry the
//! bound allows is read, and each target becomes an `Edge` fact
//! (`cfg.tables`). Without a proven bound nothing is read. A call or jump
//! through a slot that holds one of the file's own functions (a `RELATIVE`
//! GOT entry, a library's GOT entry for its own export) is a call or tail
//! call to that function; one through an `IRELATIVE` slot (an IFUNC's choice)
//! is a tail call out, as through an import's. Where code builds addresses
//! from two instructions (AArch64 `adrp` + `add`, a PLT stub's `adrp` + `ldr` +
//! `br x17`), each block's register values are followed while it is decoded.
//!
//! A function is no-return (design §8.4) when no path from its entry reaches a
//! return: every path ends in a call or tail call to a function that never
//! returns, a trap (`ud2`, `hlt`, `brk`), or a loop with no exit (no path
//! reaches a return or leaves the function at all). Calls to
//! no-return functions end their block, so the bytes after them are not
//! decoded as a fall-through. Proving one function no-return can cut its
//! callers' paths, so this repeats with the other stages until nothing
//! changes, starting from the imports that never return by definition
//! ([`NO_RETURN`]). Anything not understood (an unresolved indirect jump,
//! undecodable bytes, a tail call to an import not in the list) may return: a
//! wrong no-return claim would hide the code after every call to it.
//!
//! Facts made here: `IsFunction` for call targets (`cfg.calls`), promoted
//! FDEs (`cfg.unwind`), pointers (`cfg.pointers`), tail-call targets
//! (`cfg.tailcalls`) and gap-sweep candidates (`cfg.sweep`), `NoReturn`
//! (`cfg.noreturn`), and the `Edge`s of jump tables (`cfg.tables`). Blocks and
//! edges are a projection ([`Cfg`]) rebuilt deterministically from the facts.

use fg_core::{Evidence, Va};
use fg_facts::{
    Claim, Confidence, EdgeKind, EvidenceKind, Fact, FactId, FactStore, Provenance, Slot, Status,
    Support, Verdict,
};
use fg_ir::{Arch, Effect, Flow, Mode};
use fg_loader::LoadedBinary;
use std::collections::{BTreeMap, BTreeSet};

/// Pass name for functions found as call targets.
pub const PASS_CALLS: &str = "cfg.calls";
/// Pass name for functions promoted from unwind entries.
pub const PASS_UNWIND: &str = "cfg.unwind";
/// Pass name for functions found through relocated pointers in data.
pub const PASS_POINTERS: &str = "cfg.pointers";
/// Pass name for functions found as tail-call targets.
pub const PASS_TAILCALLS: &str = "cfg.tailcalls";
/// Pass name for functions found by the post-CFG gap sweep in non-unwind
/// executable regions.
pub const PASS_SWEEP: &str = "cfg.sweep";
/// Pass name for functions that never return.
pub const PASS_NORETURN: &str = "cfg.noreturn";
/// Pass name for the edges of jump tables.
pub const PASS_TABLES: &str = "cfg.tables";
/// Static confidence weight for `cfg.sweep`, calibrated on the 35-binary
/// 5-config corpus slice (`zlib`, `bzip2`, `lua`, `sqlite`): 491/491 (100.00%;
/// 136/136 `clang-O2-nounwind`, 105/105 `gcc-O2-nounwind`, 250/250 `mingw32-O2`,
/// 0/0 on `gcc-O2` and `clang-O2`). Capped at `0.99` (`Bucket::Strong`) because
/// `1.0` (`Bucket::Certain`) is reserved for format specs, user decisions, and
/// observed executions (design §12.1, §12.3).
const SWEEP_CONFIDENCE: f32 = 0.99;
/// Bumped when the passes' output for the same file changes.
pub const VERSION: u32 = 1;

/// Caller evidence listed per call-target fact; the count of the rest is given.
const MAX_CALLERS: usize = 8;
/// Fixed-point rounds before giving up (each round adds at least one function).
const MAX_ROUNDS: usize = 64;
/// Blocks followed back from an indirect jump to find its table's bound.
const MAX_PATH_BLOCKS: usize = 8;
/// Most instructions decoded for one function (a hostile file cannot make a
/// single function unbounded).
const MAX_FUNCTION_INSNS: usize = 1 << 20;

/// One basic block: `[start, end)` and where control goes next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// One past the last byte.
    pub end: Va,
    /// Address of the last instruction.
    pub last: Va,
    /// Number of instructions.
    pub insns: u32,
    /// Successors inside the function, and tail calls out of it.
    pub succs: Vec<(Va, EdgeKind)>,
    /// The block ends in an indirect jump not resolved (no bounded table:
    /// a jump through a function pointer, or a table not understood).
    pub unresolved: bool,
    /// The block ends in a jump through an import slot (GOT, IAT): a tail call
    /// to an imported function. The slot's address.
    pub import: Option<Va>,
    /// Decoding failed at `end` (invalid bytes, or bytes outside the file).
    pub bad_decode: bool,
    /// The block ends in a call that never returns.
    pub no_return_call: bool,
}

/// One recovered function.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Function {
    /// Blocks by start address.
    pub blocks: BTreeMap<Va, Block>,
    /// Direct calls: (call instruction, target).
    pub calls: Vec<(Va, Va)>,
    /// Code addresses computed without a memory access (`lea`, `adr`):
    /// (instruction, address).
    pub addr_refs: Vec<(Va, Va)>,
    /// Calls and tail calls in `calls` made through a slot that holds one of
    /// this file's functions (a GOT entry): instruction → (slot, is a jump).
    pub through_slots: BTreeMap<Va, (Va, bool)>,
}

/// The CFG projection of the accepted function facts.
#[derive(Clone, Debug, Default)]
pub struct Cfg {
    /// Functions by entry.
    pub functions: BTreeMap<Va, Function>,
    /// FDE ranges treated as parts of another function: (start, owning entry).
    pub fragments: BTreeMap<Va, Va>,
    /// Functions that never return.
    pub no_return: BTreeSet<Va>,
    /// Indirect jumps resolved through a jump table: jump → targets.
    pub tables: BTreeMap<Va, Vec<Va>>,
    /// Fixed-point rounds used.
    pub rounds: usize,
}

/// Executable bytes of the file, by address.
pub(crate) struct Image<'a> {
    regions: Vec<(u64, u64, &'a [u8])>,
    /// Import slots: where the dynamic loader writes an imported function's
    /// address (ELF `JUMP_SLOT`/`GLOB_DAT`, PE IAT entries), and the slots an
    /// IFUNC resolver fills (`IRELATIVE`).
    slots: BTreeSet<Va>,
    /// The import slots of functions that never return ([`NO_RETURN`]).
    no_return_slots: BTreeSet<Va>,
    /// Slots that hold one of this file's own functions: a `RELATIVE`
    /// pointer, or a GOT entry of a symbol the file defines (a library's
    /// call to its own export). Slot → function.
    local_slots: BTreeMap<Va, Va>,
    /// Bytes of the segments that are not writable, by address: what a jump
    /// table is read from.
    rodata: Vec<(u64, u64, &'a [u8])>,
    /// Addresses a relocation with an explicit addend writes to: the file's
    /// bytes there are not the value the program sees.
    relocated: BTreeSet<u64>,
    /// Every address a relocation writes to.
    reloc_sites: BTreeSet<u64>,
    /// What `RELATIVE` relocations with an explicit addend write: address →
    /// value.
    reloc_values: BTreeMap<u64, u64>,
    /// Every load-time `RELATIVE` relocation's target address (explicit addend
    /// on ELF `RELA`, stored pointer on ELF `REL`/`RELR` and PE base relocs).
    reloc_ptrs: BTreeMap<u64, u64>,
    /// `PT_GNU_RELRO` ranges: writable while relocations apply, read-only after.
    relro: Vec<(u64, u64)>,
    /// Format metadata mapped inside an executable segment (ELF file header,
    /// program header table, `PT_NOTE`, `PT_INTERP`, `PT_DYNAMIC`,
    /// `PT_GNU_EH_FRAME`): never functions, even when an executable `PT_LOAD`
    /// starts at file offset 0.
    non_code: Vec<(u64, u64)>,
    /// Bytes of the segments that are not executable, by address.
    data: Vec<(u64, u64, &'a [u8])>,
    /// True for a PE file: Microsoft's calling convention.
    pub(crate) windows: bool,
    /// True if the file is loaded at a fixed address, so code addresses in it
    /// carry no relocation: immediates and data words may be addresses.
    pub(crate) fixed: bool,
}

/// ELF `PT_GNU_RELRO`.
const PT_GNU_RELRO: u32 = 0x6474_e552;

/// Where a value read from memory comes from, the most trustworthy first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Trust {
    /// Memory that is never writable.
    ReadOnly,
    /// Memory made read-only once relocations are applied (`.data.rel.ro`).
    Relro,
    /// Writable memory: the value is what the file starts with.
    Writable,
}

/// Below this, an immediate or a data word is taken for a number, not an
/// address, even in a file loaded at a fixed address.
pub(crate) const MIN_ABSOLUTE: u64 = 0x10000;

/// Imported functions that never return to their caller, by definition (not
/// depending on their arguments, as `error()` does). A call to one ends its
/// block; otherwise decoding would run on into whatever follows the call.
pub const NO_RETURN: &[&str] = &[
    "abort",
    "exit",
    "_exit",
    "_Exit",
    "quick_exit",
    "__stack_chk_fail",
    "__chk_fail",
    "__fortify_fail",
    "__libc_fatal",
    "__assert_fail",
    "__assert_perror_fail",
    "__assert_rtn",
    "__cxa_throw",
    "__cxa_rethrow",
    "__cxa_bad_cast",
    "__cxa_bad_typeid",
    "__cxa_throw_bad_array_new_length",
    "__cxa_call_unexpected",
    "_Unwind_Resume",
    "longjmp",
    "_longjmp",
    "siglongjmp",
    "__longjmp_chk",
    "pthread_exit",
    "err",
    "errx",
    "verr",
    "verrx",
    "ExitProcess",
    "ExitThread",
    "FreeLibraryAndExitThread",
    "_invalid_parameter_noinfo_noreturn",
];

impl<'a> Image<'a> {
    pub(crate) fn new(bin: &LoadedBinary, file: &'a [u8]) -> Image<'a> {
        let mapped = |s: &fg_loader::Segment| {
            let start = usize::try_from(s.file_offset.0).ok()?;
            let len = usize::try_from(s.file_size.min(s.mem_size)).ok()?;
            let bytes = file.get(start..start.checked_add(len)?)?;
            Some((s.va.0, bytes.len() as u64, bytes))
        };
        let regions = bin
            .segments
            .iter()
            .filter(|s| s.perms.execute && s.file_size > 0)
            .filter_map(mapped)
            .collect();
        let rodata = bin
            .segments
            .iter()
            .filter(|s| !s.perms.write && s.file_size > 0)
            .filter_map(mapped)
            .collect();
        let data = bin
            .segments
            .iter()
            .filter(|s| !s.perms.execute && s.file_size > 0)
            .filter_map(mapped)
            .collect();
        let reloc_sites = bin
            .relocations
            .iter()
            .filter(|r| r.applied_at_load)
            .filter_map(|r| r.va.map(|v| v.0))
            .collect();
        let reloc_values = bin
            .relocations
            .iter()
            .filter(|r| r.applied_at_load)
            .filter(|r| r.kind == fg_loader::RelocKind::Relative)
            .filter_map(|r| Some((r.va?.0, r.addend? as u64)))
            .collect();
        let reloc_ptrs = bin
            .relocations
            .iter()
            .filter(|r| r.applied_at_load)
            .filter(|r| r.kind == fg_loader::RelocKind::Relative)
            .filter_map(|r| {
                let target = r
                    .addend
                    .map(|a| a as u64)
                    .or_else(|| r.stored_value.as_ref().map(|v| v.value))?;
                Some((r.va?.0, target))
            })
            .collect();
        let relro = bin
            .elf()
            .map(|e| {
                e.program_headers
                    .iter()
                    .filter(|p| p.p_type.value == PT_GNU_RELRO)
                    .map(|p| {
                        (
                            p.p_vaddr.value,
                            p.p_vaddr.value.saturating_add(p.p_memsz.value),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut non_code = Vec::new();
        if let Some(elf) = bin.elf() {
            use fg_loader::elf::consts::{
                PT_DYNAMIC, PT_GNU_EH_FRAME, PT_INTERP, PT_NOTE, PT_PHDR,
            };
            for seg in bin
                .segments
                .iter()
                .filter(|s| s.perms.execute && s.file_offset.0 == 0 && s.file_size > 0)
            {
                let ehsize = u64::from(elf.header.e_ehsize.value);
                if ehsize > 0 {
                    non_code.push((seg.va.0, seg.va.0.saturating_add(ehsize)));
                }
                let phoff = elf.header.e_phoff.value;
                let phsize =
                    u64::from(elf.phnum).saturating_mul(u64::from(elf.header.e_phentsize.value));
                if phsize > 0
                    && phoff
                        .checked_add(phsize)
                        .is_some_and(|e| e <= seg.file_size)
                {
                    let va = seg.va.0.saturating_add(phoff);
                    non_code.push((va, va.saturating_add(phsize)));
                }
                let shoff = elf.header.e_shoff.value;
                let shsize = elf
                    .shnum
                    .saturating_mul(u64::from(elf.header.e_shentsize.value));
                if shsize > 0
                    && shoff
                        .checked_add(shsize)
                        .is_some_and(|e| e <= seg.file_size)
                {
                    let va = seg.va.0.saturating_add(shoff);
                    non_code.push((va, va.saturating_add(shsize)));
                }
            }
            for p in &elf.program_headers {
                if p.p_memsz.value > 0
                    && matches!(
                        p.p_type.value,
                        PT_PHDR | PT_INTERP | PT_NOTE | PT_DYNAMIC | PT_GNU_EH_FRAME | PT_GNU_RELRO
                    )
                {
                    non_code.push((
                        p.p_vaddr.value,
                        p.p_vaddr.value.saturating_add(p.p_memsz.value),
                    ));
                }
            }
        }
        let relocated = bin
            .relocations
            .iter()
            .filter(|r| r.applied_at_load)
            .filter(|r| r.addend.is_some())
            .filter_map(|r| r.va.map(|v| v.0))
            .collect();
        let no_return = |name: &str| NO_RETURN.contains(&name.split('@').next().unwrap_or(name));
        let code = |va: u64| {
            bin.segments
                .iter()
                .any(|s| s.perms.execute && va >= s.va.0 && va - s.va.0 < s.mem_size)
        };
        let defined: std::collections::HashMap<(fg_loader::SymbolTable, u32), Va> = bin
            .symbols
            .iter()
            .filter(|s| s.defined && s.va.0 != 0 && code(s.va.0))
            .map(|s| ((s.table, s.index), s.va))
            .collect();
        let mut local_slots = BTreeMap::new();
        let mut slots = BTreeSet::new();
        let mut no_return_slots = BTreeSet::new();
        for r in bin.relocations.iter().filter(|r| r.applied_at_load) {
            // `IRELATIVE` slots hold what an IFUNC resolver picked (`memcpy`'s
            // variant for this CPU, in a static binary): a jump through one is
            // a tail call, as through an import's.
            if !matches!(
                r.kind,
                fg_loader::RelocKind::PltSlot
                    | fg_loader::RelocKind::GotEntry
                    | fg_loader::RelocKind::IndirectRelative
            ) {
                continue;
            }
            let Some(va) = r.va else { continue };
            if let Some(&t) = r
                .symbol
                .as_ref()
                .and_then(|s| defined.get(&(s.table, s.index)))
                .filter(|_| r.kind != fg_loader::RelocKind::IndirectRelative)
            {
                local_slots.insert(va, t);
                continue;
            }
            slots.insert(va);
            if r.symbol_name.as_deref().is_some_and(no_return) {
                no_return_slots.insert(va);
            }
        }
        for r in bin.relocations.iter().filter(|r| r.applied_at_load) {
            if r.kind == fg_loader::RelocKind::Relative
                && let (Some(va), Some(t)) = (
                    r.va,
                    r.addend
                        .map(|a| a as u64)
                        .or_else(|| r.stored_value.as_ref().map(|v| v.value)),
                )
                && code(t)
            {
                local_slots.insert(va, Va(t));
            }
        }
        for s in &bin.symbols {
            if matches!(
                s.table,
                fg_loader::SymbolTable::Imports | fg_loader::SymbolTable::DelayImports
            ) && s.va.0 != 0
            {
                slots.insert(s.va);
                if no_return(&s.name) {
                    no_return_slots.insert(s.va);
                }
            }
        }
        Image {
            regions,
            slots,
            no_return_slots,
            local_slots,
            rodata,
            relocated,
            reloc_sites,
            reloc_values,
            reloc_ptrs,
            relro,
            non_code,
            data,
            windows: bin.format == fg_loader::Format::Pe,
            fixed: bin.kind == fg_loader::BinaryKind::Executable
                && bin.format == fg_loader::Format::Elf,
        }
    }

    /// Whether a call to `target` never returns: `target` is a stub (a PLT entry,
    /// an import thunk) whose jump goes through the slot of a [`NO_RETURN`]
    /// import, after at most five setup or landing-pad instructions (covering
    /// x86 CET stubs and AArch64 4–6 instruction PLT / BTI / PAC stubs).
    fn stub_never_returns(&self, arch: &dyn Arch, target: Va) -> bool {
        let mut va = target;
        let mut regs = arch
            .address_pairs()
            .then(|| crate::track::Tracker::forgetting_integers(64));
        for _ in 0..6 {
            let Some(insn) = self
                .at(va)
                .and_then(|b| arch.decode(b, va, Mode::Native).ok())
            else {
                return false;
            };
            match insn.flow {
                Flow::IndirectJump => {
                    let slot = insn
                        .mem
                        .as_ref()
                        .filter(|m| m.access == fg_ir::Access::Read)
                        .and_then(|m| m.addr)
                        .or_else(|| {
                            let t = regs.as_mut()?;
                            let Effect::Jump { target } = arch.effect(&insn) else {
                                return None;
                            };
                            let crate::track::Sym::Load { addr, .. } = t.value(&target) else {
                                return None;
                            };
                            let crate::track::Sym::Const(s) = *addr else {
                                return None;
                            };
                            Some(Va(s))
                        });
                    return slot.is_some_and(|s| self.no_return_slots.contains(&s));
                }
                Flow::Next => {
                    if let Some(t) = regs.as_mut() {
                        t.step(va, &arch.effect(&insn), None);
                    }
                    va = Va(va.0 + insn.len());
                }
                _ => return false,
            }
        }
        false
    }

    /// Whether `at` starts a speculation capture loop: `pause` and `lfence`
    /// only, jumping back into itself (what follows a retpoline's call).
    fn capture_loop(&self, arch: &dyn Arch, mode: Mode, at: Va) -> bool {
        const PAUSE: &[u8] = &[0xf3, 0x90];
        const LFENCE: &[u8] = &[0x0f, 0xae, 0xe8];
        let mut va = at;
        for _ in 0..4 {
            let Some(insn) = self.at(va).and_then(|b| arch.decode(b, va, mode).ok()) else {
                return false;
            };
            match insn.flow {
                Flow::Jump { target } => return va > at && target >= at && target <= va,
                Flow::Next if matches!(insn.bytes.as_slice(), PAUSE | LFENCE) => {
                    va = Va(va.0 + insn.len());
                }
                _ => return false,
            }
        }
        false
    }

    /// Bytes from `va` to the end of its executable region.
    /// How far a word at `va` can be trusted to keep its value (see
    /// [`Trust`]); `None` outside the file's bytes.
    pub(crate) fn trust_at(&self, va: u64) -> Option<Trust> {
        let within = |&(s, n, _): &(u64, u64, &[u8])| va >= s && va - s < n;
        if self.rodata.iter().any(within) {
            Some(Trust::ReadOnly)
        } else if self.relro.iter().any(|&(s, e)| va >= s && va < e) {
            Some(Trust::Relro)
        } else if self.data.iter().any(within) {
            Some(Trust::Writable)
        } else {
            None
        }
    }

    pub(crate) fn at(&self, va: Va) -> Option<&'a [u8]> {
        self.regions.iter().find_map(|&(start, len, bytes)| {
            let d = va.0.checked_sub(start)?;
            (d < len).then(|| &bytes[d as usize..])
        })
    }

    /// True if the code at `va` starts with an instruction that decodes and is
    /// not padding (`nop`, `int3`, x86 zero-byte padding `00 00`) or a trap.
    fn starts_cleanly(&self, arch: &dyn Arch, va: Va) -> bool {
        let Some(b) = self.at(va) else {
            return false;
        };
        if arch.insn_alignment() == 1 && b.starts_with(&[0, 0]) {
            return false;
        }
        arch.decode(b, va, Mode::Native)
            .ok()
            .is_some_and(|i| !i.nop && !matches!(i.flow, Flow::Trap | Flow::Interrupt))
    }

    /// The little-endian value of `n` bytes at `va` as the program first
    /// sees it, and how far it can be trusted to stay: the file's bytes, or
    /// what a `RELATIVE` relocation writes there. `None` where another
    /// relocation writes (the file's bytes are not what is read).
    fn read(&self, va: u64, n: u8) -> Option<(u64, Trust)> {
        let end = va.checked_add(u64::from(n))?;
        let within = |r: &&(u64, u64, &[u8])| va >= r.0 && end <= r.0 + r.1;
        let (writable, &(start, _, bytes)) = match self.rodata.iter().find(within) {
            Some(r) => (false, r),
            None => (true, self.data.iter().find(within)?),
        };
        let trust = if !writable {
            Trust::ReadOnly
        } else if self.relro.iter().any(|&(s, e)| va >= s && end <= e) {
            Trust::Relro
        } else {
            Trust::Writable
        };
        if let Some(&v) = self.reloc_values.get(&va) {
            return (n == 8 || (n == 4 && v <= u64::from(u32::MAX))).then_some((v, trust));
        }
        if self
            .relocated
            .range(va.saturating_sub(7)..end)
            .next()
            .is_some()
        {
            return None;
        }
        let d = usize::try_from(va - start).ok()?;
        let b = bytes.get(d..d.checked_add(usize::from(n))?)?;
        Some((
            b.iter().rev().fold(0, |v, &x| (v << 8) | u64::from(x)),
            trust,
        ))
    }
}

/// Projects the currently accepted facts in `store` into a [`Cfg`] in a single
/// pass without running fixed-point discovery.
///
/// Used both after loading a cached [`FactStore`] and after a live user edit
/// (such as rejecting an `IsFunction` fact) so the CFG stays in sync without
/// repeating discovery rounds.
pub fn project(
    bin: &LoadedBinary,
    file: &[u8],
    arch: &dyn Arch,
    mode: Mode,
    store: &FactStore,
) -> Cfg {
    let image = Image::new(bin, file);
    let mut cfg = Cfg::default();
    let empty_dispatch: BTreeMap<Va, Vec<Va>> = BTreeMap::new();
    let entries = accepted_functions(store);
    let noret = accepted_no_return(store, &entries);
    cfg.tables = accepted_tables(store);
    cfg.functions = entries
        .keys()
        .map(|&e| {
            (
                e,
                build(
                    &image,
                    arch,
                    mode,
                    e,
                    &entries,
                    &noret,
                    &cfg.tables,
                    &empty_dispatch,
                ),
            )
        })
        .collect();
    let dispatch = dispatch_tables(&image, arch, mode, &cfg, &entries, &noret);
    if !dispatch.is_empty() {
        let affected: BTreeSet<Va> = cfg
            .functions
            .iter()
            .filter(|(_, f)| f.blocks.values().any(|b| dispatch.contains_key(&b.last)))
            .map(|(&e, _)| e)
            .collect();
        for e in affected {
            cfg.functions.insert(
                e,
                build(
                    &image,
                    arch,
                    mode,
                    e,
                    &entries,
                    &noret,
                    &cfg.tables,
                    &dispatch,
                ),
            );
        }
    }
    cfg.no_return = noret.keys().copied().collect();
    cfg.rounds = 1;
    cfg.fragments = fragments(&cfg, store);
    cfg
}

/// Recovers the CFG of every function the store accepts, adding the functions
/// it discovers to the store, until nothing new is found.
pub fn recover(
    bin: &LoadedBinary,
    file: &[u8],
    arch: &dyn Arch,
    mode: Mode,
    store: &mut FactStore,
) -> Result<Cfg, fg_facts::StoreError> {
    let image = Image::new(bin, file);
    let plt: Vec<(u64, u64)> = bin
        .sections
        .iter()
        .filter(|s| s.name.starts_with(".plt") || s.name.starts_with(".iplt"))
        .filter_map(|s| s.va.map(|v| (v.0, v.0.saturating_add(s.size))))
        .collect();
    let mut cfg = Cfg::default();
    let empty_dispatch: BTreeMap<Va, Vec<Va>> = BTreeMap::new();
    for round in 1..=MAX_ROUNDS {
        cfg.rounds = round;
        let entries = accepted_functions(store);
        let noret = accepted_no_return(store, &entries);
        cfg.tables = accepted_tables(store);
        cfg.functions = entries
            .keys()
            .map(|&e| {
                (
                    e,
                    build(
                        &image,
                        arch,
                        mode,
                        e,
                        &entries,
                        &noret,
                        &cfg.tables,
                        &empty_dispatch,
                    ),
                )
            })
            .collect();
        let dispatch = dispatch_tables(&image, arch, mode, &cfg, &entries, &noret);
        if !dispatch.is_empty() {
            let affected: BTreeSet<Va> = cfg
                .functions
                .iter()
                .filter(|(_, f)| f.blocks.values().any(|b| dispatch.contains_key(&b.last)))
                .map(|(&e, _)| e)
                .collect();
            for e in affected {
                cfg.functions.insert(
                    e,
                    build(
                        &image,
                        arch,
                        mode,
                        e,
                        &entries,
                        &noret,
                        &cfg.tables,
                        &dispatch,
                    ),
                );
            }
        }
        cfg.no_return = noret.keys().copied().collect();

        // Each stage runs only once the ones before it find nothing, so that
        // a function is never judged on a call graph still growing.
        // Call targets and jump tables in the same round: neither depends on
        // the other's new facts within a round.
        let mut new_facts = call_target_facts(&image, &cfg, &entries, store);
        let (tables, retract) = jump_table_facts(&image, arch, mode, &cfg, &entries, &noret, store);
        new_facts.extend(tables);
        if !retract.is_empty() {
            for id in retract {
                store.retract(id)?;
            }
            continue;
        }
        if new_facts.is_empty() {
            new_facts = no_return_facts(&image, arch, mode, &cfg, &entries, &noret, store);
        }
        if new_facts.is_empty() {
            new_facts = fde_facts(&image, arch, mode, &cfg, &entries, &noret, &plt, store);
        }
        if new_facts.is_empty() {
            new_facts = pointer_facts(bin, &image, arch, &cfg, &entries, store, PointerStage::Code);
        }
        if new_facts.is_empty() {
            new_facts = pointer_facts(
                bin,
                &image,
                arch,
                &cfg,
                &entries,
                store,
                PointerStage::Relocs,
            );
        }
        if new_facts.is_empty() {
            new_facts = tail_call_facts(&image, arch, mode, &cfg, &entries, store);
        }
        // Weakest pointer evidence: words of data that hold code addresses
        // (only in a file loaded at a fixed address). By then every jump
        // table that can be read has been, so its entries are inside a
        // function and not taken for functions.
        if new_facts.is_empty() {
            new_facts = pointer_facts(
                bin,
                &image,
                arch,
                &cfg,
                &entries,
                store,
                PointerStage::DataWords,
            );
        }
        // Last of all, sweep uncovered gaps in executable sections lacking
        // unwind/runtime function tables. Accepted functions re-enter the
        // fixed-point loop so direct calls inside them feed back into
        // `cfg.calls` (recovering frameless leaf helpers).
        if new_facts.is_empty() {
            new_facts = sweep_facts(bin, &image, arch, mode, &cfg, &entries, &noret, &plt, store);
        }
        if new_facts.is_empty() {
            break;
        }
        let mut changed = false;
        for f in new_facts {
            if !matches!(store.insert(f)?, fg_facts::Inserted::Unchanged) {
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    cfg.fragments = fragments(&cfg, store);
    Ok(cfg)
}

/// Accepted `IsFunction` facts: entry → (fact, depth in the call-discovery
/// order). Depth orders fact inputs so that the dependency graph stays acyclic
/// when functions call each other.
fn accepted_functions(store: &FactStore) -> BTreeMap<Va, (FactId, u32)> {
    let mut out = BTreeMap::new();
    for slot in store.slots() {
        let Slot::IsFunction { entry } = *slot else {
            continue;
        };
        if let Verdict::Accepted(id) = store.resolve(slot).verdict {
            out.insert(entry, (id, depth(store, id)));
        }
    }
    out
}

/// Accepted `NoReturn` facts of accepted functions: entry → fact.
fn accepted_no_return(
    store: &FactStore,
    entries: &BTreeMap<Va, (FactId, u32)>,
) -> BTreeMap<Va, FactId> {
    entries
        .keys()
        .filter_map(
            |&entry| match store.resolve(&Slot::NoReturn { entry }).verdict {
                Verdict::Accepted(id) => Some((entry, id)),
                _ => None,
            },
        )
        .collect()
}

/// Accepted jump-table edges: jump instruction → targets.
fn accepted_tables(store: &FactStore) -> BTreeMap<Va, Vec<Va>> {
    let mut out: BTreeMap<Va, Vec<Va>> = BTreeMap::new();
    for slot in store.slots() {
        if let Slot::Edge {
            from,
            to,
            edge: EdgeKind::Indirect,
        } = *slot
            && matches!(store.resolve(slot).verdict, Verdict::Accepted(_))
        {
            out.entry(from).or_default().push(to);
        }
    }
    out
}

fn depth(store: &FactStore, id: FactId) -> u32 {
    // Inputs of call-target facts are other IsFunction facts of lower depth, so
    // this terminates; it is bounded by the number of rounds anyway.
    let mut d = 0;
    let mut cur = id;
    while let Some(f) = store.get(cur) {
        if f.provenance().pass != PASS_CALLS && f.provenance().pass != PASS_TAILCALLS {
            break;
        }
        let Some(&next) = f.provenance().inputs.first() else {
            break;
        };
        d += 1;
        cur = next;
        if d as usize > MAX_ROUNDS * 4 {
            break;
        }
    }
    d
}

/// Decodes one function by following its control flow.
#[allow(clippy::too_many_arguments)]
fn build(
    image: &Image<'_>,
    arch: &dyn Arch,
    mode: Mode,
    entry: Va,
    entries: &BTreeMap<Va, (FactId, u32)>,
    noret: &BTreeMap<Va, FactId>,
    tables: &BTreeMap<Va, Vec<Va>>,
    dispatch: &BTreeMap<Va, Vec<Va>>,
) -> Function {
    let mut f = Function::default();
    let pairs = arch.address_pairs();
    let kept = if pairs {
        arch.callee_saved(image.windows)
    } else {
        Vec::new()
    };
    let mut work = vec![entry];
    let mut starts: BTreeSet<Va> = BTreeSet::from([entry]);
    let mut decoded = 0usize;
    // Instruction ends seen in this function, to split a block when a later
    // branch lands inside it.
    let mut insn_at: BTreeMap<Va, Va> = BTreeMap::new();
    while let Some(start) = work.pop() {
        if f.blocks.contains_key(&start) {
            continue;
        }
        // A branch into the middle of an existing block splits it.
        if let Some((&bstart, b)) = f.blocks.range(..start).next_back()
            && start < b.end
            && insn_at.contains_key(&start)
        {
            let mut tail = b.clone();
            tail.insns = insn_at.range(start..tail.end).count() as u32;
            let head = Block {
                end: start,
                last: insn_before(&insn_at, start).unwrap_or(bstart),
                insns: insn_at.range(bstart..start).count() as u32,
                succs: vec![(start, EdgeKind::Fall)],
                unresolved: false,
                import: None,
                bad_decode: false,
                no_return_call: false,
            };
            f.blocks.insert(bstart, head);
            tail.end = tail.end.max(start);
            f.blocks.insert(start, tail);
            continue;
        }
        let mut va = start;
        let mut block = Block {
            end: start,
            last: start,
            insns: 0,
            succs: Vec::new(),
            unresolved: false,
            import: None,
            bad_decode: false,
            no_return_call: false,
        };
        // Where code builds addresses from two instructions (AArch64 `adrp`
        // + `add`, `adrp` + `ldr`), the block's register values.
        let mut regs = pairs.then(|| crate::track::Tracker::forgetting_integers(64));
        loop {
            if decoded >= MAX_FUNCTION_INSNS {
                block.bad_decode = true;
                break;
            }
            let Some(bytes) = image.at(va) else {
                block.bad_decode = true;
                break;
            };
            let Ok(insn) = arch.decode(bytes, va, mode) else {
                block.bad_decode = true;
                break;
            };
            decoded += 1;
            if let Some(m) = &insn.mem
                && m.access == fg_ir::Access::Address
                && !insn.nop
                && !m.segment_based
                && let Some(a) = m.addr
                && image.at(a).is_some()
                // `adrp` computes a 4 KiB page, not an address: the address is
                // the pair's, below.
                && !(pairs && a.0 & 0xfff == 0)
            {
                f.addr_refs.push((va, a));
            }
            // The slot a register jump or call goes through, when the block
            // loaded the register from a constant address (a PLT stub's
            // `adrp x16; ldr x17, [x16, #off]; br x17`).
            let mut computed_slot = None;
            if let Some(t) = regs.as_mut() {
                let e = arch.effect(&insn);
                let before = match &e {
                    Effect::Binary {
                        a: fg_ir::Value::Reg { part, .. },
                        b: fg_ir::Value::Imm { .. },
                        ..
                    } => t.reg(part.reg).cloned(),
                    _ => None,
                };
                if let Effect::Jump { target } = &e
                    && let crate::track::Sym::Load { addr, .. } = t.value(target)
                    && let crate::track::Sym::Const(s) = *addr
                {
                    computed_slot = Some(Va(s));
                }
                if insn.flow.is_call() {
                    t.call(&kept);
                } else {
                    t.step(va, &e, None);
                }
                if let Effect::Binary {
                    op: fg_ir::BinOp::Add | fg_ir::BinOp::Sub,
                    dst,
                    a: fg_ir::Value::Reg { .. },
                    b: fg_ir::Value::Imm { .. },
                    ..
                } = &e
                    && matches!(before, Some(crate::track::Sym::Const(_)))
                    && let Some(&crate::track::Sym::Const(a)) = t.reg(dst.reg)
                    && image.at(Va(a)).is_some()
                {
                    f.addr_refs.push((va, Va(a)));
                }
            }
            // In a file loaded at a fixed address, `mov edi, offset main`.
            // Skip comparisons, flag-only tests (`test eax, 0x400000`) and
            // masking/subtraction arithmetic so size checks like `cmp rdx, 4 MiB`
            // are not mistaken for code pointers.
            if image.fixed
                && let Some(v) = insn.imm.filter(|&v| v >= MIN_ABSOLUTE)
                && image.at(Va(v)).is_some()
            {
                let ignore = match arch.effect(&insn) {
                    Effect::Compare { .. }
                    | Effect::Binary {
                        op: fg_ir::BinOp::Sub | fg_ir::BinOp::And | fg_ir::BinOp::Shl,
                        ..
                    } => true,
                    Effect::Other {
                        writes,
                        all: false,
                        flags: true,
                    } if writes.is_empty() => true,
                    _ => false,
                };
                if !ignore {
                    f.addr_refs.push((va, Va(v)));
                }
            }
            let next = Va(va.0.wrapping_add(insn.len()));
            insn_at.insert(va, next);
            block.end = next;
            block.last = va;
            block.insns += 1;
            // A call or jump through a slot holding one of this file's functions
            // is a direct one, to that function.
            let slot = insn
                .mem
                .as_ref()
                .filter(|m| m.access == fg_ir::Access::Read)
                .and_then(|m| m.addr)
                .or(computed_slot);
            let through = slot.and_then(|slot| image.local_slots.get(&slot).map(|&t| (slot, t)));
            let mut push = |t: Va, k: EdgeKind, work: &mut Vec<Va>| {
                block.succs.push((t, k));
                if k != EdgeKind::TailCall && starts.insert(t) {
                    work.push(t);
                }
            };
            match insn.flow {
                Flow::IndirectCall
                    if slot.is_some_and(|slot| image.no_return_slots.contains(&slot)) =>
                {
                    block.no_return_call = true;
                    break;
                }
                Flow::IndirectCall if through.is_some() => {
                    let (slot, target) = through.unwrap_or_default();
                    f.calls.push((va, target));
                    f.through_slots.insert(va, (slot, false));
                    if noret.contains_key(&target) {
                        block.no_return_call = true;
                        break;
                    }
                }
                Flow::Next | Flow::Interrupt | Flow::IndirectCall => {}
                // A call to the next instruction is not a call to a function:
                // the AArch64 ABI resolves a call to an undefined weak function
                // that way, and x86 code reads its own address with it. Unless
                // a function starts there (glibc's static `_dl_start` is only
                // `call abort`, and `abort` follows it).
                Flow::Call { target } if target == next && !entries.contains_key(&target) => {}
                // A retpoline: the call only pushes a return address that the
                // target overwrites, and the code after it is a capture loop
                // that runs only speculatively. The target is this function's
                // own code, not a function.
                Flow::Call { target }
                    if !entries.contains_key(&target) && image.capture_loop(arch, mode, next) =>
                {
                    push(target, EdgeKind::Jump, &mut work);
                    push(next, EdgeKind::Fall, &mut work);
                    break;
                }
                Flow::Call { target } => {
                    f.calls.push((va, target));
                    if noret.contains_key(&target) || image.stub_never_returns(arch, target) {
                        block.no_return_call = true;
                        break;
                    }
                }
                Flow::Jump { target } => {
                    let k = if target != entry && entries.contains_key(&target) {
                        EdgeKind::TailCall
                    } else {
                        EdgeKind::Jump
                    };
                    push(target, k, &mut work);
                    break;
                }
                Flow::Branch { target } => {
                    push(target, EdgeKind::CondTaken, &mut work);
                    push(next, EdgeKind::CondNotTaken, &mut work);
                    break;
                }
                Flow::IndirectJump if through.is_some() => {
                    let (slot, target) = through.unwrap_or_default();
                    f.calls.push((va, target));
                    f.through_slots.insert(va, (slot, true));
                    let k = if target == entry {
                        EdgeKind::Jump
                    } else {
                        EdgeKind::TailCall
                    };
                    push(target, k, &mut work);
                    break;
                }
                Flow::IndirectJump => {
                    match slot {
                        Some(slot) if image.slots.contains(&slot) => block.import = Some(slot),
                        _ => match tables.get(&va) {
                            Some(targets) => {
                                for &t in targets {
                                    let k = if t != entry && entries.contains_key(&t) {
                                        EdgeKind::TailCall
                                    } else {
                                        EdgeKind::Indirect
                                    };
                                    push(t, k, &mut work);
                                }
                            }
                            None => {
                                block.unresolved = true;
                                if let Some(targets) = dispatch.get(&va) {
                                    for &t in targets {
                                        let k = if t != entry && entries.contains_key(&t) {
                                            EdgeKind::TailCall
                                        } else {
                                            EdgeKind::Indirect
                                        };
                                        push(t, k, &mut work);
                                    }
                                }
                            }
                        },
                    }
                    break;
                }
                Flow::Return | Flow::Trap => break,
                // A kind of flow added later: stop rather than guess.
                _ => {
                    block.unresolved = true;
                    break;
                }
            }
            va = next;
            // Falling into another block's start ends this block.
            if starts.contains(&va) || entries.contains_key(&va) && va != entry {
                if entries.contains_key(&va) && va != entry {
                    block.succs.push((va, EdgeKind::TailCall));
                } else {
                    block.succs.push((va, EdgeKind::Fall));
                }
                break;
            }
        }
        f.blocks.insert(start, block);
    }
    if pairs && f.blocks.len() > 1 {
        let code = Code {
            image,
            arch,
            mode,
            addr_bits: 64,
            kept,
        };
        let ins = block_known_inputs(&code, &f, entry);
        let mut added_refs = false;
        for (&bstart, b) in &mut f.blocks {
            let Some(known) = ins.get(&bstart).filter(|m| !m.is_empty()) else {
                continue;
            };
            let mut t = crate::track::Tracker::forgetting_integers(64);
            for (&r, &k) in known {
                t.assume(r, k);
            }
            let mut va = bstart;
            while va < b.end {
                let Some(insn) = image.at(va).and_then(|x| arch.decode(x, va, mode).ok()) else {
                    break;
                };
                let e = arch.effect(&insn);
                let before = match &e {
                    Effect::Binary {
                        a: fg_ir::Value::Reg { part, .. },
                        b: fg_ir::Value::Imm { .. },
                        ..
                    } => t.reg(part.reg).cloned(),
                    _ => None,
                };
                let computed_slot = match &e {
                    Effect::Jump { target } | Effect::Call { target } => match t.value(target) {
                        crate::track::Sym::Load { addr, .. } => match *addr {
                            crate::track::Sym::Const(s) => Some(Va(s)),
                            _ => None,
                        },
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(slot) = computed_slot {
                    match insn.flow {
                        Flow::IndirectJump if va == b.last && b.import.is_none() => {
                            if let Some(&target) = image.local_slots.get(&slot)
                                && !f.through_slots.contains_key(&va)
                            {
                                f.calls.push((va, target));
                                f.through_slots.insert(va, (slot, true));
                                b.unresolved = false;
                                let k = if target == entry {
                                    EdgeKind::Jump
                                } else {
                                    EdgeKind::TailCall
                                };
                                b.succs.push((target, k));
                            } else if image.slots.contains(&slot) {
                                b.import = Some(slot);
                                b.unresolved = false;
                            }
                        }
                        Flow::IndirectCall if !f.through_slots.contains_key(&va) => {
                            if let Some(&target) = image.local_slots.get(&slot) {
                                f.calls.push((va, target));
                                f.through_slots.insert(va, (slot, false));
                            }
                        }
                        _ => {}
                    }
                }
                if insn.flow.is_call() {
                    code.call(&mut t, &insn);
                } else {
                    t.step(va, &e, None);
                }
                if let Effect::Binary {
                    op: fg_ir::BinOp::Add | fg_ir::BinOp::Sub,
                    dst,
                    a: fg_ir::Value::Reg { .. },
                    b: fg_ir::Value::Imm { .. },
                    ..
                } = &e
                    && matches!(before, Some(crate::track::Sym::Const(_)))
                    && let Some(&crate::track::Sym::Const(a)) = t.reg(dst.reg)
                    && image.at(Va(a)).is_some()
                {
                    f.addr_refs.push((va, Va(a)));
                    added_refs = true;
                }
                va = insn.end();
            }
        }
        if added_refs {
            f.addr_refs.sort_unstable();
            f.addr_refs.dedup();
        }
    }
    f
}

/// The instruction that ends at `end`, among those decoded in a function.
fn insn_before(insn_at: &BTreeMap<Va, Va>, end: Va) -> Option<Va> {
    insn_at
        .range(..end)
        .next_back()
        .and_then(|(&a, &e)| (e == end).then_some(a))
}

/// One way a path ends without returning: (instruction, why, the `NoReturn`
/// fact it relies on).
type End = (Va, String, Option<FactId>);

/// How every path from `entry` ends, if none of them returns; `None` if one
/// may. A path that reaches something not understood (an unresolved indirect
/// jump, bytes that do not decode, a block never decoded) may return.
fn never_returns(
    image: &Image<'_>,
    arch: &dyn Arch,
    mode: Mode,
    f: &Function,
    entry: Va,
    store: &FactStore,
    noret: &BTreeMap<Va, FactId>,
) -> Option<Vec<End>> {
    // A call into the function's own code (a label inside it, or right after
    // its last block) is a stack trick: the code after such a call is not where
    // it returns (glibc's `__push___start_context` switches stacks and returns
    // from the callee). Not understood, so it may return. A call to another
    // function that starts right after this one is an ordinary call, when that
    // function is known from more than this one's calls (a symbol, an FDE
    // starting there in an entry state, other callers): the label `__push___start_context` calls is a function
    // only because of that call.
    let inside = |site: Va| {
        f.blocks
            .range(..=site)
            .next_back()
            .is_some_and(|(_, b)| site < b.end)
    };
    let known_elsewhere = |t: Va| {
        let Verdict::Accepted(id) = store.resolve(&Slot::IsFunction { entry: t }).verdict else {
            return false;
        };
        store.get(id).is_some_and(|fact| {
            let p = fact.provenance();
            p.pass != PASS_CALLS || p.insns.iter().any(|&site| !inside(site))
        }) || unwind_ranges(store)
            .iter()
            .any(|&(s, _, _, mid, _, _)| s == t && !mid)
    };
    let calls_itself = f.calls.iter().any(|&(_, t)| {
        t != entry
            && !noret.contains_key(&t)
            && f.blocks
                .range(..t)
                .next_back()
                .is_some_and(|(_, b)| t <= b.end)
            && !known_elsewhere(t)
    });
    if calls_itself {
        return None;
    }
    let mut ends: Vec<End> = Vec::new();
    let mut seen = BTreeSet::from([entry]);
    let mut work = vec![entry];
    while let Some(start) = work.pop() {
        let b = f.blocks.get(&start)?;
        if b.unresolved || b.bad_decode {
            return None;
        }
        if b.no_return_call {
            let target = f.calls.iter().find(|c| c.0 == b.last).map(|c| c.1);
            let fact = target.and_then(|t| noret.get(&t).copied());
            let why = match (target, fact) {
                (Some(t), Some(_)) => format!("calls {t}, which never returns"),
                (Some(t), None) => format!("calls {t}, a stub for an import that never returns"),
                (None, _) => "calls an import that never returns".to_string(),
            };
            ends.push((b.last, why, fact));
            continue;
        }
        if let Some(slot) = b.import {
            if !image.no_return_slots.contains(&slot) {
                return None;
            }
            ends.push((
                b.last,
                format!("jumps through {slot} to an import that never returns"),
                None,
            ));
            continue;
        }
        if b.succs.is_empty() {
            // The block ended at a return or a trap.
            let insn = image
                .at(b.last)
                .and_then(|bytes| arch.decode(bytes, b.last, mode).ok())?;
            if !matches!(insn.flow, Flow::Trap) {
                return None;
            }
            ends.push((b.last, "traps".to_string(), None));
            continue;
        }
        for &(t, k) in &b.succs {
            if k == EdgeKind::TailCall {
                let id = noret.get(&t).copied()?;
                let how = if t == b.end {
                    "runs on into"
                } else {
                    "jumps to"
                };
                ends.push((b.last, format!("{how} {t}, which never returns"), Some(id)));
            } else if seen.insert(t) {
                work.push(t);
            }
        }
    }
    ends.sort_by_key(|e| e.0);
    Some(ends)
}

/// `NoReturn` facts for functions no path of which returns, given the
/// functions already known not to. Each one proven can cut its callers' paths,
/// so their CFGs are rebuilt and checked again until nothing more is proven;
/// the facts come out in that order, each after the ones it relies on.
fn no_return_facts(
    image: &Image<'_>,
    arch: &dyn Arch,
    mode: Mode,
    cfg: &Cfg,
    entries: &BTreeMap<Va, (FactId, u32)>,
    noret: &BTreeMap<Va, FactId>,
    store: &FactStore,
) -> Vec<Fact> {
    let mut known = noret.clone();
    let mut confidence: BTreeMap<FactId, Confidence> = BTreeMap::new();
    let mut rebuilt: BTreeMap<Va, Function> = BTreeMap::new();
    let mut pending: BTreeSet<Va> = cfg
        .functions
        .keys()
        .filter(|e| !known.contains_key(e))
        .copied()
        .collect();
    let mut out = Vec::new();
    while !pending.is_empty() {
        let mut proved = Vec::new();
        for &entry in &pending {
            let Some(f) = rebuilt.get(&entry).or_else(|| cfg.functions.get(&entry)) else {
                continue;
            };
            let Some(ends) = never_returns(image, arch, mode, f, entry, store, &known) else {
                continue;
            };
            let conf_of = |id: FactId| {
                confidence
                    .get(&id)
                    .copied()
                    .or_else(|| store.get(id).map(|f| f.confidence()))
            };
            if let Some(fact) = no_return_fact(entry, &ends, entries, conf_of) {
                proved.push((entry, fact.id(), fact.confidence()));
                out.push(fact);
            }
        }
        for &(entry, id, conf) in &proved {
            known.insert(entry, id);
            confidence.insert(id, conf);
        }
        // Only the callers of what was just proven can change.
        let cut: BTreeSet<Va> = proved.iter().map(|p| p.0).collect();
        pending = cfg
            .functions
            .iter()
            .filter(|(e, _)| !known.contains_key(e))
            .filter(|(_, f)| {
                f.calls.iter().any(|c| cut.contains(&c.1))
                    || f.blocks
                        .values()
                        .flat_map(|b| &b.succs)
                        .any(|&(t, k)| k == EdgeKind::TailCall && cut.contains(&t))
            })
            .map(|(&e, _)| e)
            .collect();
        for &e in &pending {
            let empty_dispatch = BTreeMap::new();
            rebuilt.insert(
                e,
                build(
                    image,
                    arch,
                    mode,
                    e,
                    entries,
                    &known,
                    &cfg.tables,
                    &empty_dispatch,
                ),
            );
        }
    }
    out
}

/// The `NoReturn` fact for `entry`, whose paths end as `ends`.
fn no_return_fact(
    entry: Va,
    ends: &[End],
    entries: &BTreeMap<Va, (FactId, u32)>,
    conf_of: impl Fn(FactId) -> Option<Confidence>,
) -> Option<Fact> {
    let w = Confidence::new(0.95)?;
    let mut inputs = vec![entries.get(&entry)?.0];
    for &(_, _, id) in ends {
        if let Some(id) = id
            && !inputs.contains(&id)
        {
            inputs.push(id);
        }
    }
    let confs: Vec<Confidence> = inputs
        .iter()
        .map(|&id| conf_of(id))
        .collect::<Option<_>>()?;
    let mut ev: Vec<Support> = ends
        .iter()
        .take(MAX_CALLERS)
        .map(|(at, why, _)| {
            Support::new(EvidenceKind::Flow, Evidence::new(format!("{at} {why}")), w).at(*at)
        })
        .collect();
    if ends.len() > MAX_CALLERS
        && let Some(last) = ev.last_mut()
    {
        last.evidence.text += &format!(" (and {} more paths)", ends.len() - MAX_CALLERS);
    }
    if ends.is_empty() {
        ev.push(
            Support::new(
                EvidenceKind::Flow,
                Evidence::new(
                    "no path from the entry reaches a return or leaves the function".to_string(),
                ),
                w,
            )
            .at(entry),
        );
    }
    let mut prov = Provenance::new(PASS_NORETURN, VERSION);
    prov.inputs = inputs;
    prov.insns = ends.iter().take(MAX_CALLERS).map(|e| e.0).collect();
    Fact::new(
        Claim::NoReturn { entry },
        Status::Inferred,
        Confidence::derived(confs, w),
        prov,
        ev,
    )
    .ok()
}

/// Sorted `(start, end)` code ranges declared by a Go `.gopclntab` table.
fn go_pclntab_ranges(store: &FactStore) -> Vec<(Va, Va)> {
    let go_table = fg_loader::SeedKind::GoPclntab.meaning();
    let mut ranges: Vec<(Va, Va)> = store
        .slots()
        .filter_map(|slot| {
            let Slot::IsCode { start, end } = *slot else {
                return None;
            };
            let Verdict::Accepted(_) = store.resolve(slot).verdict else {
                return None;
            };
            let is_go = store
                .facts_in(slot)
                .filter(|f| f.provenance().pass == crate::seeds::PASS)
                .flat_map(|f| f.evidence().iter())
                .any(|e| e.evidence.text == go_table);
            is_go.then_some((start, end))
        })
        .collect();
    ranges.sort_unstable();
    ranges
}

/// New `IsFunction` facts for direct call targets that are not functions yet.
fn call_target_facts(
    image: &Image<'_>,
    cfg: &Cfg,
    entries: &BTreeMap<Va, (FactId, u32)>,
    store: &FactStore,
) -> Vec<Fact> {
    let go_ranges = go_pclntab_ranges(store);
    let inside_go_func = |t: Va| {
        let i = go_ranges.partition_point(|&(s, _)| s < t);
        i > 0 && {
            let (s, e) = go_ranges[i - 1];
            s < t && t < e
        }
    };
    let mut callers: BTreeMap<Va, Vec<(u32, Va, Va)>> = BTreeMap::new();
    for (&fentry, f) in &cfg.functions {
        let d = entries.get(&fentry).map_or(0, |e| e.1);
        for &(site, target) in &f.calls {
            // A call to memory that is not code (a weak undefined function linked
            // to 0, a corrupt target) does not make a function. Direct calls into
            // the interior of a Go `pclntab` function (`runtime.duffzero+k`,
            // `runtime.duffcopy+k`) are Duff's-device entry offsets, not separate
            // functions.
            if !entries.contains_key(&target)
                && image.at(target).is_some()
                && !inside_go_func(target)
            {
                callers.entry(target).or_default().push((d, site, fentry));
            }
        }
    }
    callers
        .into_iter()
        .filter_map(|(target, mut cs)| {
            // Strongest, shallowest callers first; inputs only from callers of
            // the smallest depth keep the dependency graph acyclic.
            cs.sort();
            let min_d = cs[0].0;
            let mut inputs = Vec::new();
            let mut confs = Vec::new();
            let mut ev = Vec::new();
            for &(d, site, fentry) in cs.iter().take(MAX_CALLERS) {
                let (id, _) = entries[&fentry];
                if d == min_d && !inputs.contains(&id) {
                    inputs.push(id);
                    confs.push(store.get(id)?.confidence());
                }
                let how = match cfg.functions[&fentry].through_slots.get(&site) {
                    Some(&(slot, false)) => format!("called through the slot at {slot}"),
                    Some(&(slot, true)) => format!("jumped to through the slot at {slot}"),
                    None => "called".to_string(),
                };
                ev.push(
                    Support::new(
                        EvidenceKind::Flow,
                        Evidence::new(format!("{how} from {site} in the function at {fentry}")),
                        store.get(id)?.confidence(),
                    )
                    .at(site),
                );
            }
            if cs.len() > MAX_CALLERS
                && let Some(last) = ev.last_mut()
            {
                last.evidence.text += &format!(" (and {} more calls)", cs.len() - MAX_CALLERS);
            }
            // §8.2: 0.95 × the caller's confidence.
            let strongest = confs.into_iter().max().unwrap_or(Confidence::ZERO);
            let conf = Confidence::derived([strongest], Confidence::new(0.95)?);
            let mut prov = Provenance::new(PASS_CALLS, VERSION);
            prov.inputs = inputs;
            prov.insns = cs.iter().take(MAX_CALLERS).map(|c| c.1).collect();
            Fact::new(
                Claim::IsFunction { entry: target },
                Status::Inferred,
                conf,
                prov,
                ev,
            )
            .ok()
        })
        .collect()
}

/// `Edge` facts for indirect jumps through a jump table whose index is
/// bounded on the way to the jump (design §8.3). Only a proven bound reads a
/// table: without one, the entries past its end would be read as code. Every
/// entry must be code of this file, or none is taken.
fn jump_table_facts(
    image: &Image<'_>,
    arch: &dyn Arch,
    mode: Mode,
    cfg: &Cfg,
    entries: &BTreeMap<Va, (FactId, u32)>,
    noret: &BTreeMap<Va, FactId>,
    store: &FactStore,
) -> (Vec<Fact>, Vec<FactId>) {
    let code = Code {
        image,
        arch,
        mode,
        addr_bits: match (arch.id(), mode) {
            (_, Mode::X86_16) => 16,
            (_, Mode::X86_32) | (fg_core::ArchId::X86, Mode::Native) => 32,
            _ => 64,
        },
        kept: arch.callee_saved(image.windows),
    };
    let align = arch.insn_alignment().max(1);
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    let mut retract = Vec::new();
    let distinct = |targets: &[u64]| -> BTreeSet<Va> { targets.iter().map(|&t| Va(t)).collect() };
    for (&fentry, f) in &cfg.functions {
        let preds = predecessors(f);
        for (&start, b) in &f.blocks {
            // A table read earlier is read again on today's CFG: code found
            // since (its own cases included) may join the path past the bound.
            // If the table no longer reads the same, its edges are withdrawn;
            // the code that broke the path stays, so it is not read again.
            if let Some(accepted) = cfg.tables.get(&b.last) {
                if !seen.insert(b.last) {
                    continue;
                }
                let now =
                    read_table(&code, f, fentry, &preds, start).map(|(t, _)| distinct(&t.targets));
                if now.as_ref() != Some(&accepted.iter().copied().collect()) {
                    for &to in accepted {
                        let slot = Slot::Edge {
                            from: b.last,
                            to,
                            edge: EdgeKind::Indirect,
                        };
                        if let Verdict::Accepted(id) = store.resolve(&slot).verdict
                            && store
                                .get(id)
                                .is_some_and(|f| f.provenance().pass == PASS_TABLES)
                        {
                            retract.push(id);
                        }
                    }
                }
                continue;
            }
            if !b.unresolved || b.bad_decode || !seen.insert(b.last) {
                continue;
            }
            let Some((table, trust)) = read_table(&code, f, fentry, &preds, start) else {
                continue;
            };
            if !table
                .targets
                .iter()
                .all(|&t| t.is_multiple_of(align) && image.at(Va(t)).is_some())
            {
                continue;
            }
            // Read again with the cases in the function: a case that jumps back
            // into the path past the bound check would bypass it.
            let mut tentative = cfg.tables.clone();
            tentative.insert(b.last, distinct(&table.targets).into_iter().collect());
            let empty_dispatch = BTreeMap::new();
            let with_cases = build(
                image,
                arch,
                mode,
                fentry,
                entries,
                noret,
                &tentative,
                &empty_dispatch,
            );
            let again = block_ending_at(&with_cases, b.last).and_then(|s| {
                read_table(&code, &with_cases, fentry, &predecessors(&with_cases), s)
            });
            if again.map(|(t, _)| t.targets) != Some(table.targets.clone()) {
                continue;
            }
            let Some(fn_fact) = entries.get(&fentry).and_then(|e| store.get(e.0)) else {
                continue;
            };
            let mut by_target: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
            for (i, &t) in table.targets.iter().enumerate() {
                by_target.entry(t).or_default().push(i as u64);
            }
            let what = match table.table {
                Some((at, bytes)) => format!(
                    "the jump table at {} ({} entries of {bytes} bytes)",
                    Va(at),
                    table.targets.len()
                ),
                None => format!("a computed jump ({} cases)", table.targets.len()),
            };
            for (t, idx) in by_target {
                let mut list: Vec<String> =
                    idx.iter().take(MAX_CALLERS).map(u64::to_string).collect();
                if idx.len() > MAX_CALLERS {
                    list.push(format!("and {} more", idx.len() - MAX_CALLERS));
                }
                let text = format!(
                    "{} {} of {what}; the index is at most {}, by {}{}",
                    if idx.len() == 1 { "entry" } else { "entries" },
                    list.join(", "),
                    table.bound.max,
                    table.bound.at,
                    match trust {
                        Trust::ReadOnly => "",
                        Trust::Relro => "; the table is read-only once relocated",
                        Trust::Writable => {
                            "; the table is in writable memory: these are the entries the file starts with"
                        }
                    }
                );
                let ev = Support::new(
                    EvidenceKind::Flow,
                    Evidence::new(text),
                    fn_fact.confidence(),
                )
                .at(b.last);
                // A writable table may be changed while the program runs.
                let Some(w) = Confidence::new(if trust == Trust::Writable { 0.4 } else { 0.95 })
                else {
                    continue;
                };
                let mut prov = Provenance::new(PASS_TABLES, VERSION);
                prov.inputs = vec![fn_fact.id()];
                prov.insns = vec![table.bound.at, b.last];
                if let Ok(fact) = Fact::new(
                    Claim::Edge {
                        from: b.last,
                        to: Va(t),
                        edge: EdgeKind::Indirect,
                    },
                    Status::Inferred,
                    Confidence::derived([fn_fact.confidence()], w),
                    prov,
                    vec![ev],
                ) {
                    out.push(fact);
                }
            }
        }
    }
    (out, retract)
}

/// What following values through code needs.
pub(crate) struct Code<'a> {
    pub(crate) image: &'a Image<'a>,
    pub(crate) arch: &'a dyn Arch,
    pub(crate) mode: Mode,
    /// Address width.
    pub(crate) addr_bits: u8,
    /// Registers a call preserves.
    pub(crate) kept: Vec<fg_ir::Reg>,
}

impl Code<'_> {
    /// True if `insn` writes memory other than a tracked [`Effect::Store`]
    /// frame spill, checking both `insn.mem` (x86) and `arch.mem_addr` (AArch64).
    fn writes_untracked_memory(&self, insn: &fg_ir::Insn, e: &Effect) -> bool {
        !matches!(e, Effect::Store { .. })
            && (insn.mem.as_ref().is_some_and(|m| {
                matches!(m.access, fg_ir::Access::Write | fg_ir::Access::ReadWrite)
            }) || self
                .arch
                .mem_addr(insn)
                .is_some_and(|(_, a)| matches!(a, fg_ir::Access::Write | fg_ir::Access::ReadWrite)))
    }

    /// A call: the registers it does not preserve become unknown. A call to
    /// a PC thunk (`__x86.get_pc_thunk.bx`: `mov ebx, [esp]; ret`) sets its
    /// register to the return address, which 32-bit PIC code then turns into
    /// the GOT's address.
    pub(crate) fn call(&self, t: &mut crate::track::Tracker, insn: &fg_ir::Insn) {
        // `call next; pop r` (clang's 32-bit PIC) calls nothing: the `pop`
        // loads its own address.
        if let Flow::Call { target } = insn.flow
            && target == insn.end()
            && let Some(r) = self.pops_into(target)
        {
            t.assume_after_next(r, crate::track::Known::Const(target.0));
            return;
        }
        t.call(&self.kept);
        if let Flow::Call { target } = insn.flow
            && let Some(r) = self.pc_thunk(target)
        {
            t.assume(r, crate::track::Known::Const(insn.end().0));
        }
    }

    /// The register a `pop` at `at` loads.
    fn pops_into(&self, at: Va) -> Option<fg_ir::Reg> {
        let insn = self.arch.decode(self.image.at(at)?, at, self.mode).ok()?;
        let text = self.arch.format(&insn, fg_ir::Syntax::Intel);
        let mnemonic = text.iter().find(|t| t.kind == fg_ir::TokenKind::Mnemonic)?;
        if mnemonic.text != "pop" {
            return None;
        }
        let sp = self.arch.stack_pointer()?;
        match self.arch.effect(&insn) {
            Effect::Other {
                writes, all: false, ..
            } if writes.len() == 2 && writes.contains(&sp) => writes.into_iter().find(|&r| r != sp),
            _ => None,
        }
    }

    /// The register a PC thunk at `at` loads its return address into.
    fn pc_thunk(&self, at: Va) -> Option<fg_ir::Reg> {
        let sp = self.arch.stack_pointer()?;
        let first = self.arch.decode(self.image.at(at)?, at, self.mode).ok()?;
        let Effect::Move {
            dst,
            src:
                fg_ir::Value::Load {
                    addr:
                        fg_ir::Addr {
                            base: Some(base),
                            index: None,
                            disp: 0,
                        },
                    ..
                },
        } = self.arch.effect(&first)
        else {
            return None;
        };
        let next = first.end();
        let ret = self
            .arch
            .decode(self.image.at(next)?, next, self.mode)
            .ok()?;
        (base == sp && ret.flow == Flow::Return).then_some(dst.reg)
    }
}

/// Each block's predecessors inside the function.
fn predecessors(f: &Function) -> BTreeMap<Va, Vec<(Va, EdgeKind)>> {
    let mut preds: BTreeMap<Va, Vec<(Va, EdgeKind)>> = BTreeMap::new();
    for (&s, b) in &f.blocks {
        for &(t, k) in &b.succs {
            if k != EdgeKind::TailCall {
                preds.entry(t).or_default().push((s, k));
            }
        }
    }
    preds
}

/// The start of the block whose last instruction is at `last`.
fn block_ending_at(f: &Function, last: Va) -> Option<Va> {
    f.blocks
        .iter()
        .find(|(_, b)| b.last == last)
        .map(|(&s, _)| s)
}

/// The jump table behind the indirect jump that ends the block at `jump`,
/// followed along the path into it: back through every block with a single
/// predecessor in the function.
fn read_table(
    code: &Code<'_>,
    f: &Function,
    entry: Va,
    preds: &BTreeMap<Va, Vec<(Va, EdgeKind)>>,
    jump: Va,
) -> Option<(crate::track::Table, Trust)> {
    // (block, the edge the path leaves it by), from the earliest block.
    let mut path = vec![(jump, None)];
    while path.len() < MAX_PATH_BLOCKS {
        let cur = path[path.len() - 1].0;
        let Some(&[(p, k)]) = preds.get(&cur).map(Vec::as_slice) else {
            break;
        };
        if path.iter().any(|&(s, _)| s == p) {
            break;
        }
        path.push((p, Some(k)));
    }
    path.reverse();
    let tracker = |general: bool| {
        if general {
            crate::track::Tracker::forgetting_integers(code.addr_bits)
        } else {
            crate::track::Tracker::new(code.addr_bits)
        }
    };
    // Exactly, then with integer constants forgotten: the only path known may
    // be a loop's first iteration, before the cases that loop back are found.
    // And what was done before the path started still counts when it holds
    // on every way in: a table's address loaded before a loop the jump is in,
    // or an index written as 32 bits (so `cmp ebx, 45` bounds `rbx`).
    follow(code, f, &path, tracker(false)).or_else(|| {
        let mut t = tracker(true);
        for (r, k) in known_at(code, f, entry, path[0].0) {
            t.assume(r, k);
        }
        follow(code, f, &path, t)
    })
}

/// Follows `path` (blocks, and the edge each is left by) with `t`, up to the
/// indirect jump that ends it, and reads its table.
fn follow(
    code: &Code<'_>,
    f: &Function,
    path: &[(Va, Option<EdgeKind>)],
    mut t: crate::track::Tracker,
) -> Option<(crate::track::Table, Trust)> {
    let Code {
        image, arch, mode, ..
    } = *code;
    for &(start, leave) in path {
        let b = f.blocks.get(&start)?;
        let mut va = start;
        while va < b.end {
            let insn = arch.decode(image.at(va)?, va, mode).ok()?;
            let e = arch.effect(&insn);
            if va == b.last && leave.is_none() {
                let Effect::Jump { target } = e else {
                    return None;
                };
                let target = t.value(&target);
                let trust = std::cell::Cell::new(Trust::ReadOnly);
                let read = |a, n| {
                    image.read(a, n).map(|(v, tr)| {
                        trust.set(trust.get().max(tr));
                        v
                    })
                };
                return t.table(&target, &read).map(|tb| (tb, trust.get()));
            }
            let taken = match leave {
                Some(EdgeKind::CondTaken) if va == b.last => Some(true),
                Some(EdgeKind::CondNotTaken) if va == b.last => Some(false),
                _ => None,
            };
            if insn.flow.is_call() {
                code.call(&mut t, &insn);
            } else {
                if code.writes_untracked_memory(&insn, &e) {
                    t.clobber_memory();
                }
                t.step(va, &e, taken);
            }
            va = insn.end();
        }
    }
    None
}

/// What is known of each register at the entry of every block reachable from
/// `entry` on every path: the same address, or a value that fits in fewer bits
/// (a forward pass to a fixed point: a fact stays at a block only while every
/// predecessor agrees). Integer constants are left out, as by
/// [`crate::track::Tracker::forgetting_integers`].
pub(crate) fn block_known_inputs(
    code: &Code<'_>,
    f: &Function,
    entry: Va,
) -> BTreeMap<Va, BTreeMap<fg_ir::Reg, crate::track::Known>> {
    let Code {
        image, arch, mode, ..
    } = *code;
    let mut ins: BTreeMap<Va, BTreeMap<fg_ir::Reg, crate::track::Known>> =
        BTreeMap::from([(entry, BTreeMap::new())]);
    let mut work = vec![entry];
    let mut steps = 0;
    while let Some(start) = work.pop() {
        steps += 1;
        if steps > 64 * f.blocks.len() {
            return BTreeMap::new();
        }
        let Some(b) = f.blocks.get(&start) else {
            continue;
        };
        let mut t = crate::track::Tracker::forgetting_integers(code.addr_bits);
        for (&r, &k) in &ins[&start] {
            t.assume(r, k);
        }
        let mut va = start;
        while va < b.end {
            let Some(insn) = image.at(va).and_then(|x| arch.decode(x, va, mode).ok()) else {
                break;
            };
            if insn.flow.is_call() {
                code.call(&mut t, &insn);
            } else {
                t.step(va, &arch.effect(&insn), None);
            }
            va = insn.end();
        }
        let out = t.known();
        for &(s, k) in &b.succs {
            if k == EdgeKind::TailCall {
                continue;
            }
            let changed = match ins.get_mut(&s) {
                None => {
                    ins.insert(s, out.clone());
                    true
                }
                Some(cur) => {
                    let before = cur.clone();
                    *cur = cur
                        .iter()
                        .filter_map(|(&r, &k)| Some((r, k.meet(*out.get(&r)?)?)))
                        .collect();
                    *cur != before
                }
            };
            if changed {
                work.push(s);
            }
        }
    }
    ins
}

/// What is known of each register on every path from the function's entry to
/// the block at `at`.
fn known_at(
    code: &Code<'_>,
    f: &Function,
    entry: Va,
    at: Va,
) -> BTreeMap<fg_ir::Reg, crate::track::Known> {
    block_known_inputs(code, f, entry)
        .remove(&at)
        .unwrap_or_default()
}

/// Every address some recovered function reaches as a block.
fn reached_blocks(cfg: &Cfg) -> BTreeMap<Va, Va> {
    let mut out = BTreeMap::new();
    for (&e, f) in &cfg.functions {
        for &b in f.blocks.keys() {
            if b != e {
                out.entry(b).or_insert(e);
            }
        }
    }
    out
}

/// Accepted unwind/runtime code ranges (`IsCode` facts with ELF `.eh_frame`,
/// PE `.pdata`, or Go `.gopclntab` evidence from the seed pass):
/// (start, end, fact, starts mid-frame, signal trampoline, is ELF `.eh_frame`).
fn unwind_ranges(store: &FactStore) -> Vec<(Va, Va, FactId, bool, bool, bool)> {
    let eh_table = fg_loader::SeedKind::UnwindTable.meaning();
    let eh_fragment = fg_loader::SeedKind::UnwindFragment.meaning();
    let eh_signal = fg_loader::SeedKind::UnwindSignal.meaning();
    let pe_table = fg_loader::SeedKind::ExceptionTable.meaning();
    let pe_fragment = fg_loader::SeedKind::ExceptionFragment.meaning();
    let go_table = fg_loader::SeedKind::GoPclntab.meaning();
    store
        .slots()
        .filter_map(|slot| {
            let Slot::IsCode { start, end } = *slot else {
                return None;
            };
            let Verdict::Accepted(id) = store.resolve(slot).verdict else {
                return None;
            };
            let texts: Vec<&str> = store
                .facts_in(slot)
                .filter(|f| f.provenance().pass == crate::seeds::PASS)
                .flat_map(|f| f.evidence().iter().map(|e| e.evidence.text.as_str()))
                .collect();
            let eh_mid = texts.contains(&eh_fragment);
            let sig = texts.contains(&eh_signal);
            let eh = eh_mid || sig || texts.contains(&eh_table);
            let pe_mid = texts.contains(&pe_fragment);
            let pe = pe_mid || texts.contains(&pe_table);
            let go = texts.contains(&go_table);
            let mid = eh_mid || pe_mid;
            (eh || pe || go).then_some((start, end, id, mid, sig, eh))
        })
        .collect()
}

/// Promotes every entry-state FDE to a function at its first instruction after
/// leading padding. Split-off parts start mid-frame and are left out, so a
/// function reached only by a tail-call jump is still found.
///
/// A split-off part of a function that has no frame at the jump also starts
/// in an entry state, exactly like a tail-called function. Such a part is
/// told apart by what it does: it never returns (it is the path to `abort` or
/// a trap) and one other function jumps to it, with no fall-through into it.
/// Compilers do not tail-call a function that never returns (the call is not
/// followed by a return), so that jump is a branch to the function's own cold
/// path.
#[allow(clippy::too_many_arguments)]
fn fde_facts(
    image: &Image<'_>,
    arch: &dyn Arch,
    mode: Mode,
    cfg: &Cfg,
    entries: &BTreeMap<Va, (FactId, u32)>,
    noret: &BTreeMap<Va, FactId>,
    plt: &[(u64, u64)],
    store: &FactStore,
) -> Vec<Fact> {
    // (range start, range end, fact, padding skipped, first instruction)
    let mut candidates = Vec::new();
    for (start, end, id, mid_frame, signal, is_eh_frame) in unwind_ranges(store) {
        // Only ELF `.eh_frame` FDEs are promoted here; PE `.pdata` entries are
        // already seeded as functions by `seeds`. A range that starts mid-frame
        // is part of another function; a whole PLT section is stubs.
        if !is_eh_frame || mid_frame || plt.contains(&(start.0, end.0)) {
            continue;
        }
        // A non-signal FDE whose `pc_begin` is already an accepted function
        // entry is already accounted for (e.g. an AArch64 function whose first
        // instruction was relaxed in place to `nop; adr`).
        if !signal && entries.contains_key(&start) {
            continue;
        }
        // Skip leading padding on signal trampolines (whose FDE starts one
        // instruction unit early by convention) and on byte-aligned
        // variable-length architectures (x86 assembly with `.p2align` inside
        // `.cfi_startproc`). On aligned fixed-width architectures such as
        // AArch64, linkers relax `adrp+add`/`adrp+ldr`/TLS sequences at
        // `pc_begin` in place to `nop; adr`, so `start` itself is the entry.
        let mut va = start;
        let mut pad = 0u64;
        if signal || arch.insn_alignment() == 1 {
            while va < end {
                let Some(insn) = image.at(va).and_then(|b| arch.decode(b, va, mode).ok()) else {
                    break;
                };
                if !insn.nop {
                    break;
                }
                pad += insn.len();
                va = Va(va.0 + insn.len());
            }
            // On x86 glibc defines `pc_begin = __restore_rt - 1`, a byte that
            // can sit inside the padding before it.
            if signal && va == start && arch.insn_alignment() == 1 {
                va = Va(start.0 + 1);
                pad = 1;
            }
        }
        if va >= end || entries.contains_key(&va) {
            continue;
        }
        candidates.push((start, end, id, pad, va));
    }
    let empty_dispatch = BTreeMap::new();
    let built: BTreeMap<Va, Function> = candidates
        .iter()
        .map(|c| {
            (
                c.4,
                build(
                    image,
                    arch,
                    mode,
                    c.4,
                    entries,
                    noret,
                    &cfg.tables,
                    &empty_dispatch,
                ),
            )
        })
        .collect();
    // Who jumps to each candidate, and whether anything falls into it.
    let mut jumpers: BTreeMap<Va, BTreeSet<Va>> = BTreeMap::new();
    let mut fallen_into: BTreeSet<Va> = BTreeSet::new();
    for (&e, f) in cfg.functions.iter().chain(&built) {
        for (&s, b) in &f.blocks {
            // A block that runs over the start falls into it. A block whose
            // first bytes do not decode ends where it starts, and runs over
            // nothing.
            use std::ops::Bound::Excluded;
            if s < b.end {
                fallen_into.extend(built.range((Excluded(s), Excluded(b.end))).map(|(&t, _)| t));
            }
            for &(t, k) in &b.succs {
                if t == e || !built.contains_key(&t) {
                    continue;
                }
                match k {
                    // A jump table's entry is a jump too.
                    EdgeKind::Jump | EdgeKind::CondTaken | EdgeKind::Indirect => {
                        jumpers.entry(t).or_default().insert(e);
                    }
                    _ => {
                        fallen_into.insert(t);
                    }
                }
            }
        }
    }
    let mut out = Vec::new();
    for (start, end, id, pad, va) in candidates {
        let split_off = !fallen_into.contains(&va)
            && jumpers.get(&va).is_some_and(|j| j.len() == 1)
            && never_returns(image, arch, mode, &built[&va], va, store, noret).is_some();
        if split_off {
            continue;
        }
        let text = if pad == 0 {
            format!("unwind information (.eh_frame) covers {start}..{end}")
        } else {
            format!(
                "unwind information (.eh_frame) covers {start}..{end}; the first instruction \
                 follows {pad} bytes of padding"
            )
        };
        let ev = Support::new(
            EvidenceKind::Format,
            Evidence::new(text),
            Confidence::new(0.9).unwrap_or(Confidence::ZERO),
        )
        .at(start);
        let mut prov = Provenance::new(PASS_UNWIND, VERSION);
        prov.inputs = vec![id];
        prov.insns = vec![va];
        if let Ok(f) = Fact::new(
            Claim::IsFunction { entry: va },
            Status::Inferred,
            Confidence::new(0.9).unwrap_or(Confidence::ZERO),
            prov,
            vec![ev],
        ) {
            out.push(f);
        }
    }
    out
}

/// Where a code address was found.
enum PtrSource<'a> {
    /// A relocation the dynamic loader applies.
    Reloc(&'a fg_loader::Relocation),
    /// An instruction computing it: (instruction, function).
    Code(Va, Va),
    /// A word of data holding it, in a file loaded at a fixed address.
    Data(Va),
}

/// Which pointer source `pointer_facts` scans in this stage.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PointerStage {
    /// Addresses computed by instructions (`lea`, `adrp+add`, fixed-address
    /// immediates). Runs before data relocations so `_start`'s reference to
    /// `main` recovers the reachable call graph and its jump/dispatch tables
    /// before relocated pointer tables are scanned.
    Code,
    /// Load-time `RELATIVE` / `IRELATIVE` relocations in data.
    Relocs,
    /// Unrelocated aligned words of data in a fixed-address executable.
    DataWords,
}

/// Code addresses taken without being called: those the dynamic loader writes
/// into data (`RELATIVE` relocations, and the resolvers `IRELATIVE` relocations
/// call), and those instructions compute without reading memory (`lea`, as
/// `_start` does to pass `main` to `__libc_start_main`). Ones that land on code
/// no recovered function contains are functions: function pointers, vtable
/// entries, IFUNC resolvers, callbacks. An address inside a recovered
/// function (a computed-goto label, a landing pad), inside a split-off part,
/// or strictly inside any unwind range is not a function.
fn pointer_facts(
    bin: &LoadedBinary,
    image: &Image<'_>,
    arch: &dyn Arch,
    cfg: &Cfg,
    entries: &BTreeMap<Va, (FactId, u32)>,
    store: &FactStore,
    stage: PointerStage,
) -> Vec<Fact> {
    let mut covered: Vec<(Va, Va)> = cfg
        .functions
        .values()
        .flat_map(|f| f.blocks.iter().map(|(&s, b)| (s, b.end)))
        .collect();
    covered.sort();
    let inside = |va: Va| {
        let i = covered.partition_point(|&(s, _)| s <= va);
        covered[..i]
            .iter()
            .rev()
            .take(64)
            .any(|&(s, e)| s <= va && va < e)
    };
    let unwinds = unwind_ranges(store);
    let align = arch.insn_alignment().max(1);
    let candidate = |t: Va| {
        t.0.is_multiple_of(align)
            && !entries.contains_key(&t)
            && image.at(t).is_some()
            && !image.non_code.iter().any(|&(s, e)| s <= t.0 && t.0 < e)
            && !inside(t)
            // Inside a split-off part, or strictly inside any unwind/runtime
            // code range (`.eh_frame` FDE, PE `.pdata`, or Go `.gopclntab`):
            // the range gives a function's real extent, so an address taken in
            // its middle is a label (a computed jump or dispatch table), not a
            // function.
            && !unwinds
                .iter()
                .any(|&(s, e, _, mid, _, _)| (mid && s <= t && t < e) || (s < t && t < e))
    };
    let mut found: BTreeMap<Va, Vec<PtrSource<'_>>> = BTreeMap::new();
    if stage == PointerStage::Relocs {
        for r in bin.relocations.iter().filter(|r| r.applied_at_load) {
            let target = match r.kind {
                fg_loader::RelocKind::Relative | fg_loader::RelocKind::IndirectRelative => r
                    .addend
                    .map(|a| a as u64)
                    .or_else(|| r.stored_value.as_ref().map(|v| v.value)),
                _ => None,
            };
            if let Some(t) = target.map(Va).filter(|&t| candidate(t)) {
                found.entry(t).or_default().push(PtrSource::Reloc(r));
            }
        }
    }
    // A file loaded at a fixed address keeps its pointers without relocations:
    // every aligned word of data that holds the address of clean code is one.
    if stage == PointerStage::DataWords && image.fixed {
        let word = if matches!(bin.bitness, fg_core::Bitness::Bits64) {
            8
        } else {
            4
        };
        for &(start, len, bytes) in &image.data {
            let first = (start.next_multiple_of(word) - start) as usize;
            for (i, w) in bytes[first.min(bytes.len())..]
                .chunks_exact(word as usize)
                .enumerate()
            {
                let v = w.iter().rev().fold(0u64, |v, &x| (v << 8) | u64::from(x));
                let at = start + first as u64 + i as u64 * word;
                // A word a relocation writes (a GOT entry holding the PLT's
                // lazy-binding address until the import is bound) is not a
                // pointer the program keeps.
                if at + word <= start + len
                    && !image.reloc_sites.contains(&at)
                    && v >= MIN_ABSOLUTE
                    && candidate(Va(v))
                    && image.starts_cleanly(arch, Va(v))
                {
                    found
                        .entry(Va(v))
                        .or_default()
                        .push(PtrSource::Data(Va(at)));
                }
            }
        }
    }
    if stage == PointerStage::Code {
        for (&fentry, f) in &cfg.functions {
            for &(site, t) in &f.addr_refs {
                if candidate(t) {
                    found
                        .entry(t)
                        .or_default()
                        .push(PtrSource::Code(site, fentry));
                }
            }
        }
    }
    let w = Confidence::new(0.8).unwrap_or(Confidence::ZERO);
    found
        .into_iter()
        .filter_map(|(target, sources)| {
            let mut inputs = Vec::new();
            let ev = sources
                .iter()
                .take(MAX_CALLERS)
                .map(|src| match *src {
                    PtrSource::Reloc(r) => {
                        let place = r.va.map_or(String::new(), |v| format!(" at {v}"));
                        Support::new(
                            EvidenceKind::Format,
                            Evidence::at(
                                format!(
                                    "the loader stores this address{place} ({})",
                                    r.kind.meaning()
                                ),
                                r.defined_by,
                            ),
                            w,
                        )
                        .at(r.va.unwrap_or(target))
                    }
                    PtrSource::Data(at) => Support::new(
                        EvidenceKind::Pattern,
                        Evidence::new(format!(
                            "stored at {at}, in data of a file loaded at a fixed address"
                        )),
                        w,
                    )
                    .at(at),
                    PtrSource::Code(site, fentry) => {
                        let id = entries[&fentry].0;
                        if !inputs.contains(&id) {
                            inputs.push(id);
                        }
                        Support::new(
                            EvidenceKind::Flow,
                            Evidence::new(format!(
                                "address taken at {site} in the function at {fentry}"
                            )),
                            w,
                        )
                        .at(site)
                    }
                })
                .collect();
            let mut prov = Provenance::new(PASS_POINTERS, VERSION);
            prov.inputs = inputs;
            prov.insns = vec![target];
            Fact::new(
                Claim::IsFunction { entry: target },
                Status::Inferred,
                w,
                prov,
                ev,
            )
            .ok()
        })
        .collect()
}

/// Jumps that leave their function into code no FDE covers: out of the
/// caller's own entry-state FDE, or, when the caller has no FDE, either the
/// jump of a thunk or an unconditional jump immediately after a frame-teardown
/// epilogue. Their targets become functions (tail calls). Without unwind
/// information, a backward or internal jump proves nothing: gcc places
/// split-off parts before their function and merges loops/epilogues inside it.
fn tail_call_facts(
    image: &Image<'_>,
    arch: &dyn Arch,
    mode: Mode,
    cfg: &Cfg,
    entries: &BTreeMap<Va, (FactId, u32)>,
    store: &FactStore,
) -> Vec<Fact> {
    let unwinds = unwind_ranges(store);
    let covering = |va: Va| unwinds.iter().find(|(s, e, ..)| *s <= va && va < *e);
    let addr_bits = addr_bits_for(arch, mode);
    let word = u64::from((addr_bits / 8).max(1));
    let is_arm64 = arch.id() == fg_core::ArchId::Aarch64;
    let sp = arch.stack_pointer();
    let callee_saved: Vec<fg_ir::Reg> = arch
        .callee_saved(image.windows)
        .into_iter()
        .filter(|&r| Some(r) != sp)
        .collect();
    // Sorted `(start, end, owner)` of all blocks in `cfg.functions` so we can
    // reject tail-call targets landing inside another function's blocks.
    let mut all_blocks: Vec<(Va, Va, Va)> = cfg
        .functions
        .iter()
        .flat_map(|(&owner, f)| f.blocks.iter().map(move |(&s, b)| (s, b.end, owner)))
        .collect();
    all_blocks.sort_unstable();
    let inside_other = |t: Va, fentry: Va| {
        let i = all_blocks.partition_point(|&(s, _, _)| s <= t);
        all_blocks[..i]
            .iter()
            .rev()
            .take(64)
            .any(|&(s, e, owner)| owner != fentry && s <= t && t < e)
    };
    let mut found: BTreeMap<Va, (Va, Va, &'static str)> = BTreeMap::new();
    for (&fentry, f) in &cfg.functions {
        let own = covering(fentry)
            .filter(|&&(_, _, _, mid, _, _)| !mid)
            .map(|&(s, e, ..)| (s, e));
        let frame_info = LazyFrameInfo::new(f, fentry);
        for (&bstart, b) in &f.blocks {
            for &(t, k) in &b.succs {
                if !matches!(k, EdgeKind::Jump | EdgeKind::CondTaken)
                    || t == fentry
                    || entries.contains_key(&t)
                    || image.at(t).is_none()
                    || image.non_code.iter().any(|&(s, e)| s <= t.0 && t.0 < e)
                {
                    continue;
                }
                // Code an FDE covers is explained by its FDE: an entry-state one
                // was promoted, a mid-frame one is a split-off part. Hand-written
                // assembly often has FDEs covering only part of a function, so a
                // jump between them is not a tail call.
                if covering(t).is_some() {
                    continue;
                }
                let why = match own {
                    Some((s, e)) if t < s || t >= e => "outside the caller's unwind range",
                    // A function that is only a jump (after at most a landing
                    // pad such as `endbr64` or `bti`) is a thunk to a function.
                    // Only the entry block's jump: the target's code may already
                    // have been decoded as part of the thunk.
                    None if bstart == fentry
                        && k == EdgeKind::Jump
                        && is_thunk(image, arch, mode, f, fentry, t) =>
                    {
                        "the caller is only this jump"
                    }
                    None if k == EdgeKind::Jump
                        && is_epilogue_tail_call(
                            image,
                            arch,
                            mode,
                            f,
                            fentry,
                            bstart,
                            b,
                            t,
                            sp,
                            &callee_saved,
                            word,
                            is_arm64,
                            &frame_info,
                            &inside_other,
                        ) =>
                    {
                        "after frame epilogue"
                    }
                    _ => continue,
                };
                found.entry(t).or_insert((b.last, fentry, why));
            }
        }
    }
    found
        .into_iter()
        .filter_map(|(target, (site, fentry, why))| {
            let (id, _) = entries[&fentry];
            let caller = store.get(id)?.confidence();
            let w = Confidence::new(0.8)?;
            let ev = Support::new(
                EvidenceKind::Flow,
                Evidence::new(format!(
                    "jump from {site} in the function at {fentry} leaves it ({why})"
                )),
                w,
            )
            .at(site);
            let mut prov = Provenance::new(PASS_TAILCALLS, VERSION);
            prov.inputs = vec![id];
            prov.insns = vec![site];
            Fact::new(
                Claim::IsFunction { entry: target },
                Status::Inferred,
                Confidence::derived([caller], w),
                prov,
                vec![ev],
            )
            .ok()
        })
        .collect()
}

/// Address width in bits for `arch`/`mode`.
fn addr_bits_for(arch: &dyn Arch, mode: Mode) -> u8 {
    match (arch.id(), mode) {
        (_, Mode::X86_16) => 16,
        (_, Mode::X86_32) | (fg_core::ArchId::X86, Mode::Native) => 32,
        _ => 64,
    }
}

/// Cached entry-block stack allocation info for one function.
struct LazyFrameInfo<'a> {
    f: &'a Function,
    fentry: Va,
    cached: std::cell::Cell<Option<(Option<u64>, bool)>>,
}

impl<'a> LazyFrameInfo<'a> {
    fn new(f: &'a Function, fentry: Va) -> Self {
        Self {
            f,
            fentry,
            cached: std::cell::Cell::new(None),
        }
    }

    /// Returns `(sub_sp_imm, has_push)` from the function's entry block.
    fn get(
        &self,
        image: &Image<'_>,
        arch: &dyn Arch,
        mode: Mode,
        sp: fg_ir::Reg,
        word: u64,
        is_arm64: bool,
    ) -> (Option<u64>, bool) {
        if let Some(v) = self.cached.get() {
            return v;
        }
        let mut sub_imm = None;
        let mut has_push = false;
        if let Some(entry_b) = self.f.blocks.get(&self.fentry) {
            let mut va = self.fentry;
            let mut n = 0usize;
            while va < entry_b.end && n < 16 {
                let Some(insn) = image.at(va).and_then(|b| arch.decode(b, va, mode).ok()) else {
                    break;
                };
                n += 1;
                if is_arm64 {
                    if let Some(w) = arm64_word(&insn)
                        && (is_arm64_stp_pre(w).is_some() || is_arm64_str_x30_pre(w))
                    {
                        has_push = true;
                    }
                    if sub_imm.is_none()
                        && let Some(imm) = sp_sub_imm(arch, &insn, sp, 16)
                    {
                        sub_imm = Some(imm);
                    }
                } else {
                    if insn_mnemonic(arch, &insn).as_deref() == Some("push") {
                        has_push = true;
                    }
                    if sub_imm.is_none()
                        && let Some(imm) = sp_sub_imm(arch, &insn, sp, word)
                    {
                        sub_imm = Some(imm);
                    }
                }
                if insn.flow.is_call() {
                    break;
                }
                va = insn.end();
            }
        }
        let res = (sub_imm, has_push);
        self.cached.set(Some(res));
        res
    }
}

/// First mnemonic token of `insn` (lowercase as formatted by Intel syntax).
fn insn_mnemonic(arch: &dyn Arch, insn: &fg_ir::Insn) -> Option<String> {
    arch.format(insn, fg_ir::Syntax::Intel)
        .into_iter()
        .find(|t| t.kind == fg_ir::TokenKind::Mnemonic)
        .map(|t| t.text)
}

/// Reads the 32-bit little-endian word of an AArch64 instruction.
fn arm64_word(insn: &fg_ir::Insn) -> Option<u32> {
    let b: [u8; 4] = insn.bytes.as_slice().try_into().ok()?;
    Some(u32::from_le_bytes(b))
}

/// AArch64 `endbr`-equivalent function-entry landing pads (`bti c`, `bti jc`,
/// `paciasp`, `pacibsp`). Excludes `bti j`, which targets jump-table cases.
fn is_arm64_entry_hint(w: u32) -> bool {
    matches!(w, 0xd503_245f | 0xd503_24df | 0xd503_233f | 0xd503_237f)
}

/// AArch64 `autiasp` / `autibsp`.
fn is_arm64_aut(w: u32) -> bool {
    matches!(w, 0xd503_23bf | 0xd503_23ff)
}

/// AArch64 64-bit `stp rt, rt2, [sp, #-imm]!` (pre-index, negative offset).
fn is_arm64_stp_pre(w: u32) -> Option<(u32, u32)> {
    if w & 0xffc0_03e0 != 0xa980_03e0 {
        return None;
    }
    let imm7 = (w >> 15) & 0x7f;
    (imm7 & 0x40 != 0).then_some((w & 31, (w >> 10) & 31))
}

/// AArch64 64-bit `str x30, [sp, #-imm]!` (pre-index, negative offset).
fn is_arm64_str_x30_pre(w: u32) -> bool {
    w & 0xffe0_0fff == 0xf800_0ffe && ((w >> 12) & 0x100 != 0)
}

/// AArch64 64-bit `ldp rt, rt2, [sp], #imm` (post-index, positive offset).
fn is_arm64_ldp_post(w: u32) -> Option<(u32, u32)> {
    if w & 0xffc0_03e0 != 0xa8c0_03e0 {
        return None;
    }
    let imm7 = (w >> 15) & 0x7f;
    (imm7 != 0 && imm7 & 0x40 == 0).then_some((w & 31, (w >> 10) & 31))
}

/// AArch64 64-bit `ldr x30, [sp], #imm` (post-index, positive offset).
fn is_arm64_ldr_x30_post(w: u32) -> bool {
    let imm9 = (w >> 12) & 0x1ff;
    w & 0xffe0_0fff == 0xf840_07fe && imm9 != 0 && imm9 & 0x100 == 0
}

/// AArch64 64-bit `ldp rt, rt2, [sp, #imm]` or `ldr x30, [sp, #imm]` that
/// restores `x30` (LR) without updating `sp`.
fn is_arm64_restores_x30(w: u32) -> bool {
    if w & 0xffc0_03e0 == 0xa940_03e0 {
        let rt = w & 31;
        let rt2 = (w >> 10) & 31;
        if rt == 30 || rt2 == 30 {
            return true;
        }
    }
    w & 0xffc0_03ff == 0xf940_03fe
}

/// Whether `insn` is `endbr64` or `endbr32`.
fn is_x86_endbr(insn: &fg_ir::Insn) -> bool {
    matches!(
        insn.bytes.as_slice(),
        [0xf3, 0x0f, 0x1e, 0xfa] | [0xf3, 0x0f, 0x1e, 0xfb]
    )
}

/// Whether `insn` is `sub sp, imm` with a sane positive aligned immediate.
fn sp_sub_imm(arch: &dyn Arch, insn: &fg_ir::Insn, sp: fg_ir::Reg, align: u64) -> Option<u64> {
    match arch.effect(insn) {
        Effect::Binary {
            op: fg_ir::BinOp::Sub,
            dst,
            a: fg_ir::Value::Reg { part, .. },
            b: fg_ir::Value::Imm { value },
            ..
        } if dst.reg == sp
            && part.reg == sp
            && value > 0
            && value <= 0x100_000
            && value.is_multiple_of(align.max(1)) =>
        {
            Some(value)
        }
        _ => None,
    }
}

/// Whether `insn` is `add sp, imm` with a sane positive aligned immediate.
fn sp_add_imm(arch: &dyn Arch, insn: &fg_ir::Insn, sp: fg_ir::Reg, align: u64) -> Option<u64> {
    match arch.effect(insn) {
        Effect::Binary {
            op: fg_ir::BinOp::Add,
            dst,
            a: fg_ir::Value::Reg { part, .. },
            b: fg_ir::Value::Imm { value },
            ..
        } if dst.reg == sp
            && part.reg == sp
            && value > 0
            && value <= 0x100_000
            && value.is_multiple_of(align.max(1)) =>
        {
            Some(value)
        }
        _ => None,
    }
}

/// Whether `insn` writes the stack pointer.
fn writes_sp(arch: &dyn Arch, insn: &fg_ir::Insn, sp: fg_ir::Reg) -> bool {
    match arch.effect(insn) {
        Effect::Move { dst, .. } | Effect::Binary { dst, .. } => dst.reg == sp,
        Effect::Other { writes, all, .. } => all || writes.contains(&sp),
        _ => false,
    }
}

/// The register popped by an x86 `pop <reg>` instruction, if any.
fn x86_pop_reg(arch: &dyn Arch, insn: &fg_ir::Insn, sp: fg_ir::Reg) -> Option<fg_ir::Reg> {
    if insn_mnemonic(arch, insn).as_deref() != Some("pop") {
        return None;
    }
    match arch.effect(insn) {
        Effect::Other {
            writes, all: false, ..
        } if writes.len() == 2 && writes.contains(&sp) => writes.into_iter().find(|&r| r != sp),
        _ => None,
    }
}

/// True if `insns` (decoded from `[bstart, b.last)`) ends in a frame-teardown
/// epilogue followed by at most 3 non-stack, non-call argument-setup
/// instructions.
#[allow(clippy::too_many_arguments)]
fn has_epilogue_before_jump(
    image: &Image<'_>,
    arch: &dyn Arch,
    mode: Mode,
    bstart: Va,
    b: &Block,
    sp: fg_ir::Reg,
    callee_saved: &[fg_ir::Reg],
    word: u64,
    is_arm64: bool,
    frame_info: &LazyFrameInfo<'_>,
) -> bool {
    if b.last <= bstart {
        return false;
    }
    let mut insns = Vec::new();
    let mut va = bstart;
    while va < b.last && insns.len() < 128 {
        let Some(insn) = image.at(va).and_then(|x| arch.decode(x, va, mode).ok()) else {
            return false;
        };
        let next = insn.end();
        insns.push(insn);
        va = next;
    }
    if insns.is_empty() || va != b.last {
        return false;
    }
    let is_ep = |idx: usize| -> bool {
        let insn = &insns[idx];
        if is_arm64 {
            let Some(w) = arm64_word(insn) else {
                return false;
            };
            if is_arm64_aut(w)
                || is_arm64_ldr_x30_post(w)
                || matches!(is_arm64_ldp_post(w), Some((29, 30)) | Some((30, 29)))
            {
                return true;
            }
            if let Some(imm) = sp_add_imm(arch, insn, sp, 16) {
                let restored_lr = insns[..idx]
                    .iter()
                    .filter_map(arm64_word)
                    .any(is_arm64_restores_x30);
                if restored_lr {
                    return true;
                }
                let (entry_sub, _) = frame_info.get(image, arch, mode, sp, word, true);
                return entry_sub == Some(imm);
            }
            return false;
        }
        // x86 / x86-64.
        if insn.bytes.as_slice() == [0xc9] {
            return true;
        }
        if let Some(r) = x86_pop_reg(arch, insn, sp) {
            if callee_saved.contains(&r) {
                return true;
            }
            let (_, entry_push) = frame_info.get(image, arch, mode, sp, word, false);
            return entry_push;
        }
        if let Some(imm) = sp_add_imm(arch, insn, sp, word) {
            let (entry_sub, entry_push) = frame_info.get(image, arch, mode, sp, word, false);
            if entry_sub.is_none() && !entry_push {
                return false;
            }
            // Reject x86-32 cdecl call-argument cleanups (`push; call; add esp, imm; jmp`).
            let had_call = insns[..idx].iter().any(|i| i.flow.is_call());
            if had_call {
                let first_call = insns[..idx]
                    .iter()
                    .position(|i| i.flow.is_call())
                    .unwrap_or(idx);
                let pushed_before_call = insns[..first_call]
                    .iter()
                    .any(|i| insn_mnemonic(arch, i).as_deref() == Some("push"));
                if pushed_before_call && entry_sub != Some(imm) {
                    return false;
                }
            }
            return true;
        }
        false
    };
    let mut skipped = 0usize;
    let mut idx = insns.len();
    while idx > 0 {
        idx -= 1;
        if is_ep(idx) {
            return true;
        }
        if skipped >= 3 {
            return false;
        }
        let insn = &insns[idx];
        if insn.flow != Flow::Next || writes_sp(arch, insn, sp) {
            return false;
        }
        if !is_arm64 && insn_mnemonic(arch, insn).as_deref() == Some("push") {
            return false;
        }
        skipped += 1;
    }
    false
}

/// True if `t` starts with an epilogue teardown instruction, bare `ret`, or
/// trap — indicating a shared epilogue block rather than a callee entry.
fn is_epilogue_or_trivial_start(
    image: &Image<'_>,
    arch: &dyn Arch,
    mode: Mode,
    t: Va,
    sp: fg_ir::Reg,
    word: u64,
    is_arm64: bool,
) -> bool {
    let Some(bytes) = image.at(t) else {
        return true;
    };
    if !is_arm64 && bytes.starts_with(&[0, 0]) {
        return true;
    }
    let Ok(insn) = arch.decode(bytes, t, mode) else {
        return true;
    };
    if insn.nop || matches!(insn.flow, Flow::Return | Flow::Trap | Flow::Interrupt) {
        return true;
    }
    if is_arm64 {
        let Some(w) = arm64_word(&insn) else {
            return true;
        };
        if is_arm64_aut(w)
            || is_arm64_ldp_post(w).is_some()
            || is_arm64_ldr_x30_post(w)
            || is_arm64_restores_x30(w)
            || sp_add_imm(arch, &insn, sp, 16).is_some()
        {
            return true;
        }
        return false;
    }
    insn.bytes.as_slice() == [0xc9]
        || x86_pop_reg(arch, &insn, sp).is_some()
        || sp_add_imm(arch, &insn, sp, word).is_some()
}

/// Checks whether an unconditional `EdgeKind::Jump` from `bstart`/`b` to `t`
/// in an unwindless function `fentry` is an epilogue-verified tail call.
#[allow(clippy::too_many_arguments)]
fn is_epilogue_tail_call(
    image: &Image<'_>,
    arch: &dyn Arch,
    mode: Mode,
    f: &Function,
    fentry: Va,
    bstart: Va,
    b: &Block,
    t: Va,
    sp: Option<fg_ir::Reg>,
    callee_saved: &[fg_ir::Reg],
    word: u64,
    is_arm64: bool,
    frame_info: &LazyFrameInfo<'_>,
    inside_other: &dyn Fn(Va, Va) -> bool,
) -> bool {
    let Some(sp) = sp else { return false };
    let align = arch.insn_alignment().max(1);
    if !t.0.is_multiple_of(align) || inside_other(t, fentry) {
        return false;
    }
    if is_epilogue_or_trivial_start(image, arch, mode, t, sp, word, is_arm64) {
        return false;
    }
    if !has_epilogue_before_jump(
        image,
        arch,
        mode,
        bstart,
        b,
        sp,
        callee_saved,
        word,
        is_arm64,
        frame_info,
    ) {
        return false;
    }
    // Reject `t` if it is still reachable from `fentry` without taking an
    // epilogue-`jmp` edge into `t` (kills loop back-edges and shared merges).
    let mut seen = BTreeSet::from([fentry]);
    let mut work = vec![fentry];
    while let Some(cur) = work.pop() {
        let Some(cb) = f.blocks.get(&cur) else {
            continue;
        };
        for &(succ, kind) in &cb.succs {
            if kind == EdgeKind::TailCall {
                continue;
            }
            if succ == t
                && kind == EdgeKind::Jump
                && (cur == bstart
                    || has_epilogue_before_jump(
                        image,
                        arch,
                        mode,
                        cur,
                        cb,
                        sp,
                        callee_saved,
                        word,
                        is_arm64,
                        frame_info,
                    ))
            {
                continue;
            }
            if succ == t {
                return false;
            }
            if seen.insert(succ) {
                work.push(succ);
            }
        }
    }
    true
}

/// The function's entry block is only a jump out of the function: at most two
/// instructions ending in a jump (a landing pad such as `endbr64` or `bti`,
/// then `jmp`), or at most four (argument set-up, then a tail call) ending in a
/// jump either back to before the entry, or forward over nothing but padding
/// to the next code. A jump inside a function from its entry block, such as
/// the one to a rotated loop's condition, goes forward over the function's own
/// blocks (the loop body).
fn is_thunk(
    image: &Image<'_>,
    arch: &dyn Arch,
    mode: Mode,
    f: &Function,
    entry: Va,
    target: Va,
) -> bool {
    let Some(b) = f.blocks.get(&entry) else {
        return false;
    };
    if !matches!(b.succs.as_slice(), [(_, EdgeKind::Jump)]) {
        return false;
    }
    if b.insns <= 2 || (b.insns <= 4 && target < entry) {
        return true;
    }
    b.insns <= 4
        && target >= b.end
        && f.blocks.range(..target).count() == 1
        && only_padding(image, arch, mode, b.end, target)
}

/// Every instruction in `[from, to)` is a no-op, ending exactly at `to`.
fn only_padding(image: &Image<'_>, arch: &dyn Arch, mode: Mode, from: Va, to: Va) -> bool {
    let mut va = from;
    while va < to {
        let Some(insn) = image.at(va).and_then(|b| arch.decode(b, va, mode).ok()) else {
            return false;
        };
        if !insn.nop {
            return false;
        }
        va = Va(va.0 + insn.len());
    }
    va == to
}

/// Post-CFG gap sweep for executable sections that lack `.eh_frame`, `.pdata`,
/// and `.gopclntab` function coverage (design §8.1, §8.2, §12.3).
///
/// Runs last in `recover()`. Sections overlapped by any `.pdata` or
/// `.gopclntab` range are skipped unconditionally. Sections with `.eh_frame`
/// FDEs are skipped when FDEs cover at least half of known code bytes (or
/// every non-entry recovered function), so unwind-equipped builds stay
/// untouched while `-nounwind` builds (which still carry 1–3 CRT FDEs) are
/// swept.
#[allow(clippy::too_many_arguments)]
fn sweep_facts(
    bin: &LoadedBinary,
    image: &Image<'_>,
    arch: &dyn Arch,
    mode: Mode,
    cfg: &Cfg,
    entries: &BTreeMap<Va, (FactId, u32)>,
    noret: &BTreeMap<Va, FactId>,
    plt: &[(u64, u64)],
    store: &FactStore,
) -> Vec<Fact> {
    let unwinds = unwind_ranges(store);
    let regions = sweep_regions(bin, image, plt);
    if regions.is_empty() {
        return Vec::new();
    }
    let addr_bits = addr_bits_for(arch, mode);
    let word = u64::from((addr_bits / 8).max(1));
    let align = arch.insn_alignment().max(1);
    let is_arm64 = arch.id() == fg_core::ArchId::Aarch64;
    let sp = arch.stack_pointer();
    let callee_saved_names: Vec<String> = arch
        .callee_saved(image.windows)
        .into_iter()
        .filter(|&r| Some(r) != sp)
        .map(|r| {
            arch.reg_name(fg_ir::RegPart {
                reg: r,
                bits: addr_bits,
            })
        })
        .collect();
    let entry_va = bin.entry.as_ref().map(|e| e.value);
    let empty_dispatch: BTreeMap<Va, Vec<Va>> = BTreeMap::new();
    let dummy_id = FactId(0);

    let mut tentative_entries: BTreeMap<Va, (FactId, u32)> = entries.clone();
    let mut tentative_built: BTreeMap<Va, Function> = BTreeMap::new();
    let mut tentative_reasons: BTreeMap<Va, (String, bool)> = BTreeMap::new();

    // Base covered intervals (blocks, unwind ranges, PLT, non-code metadata).
    let mut base_covered: Vec<(u64, u64)> = Vec::new();
    for f in cfg.functions.values() {
        for (&s, b) in &f.blocks {
            if b.end > s {
                base_covered.push((s.0, b.end.0));
            }
        }
    }
    for &(s, e, ..) in &unwinds {
        if e > s {
            base_covered.push((s.0, e.0));
        }
    }
    for &(s, e) in plt {
        if e > s {
            base_covered.push((s, e));
        }
    }
    for &(s, e) in &image.non_code {
        if e > s {
            base_covered.push((s, e));
        }
    }
    let merged_base = merge_intervals(base_covered);
    // Keep accepted tentative blocks sorted for fast overlap checks.
    let mut extra_blocks: Vec<(u64, u64)> = Vec::new();

    for (r_start, r_end) in regions {
        // 1. Skip unconditionally if any `.pdata` or `.gopclntab` overlaps.
        let has_non_eh = unwinds
            .iter()
            .any(|&(s, e, _, _, _, is_eh)| !is_eh && s.0 < r_end && e.0 > r_start);
        if has_non_eh {
            continue;
        }
        // 2. Skip if `.eh_frame` covers >= 50% of known code bytes, or every
        // non-entry recovered function in this section has an FDE.
        let fde_clipped: Vec<(u64, u64)> = unwinds
            .iter()
            .filter(|&&(_, _, _, _, _, is_eh)| is_eh)
            .filter_map(|&(s, e, ..)| {
                let a = s.0.max(r_start);
                let b = e.0.min(r_end);
                (a < b).then_some((a, b))
            })
            .collect();
        let fde_merged = merge_intervals(fde_clipped);
        let fde_bytes = merged_len(&fde_merged);
        if fde_bytes > 0 {
            let mut code_clipped = fde_merged.clone();
            for f in cfg.functions.values() {
                for (&s, b) in &f.blocks {
                    let a = s.0.max(r_start);
                    let z = b.end.0.min(r_end);
                    if a < z {
                        code_clipped.push((a, z));
                    }
                }
            }
            let code_bytes = merged_len(&merge_intervals(code_clipped));
            if fde_bytes.saturating_mul(2) >= code_bytes {
                continue;
            }
            let mut non_entry = 0usize;
            let mut all_covered = true;
            for &fe in cfg.functions.keys() {
                if fe.0 < r_start || fe.0 >= r_end {
                    continue;
                }
                if entry_va == Some(fe) || plt.iter().any(|&(a, b)| fe.0 >= a && fe.0 < b) {
                    continue;
                }
                non_entry += 1;
                if !fde_merged.iter().any(|&(a, b)| fe.0 >= a && fe.0 < b) {
                    all_covered = false;
                    break;
                }
            }
            if non_entry > 0 && all_covered {
                continue;
            }
        }

        // Compute uncovered gaps in `[r_start, r_end)`.
        let mut cursor = r_start;
        let mut gaps = Vec::new();
        for &(cs, ce) in &merged_base {
            if ce <= r_start {
                continue;
            }
            if cs >= r_end {
                break;
            }
            if cs > cursor {
                gaps.push((cursor, cs.min(r_end)));
            }
            cursor = cursor.max(ce);
            if cursor >= r_end {
                break;
            }
        }
        if cursor < r_end {
            gaps.push((cursor, r_end));
        }

        for (g_start, g_end) in gaps {
            let mut va = g_start;
            let mut at_boundary = true;
            let mut chunk_start = g_start;
            let mut branch_origins: BTreeMap<u64, u64> = BTreeMap::new();
            while va < g_end {
                let (next_va, saw_pad) = skip_padding(image, arch, mode, va, g_end, addr_bits);
                if saw_pad {
                    at_boundary = true;
                }
                va = next_va;
                if va >= g_end {
                    break;
                }
                if !va.is_multiple_of(align) {
                    va = va.next_multiple_of(align);
                    at_boundary = false;
                    continue;
                }
                if at_boundary {
                    chunk_start = va;
                }
                if tentative_entries.contains_key(&Va(va))
                    || overlaps_any(&extra_blocks, va, va.saturating_add(1))
                {
                    // Skip past the contiguous covered range containing `va`.
                    if let Some(end) = covered_end(&extra_blocks, va) {
                        va = end.max(va.saturating_add(align));
                        at_boundary = true;
                    } else {
                        va = va.saturating_add(align);
                    }
                    continue;
                }
                let matched = if at_boundary {
                    sweep_pattern(
                        image,
                        arch,
                        mode,
                        Va(va),
                        g_end,
                        addr_bits,
                        is_arm64,
                        sp,
                        &callee_saved_names,
                        word,
                    )
                } else {
                    None
                };
                if let Some((why, is_iat_thunk, has_landing_pad)) = matched {
                    let mut origin = va;
                    if !is_iat_thunk {
                        let mut cur = va;
                        for _ in 0..4 {
                            let Some(&prev) = branch_origins.get(&cur) else {
                                break;
                            };
                            if prev >= cur
                                || tentative_entries.contains_key(&Va(prev))
                                || overlaps_any(&extra_blocks, prev, prev.saturating_add(1))
                            {
                                break;
                            }
                            origin = prev;
                            cur = prev;
                        }
                    }
                    let backtracked = origin != va;
                    let cand = Va(origin);
                    let f = build(
                        image,
                        arch,
                        mode,
                        cand,
                        &tentative_entries,
                        noret,
                        &cfg.tables,
                        &empty_dispatch,
                    );
                    let ok = !f.blocks.is_empty()
                        && !f.blocks.values().any(|b| b.bad_decode)
                        && !f.blocks.iter().any(|(&s, b)| {
                            b.end > s
                                && (overlaps_any(&merged_base, s.0, b.end.0)
                                    || overlaps_any(&extra_blocks, s.0, b.end.0))
                        })
                        && (!backtracked || f.blocks.contains_key(&Va(va)))
                        && (is_iat_thunk
                            || !is_degenerate_sweep_cfg(
                                image,
                                arch,
                                mode,
                                cand,
                                &f,
                                has_landing_pad && !backtracked,
                            ));
                    if ok {
                        let advance_to = contiguous_end(cand.0, &f).max(contiguous_end(va, &f));
                        for (&s, b) in &f.blocks {
                            if b.end > s {
                                extra_blocks.push((s.0, b.end.0));
                            }
                        }
                        extra_blocks = merge_intervals(extra_blocks);
                        tentative_entries.insert(cand, (dummy_id, 0));
                        tentative_built.insert(cand, f);
                        let reason = if backtracked {
                            format!("shrink-wrapped entry before {why} at {}", Va(va))
                        } else {
                            why.to_string()
                        };
                        tentative_reasons.insert(cand, (reason, has_landing_pad && !backtracked));
                        va = advance_to.max(va.saturating_add(align));
                        at_boundary = true;
                        continue;
                    }
                    if backtracked {
                        // Never promote a shrink-wrapped interior prologue when
                        // its early-exit ancestor failed validation.
                        va = va.saturating_add(align);
                        at_boundary = false;
                        continue;
                    }
                }
                // Advance to the next terminator or padding boundary.
                let Some(bytes) = image.at(Va(va)) else {
                    break;
                };
                match arch.decode(bytes, Va(va), mode) {
                    Ok(insn) if insn.end().0 <= g_end => {
                        if let Flow::Branch { target } = insn.flow
                            && target.0 > va
                            && target.0 < g_end
                        {
                            branch_origins.entry(target.0).or_insert(chunk_start);
                        }
                        at_boundary = matches!(
                            insn.flow,
                            Flow::Return
                                | Flow::Jump { .. }
                                | Flow::IndirectJump
                                | Flow::Trap
                                | Flow::Interrupt
                        );
                        va = insn.end().0;
                    }
                    _ => {
                        va = va.saturating_add(align);
                        at_boundary = false;
                    }
                }
            }
        }
    }

    if tentative_built.is_empty() {
        return Vec::new();
    }

    // Apply `.cold` fragment gate across existing and tentative functions
    // (mirroring `fde_facts`).
    let mut jumpers: BTreeMap<Va, BTreeSet<Va>> = BTreeMap::new();
    let mut existing_jumpers: BTreeSet<Va> = BTreeSet::new();
    let mut fallen_into: BTreeSet<Va> = BTreeSet::new();
    for (&e, f) in cfg.functions.iter().chain(&tentative_built) {
        let from_existing = cfg.functions.contains_key(&e);
        for (&s, b) in &f.blocks {
            use std::ops::Bound::Excluded;
            if s < b.end {
                fallen_into.extend(
                    tentative_built
                        .range((Excluded(s), Excluded(b.end)))
                        .map(|(&t, _)| t),
                );
            }
            for &(t, k) in &b.succs {
                if t == e || !tentative_built.contains_key(&t) {
                    continue;
                }
                match k {
                    EdgeKind::Jump | EdgeKind::CondTaken | EdgeKind::Indirect => {
                        jumpers.entry(t).or_default().insert(e);
                        if from_existing {
                            existing_jumpers.insert(t);
                        }
                    }
                    _ => {
                        fallen_into.insert(t);
                    }
                }
            }
        }
    }

    let Some(conf) = Confidence::new(SWEEP_CONFIDENCE) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (va, f) in tentative_built {
        let Some((why, has_landing_pad)) = tentative_reasons.get(&va) else {
            continue;
        };
        let is_noret = never_returns(image, arch, mode, &f, va, store, noret).is_some();
        let split_off = is_noret
            && ((!fallen_into.contains(&va) && jumpers.get(&va).is_some_and(|j| j.len() == 1))
                || (*has_landing_pad && existing_jumpers.contains(&va)));
        if split_off {
            continue;
        }
        let ev = Support::new(
            EvidenceKind::Pattern,
            Evidence::new(format!("gap sweep matched {why}")),
            conf,
        )
        .at(va);
        let mut prov = Provenance::new(PASS_SWEEP, VERSION);
        prov.insns = vec![va];
        if let Ok(fact) = Fact::new(
            Claim::IsFunction { entry: va },
            Status::Inferred,
            conf,
            prov,
            vec![ev],
        ) {
            out.push(fact);
        }
    }
    out
}

/// Executable sections to sweep (excluding `.plt*`, `.iplt*`, `.init`, `.fini`),
/// clipped to mapped executable segments. Falls back to `image.regions` for
/// sectionless ELFs.
fn sweep_regions(bin: &LoadedBinary, image: &Image<'_>, plt: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let has_exec_sections = bin.sections.iter().any(|s| s.perms.execute && s.size > 0);
    if has_exec_sections {
        for sec in &bin.sections {
            if !sec.perms.execute || sec.size == 0 {
                continue;
            }
            if sec.name.starts_with(".plt")
                || sec.name.starts_with(".iplt")
                || matches!(sec.name.as_str(), ".init" | ".fini")
            {
                continue;
            }
            let Some(va) = sec.va else { continue };
            let end = va.0.saturating_add(sec.size);
            if plt.contains(&(va.0, end)) {
                continue;
            }
            for &(rs, rlen, _) in &image.regions {
                let a = va.0.max(rs);
                let b = end.min(rs.saturating_add(rlen));
                if a < b {
                    out.push((a, b));
                }
            }
        }
    } else {
        for &(rs, rlen, _) in &image.regions {
            if rlen > 0 {
                out.push((rs, rs.saturating_add(rlen)));
            }
        }
    }
    merge_intervals(out)
}

fn merge_intervals(mut v: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    if v.is_empty() {
        return v;
    }
    v.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(v.len());
    for (s, e) in v {
        if s >= e {
            continue;
        }
        if let Some(last) = out.last_mut()
            && s <= last.1
        {
            last.1 = last.1.max(e);
        } else {
            out.push((s, e));
        }
    }
    out
}

fn merged_len(v: &[(u64, u64)]) -> u64 {
    v.iter().map(|&(s, e)| e.saturating_sub(s)).sum()
}

fn overlaps_any(merged: &[(u64, u64)], start: u64, end: u64) -> bool {
    let i = merged.partition_point(|&(_, e)| e <= start);
    merged.get(i).is_some_and(|&(s, _)| s < end)
}

fn covered_end(merged: &[(u64, u64)], va: u64) -> Option<u64> {
    let i = merged.partition_point(|&(_, e)| e <= va);
    merged
        .get(i)
        .and_then(|&(s, e)| (s <= va && va < e).then_some(e))
}

/// End address of the contiguous run of blocks in `f` starting at `start`.
fn contiguous_end(start: u64, f: &Function) -> u64 {
    let mut cur = start;
    for (&s, b) in f.blocks.range(Va(start)..) {
        if s.0 > cur {
            break;
        }
        cur = cur.max(b.end.0);
    }
    cur
}

/// True for GCC 32-bit identity `lea` alignment padding (`lea esi, [esi+0x0]`,
/// `lea esi, [esi+eiz*1+0x0]`, `lea esi, cs:[esi+eiz*1+0x0]`,
/// `lea edi, [edi+0x0]`).
fn is_noop_lea(arch: &dyn Arch, insn: &fg_ir::Insn, addr_bits: u8) -> bool {
    if addr_bits > 32 {
        return false;
    }
    match arch.effect(insn) {
        Effect::Move {
            dst,
            src:
                fg_ir::Value::Address {
                    addr:
                        fg_ir::Addr {
                            base: Some(b),
                            index: None,
                            disp: 0,
                        },
                },
        } if dst.reg == b && dst.bits == addr_bits => true,
        Effect::Move {
            dst,
            src:
                fg_ir::Value::Address {
                    addr:
                        fg_ir::Addr {
                            base: Some(b),
                            index: Some(idx),
                            disp: 0,
                        },
                },
        } if dst.reg == b
            && dst.bits == addr_bits
            && idx.reg.bits == addr_bits
            && idx.shift == 0 =>
        {
            insn_mnemonic(arch, insn).as_deref() == Some("lea")
                && arch
                    .format(insn, fg_ir::Syntax::Intel)
                    .iter()
                    .any(|t| t.text == "eiz")
        }
        _ => {
            // `iced-x86` formats `eiz` as a register token with `memory_index()`
            // potentially cleared or non-GPR; check tokens directly as fallback.
            let tokens = arch.format(insn, fg_ir::Syntax::Intel);
            let mut it = tokens.iter().filter(|t| t.kind != fg_ir::TokenKind::Space);
            let Some(mn) = it.next() else { return false };
            if mn.kind != fg_ir::TokenKind::Mnemonic || mn.text != "lea" {
                return false;
            }
            let Some(dst) = it.next() else { return false };
            if dst.kind != fg_ir::TokenKind::Register {
                return false;
            }
            let regs: Vec<&str> = tokens
                .iter()
                .filter(|t| t.kind == fg_ir::TokenKind::Register)
                .map(|t| t.text.as_str())
                .collect();
            matches!(regs.as_slice(), [d, b, "eiz"] if d == b)
                && tokens
                    .iter()
                    .filter(|t| t.kind == fg_ir::TokenKind::Number)
                    .all(|t| t.value == Some(0))
        }
    }
}

/// For x86 `push <gpr>`, returns the lowercase pushed register name (e.g.
/// `"rbx"`, `"rbp"`, `"ebx"`). Unlike `Effect::Other::writes`, which only
/// lists `rsp`/`esp` for `push`, this inspects the formatted operand.
fn x86_pushed_reg(arch: &dyn Arch, insn: &fg_ir::Insn) -> Option<String> {
    let tokens = arch.format(insn, fg_ir::Syntax::Intel);
    let mut it = tokens.iter().filter(|t| t.kind != fg_ir::TokenKind::Space);
    let mn = it.next()?;
    if mn.kind != fg_ir::TokenKind::Mnemonic || mn.text != "push" {
        return None;
    }
    let op = it.next()?;
    (op.kind == fg_ir::TokenKind::Register && it.next().is_none()).then(|| op.text.clone())
}

/// Skips alignment padding starting at `va` within `[va, end)`. Returns
/// `(new_va, skipped_any)`.
fn skip_padding(
    image: &Image<'_>,
    arch: &dyn Arch,
    mode: Mode,
    mut va: u64,
    end: u64,
    addr_bits: u8,
) -> (u64, bool) {
    let start = va;
    let is_arm64 = arch.id() == fg_core::ArchId::Aarch64;
    while va < end {
        let Some(bytes) = image.at(Va(va)) else {
            break;
        };
        let avail = &bytes[..bytes.len().min((end - va) as usize)];
        if is_arm64 {
            if avail.len() >= 4 && avail[..4] == [0, 0, 0, 0] {
                va += 4;
                continue;
            }
        } else {
            if avail.starts_with(&[0, 0]) {
                let zeros = avail.iter().take_while(|&&b| b == 0).count() as u64;
                va += zeros;
                continue;
            }
            if avail.starts_with(&[0xcc]) {
                va += 1;
                continue;
            }
        }
        if let Ok(insn) = arch.decode(avail, Va(va), mode)
            && insn.end().0 <= end
            && (insn.nop || (!is_arm64 && is_noop_lea(arch, &insn, addr_bits)))
        {
            va = insn.end().0;
            continue;
        }
        break;
    }
    (va, va > start)
}

/// Rejects degenerate swept CFGs that cannot represent a real function.
fn is_degenerate_sweep_cfg(
    image: &Image<'_>,
    arch: &dyn Arch,
    mode: Mode,
    entry: Va,
    f: &Function,
    has_landing_pad: bool,
) -> bool {
    let Some(eb) = f.blocks.get(&entry) else {
        return true;
    };
    if f.blocks.len() == 1 && eb.unresolved && f.calls.is_empty() && eb.import.is_none() {
        return true;
    }
    if has_landing_pad {
        let Some(first) = image
            .at(entry)
            .and_then(|b| arch.decode(b, entry, mode).ok())
        else {
            return true;
        };
        let next = first.end();
        let Some(nb) = image.at(next) else {
            return true;
        };
        if arch.insn_alignment() == 1 && (nb.starts_with(&[0, 0]) || nb.starts_with(&[0xcc])) {
            return true;
        }
        let Ok(second) = arch.decode(nb, next, mode) else {
            return true;
        };
        if second.nop || matches!(second.flow, Flow::Trap) {
            return true;
        }
    }
    false
}

/// Matches a compiler function-entry prologue, CET/BTI landing pad, or PE32 IAT
/// thunk at `va`. Returns `(description, is_iat_thunk, has_landing_pad)`.
#[allow(clippy::too_many_arguments)]
fn sweep_pattern(
    image: &Image<'_>,
    arch: &dyn Arch,
    mode: Mode,
    va: Va,
    gap_end: u64,
    addr_bits: u8,
    is_arm64: bool,
    sp: Option<fg_ir::Reg>,
    callee_saved_names: &[String],
    word: u64,
) -> Option<(&'static str, bool, bool)> {
    let sp = sp?;
    let bytes = image.at(va)?;
    let avail = &bytes[..bytes.len().min((gap_end - va.0) as usize)];
    let first = arch.decode(avail, va, mode).ok()?;
    if first.nop || matches!(first.flow, Flow::Trap | Flow::Interrupt) {
        return None;
    }

    // PE32 IAT import thunk (`jmp [iat_slot]`).
    if image.windows
        && !is_arm64
        && first.flow == Flow::IndirectJump
        && first
            .mem
            .as_ref()
            .filter(|m| m.access == fg_ir::Access::Read)
            .and_then(|m| m.addr)
            .is_some_and(|slot| image.slots.contains(&slot))
    {
        return Some(("PE import thunk (jmp through IAT slot)", true, false));
    }

    if is_arm64 {
        let mut has_pad = false;
        let mut cur_insn = first;
        for _ in 0..2 {
            let w = arm64_word(&cur_insn)?;
            if is_arm64_entry_hint(w) {
                has_pad = true;
                let cur = cur_insn.end().0;
                if cur >= gap_end {
                    return None;
                }
                cur_insn = arch.decode(image.at(Va(cur))?, Va(cur), mode).ok()?;
            } else {
                break;
            }
        }
        let w = arm64_word(&cur_insn)?;
        if let Some((rt, rt2)) = is_arm64_stp_pre(w) {
            if (rt == 29 && rt2 == 30) || (rt == 30 && rt2 == 29) {
                return Some((
                    if has_pad {
                        "AArch64 landing pad + stp x29, x30, [sp, #-imm]!"
                    } else {
                        "AArch64 stp x29, x30, [sp, #-imm]!"
                    },
                    false,
                    has_pad,
                ));
            }
            if (19..=30).contains(&rt) && (19..=30).contains(&rt2) {
                return Some(("AArch64 callee-saved stp [sp, #-imm]!", false, has_pad));
            }
        }
        if is_arm64_str_x30_pre(w) {
            return Some(("AArch64 str x30, [sp, #-imm]!", false, has_pad));
        }
        if sp_sub_imm(arch, &cur_insn, sp, 16).is_some() {
            return Some(("AArch64 sub sp, sp, #imm", false, has_pad));
        }
        if has_pad {
            return Some(("AArch64 landing pad (bti c / paciasp)", false, true));
        }
        return None;
    }

    // x86 / x86-64.
    let has_endbr = is_x86_endbr(&first);
    let mut cur = if has_endbr { first.end().0 } else { va.0 };
    if cur >= gap_end {
        return None;
    }
    let insn0 = if has_endbr {
        let b = image.at(Va(cur))?;
        arch.decode(&b[..b.len().min((gap_end - cur) as usize)], Va(cur), mode)
            .ok()?
    } else {
        first
    };
    if sp_sub_imm(arch, &insn0, sp, word).is_some() {
        return Some((
            if has_endbr {
                "endbr + sub sp, imm"
            } else {
                "sub sp, imm"
            },
            false,
            has_endbr,
        ));
    }
    if let Some(pushed_name) = x86_pushed_reg(arch, &insn0) {
        // Check `push rbp/ebp` (either `mov rbp/ebp, rsp/esp` within 0..=2
        // straight-line instructions, or callee-saved push sequence).
        let is_bp_push = matches!(pushed_name.as_str(), "rbp" | "ebp");
        let is_cs_push = callee_saved_names.iter().any(|n| n == &pushed_name);
        if is_bp_push || is_cs_push {
            cur = insn0.end().0;
            for step in 0..6 {
                if cur >= gap_end {
                    break;
                }
                let Some(b) = image.at(Va(cur)) else {
                    break;
                };
                let Ok(ni) =
                    arch.decode(&b[..b.len().min((gap_end - cur) as usize)], Va(cur), mode)
                else {
                    break;
                };
                if ni.flow != Flow::Next {
                    break;
                }
                if is_bp_push
                    && step < 3
                    && let Effect::Move {
                        dst,
                        src: fg_ir::Value::Reg { part, .. },
                    } = arch.effect(&ni)
                    && arch.reg_name(dst) == pushed_name
                    && part.reg == sp
                    && dst.bits == addr_bits
                {
                    return Some((
                        if has_endbr {
                            "endbr + push bp; mov bp, sp"
                        } else {
                            "push bp; mov bp, sp"
                        },
                        false,
                        has_endbr,
                    ));
                }
                if sp_sub_imm(arch, &ni, sp, word).is_some() {
                    return Some((
                        if has_endbr {
                            "endbr + callee-saved push + sub sp, imm"
                        } else {
                            "callee-saved push + sub sp, imm"
                        },
                        false,
                        has_endbr,
                    ));
                }
                if let Some(next_name) = x86_pushed_reg(arch, &ni)
                    && callee_saved_names.iter().any(|n| n == &next_name)
                {
                    return Some((
                        if has_endbr {
                            "endbr + multiple callee-saved pushes"
                        } else {
                            "multiple callee-saved pushes"
                        },
                        false,
                        has_endbr,
                    ));
                }
                cur = ni.end().0;
            }
        }
    }
    if has_endbr {
        return Some(("endbr landing pad", false, true));
    }
    None
}

/// Unwind ranges that are parts of another function rather than functions.
fn fragments(cfg: &Cfg, store: &FactStore) -> BTreeMap<Va, Va> {
    let reached = reached_blocks(cfg);
    unwind_ranges(store)
        .into_iter()
        .filter(|(s, ..)| !cfg.functions.contains_key(s))
        .filter_map(|(s, ..)| reached.get(&s).map(|&owner| (s, owner)))
        .collect()
}

/// Finds unresolved intra-function pointer dispatch tables (computed-goto VM
/// tables such as `goto *disptab[op]`, and unresolved relocated switch tables)
/// referenced by indexed indirect jumps (`jmp [base + idx * word]`).
///
/// Only tables whose entries are verified to be internal handlers of the owning
/// function (branching back into the function, converging on a shared dispatch
/// block, or repeating the same indexed table jump) are returned, so tables of
/// standalone tail-called functions are never absorbed. The jump block keeps
/// `unresolved = true` so `never_returns` remains conservative.
fn dispatch_tables(
    image: &Image<'_>,
    arch: &dyn Arch,
    mode: Mode,
    cfg: &Cfg,
    entries: &BTreeMap<Va, (FactId, u32)>,
    noret: &BTreeMap<Va, FactId>,
) -> BTreeMap<Va, Vec<Va>> {
    let addr_bits: u8 = match (arch.id(), mode) {
        (_, Mode::X86_16) => 16,
        (_, Mode::X86_32) | (fg_core::ArchId::X86, Mode::Native) => 32,
        _ => 64,
    };
    let word: u8 = match addr_bits {
        32 => 4,
        64 => 8,
        _ => return BTreeMap::new(),
    };
    if image.reloc_ptrs.is_empty() && !image.fixed {
        return BTreeMap::new();
    }
    let code = Code {
        image,
        arch,
        mode,
        addr_bits,
        kept: arch.callee_saved(image.windows),
    };
    let align = arch.insn_alignment().max(1);
    let mut out: BTreeMap<Va, Vec<Va>> = BTreeMap::new();
    for (&fentry, f) in &cfg.functions {
        if !f.blocks.values().any(|b| {
            b.unresolved && !b.bad_decode && b.import.is_none() && !cfg.tables.contains_key(&b.last)
        }) {
            continue;
        }
        let preds = predecessors(f);
        for (&start, b) in &f.blocks {
            if !b.unresolved
                || b.bad_decode
                || b.import.is_some()
                || cfg.tables.contains_key(&b.last)
            {
                continue;
            }
            let Some((table_base, base_regs)) =
                indirect_table_base(&code, f, fentry, &preds, start, word)
            else {
                continue;
            };
            let raw = read_pointer_run(image, arch, table_base, word, align, entries);
            if raw.len() < 2 {
                continue;
            }
            let unique: Vec<Va> = raw
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            if unique.len() < 2 {
                continue;
            }
            // Trial-decode each target (bounded) and check whether targets
            // behave as internal handlers of `f`.
            let mut decoded: BTreeMap<Va, (BTreeSet<Va>, bool)> = BTreeMap::new();
            let mut shared_dests: BTreeMap<Va, usize> = BTreeMap::new();
            for &t in &unique {
                let (dests, threaded) =
                    trial_handler(&code, t, entries, noret, table_base, &base_regs, word);
                for &d in &dests {
                    if !entries.contains_key(&d) {
                        *shared_dests.entry(d).or_default() += 1;
                    }
                }
                decoded.insert(t, (dests, threaded));
            }
            let is_handler = |t: Va| {
                let Some((dests, threaded)) = decoded.get(&t) else {
                    return false;
                };
                *threaded
                    || dests.iter().any(|&d| {
                        (d != fentry && f.blocks.contains_key(&d))
                            || shared_dests.get(&d).copied().unwrap_or(0) >= 2
                    })
            };
            let confirmed: Vec<Va> = unique.iter().copied().filter(|&t| is_handler(t)).collect();
            if confirmed.len() < 2 {
                continue;
            }
            // Guard against a separate function-pointer table laid out right
            // after the dispatch table: trim trailing non-handler entries that
            // lie outside the function's handler address neighborhood.
            let max_handler = confirmed.iter().map(|v| v.0).max().unwrap_or(fentry.0);
            let min_handler = confirmed
                .iter()
                .map(|v| v.0)
                .min()
                .unwrap_or(fentry.0)
                .min(fentry.0);
            let mut end_len = raw.len();
            while end_len > 0 {
                let last = raw[end_len - 1];
                if is_handler(last)
                    || (last.0 >= min_handler && last.0 <= max_handler.saturating_add(0x1000))
                {
                    break;
                }
                end_len -= 1;
            }
            let targets: Vec<Va> = raw[..end_len]
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            if targets.len() >= 2 {
                out.insert(b.last, targets);
            }
        }
    }
    out
}

/// Evaluates the unresolved indirect jump at the end of `jump` to see if it
/// loads its target from an indexed pointer table `*(table_base + idx * word)`.
/// Returns `(table_base, registers holding table_base at the jump)`.
fn indirect_table_base(
    code: &Code<'_>,
    f: &Function,
    entry: Va,
    preds: &BTreeMap<Va, Vec<(Va, EdgeKind)>>,
    jump: Va,
    word: u8,
) -> Option<(u64, Vec<fg_ir::Reg>)> {
    let mut path = vec![(jump, None)];
    while path.len() < MAX_PATH_BLOCKS {
        let cur = path[path.len() - 1].0;
        let Some(&[(p, k)]) = preds.get(&cur).map(Vec::as_slice) else {
            break;
        };
        if path.iter().any(|&(s, _)| s == p) {
            break;
        }
        path.push((p, Some(k)));
    }
    path.reverse();
    let eval_path = |seed: Option<&BTreeMap<fg_ir::Reg, crate::track::Known>>| -> Option<(crate::track::Sym, Vec<(fg_ir::Reg, crate::track::Known)>)> {
        let mut t = crate::track::Tracker::forgetting_integers(code.addr_bits);
        if let Some(known) = seed {
            for (&r, &k) in known {
                t.assume(r, k);
            }
        }
        let Code {
            image, arch, mode, ..
        } = *code;
        for &(start, leave) in &path {
            let b = f.blocks.get(&start)?;
            let mut va = start;
            while va < b.end {
                let insn = arch.decode(image.at(va)?, va, mode).ok()?;
                let e = arch.effect(&insn);
                if va == b.last && leave.is_none() {
                    let Effect::Jump { target } = e else {
                        return None;
                    };
                    let sym = t.value(&target);
                    let known = t.known().into_iter().collect();
                    return Some((sym, known));
                }
                let taken = match leave {
                    Some(EdgeKind::CondTaken) if va == b.last => Some(true),
                    Some(EdgeKind::CondNotTaken) if va == b.last => Some(false),
                    _ => None,
                };
                if insn.flow.is_call() {
                    code.call(&mut t, &insn);
                } else {
                    if code.writes_untracked_memory(&insn, &e) {
                        t.clobber_memory();
                    }
                    t.step(va, &e, taken);
                }
                va = insn.end();
            }
        }
        None
    };
    let (sym, known) = eval_path(None)?;
    let (base, known) = if let Some(base) = sym.indexed_table_base(word) {
        (base, known)
    } else if sym.indexed_table_reg(word).is_some() {
        // Only run the whole-function `known_at` pass when the jump actually
        // indexes through a register loaded earlier in the function.
        let pre = known_at(code, f, entry, path[0].0);
        let (sym2, known2) = eval_path(Some(&pre))?;
        (sym2.indexed_table_base(word)?, known2)
    } else {
        return None;
    };
    let regs = known
        .into_iter()
        .filter_map(|(r, k)| (k == crate::track::Known::Const(base)).then_some(r))
        .collect();
    Some((base, regs))
}

/// Reads a contiguous run of relocated (or fixed-address read-only) code
/// pointers starting at `table_base`.
fn read_pointer_run(
    image: &Image<'_>,
    arch: &dyn Arch,
    table_base: u64,
    word: u8,
    align: u64,
    entries: &BTreeMap<Va, (FactId, u32)>,
) -> Vec<Va> {
    let mut out = Vec::new();
    let step = u64::from(word);
    let max = crate::track::MAX_ENTRIES;
    if image.reloc_ptrs.contains_key(&table_base) {
        for i in 0..max {
            let Some(at) = table_base.checked_add(i * step) else {
                break;
            };
            let Some(&t) = image.reloc_ptrs.get(&at) else {
                break;
            };
            if !t.is_multiple_of(align) || image.at(Va(t)).is_none() || entries.contains_key(&Va(t))
            {
                break;
            }
            out.push(Va(t));
        }
    } else if image.fixed {
        for i in 0..max {
            let Some(at) = table_base.checked_add(i * step) else {
                break;
            };
            let Some((t, trust)) = image.read(at, word) else {
                break;
            };
            if !matches!(trust, Trust::ReadOnly | Trust::Relro)
                || t < MIN_ABSOLUTE
                || !t.is_multiple_of(align)
                || image.at(Va(t)).is_none()
                || entries.contains_key(&Va(t))
                || !image.starts_cleanly(arch, Va(t))
            {
                break;
            }
            out.push(Va(t));
        }
    }
    out
}

/// Trial-decodes a candidate dispatch handler `start` (bounded to 256
/// instructions). Returns `(direct branch/jump destinations, whether any block
/// ends in an indexed indirect jump matching `table_base` or `base_regs`)`.
fn trial_handler(
    code: &Code<'_>,
    start: Va,
    entries: &BTreeMap<Va, (FactId, u32)>,
    noret: &BTreeMap<Va, FactId>,
    table_base: u64,
    base_regs: &[fg_ir::Reg],
    word: u8,
) -> (BTreeSet<Va>, bool) {
    let Code {
        image, arch, mode, ..
    } = *code;
    let mut dests = BTreeSet::new();
    let mut threaded = false;
    let mut seen = BTreeSet::from([start]);
    let mut work = vec![start];
    let mut decoded = 0usize;
    while let Some(bstart) = work.pop() {
        let mut va = bstart;
        let mut t = crate::track::Tracker::forgetting_integers(code.addr_bits);
        loop {
            if decoded >= 256 {
                break;
            }
            let Some(bytes) = image.at(va) else { break };
            let Ok(insn) = arch.decode(bytes, va, mode) else {
                break;
            };
            decoded += 1;
            let e = arch.effect(&insn);
            match insn.flow {
                Flow::Jump { target } => {
                    dests.insert(target);
                    if !entries.contains_key(&target) && seen.insert(target) {
                        work.push(target);
                    }
                    break;
                }
                Flow::Branch { target } => {
                    dests.insert(target);
                    if !entries.contains_key(&target) && seen.insert(target) {
                        work.push(target);
                    }
                    let next = insn.end();
                    if !entries.contains_key(&next) && seen.insert(next) {
                        work.push(next);
                    }
                    break;
                }
                Flow::IndirectJump => {
                    if let Effect::Jump { target } = &e {
                        let sym = t.value(target);
                        if sym.indexed_table_base(word) == Some(table_base)
                            || sym
                                .indexed_table_reg(word)
                                .is_some_and(|r| base_regs.contains(&r))
                        {
                            threaded = true;
                        }
                    }
                    break;
                }
                Flow::Call { target } => {
                    if noret.contains_key(&target) || image.stub_never_returns(arch, target) {
                        break;
                    }
                    code.call(&mut t, &insn);
                }
                Flow::Return | Flow::Trap => break,
                _ => {
                    t.step(va, &e, None);
                }
            }
            va = insn.end();
            if entries.contains_key(&va) || seen.contains(&va) {
                dests.insert(va);
                break;
            }
        }
    }
    (dests, threaded)
}
