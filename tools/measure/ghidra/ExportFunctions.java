// SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
// SPDX-License-Identifier: Apache-2.0

// Writes the functions Ghidra found, for ghidra-export.sh. Run by analyzeHeadless
// after auto-analysis:
//
//   analyzeHeadless ... -postScript ExportFunctions.java OUTPUT
//
// OUTPUT gets Ghidra's version, the loaded memory blocks (name and start, so
// rebase-list.py can work out the load offset) and one line per function, entry
// address first, in Ghidra's addresses. Imported functions (external, or in the
// artificial EXTERNAL block the ELF loader adds) are left out. If analysis hit -analysisTimeoutPerFile, nothing is written: a list from
// an unfinished analysis would be counted as if it were complete.
//@category Measurement

import java.io.PrintWriter;

import ghidra.app.util.headless.HeadlessScript;
import ghidra.framework.Application;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;

public class ExportFunctions extends HeadlessScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            printerr("usage: ExportFunctions.java OUTPUT");
            return;
        }
        if (analysisTimeoutOccurred()) {
            printerr("analysis timed out; nothing written");
            return;
        }
        AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        try (PrintWriter out = new PrintWriter(args[0], "UTF-8")) {
            out.println("# version " + Application.getApplicationVersion());
            for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
                if (block.isLoaded() && block.getStart().getAddressSpace().equals(space)) {
                    out.println("# block " + block.getName() + " 0x"
                        + Long.toHexString(block.getStart().getOffset()));
                }
            }
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                if (f.isExternal() || !f.getEntryPoint().getAddressSpace().equals(space)) {
                    continue;
                }
                // Ghidra's ELF loader gives each imported function a slot in an
                // artificial EXTERNAL block, outside the file; those are imports.
                MemoryBlock block = currentProgram.getMemory().getBlock(f.getEntryPoint());
                if (block == null || block.isExternalBlock() || !block.isInitialized()) {
                    continue;
                }
                out.println("0x" + Long.toHexString(f.getEntryPoint().getOffset()) + " "
                    + f.getName());
            }
        }
    }
}
