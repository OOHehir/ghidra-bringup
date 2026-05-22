// DumpDecomp.java — decompile named/addressed functions to C.
//
// Project-agnostic. Args: <addr-or-name> [more...] [--callees] [--callers] [--out DIR]
//   addr forms: 0x1234 (entry address) or a function name.
//   --callees : also decompile each target's direct callees (1 level).
//   --callers : also decompile each target's direct callers (1 level).
//   --out DIR : write one <name>.c per function (default: console only).
//
// This is the payoff stage: feed it the function MmioXref flagged as the
// firewall writer and read the full enable sequence, including the
// preconditions our port may omit.
//@category RE.MMIO
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import java.io.PrintWriter;
import java.nio.file.*;
import java.util.*;

public class DumpDecomp extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        boolean callees = false, callers = false;
        String outDir = null;
        List<String> targets = new ArrayList<>();
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--callees": callees = true; break;
                case "--callers": callers = true; break;
                case "--out": outDir = args[++i]; break;
                default: targets.add(args[i]);
            }
        }
        if (targets.isEmpty()) { println("usage: DumpDecomp <addr|name>... [--callees] [--callers] [--out DIR]"); return; }
        if (outDir != null) Files.createDirectories(Paths.get(outDir));

        LinkedHashSet<Function> set = new LinkedHashSet<>();
        for (String t : targets) {
            Function f = resolve(t);
            if (f == null) { println("!! not found: " + t); continue; }
            set.add(f);
            if (callees) for (Function c : f.getCalledFunctions(monitor)) set.add(c);
            if (callers) for (Function c : f.getCallingFunctions(monitor)) set.add(c);
        }

        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);
        for (Function f : set) {
            if (monitor.isCancelled()) break;
            DecompileResults r = di.decompileFunction(f, 90, monitor);
            String c = (r != null && r.getDecompiledFunction() != null)
                       ? r.getDecompiledFunction().getC()
                       : "// decompile failed: " + f.getName();
            println("\n/* ===== " + f.getName() + " @ " + f.getEntryPoint() + " ===== */");
            println(c);
            if (outDir != null) {
                String fn = f.getName().replaceAll("[^A-Za-z0-9_.-]", "_");
                try (PrintWriter w = new PrintWriter(Paths.get(outDir, fn + ".c").toFile())) {
                    w.println("/* " + f.getName() + " @ " + f.getEntryPoint() + " */");
                    w.println(c);
                }
            }
        }
        di.dispose();
    }

    private Function resolve(String t) {
        if (t.startsWith("0x") || t.matches("[0-9a-fA-F]{4,}")) {
            Address a = toAddr(t);
            Function f = getFunctionAt(a);
            return (f != null) ? f : getFunctionContaining(a);
        }
        return getGlobalFunctions(t).stream().findFirst().orElse(null);
    }
}
