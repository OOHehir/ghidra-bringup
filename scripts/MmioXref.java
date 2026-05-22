// MmioXref.java — find every function that touches a set of MMIO windows.
//
// Project-agnostic. Args: <windows.tsv> [out.tsv]
//   windows.tsv lines:  <base_hex>\t<size_hex>\t<name>   ('#' comments ok)
//
// Two detection passes, unioned:
//   (1) resolved references whose target lands in a window (Ghidra has
//       propagated the constant into a real read/write reference);
//   (2) raw scalar operands / pointer data whose value lands in a window
//       (catches literal-pool MMIO bases the analyzer didn't propagate).
// For each hit it reports the containing function, so the output answers
// "which routines write FW_DDR / SGRF / PMU-SGRF / CRU?" directly.
//
// Output: TSV to console and (if given) to out.tsv, plus a per-function
// summary ranked by how many distinct windows each function touches.
//@category RE.MMIO
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.RefType;
import java.io.PrintWriter;
import java.util.*;

public class MmioXref extends GhidraScript {

    static class Window { long base, end; String name; }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) { println("usage: MmioXref <windows.tsv> [out.tsv]"); return; }
        List<Window> wins = loadWindows(args[0]);
        PrintWriter out = (args.length >= 2) ? new PrintWriter(args[1]) : null;

        // function -> set of window names it touches
        TreeMap<String, TreeSet<String>> byFunc = new TreeMap<>();
        List<String> rows = new ArrayList<>();

        Listing listing = currentProgram.getListing();
        InstructionIterator it = listing.getInstructions(true);
        while (it.hasNext() && !monitor.isCancelled()) {
            Instruction ins = it.next();
            Address ia = ins.getAddress();
            // pass 1: resolved references
            for (Reference r : ins.getReferencesFrom()) {
                Window w = match(wins, r.getToAddress().getOffset());
                if (w != null) {
                    String acc = r.getReferenceType().isWrite() ? "WRITE"
                               : r.getReferenceType().isRead() ? "READ" : "REF";
                    record(rows, byFunc, w, r.getToAddress().getOffset(), acc, ia, ins);
                }
            }
            // pass 2: raw scalar operands (literal-pool constants, immediates)
            int nops = ins.getNumOperands();
            for (int op = 0; op < nops; op++) {
                Scalar s = ins.getScalar(op);
                if (s == null) continue;
                Window w = match(wins, s.getUnsignedValue());
                if (w != null)
                    record(rows, byFunc, w, s.getUnsignedValue(), "CONST", ia, ins);
            }
        }
        // pass 2b: defined pointer data anywhere (literal pools stored as data)
        DataIterator di = listing.getDefinedData(true);
        while (di.hasNext() && !monitor.isCancelled()) {
            Data d = di.next();
            Object v = d.getValue();
            long val = -1;
            if (v instanceof Address) val = ((Address) v).getOffset();
            else if (v instanceof Scalar) val = ((Scalar) v).getUnsignedValue();
            if (val < 0) continue;
            Window w = match(wins, val);
            if (w != null) {
                Function f = getFunctionContaining(d.getAddress());
                String fn = (f != null) ? f.getName() : "(data)";
                rows.add(String.format("%-10s 0x%08x  %-5s  %s @ %s",
                        w.name, val, "PTR", fn, d.getAddress()));
                byFunc.computeIfAbsent(fn, k -> new TreeSet<>()).add(w.name);
            }
        }

        println("=== MMIO hits (window  addr  access  fn @ site  insn) ===");
        emit(out, "# window\taddr\taccess\tfunction\tsite\tinsn");
        Collections.sort(rows);
        for (String r : rows) { println(r); emit(out, r); }

        println("\n=== functions ranked by #distinct windows touched ===");
        List<Map.Entry<String, TreeSet<String>>> fl = new ArrayList<>(byFunc.entrySet());
        fl.sort((a, b) -> b.getValue().size() - a.getValue().size());
        for (Map.Entry<String, TreeSet<String>> e : fl) {
            String line = String.format("%2d  %-30s  %s", e.getValue().size(), e.getKey(), e.getValue());
            println(line); emit(out, "# " + line);
        }
        if (out != null) out.close();
    }

    private void record(List<String> rows, TreeMap<String, TreeSet<String>> byFunc,
                        Window w, long addr, String acc, Address site, Instruction ins) {
        Function f = getFunctionContaining(site);
        String fn = (f != null) ? f.getName() : "(none)";
        rows.add(String.format("%-10s 0x%08x  %-5s  %-28s @ %s  %s",
                w.name, addr, acc, fn, site, ins.toString()));
        byFunc.computeIfAbsent(fn, k -> new TreeSet<>()).add(w.name);
    }

    private Window match(List<Window> wins, long v) {
        for (Window w : wins) if (v >= w.base && v < w.end) return w;
        return null;
    }

    private List<Window> loadWindows(String path) throws Exception {
        List<Window> ws = new ArrayList<>();
        for (String ln : java.nio.file.Files.readAllLines(java.nio.file.Paths.get(path))) {
            ln = ln.trim();
            if (ln.isEmpty() || ln.startsWith("#")) continue;
            String[] p = ln.split("\\s+");
            if (p.length < 3) continue;
            Window w = new Window();
            w.base = Long.parseUnsignedLong(p[0].replace("0x", ""), 16);
            long size = Long.parseUnsignedLong(p[1].replace("0x", ""), 16);
            w.end = w.base + size;
            w.name = p[2];
            ws.add(w);
        }
        println("loaded " + ws.size() + " MMIO windows from " + path);
        return ws;
    }

    private void emit(PrintWriter out, String s) { if (out != null) out.println(s); }
}
