// SysregSmc.java — locate CP15/system-register and monitor-call sites.
//
// Project-agnostic. No args. Lists every instruction whose mnemonic is a
// coprocessor/system-register access (mcr/mrc/mcrr/mrrc, incl. v2 forms),
// a monitor/hypervisor/supervisor call (smc/hvc/svc), or a barrier
// (dsb/isb/dmb) — and the function that contains it.
//
// Why this matters for firewall RE: a DDR-firewall "enforce" precondition
// is often NOT a plain MMIO write but a CP15 write (SCR.NS, NSACR, ACTLR)
// or an SMC into a lower EL/monitor. Those never show up in an MMIO xref;
// this script is the complementary view.
//@category RE.MMIO
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import java.util.*;

public class SysregSmc extends GhidraScript {

    private static final Set<String> MNEM = new HashSet<>(Arrays.asList(
        "smc", "hvc", "svc", "mcr", "mcr2", "mrc", "mrc2",
        "mcrr", "mcrr2", "mrrc", "mrrc2", "cps", "cpsid", "cpsie",
        "dsb", "isb", "dmb", "vmrs", "vmsr"));

    @Override
    public void run() throws Exception {
        TreeMap<String, Integer> perFunc = new TreeMap<>();
        InstructionIterator it = currentProgram.getListing().getInstructions(true);
        println("=== system-register / monitor-call sites ===");
        while (it.hasNext() && !monitor.isCancelled()) {
            Instruction ins = it.next();
            String m = ins.getMnemonicString().toLowerCase();
            if (!MNEM.contains(m)) continue;
            Function f = getFunctionContaining(ins.getAddress());
            String fn = (f != null) ? f.getName() : "(none)";
            println(String.format("%-8s %-30s @ %s  %s", m, fn, ins.getAddress(), ins.toString()));
            perFunc.merge(fn, 1, Integer::sum);
        }
        println("\n=== per-function counts ===");
        perFunc.entrySet().stream()
            .sorted((a, b) -> b.getValue() - a.getValue())
            .forEach(e -> println(String.format("%3d  %s", e.getValue(), e.getKey())));
    }
}
