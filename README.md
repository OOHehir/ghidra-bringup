# ghidra-re — modular headless RE harness

A small, **project-agnostic** wrapper around Ghidra's `analyzeHeadless`
for reverse-engineering bare-metal firmware blobs during SoC bring-up.
Built for the RK3506 R1 firewall investigation, but nothing here is
RK3506-specific except the files under `targets/`. Designed to lift out
into a standalone repo unchanged (only `GHIDRA_RE_RUNTIME` is host-bound).

## Layout

```
env.sh                  resolve JDK + Ghidra runtime (override GHIDRA_RE_RUNTIME)
bootstrap.sh            idempotent install/verify of JDK 21 + latest Ghidra
re.sh                   import / run / shell wrapper over analyzeHeadless
scripts/                generic Ghidra post-scripts (Java GhidraScript):
  MmioXref.java           which functions touch a set of MMIO windows
  SysregSmc.java          CP15 (mcr/mrc) + smc/hvc/barrier sites
  DumpDecomp.java         decompile functions (±callees/callers) to C
targets/                per-SoC config (NOT generic):
  rk3506.windows.tsv      MMIO window map for MmioXref
.runtime/               gitignored: jdk/, ghidra/, dl/, projects/
out/                    gitignored: script output (TSVs, decompiled C)
```

## Usage

```bash
./bootstrap.sh                       # once per host (installs runtime)

# import a raw bare-metal image (ARMv7 LE, base 0 = literal MMIO is absolute)
./re.sh import /path/to/blob.bin --lang ARM:LE:32:v7 --base 0x0 --name blob.bin

# which functions write the firewall / security GRFs?
./re.sh run MmioXref targets/rk3506.windows.tsv out/mmio.tsv --name blob.bin

# CP15 / SMC sites (preconditions that aren't plain MMIO writes)
./re.sh run SysregSmc --name blob.bin

# decompile the firewall writer + its callees
./re.sh run DumpDecomp 0x<addr> --callees --out out/decomp --name blob.bin
```

## Design notes

- **Base address is usually irrelevant for MMIO RE.** Peripheral
  registers are absolute literal-pool constants and ARM calls are
  PC-relative, so `--base 0x0` finds register touches and reconstructs
  control flow fine. Set a real base only when absolute *data* pointers
  into the image must resolve (strings, tables).
- **Two-pass MMIO detection.** `MmioXref` unions Ghidra's resolved
  references with a raw scalar/pointer scan, so it catches literal-pool
  bases the analyzer didn't propagate into a read/write reference.
- **Adding a new target SoC** = drop a `targets/<soc>.windows.tsv`.
  No code change.
