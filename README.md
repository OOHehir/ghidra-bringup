# ghidra-re — modular headless RE harness

A small, **project-agnostic** wrapper around Ghidra's `analyzeHeadless`
for reverse-engineering bare-metal firmware blobs during SoC bring-up.
Point it at a raw image, declare which MMIO windows you care about in a
per-SoC `targets/` file, and get back which functions touch the firewall /
security / clock blocks, where the CP15 and SMC sites are, and decompiled
C for any of it. Nothing here is SoC-specific except the files under
`targets/`; the harness lifts out into a standalone repo unchanged (only
`GHIDRA_RE_RUNTIME` is host-bound).

The RK3506 R1 firewall investigation is the **worked example** shipped
under `targets/` — see `targets/rk3506.windows.tsv`. To bring up a new
SoC, copy `targets/TEMPLATE.windows.tsv` and fill in your blocks.

## Layout

```text
env.sh                  resolve JDK + Ghidra runtime (override GHIDRA_RE_RUNTIME)
bootstrap.sh            idempotent install/verify of JDK 21 + latest Ghidra
re.sh                   import / run / shell wrapper over analyzeHeadless
scripts/                generic Ghidra post-scripts (Java GhidraScript):
  MmioXref.java           which functions touch a set of MMIO windows
  SysregSmc.java          CP15 (mcr/mrc) + smc/hvc/barrier sites
  DumpDecomp.java         decompile functions (±callees/callers) to C
targets/                per-SoC config (NOT generic):
  TEMPLATE.windows.tsv    copy this to start a new SoC
  rk3506.windows.tsv      worked example: RK3506 R1 firewall investigation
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
- **Adding a new target SoC** = copy `targets/TEMPLATE.windows.tsv` to
  `targets/<soc>.windows.tsv` and fill in your MMIO windows. No code change.

## License

BSD 2-Clause. See [LICENSE](LICENSE).
