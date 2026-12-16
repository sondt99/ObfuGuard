# Benchmarking

## Overview

The `benchmark/` directory evaluates obfuscation **cost and complexity**, not functional correctness (use `binary_test` for that).

Three axes:

1. **Static structure** — size, branches, CFG metrics  
2. **Runtime** — wall-clock / process cost of running obfuscated binaries  
3. **Analysis time** — how long automated RE-style analysis takes  

## Setup

```powershell
cd benchmark
pip install -r requirements.txt
```

Typical packages: `angr`, `capstone`, `psutil`, `matplotlib` (see `requirements.txt` for the pinned set). Python 3.12 or newer — that is angr's own floor, and the pins are chosen so a fresh virtualenv built from that file can actually import what it installed.

Defaults are relative to `benchmark/`: the collectors walk `../binary_test`, the plotters read their CSV from the current directory. Run them from inside `benchmark/` and nothing needs editing. Both are overridable — `--root` and `--out` on a collector, `--csv` and `--format` on a plotter.

The suite reads **PE and ELF**, x86-64 and aarch64. Discovery is by the file's first four bytes rather than its extension, since a Linux executable usually has none: a PE `<name>.exe` pairs with `<name>.cff.exe` and `<name>.junk.exe`, an ELF `<name>` with `<name>_cff` and `<name>_junk`, and a library `libfoo.so` with `libfoo_cff.so` and `libfoo_junk.so`. The disassembler comes from `project.arch`, so aarch64 is decoded as aarch64 rather than as x86 bytes that happen to decode.

A run that finds no pair exits non-zero, says what it expected, and leaves no CSV behind. It used to write a header, find nothing, and print a green tick.

One gap remains: `benchmark_runtime.py` starts each binary, so it cannot time an aarch64 image on an x86-64 host. It probes once and names the reason — one line per binary — rather than recording thirteen failed runs.

## Scripts

### Static analysis — `benchmark.py`

Compares an original against its obfuscated variants (file size, branch density, cyclomatic complexity, block/edge counts, etc.).

```powershell
python benchmark.py
python benchmark.py --root ../../corpus/elf --out elf_static.csv
```

Outputs `benchmark_comparison_all.csv`, one row per pair, with a `Format` column saying which container the row came from.

> **No measurement is committed to this repository.** Four CSVs used to be, carrying columns the suite no longer computes that way; `.gitignore` now keeps their replacements out. Generate your own before citing anything. The corrections are listed under *Metric defects fixed after the first measurements* in [`benchmark/README.md`](../benchmark/README.md).

### Runtime — `benchmark_runtime.py`

Runs binaries and records timing / resource samples.

```powershell
python benchmark_runtime.py
```

### Reverse-engineering time — `benchmark_time_pro.py`

Measures automated analysis duration on original vs obfuscated samples.

```powershell
python benchmark_time_pro.py
```

### Plots

| Script | Role |
|--------|------|
| `boxplot_runtime.py` | Runtime distributions |
| `boxplot_tech.py` | Technique comparison plots |
| `boxplot_time.py` | Analysis-time plots |

Each draws one container's rows. Handed a CSV holding both, it stops and asks for `--format`: a box pooling a PE result with an ELF one, labelled by technique, describes neither.

```powershell
python boxplot_runtime.py
python boxplot_tech.py
python boxplot_time.py
```

## Interpreting results

| Metric direction | Typical CFF effect | Typical junk effect |
|------------------|--------------------|---------------------|
| File size | ↑ (new section) | ↑ (many sections / code) |
| Branch / block counts | ↑ (dispatcher) | ↑ (junk + jumps) |
| Runtime | Moderate–high overhead | Mild–moderate overhead |
| Static RE effort | Higher | Higher |

Results depend heavily on **which functions** were transformed and compiler settings of the test programs.

## Relation to unit tests

| Suite | Question answered |
|-------|-------------------|
| `binary_test/match_check.py` | “Does behavior match?” |
| `benchmark/*` | “How expensive / complex is the result?” |

Always run behavioral checks before trusting benchmark claims.

## See also

- [testing.md](testing.md)  
- [overview.md](overview.md)  
