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

Typical packages: `angr`, `capstone`, `psutil`, `matplotlib` (see `requirements.txt` for the pinned set).

Every script resolves its paths relative to `benchmark/`: the collectors walk `../binary_test`, the plotters read their CSV from the current directory. Run them from inside `benchmark/` and nothing needs editing.

The suite is **PE-only**. It pairs each `<name>.exe` with `<name>.cff.exe` and `<name>.junk.exe`, and disassembles as x86-64. ELF outputs are named `<stem>_cff` and `<stem>_junk`, so they are not picked up at all — an ELF run produces an empty CSV rather than an error. Use `binary_test/verify_elf.py` and the ELF self-tests for those.

## Scripts

### Static analysis — `benchmark.py`

Compares original vs obfuscated PE metrics (file size, branch density, cyclomatic complexity, block/edge counts, etc.).

```powershell
python benchmark.py
```

Outputs `benchmark_comparison_all.csv`.

> **The `benchmark_*.csv` files committed to this repository predate three metric corrections and must not be cited.** Regenerate them first. See *Known-bad columns in the committed CSVs* in [`benchmark/README.md`](../benchmark/README.md).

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
