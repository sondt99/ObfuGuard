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

The suite reads **PE and ELF** across every machine an engine emits: x86-64, aarch64, i386, 32-bit ARM, and MIPS at both widths. Discovery is by the file's first four bytes rather than its extension, since a Linux executable usually has none: a PE `<name>.exe` pairs with `<name>.cff.exe` and `<name>.junk.exe`, an ELF `<name>` with `<name>_cff` and `<name>_junk`, and a library `libfoo.so` with `libfoo_cff.so` and `libfoo_junk.so`. The disassembler comes from `project.arch`, so aarch64 is decoded as aarch64 rather than as x86 bytes that happen to decode.

## Every row says which machine it is

A result is per machine, and the CSVs carry an `Arch` column saying which. This is not bookkeeping. An aarch64 instruction is four bytes and an x86-64 one is between one and fifteen, so instruction counts, branch density and the fraction of functions angr recovers all differ by machine before any obfuscation happens. A boxplot drawn over pooled rows is a picture of that difference wearing a technique's label.

The plotters therefore refuse to pool. Pass `--arch` to pick one; a CSV holding more than one machine and no `--arch` stops with the list:

```
$ python boxplot_tech.py --format elf
This CSV holds aarch64, arm32, i386, mips32, mips64, x86-64 rows. Pass --arch to pick one.
  Pooling them into one box would put two instruction sets in the
  same distribution and label the result by technique.
```

Function recovery is per machine too. angr's CFG misses functions it never reaches, and finding the leftovers means recognising a frame setup -- which is a different pattern on every machine. `push rbp; mov rbp, rsp` on x86-64, `push ebp; mov ebp, esp` on i386, pre-indexed `stp x29, x30, [sp, #-N]!` on aarch64 matched by mask because the frame size varies, `push {..., lr}` on 32-bit ARM in both its Thumb and ARM encodings, and `addiu`/`daddiu $sp, $sp, -N` on MIPS. Running one machine's scan over another's bytes does not fail; it returns the rate at which four fixed bytes happen to appear in unrelated code, and that number lands in the same column as a real recovery rate.

### On 32-bit ARM the machine is not enough

Picking capstone by machine is right for five of the six and wrong for the one that matters most here. A 32-bit ARM image holds two instruction sets, and which one a function is in is recorded nowhere except the low bit of its symbol address. Android's armeabi-v7a libraries are overwhelmingly Thumb: `libsqlcipher.so` is 425 Thumb functions and no ARM ones, `libconscrypt_jni.so` is 3,313 against 1.

Reading Thumb as ARM does not fail either. On that `libsqlcipher.so`:

| | Instructions | Bytes that did not decode |
|---|---|---|
| decoded as ARM | 381,935 | 51,229 |
| decoded per function, from the symbol table | **739,764** | 29,835 |

Half the instructions were missing and the other half were invented, and nothing in the output said so. The sweep now follows the symbol table: each function is decoded in the set its own low bit names, and the gaps between named functions in whichever set the image mostly uses. On an all-ARM image -- the desktop `linux/arm` builds are all ARM -- it returns exactly what the single-mode sweep returned.

Nine pairs over the six machines, from the pinned mobile corpus, at one library each -- a demonstration that the split works, not a result, since one library is not a distribution:

| Machine | Container | Engine | Instructions in the original | Branches |
|---|---|---|---|---|
| aarch64 | ELF | CFF | 11,181 | 2,010 |
| aarch64 | ELF | junk | 11,181 | 2,010 |
| arm32, ARM | ELF | junk | 7,721 | 1,467 |
| arm32, Thumb | ELF | junk | 438 | 85 |
| i386 | ELF | junk | 24,355 | 3,348 |
| mips32 | ELF | junk | 16,424 | 2,744 |
| mips64 | ELF | junk | 16,581 | 2,694 |
| x86-64 | ELF | CFF | 19,618 | 2,954 |
| x86-64 | ELF | junk | 19,618 | 2,954 |

A machine with no engine -- ppc64, ppc64le, riscv64, s390x, loongarch64 and sparc all ship inside the artifacts the mobile corpus pins -- produces no variant, so no pair, so it never reaches a disassembler. `--arch` will not accept one either: the choices are the machines that have an engine.

A run that finds no pair exits non-zero, says what it expected, and leaves no CSV behind. It used to write a header, find nothing, and print a green tick.

One gap remains: `benchmark_runtime.py` starts each binary, so on an x86-64 host it can time only x86-64 and i386 images. aarch64, 32-bit ARM and MIPS are all read by the other two collectors and none of them can be run here. It probes once and names the reason — one line per binary — rather than recording a column of failed runs.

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
