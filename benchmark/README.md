# Benchmark

Measures what obfuscation costs at runtime and what it costs an analyst.

> **Measurements are generated, not committed.** Four `benchmark_*.csv` files used to live here, carrying columns the suite no longer computes that way. GitHub renders a CSV as a table, so a reader saw 510 rows of numbers and never the warning stored next to them. They are gone, and `.gitignore` keeps their replacements out. Run the suite; what it writes is yours to cite.

## Running the suite

Needs Python 3.12 or newer, which is what angr requires.

```bash
pip install -r requirements.txt
python benchmark.py            # static: size, branches, CFG shape  -> benchmark_comparison_all.csv
python benchmark_time_pro.py   # analysis cost (angr)               -> benchmark_time_compare.csv
python benchmark_runtime.py    # execution cost                     -> benchmark_runtime_*.csv
python boxplot_tech.py         # figures from benchmark_comparison_all.csv
python boxplot_time.py         # figures from benchmark_time_compare.csv
python boxplot_runtime.py      # figures from benchmark_runtime_*.csv
```

Each measurement script takes `--root` (what to walk, default `../binary_test`) and `--out` (where to write). Each plotting script takes `--csv` and `--format`.

```bash
python benchmark.py --root ~/corpus/elf --out elf_static.csv
python boxplot_tech.py --csv elf_static.csv --format elf
```

### What counts as a pair

Discovery is in `benchlib.py` and goes by the file's first four bytes, not its name — a Linux executable usually has no extension, so an extension filter cannot see one. An **original** is any PE or ELF image whose stem does not already end in an obfuscation suffix; it is paired with whichever variants exist beside it:

| Container | Original | Variants |
|---|---|---|
| PE | `prog.exe` | `prog.cff.exe`, `prog.junk.exe` |
| ELF executable | `prog` | `prog_cff`, `prog_junk` |
| ELF library | `libfoo.so` | `libfoo_cff.so`, `libfoo_junk.so` |

Both naming schemes come from one function, `build_output_path()` in `main.cpp`, which splices the suffix between stem and extension.

A run that finds no pair now **exits non-zero, says so, and leaves no file behind**. Until this was written, all three scripts recognised only `*.exe`: pointed at a directory of ELF binaries they wrote a CSV header, found nothing to put under it and printed a green tick. An empty result that announces success is worse than a crash, because it is quotable — so the corpus is discovered before the output is opened, and a run that ends with no rows deletes the CSVs it created.

### Checking the discovery rules

```bash
python benchlib.py --self-test
```

A wrong discovery rule does not raise. It measures a smaller corpus, or none, and the CSV still looks like a result — which is how all three scripts came to recognise only `*.exe` and report success on an empty ELF run. The self-test writes magic headers into a temporary directory and asserts what comes back; it needs no binary, no build and no angr. CI runs it on every push, and it is verified by mutation: restoring the `.exe` filter, pinning the aarch64 immediate, misnaming a machine in either of the two tables that name one, or letting an empty corpus through each makes it fail.

### Scope, honestly

Every row carries `Format` and `Arch`, and the plotters refuse to draw one box over two machines. See `docs/benchmarking.md` for why that refusal is the point and not a nuisance.

* **ELF x86-64** — measured end to end on this suite.
* **ELF aarch64, i386, 32-bit ARM, MIPS32 and MIPS64** — `benchmark.py` and `benchmark_time_pro.py` read all of them. capstone is selected from `project.arch`, and the function-entry scan matches each machine's own frame setup rather than an x86 byte string: a masked `stp x29, x30, [sp, #-N]!` on aarch64, `push {..., lr}` in both Thumb and ARM encodings on 32-bit ARM, `addiu`/`daddiu $sp, $sp, -N` on MIPS. On 32-bit ARM the machine alone does not settle it: an image holds both instruction sets and only the low bit of a symbol's address says which, so each function is decoded in its own. Reading an Android armeabi-v7a library as ARM throughout halves the instruction count and invents the half it keeps. `benchmark_runtime.py` cannot time any of them on an x86-64 host, because the host cannot start them; it reports that per binary instead of counting it as a failed run.
* **Machines with no engine** — ppc64, ppc64le, riscv64, s390x, loongarch64 and sparc are all present in the pinned mobile corpus and none of them is obfuscated, so none of them produces a pair. They never reach this suite, and `--arch` does not offer them.
* **PE** — the naming rules are exercised, the analysis path is unchanged from the version that produced the original results, but the corpus is built by MSVC and is not committed, so the numbers come from a Windows host.

## Evaluation criteria

### Running time

`benchmark_runtime.py` executes each binary repeatedly and reports wall-clock and CPU time. This is the cost the *user* of an obfuscated program pays.

### Binary size

`file_size` from `benchmark.py`. Junk injection adds one section holding every relocated body, plus the rebuilt unwind table, and leaves the original code where it was but for the five bytes of each jump — so the growth is close to the bytes of the bodies it moved. CFF adds a single `.0Cff` whose reservation is sized for the worst-case expansion, so there the on-disk growth overstates the code actually emitted.

### Control flow graph

`benchmark.py` reconstructs the CFG with angr's `CFGFast` and reports:

| Column | Meaning |
|---|---|
| `branches` | Instructions in capstone's `JUMP` or `CALL` group, over a linear sweep of `.text`. |
| `instructions` | Instructions decoded in that sweep. Bytes that do not decode are reported and counted as neither instruction nor branch; until this was written, meeting one raised and dropped the binary's row entirely. |
| `branch_density` | `branches / instructions`. |
| `cyclomatic_complexity` | `E - N + 2P` over the recovered CFG: edges, nodes, and procedures. |
| `functions`, `blocks`, `nodes`, `edges` | Recovered by angr, plus capstone-found functions angr missed. |

### Analysis cost

`benchmark_time_pro.py` measures how long an automated analyst takes: `time_load` (angr project load), `time_cfg` (CFGFast — the headline proxy for reverse-engineering cost), `time_disasm` (a full linear sweep of `.text`), and `time_total`. Each is the **median of `OBFUGUARD_TIMING_REPEATS` runs** (default 3).

## Metric defects fixed after the first measurements

If you still hold a CSV generated before these fixes, these columns in it are wrong. This is the reason none ship in the repository any more.

1. **`branches`, `branch_density`, `cyclomatic_complexity`** — the branch set was an explicit mnemonic list holding `JE/JNE/JG/JGE/JL/JLE/JO/JNO/JP/JNP/JS/JNS` but **none of the unsigned conditionals** (`JA/JAE/JB/JBE`), which dominate MSVC `/O2` output for bounds checks and loop counters, nor `JCXZ/JECXZ/JRCXZ/ LOOP`. It also counted `RET`, which is not a branch. Now taken from capstone's instruction groups.
2. **`cyclomatic_complexity`** was literally `branches + 1`, so `boxplot_tech.py` drew it and `branches` as two independent figures from one series — visible in the shipped data as `-18.12%` against `-18.11%` for the same binary. It is now `E - N + 2P` over the CFG.
3. **`time_disasm`** timed `project.loader.memory.load(...)`, a memory-backer copy with no disassembler in it, while `boxplot_time.py` labelled the column "Disassembly Time Difference (%)". The shipped CSV shows the consequence: `0.014` ms against `855` ms for `time_cfg`. It now runs a real linear sweep.

Separately, every `time_*` value was a single unreplicated sample, so the headline proxy had no measured variance; `boxplot_time.py`'s `remove_outliers()` then IQR-trimmed *across binaries*, which is not a measurement-noise correction. Replicated sampling with a median is in place now, but the trimming in `boxplot_time.py` still answers a different question than per-binary noise.
