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
python benchmark_functions.py  # per-function complexity            -> benchmark_functions.csv
python paper_table.py          # the CSVs above as one table        -> stdout, or --out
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
| PE | `prog.exe` | `prog.obf.exe`, `prog.cff.exe`, `prog.junk.exe` |
| ELF executable | `prog` | `prog_obf`, `prog_cff`, `prog_junk` |
| ELF library | `libfoo.so` | `libfoo_obf.so`, `libfoo_cff.so`, `libfoo_junk.so` |

`obf` is what the tool's one menu option writes, and it is the row to quote: both engines over one image, flattened first and then injected. It is not the sum of the `cff` and `junk` rows and must not be read as one. Running the flattener first is what the ordering was measured to require, and it costs the junk engine some of the bodies it would otherwise have moved, so `obf` is smaller than `cff` plus `junk` by a margin that is itself a property of the image. The other two rows exist because each engine can still be asked for by name, which is how a regression is attributed to one of them.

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

## Per-function complexity

`benchmark.py` gives one number per binary, which answers "how much did this image change" and cannot answer "what happened to this function". A library is not read whole; it is read one function at a time, and a technique that collapses four hundred functions while leaving nine thousand alone is a different thing from one that adds a little to every one. A whole-binary mean hides which of the two you are holding.

`benchmark_functions.py` matches functions **by name** across the pair, because every address moves. Each row carries a `recovery` column, and it is the first one to read:

| `recovery` | What it means |
|---|---|
| `untouched` | Same blocks, same edges, same size: the engine passed over this body, for one of the reasons it states when it runs. Says nothing about the technique. |
| `intact` | The body changed and the graph still came back whole. The complexity number means what it says. |
| `degraded` | The graph came back with fewer blocks than it went in with. |

`degraded` is the one that matters, and it is also the one a reader will misread. A flattened function's measured complexity goes **down**, sometimes by two thirds — not because the code got simpler but because the dispatcher is an indirect jump through a state variable, angr cannot resolve it, and the recovered graph stops at the first switch. The function did not get simpler; the analysis gave up. That is the effect being measured, so the count of `degraded` bodies is the headline and their complexity numbers are never averaged with the rest.

The first version of this script had only `intact` and `degraded`. Over eleven functions of which the flattener took three, it reported a median change of zero — the eight it had not touched — next to −67% for the three it had. Neither number was the answer on its own, which is why there are three populations and why `--summary` prints them apart.

A whole-binary `cyclomatic_complexity` that **rises** while per-function recovery collapses is not a contradiction. The blocks the dispatcher sprays into the new section are recovered as functions of their own, so the image gains nodes and edges while each named function loses them. The two columns answer different questions and a table should carry both.

### The table

48 distinct images: 5 x86-64 ELF programs, 9 aarch64 and 6 armeabi-v7a Android shared libraries, 28 Windows PE. Each was put through both engines separately and then through the combined mode, which makes 140 whole-image measurements; two of the armeabi-v7a libraries gave an output only in the combined mode. By name there are 25,114 functions in them, compared once per technique.

| format | arch | technique | n | size % | instructions % | branch density % | cyclomatic % | runtime % | bodies changed | recovery lost |
|---|---|---|---|---|---|---|---|---|---|---|
| elf | aarch64 | cff | 9 | +14.8 (+8.9..+21.4) | +0.0 (+0.0..+0.0) | +1.1 (+0.4..+2.5) | +19.6 (+8.7..+60.5) | -- | 521 | 100% |
| elf | aarch64 | junk | 9 | +59.9 (+51.8..+68.4) | +0.0 (+0.0..+0.0) | +5.8 (+5.2..+6.5) | +92.1 (+86.2..+107.2) | -- | 3991 | 86% |
| elf | aarch64 | obf | 9 | +73.5 (+67.8..+88.0) | +0.0 (+0.0..+0.0) | +5.8 (+5.2..+6.5) | +107.9 (+96.3..+167.7) | -- | 3983 | 86% |
| elf | arm32 | cff | 4 | +3.3 (+3.0..+3.7) | +0.0 (-0.0..+0.0) | +0.0 (+0.0..+0.0) | +0.1 (+0.0..+0.4) | -- | 0 | -- |
| elf | arm32 | junk | 4 | +15.8 (+14.0..+17.1) | -0.3 (-0.3..-0.2) | +1.9 (+1.6..+2.1) | +14.7 (+12.6..+16.0) | -- | 2619 | 79% |
| elf | arm32 | obf | 6 | +20.6 (+19.6..+21.5) | -0.3 (-0.3..-0.2) | +2.1 (+1.9..+2.4) | +16.3 (+15.3..+18.4) | -- | 2646 | 79% |
| elf | x86-64 | cff | 5 | +40.0 (+29.7..+62.8) | -0.2 (-0.2..-0.2) | +1.2 (+0.8..+1.4) | +20.3 (+16.8..+43.2) | +57.4 (+0.2..+302.9) | 4 | 100% |
| elf | x86-64 | junk | 5 | +56.0 (+47.0..+64.3) | -0.5 (-0.5..-0.4) | +3.2 (+3.0..+3.5) | +78.4 (+76.3..+86.8) | -2.5 (-6.7..+3.7) | 11 | 64% |
| elf | x86-64 | obf | 5 | +107.5 (+93.9..+120.8) | -0.5 (-0.5..-0.4) | +3.2 (+3.0..+3.5) | +103.4 (+96.9..+121.1) | +65.5 (+11.1..+308.6) | 11 | 64% |
| pe | x86-64 | cff | 28 | +60.1 (+38.2..+67.8) | -0.0 (-0.1..-0.0) | +2.6 (+1.4..+3.6) | +56.9 (+39.6..+91.8) | -- | 672 | 95% |
| pe | x86-64 | junk | 28 | +19.7 (+16.5..+26.7) | -0.1 (-0.2..-0.0) | +3.7 (+2.6..+5.4) | +57.4 (+42.0..+79.5) | -- | 830 | 95% |
| pe | x86-64 | obf | 28 | +71.5 (+50.2..+82.8) | -0.1 (-0.2..-0.0) | +3.7 (+2.6..+5.4) | +86.0 (+54.7..+113.3) | -- | 804 | 95% |

Median (interquartile range) over the corpus, by container, machine and technique. obf is both engines over one image, flattened first and then injected; it is the output of the tool's one menu option and is not the sum of the cff and junk rows.

Two things about the shape of that corpus are worth saying before the numbers are read.

The x86-64 row is five programs, not the eighteen first measured. Fourteen of the eighteen were the same uutils multi-call binary copied under fourteen names, and counting them as fourteen programs turned one measurement into fourteen and collapsed the interquartile range to nothing: the first table read `+74.5 (+74.5..+74.5)`, which is not a spread but a number printed three times. Originals are deduplicated by content hash now.

The runtime column only covers x86-64 ELF, because measuring runtime means running the binary, and this host cannot run an Android library or a Windows DLL. It is the median over all twelve timed programs, including those whose difference did not clear its noise floor. Leaving those out was the first version of this column, and it answered a different question: +106.5% for flattening is how much the eight programs that slowed down measurably slowed down, and +57.4% is the median program. For the junk engine the same change takes +6.8% to -2.5%, which is to say nothing this can tell from noise. Eight of the twelve are one multi-call binary on eight code paths, so this is five binaries and not twelve.

### The last two columns are the point

`bodies changed` counts the functions an engine actually rewrote or moved, matched by name between the two images. `recovery lost` is the share of those whose control-flow graph angr could no longer recover. Per technique, over every distinct image: **flattening changed 1,197 of 24,845 functions and 1,163 of those -- 97.2% -- defeated recovery; the junk engine changed 7,451 of 24,873 and 6,314 -- 84.7% -- did; both together changed 7,444 of 25,086 and 6,306 -- 84.7% -- did.** An earlier version of this paragraph added the three up and called the sum functions.

That is the number the whole exercise is for, and it is the one a whole-image average cannot express. An engine that adds a little to every function and one that makes a fifth of them unreadable produce similar medians and are not similar things.

Flattening loses recovery on 100% of what it touches on aarch64 and x86-64, and 95% on PE. The junk engine is lower -- 86%, 79%, 64% -- which is the honest ordering: a trampoline moves a body, and a moved body is still a body; a flattened one is a dispatcher loop.

Two rows need their small numbers explained rather than read as results. `elf/arm32/cff` shows 0 bodies changed because the flattener took almost nothing there, which the +0.1% cyclomatic column says too. `elf/x86-64` shows 4 and 11 because those programs are stripped: the matching is by name, and a name that is in neither image cannot be matched in both. The aarch64 and PE rows, where symbols survive, carry the weight of the per-function result.

`instructions %` sits near zero on every row, which is not a bug. Neither engine adds instructions a linear read of the original sections can see: both leave the old bytes in place and put the new code in a new section. What changes is where control goes, which is what the remaining columns measure.

## What obfuscation costs a program that is doing something

`benchmark_runtime.py` starts each binary with no arguments. For a program that prints its usage and exits, nearly all of that is process startup, and over this corpus it put every variant within one percent of its original -- true of the startup path, silent about the code. `benchmark_workload.py` gives each program real work instead: seventy megabytes to compress, 1.4 million lines to sort, a file to hash. Every run's output is hashed and compared against the original's, so a faster wrong answer cannot become a measurement.

Two things had to be fixed before the numbers meant anything.

The first was the program's own name. The coreutils on the measuring host is uutils, one multi-call image that dispatches on `argv[0]`, and invoked as `x64_wc_cff` it answers `unknown program 'x64_wc_cff'` and exits 1 without running a byte of what was being measured. The first run reported five programs as giving wrong answers under all three engines; every one of them was the filename. Variants are copied into a directory of their own and measured under the original's name.

The second was drift. Measuring all the runs of one binary and then all the runs of the next lets anything that moves over a few seconds land entirely on one side: the first version of this reported the junk engine making `sed` twenty percent faster and `sha256sum` five percent faster, which inserting trampolines cannot do. Runs are interleaved now, and a second copy of the original is measured alongside as a control. Whatever that control differs by is the noise floor for that program, and anything inside it is reported as indistinguishable rather than as a number.

Median of seven interleaved runs, every answer identical to the original's:

| program | noise floor | junk | CFF | both |
|---|---|---|---|---|
| bzip2 | 2.3% | indistinguishable | indistinguishable | indistinguishable |
| xz | 2.4% | +2.7% | indistinguishable | indistinguishable |
| sha256sum | 2.1% | -3.5% | indistinguishable | -2.6% |
| gzip | 3.2% | +6.8% | +81.6% | +87.8% |
| base64 | 11.4% | indistinguishable | +33.6% | +28.1% |
| sed | 10.2% | indistinguishable | +41.1% | +59.4% |
| tr | 7.9% | indistinguishable | +73.7% | +71.5% |
| head | 12.5% | indistinguishable | +131.5% | +133.0% |
| sort | 1.9% | +7.5% | +817.0% | +835.2% |
| cut | 0.9% | +12.4% | +830.7% | +941.2% |
| wc | 1.9% | indistinguishable | +1002.0% | +1058.5% |

One more thing about that corpus: `du`, `tr`, `wc`, `cut`, `head`, `sort`, `base64` and `sha256sum` are one binary. The coreutils here is uutils, a single multi-call image, so those eight rows are eight code paths through the same obfuscated file. That makes the spread sharper rather than weaker -- the same bytes cost +1002% on `wc` and are indistinguishable from the original on `sha256sum` -- and it is the clearest evidence that what matters is which path the program takes, not which program it is. `gzip`, `bzip2`, `xz` and `sed` are four more images, so the twelve rows are five binaries.

**The junk engine never cost more than 12.4%**, and on most of these it could not be told apart from the original. **Flattening ranges from free to eleven times slower.** `wc`, `sort` and `cut` are the same story: a small hot loop, flattened, is a small hot loop walking a dispatcher on every iteration. The combined mode tracks whichever engine did more, which is flattening wherever flattening applied.

That spread is the point. Neither engine has one cost; the cost depends on whether what was flattened is what the program spends its time in, and a single headline percentage would hide a factor of eleven. Anyone choosing between them on a program that runs in a loop should measure that program.

One residue worth naming rather than smoothing over: `sha256sum` comes out 3.5% faster under the junk engine against a 2.1% floor. Inserting code does not make a program faster, so that is either a floor still slightly too generous or a code-layout effect -- moved bodies land on different cache lines. It is small, it is reproducible, and it is not explained here.

## Two decompilers, because one tool giving up is not a property of the code

angr's number falls, and the paragraph above explains why: its CFG recovery stops at the dispatcher's indirect jump. That explanation is true and it is still the wrong number to lead with, because a reader who sees -66.7% under a heading that says "complexity" has been told the opposite of what happened.

So the complexity claim rests on decompilers that do not stop there. Ghidra and IDA Pro both decompile the dispatcher loop into C, so their numbers move in the direction the code actually moved. They are run over the same pairs and write the same JSON, field for field -- `binary_test/ida/OgMeasureIda.py` imports the Ghidra driver's aggregation rather than restating it -- so the two can be put in one table without quietly measuring different things.

Ghidra, pooled over a static-PIE x86-64 ELF and a Windows PE:

| | before | after | change |
|---|---|---|---|
| median C lines per function | 43.0 | 95.5 | 2.22x |
| median cyclomatic complexity | 6.0 | 10.0 | 1.67x |
| total decompiled C lines | 253,918 | 454,751 | 1.79x |
| summed cyclomatic complexity | 31,441 | 50,940 | 1.62x |
| functions holding a dispatcher loop | 32 | 1,205 | 37.7x |
| decompiler wall-clock | 279s | 516s | 1.85x |

IDA Pro over the static-PIE x86-64 pair: median C lines 45.0 to 61.0, median cyclomatic 4.0 to 8.0, functions found 1,105 to 2,406, decompile time 44.1s to 73.2s.

The two disagree on magnitude and agree on direction, which is the point of running both: a number only one tool produces is a fact about that tool.

Three things about driving IDA headless are written down in `measure_ida.py` because each one silently produces a wrong answer rather than an error: IDAPython does not load without its libpython preloaded and IDA still exits 0; `-L` leaves the previous run's log in place when a run dies early, so a stale success line reads as a fresh one; and IDA asks a Hex-Rays server about the functions it is looking at, which the driver refuses to let happen.

### Windows shapes the console-output comparison cannot reach

`binary_test/selftest_windows_cases.py` covers two shapes nothing else here does, on a real Windows guest, because Wine is not the loader being tested.

A program whose work is in its DLLs: the embeddable Python distribution, 31 PE files of which 21 are extension DLLs that `import` loads through LoadLibrary. 30 were obfuscated and `python3.dll` refused, it being export forwarders with no code. All 13 probes answered identically, the subprocess launch included. Exports came through intact: 1,699 exported names, none moved, and the 211 that do not point at executable code are Python's type objects and were data exports before.

A program with a window: Notepad++ portable, 7 PE files, none refused. A GUI program that failed to load a plugin keeps running and shows a window anyway, so the window is not the test -- the list of modules the process actually mapped is, compared against the same list from the unobfuscated run.

| | size (PE files only) | runtime | |
|---|---|---|---|
| Python distribution | 17.15 MB to 24.34 MB, +41.9% | 0.1403s to 0.3589s | 2.56x |
| Notepad++ | 10.33 MB to 14.46 MB, +40.0% | window opened, stayed responsive, closed cleanly | |

The timed runs are only comparable because every one of them computed the same answer; a faster wrong answer is not a faster program, so the script fails if the answers differ.

## The table

`paper_table.py` collapses the CSVs to one row per format, architecture and technique — the finest grouping the suite allows, since `restrict_to_arch` already refuses to draw one box over two machines and a table is a box with the shape taken out.

Every cell is a **median and interquartile range**, not a mean and standard deviation. The quantities are ratios over a corpus whose members differ by three orders of magnitude; those distributions are skewed and their outliers are real, not errors. A mean is dragged by whichever extreme the corpus happened to include, and a standard deviation implies a symmetry that is not there. `n` is on every row, because a median of three is a number and not a result.

```bash
python paper_table.py --static benchmark_comparison_all.csv \
                      --runtime benchmark_runtime_summary.csv \
                      --functions benchmark_functions.csv \
                      --format latex
```

`--format` is `md`, `latex` or `csv`. A CSV that was not passed contributes no column at all rather than an empty one: a blank column invites the reader to assume the measurement was zero or that it failed, when it was never asked for.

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
