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

Discovery is in `benchlib.py` and goes by the file's first four bytes, not its name — a Linux executable usually has no extension, so an extension filter cannot see one. An **original** is any PE, ELF or arm64 Mach-O image whose stem does not already end in an obfuscation suffix; it is paired with whichever variants exist beside it:

| Container | Original | Variants |
|---|---|---|
| PE | `prog.exe` | `prog.obf.exe`, `prog.cff.exe`, `prog.junk.exe` |
| ELF executable | `prog` | `prog_obf`, `prog_cff`, `prog_junk` |
| ELF library | `libfoo.so` | `libfoo_obf.so`, `libfoo_cff.so`, `libfoo_junk.so` |
| Mach-O | `prog`, `libfoo.dylib` | `prog_obf`, `libfoo_obf.dylib`, and the same for `_cff` and `_junk` |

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

* **Mach-O arm64** — the variants come from the scripts in `binary_test/`, not from the tool, and the measuring host cannot run them, so there is no runtime for them.

## Per-function complexity

`benchmark.py` gives one number per binary, which answers "how much did this image change" and cannot answer "what happened to this function". A library is not read whole; it is read one function at a time, and a technique that collapses four hundred functions while leaving nine thousand alone is a different thing from one that adds a little to every one. A whole-binary mean hides which of the two you are holding.

`benchmark_functions.py` matches functions **by address**. Every engine leaves the original bytes where they were and writes the new code after them, so a function's old address is still its entry in the variant, and a stripped program can be measured like any other. What is at that address afterwards is one jump. **The jump is followed**, and the shape measured is the shape of what can be reached from there. Each row carries a `recovery` column, and it is the first one to read:

| `recovery` | What it means |
|---|---|
| `untouched` | Nothing at the function's address leads into code the original did not have: the engine passed over this body, for one of the reasons it states when it runs. Says nothing about the technique. |
| `intact` | The engine took the body and the graph came back whole. The complexity number means what it says. |
| `degraded` | The engine took the body and clearly fewer blocks came back than went in. The analysis lost its way, and the number describes that and not the code. |

They are three populations and `--summary` prints them apart. Pooling them is how a technique that changes a fifth of a library comes out with a median change of zero.

**This measurement was wrong until now, and the direction it was wrong in matters.** The first version matched by name and measured what the name pointed at, which for every function an engine had taken was the jump left behind: one block, complexity 1. It reported that flattening made complexity *fall* by two thirds and that 84.7% to 97.2% of the changed functions had defeated recovery, and this page explained the fall by saying that angr stops at the dispatcher. It does not stop there. Of the rows behind those percentages 99% were the one jump.

### The table

67 distinct images: 5 x86-64 ELF programs, 9 aarch64 and 6 armeabi-v7a Android shared libraries, 28 Windows PE, and 19 arm64 Mach-O, which are jq and the libraries of one Pillow wheel. Each was put through both engines separately and then through the combined mode. That makes 194 variants, because two of the armeabi-v7a libraries gave an output only in the combined mode and the flattener found nothing it could take in three of the Mach-O. They hold 174,861 functions, compared once per technique.

| format | arch | technique | n | size % | instructions % | branch density % | runtime % | bodies changed | complexity of a changed body % | complexity of the image % | recovery lost |
|---|---|---|---|---|---|---|---|---|---|---|---|
| elf | aarch64 | cff | 9 | +14.8 (+8.9..+21.4) | +0.0 (+0.0..+0.0) | +1.1 (+0.4..+2.5) | -- | 6831 of 34334 (20%) | +160.0 (+136.0..+200.0) | +17.5 (+10.6..+54.4) | 0.0% |
| elf | aarch64 | junk | 9 | +59.9 (+51.8..+68.4) | +0.0 (+0.0..+0.0) | +5.8 (+5.2..+6.5) | -- | 26730 of 34334 (78%) | +0.0 (+0.0..+0.0) | +0.0 (+0.0..+0.0) | 0.2% |
| elf | aarch64 | obf | 9 | +73.5 (+67.8..+88.0) | +0.0 (+0.0..+0.0) | +5.8 (+5.2..+6.5) | -- | 26597 of 34334 (77%) | +0.0 (+0.0..+100.0) | +17.5 (+10.6..+54.4) | 0.1% |
| elf | arm32 | cff | 4 | +3.3 (+3.0..+3.7) | +0.0 (-0.0..+0.0) | +0.0 (+0.0..+0.0) | -- | 19 of 22430 (0%) | +300.0 (+240.0..+300.0) | +0.1 (+0.0..+0.3) | 0.0% |
| elf | arm32 | junk | 4 | +15.8 (+14.0..+17.1) | -0.3 (-0.3..-0.2) | +1.9 (+1.6..+2.1) | -- | 5834 of 22431 (26%) | +0.0 (+0.0..+0.0) | +0.0 (-0.3..+0.0) | 1.2% |
| elf | arm32 | obf | 6 | +20.6 (+19.6..+21.5) | -0.3 (-0.3..-0.2) | +2.1 (+1.9..+2.4) | -- | 14834 of 49486 (30%) | +0.0 (+0.0..+0.0) | +0.0 (-0.0..+0.1) | 1.5% |
| elf | x86-64 | cff | 5 | +40.0 (+29.7..+62.8) | -0.2 (-0.2..-0.2) | +1.2 (+0.8..+1.4) | +57.4 (+0.2..+302.9) | 9137 of 24090 (38%) | +200.0 (+166.7..+233.3) | +21.5 (+18.4..+57.2) | 0.0% |
| elf | x86-64 | junk | 5 | +56.0 (+47.0..+64.3) | -0.5 (-0.5..-0.4) | +3.2 (+3.0..+3.5) | -2.5 (-6.7..+3.7) | 20052 of 24081 (83%) | +0.0 (+0.0..+0.0) | +0.0 (+0.0..+0.0) | 0.4% |
| elf | x86-64 | obf | 5 | +107.5 (+93.9..+120.8) | -0.5 (-0.5..-0.4) | +3.2 (+3.0..+3.5) | +65.5 (+11.1..+308.6) | 20040 of 24081 (83%) | +0.0 (+0.0..+200.0) | +21.5 (+18.4..+57.2) | 0.3% |
| macho | aarch64 | cff | 16 | +24.5 (+16.2..+31.7) | +0.0 (+0.0..+0.0) | +0.8 (+0.5..+1.0) | -- | 1780 of 21688 (8%) | +171.4 (+150.0..+200.0) | +34.0 (+27.4..+42.4) | 0.1% |
| macho | aarch64 | junk | 19 | +45.8 (+31.2..+56.5) | +0.0 (+0.0..+0.0) | +5.0 (+3.9..+5.6) | -- | 16489 of 21771 (76%) | +0.0 (+0.0..+0.0) | +0.0 (+0.0..+0.0) | 0.0% |
| macho | aarch64 | obf | 19 | +58.4 (+39.0..+63.2) | +0.0 (+0.0..+0.0) | +5.0 (+3.9..+5.7) | -- | 16502 of 21768 (76%) | +0.0 (+0.0..+0.0) | +30.4 (+12.2..+39.9) | 0.0% |
| pe | x86-64 | cff | 28 | +60.1 (+38.2..+67.8) | -0.0 (-0.1..-0.0) | +2.6 (+1.4..+3.6) | -- | 5546 of 45192 (12%) | +163.6 (+133.3..+200.0) | +35.9 (+20.8..+58.2) | 0.0% |
| pe | x86-64 | junk | 28 | +19.7 (+16.5..+26.7) | -0.1 (-0.2..-0.0) | +3.7 (+2.6..+5.4) | -- | 15411 of 45192 (34%) | +0.0 (+0.0..+0.0) | +0.0 (+0.0..+0.0) | 0.1% |
| pe | x86-64 | obf | 28 | +71.5 (+50.2..+82.8) | -0.1 (-0.2..-0.0) | +3.7 (+2.6..+5.4) | -- | 15412 of 45192 (34%) | +0.0 (+0.0..+140.0) | +35.9 (+20.8..+58.2) | 0.0% |

Median (interquartile range) over the corpus, by container, machine and technique. obf is both engines over one image, flattened first and then injected; it is the output of the tool's one menu option and is not the sum of the cff and junk rows. Complexity is cyclomatic complexity of what can be reached from a function's entry: over the functions the technique changed, and over every function of the image.

**Flattening changed 23,313 of 147,734 functions, and 23,306 of the 23,308 whose graph came back whole are more complex than they were.** None is simpler. The median goes from 4 to 10 and the sum from 149,577 to 408,533, which is 2.73 times as much. The median change is between +160% and +300% on every container and machine.

**The junk engine does not raise cyclomatic complexity, and is not meant to.** It moves a body and joins the pieces with unconditional jumps, and a jump that is always taken adds as many edges as blocks. Of the 84,315 functions it took whose graph came back, 84,279 have exactly the complexity they had. What it costs a reader is elsewhere: the code is not where the symbol says, and it is not in order. Anyone choosing it for a complexity number has chosen the wrong engine.

**The combined mode gives both**: 23,328 functions come out flattened with the same median, 4 to 10, and about 70,000 more are moved. Its median per changed body is near zero only because most of what it changes is moved and not flattened, which is why the next column is there.

Two things about the shape of that corpus are worth saying before the numbers are read.

The x86-64 row is five programs, not the eighteen first measured. Fourteen of the eighteen were the same uutils multi-call binary copied under fourteen names, and counting them as fourteen programs turned one measurement into fourteen and collapsed the interquartile range to nothing: the first table read `+74.5 (+74.5..+74.5)`, which is not a spread but a number printed three times. Originals are deduplicated by content hash now.

The runtime column only covers x86-64 ELF, because measuring runtime means running the binary, and this host cannot run an Android library or a Windows DLL. It is the median over all twelve timed programs, including those whose difference did not clear its noise floor. Leaving those out was the first version of this column, and it answered a different question: +106.5% for flattening is how much the eight programs that slowed down measurably slowed down, and +57.4% is the median program. For the junk engine the same change takes +6.8% to -2.5%, which is to say nothing this can tell from noise. Eight of the twelve are one multi-call binary on eight code paths, so this is five binaries and not twelve.

### Reading the last four columns

`bodies changed` is how many functions the engine took, out of all it could be asked about. `complexity of a changed body` is the median over those, and `complexity of the image` is the change in the sum over every function of the image, taken or not, which is what the technique did to the library as a whole. `recovery lost` is the share of changed bodies whose graph angr could not follow to the end.

The share taken is the limit on all of this. The flattener takes 8% to 38% of functions, and on 32-bit ARM next to nothing: 19 of 22,430, so the +300% in that row is nineteen functions and the +0.1% beside it is the honest number. A function of fewer than four blocks has nothing to flatten, and the others are refused for reasons the engine prints when it runs.

**Three of these flatteners have been replaced since.** The `cff` and `obf` rows for ELF aarch64, ELF arm32 and Mach-O are of the engines before, and nothing in them has been measured again. What the new ones take is known: 19,988 of the 33,026 functions of nine arm64 Android libraries, 31,882 of the 74,990 functions of six 32-bit ones, and 8,928 bodies of the Mach-O images where it was 1,781. What they cost in time and what they do to the graphs is not.

`benchmark.py` has a whole-image `cyclomatic_complexity` of its own, and it is not in the table. It is computed over the file, and every engine leaves the original bytes in place, so it counts the dead copy beside the live one. It rises by 92% for aarch64 code that was only moved.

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

The rows for `bzip2` and `xz` say nothing about the engines. Both programs do their work in a library, `libbz2.so.1.0` and `liblzma.so.5`, and only the program was obfuscated, so the time was spent in code nobody had touched. That leaves nine rows from three binaries.

**The junk engine never cost more than 12.4%**, and on most of these it could not be told apart from the original. **Flattening ranges from free to eleven times slower.** `wc`, `sort` and `cut` are the same story: a small hot loop, flattened, is a small hot loop walking a dispatcher on every iteration. The combined mode tracks whichever engine did more, which is flattening wherever flattening applied.

That spread is the point. Neither engine has one cost; the cost depends on whether what was flattened is what the program spends its time in, and a single headline percentage would hide a factor of eleven. Anyone choosing between them on a program that runs in a loop should measure that program.

One residue worth naming rather than smoothing over: `sha256sum` comes out 3.5% faster under the junk engine against a 2.1% floor. Inserting code does not make a program faster, so that is either a floor still slightly too generous or a code-layout effect -- moved bodies land on different cache lines. It is small, it is reproducible, and it is not explained here.

## Two decompilers, because one tool is a fact about that tool

angr's number is over machine code: blocks and jumps. What an analyst reads is usually a decompiler's output, and a decompiler is entitled to see through a dispatcher and give back something simple. So the same pairs go through Ghidra and IDA Pro as well, and neither does. They write the same JSON, field for field -- `binary_test/ida/OgMeasureIda.py` imports the Ghidra driver's aggregation rather than restating it -- so the two can be put in one table without quietly measuring different things.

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

All three disagree on magnitude and agree on direction, which is the point of running more than one.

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
