# Benchmark

Measures what obfuscation costs at runtime and what it costs an analyst.

> **The committed `benchmark_*.csv` files predate the metric corrections below and
> should not be cited.** Regenerate them before using any number from this
> directory. See *Known-bad columns in the committed CSVs*.

## Running the suite

```bash
pip install -r requirements.txt
python benchmark.py            # static: size, branches, CFG shape  -> benchmark_comparison_all.csv
python benchmark_time_pro.py   # analysis cost (angr)               -> benchmark_time_compare.csv
python benchmark_runtime.py    # execution cost                     -> benchmark_runtime_*.csv
python boxplot_tech.py         # figures from benchmark_comparison_all.csv
python boxplot_time.py         # figures from benchmark_time_compare.csv
python boxplot_runtime.py      # figures from benchmark_runtime_*.csv
```

Each script walks `../binary_test`, pairs every `<name>.exe` with its `.cff.exe`
and `.junk.exe` variants, and writes one row per comparison.

## Evaluation criteria

### Running time

`benchmark_runtime.py` executes each binary repeatedly and reports wall-clock and
CPU time. This is the cost the *user* of an obfuscated program pays.

### Binary size

`file_size` from `benchmark.py`. Junk injection adds one section per relocated
function; CFF adds a single `.0Cff` whose reservation is sized for the worst-case
expansion, so the on-disk growth overstates the code actually emitted.

### Control flow graph

`benchmark.py` reconstructs the CFG with angr's `CFGFast` and reports:

| Column | Meaning |
|---|---|
| `branches` | Instructions in capstone's `JUMP` or `CALL` group, over a linear sweep of `.text`. |
| `instructions` | Instructions decoded in that sweep. |
| `branch_density` | `branches / instructions`. |
| `cyclomatic_complexity` | `E - N + 2P` over the recovered CFG: edges, nodes, and procedures. |
| `functions`, `blocks`, `nodes`, `edges` | Recovered by angr, plus capstone-found functions angr missed. |

### Analysis cost

`benchmark_time_pro.py` measures how long an automated analyst takes:
`time_load` (angr project load), `time_cfg` (CFGFast — the headline proxy for
reverse-engineering cost), `time_disasm` (a full linear sweep of `.text`), and
`time_total`. Each is the **median of `OBFUGUARD_TIMING_REPEATS` runs** (default 3).

## Known-bad columns in the committed CSVs

Three defects were fixed after those files were generated:

1. **`branches`, `branch_density`, `cyclomatic_complexity`** — the branch set was
   an explicit mnemonic list holding `JE/JNE/JG/JGE/JL/JLE/JO/JNO/JP/JNP/JS/JNS`
   but **none of the unsigned conditionals** (`JA/JAE/JB/JBE`), which dominate
   MSVC `/O2` output for bounds checks and loop counters, nor `JCXZ/JECXZ/JRCXZ/
   LOOP`. It also counted `RET`, which is not a branch. Now taken from capstone's
   instruction groups.
2. **`cyclomatic_complexity`** was literally `branches + 1`, so `boxplot_tech.py`
   drew it and `branches` as two independent figures from one series — visible in
   the shipped data as `-18.12%` against `-18.11%` for the same binary. It is now
   `E - N + 2P` over the CFG.
3. **`time_disasm`** timed `project.loader.memory.load(...)`, a memory-backer copy
   with no disassembler in it, while `boxplot_time.py` labelled the column
   "Disassembly Time Difference (%)". The shipped CSV shows the consequence:
   `0.014` ms against `855` ms for `time_cfg`. It now runs a real linear sweep.

Separately, every `time_*` value was a single unreplicated sample, so the headline
proxy had no measured variance; `boxplot_time.py`'s `remove_outliers()` then
IQR-trimmed *across binaries*, which is not a measurement-noise correction.
Replicated sampling with a median is in place now, but the trimming in
`boxplot_time.py` still answers a different question than per-binary noise.
