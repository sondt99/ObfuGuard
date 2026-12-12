# Testing

## Overview

ObfuGuard ships ~**60** small C++ programs under `binary_test/`, each with:

- Original `name.exe`  
- Matching `name.pdb`  
- Prebuilt `name.cff.exe` / `name.junk.exe` (optional; regenerate with scripts)  

Two independent checks run over the corpus:

| Script | What it proves | What it cannot see |
|--------|----------------|--------------------|
| `match_check.py` | **Behaviour**: exit code + stdout + stderr match the original, on every input | Anything the executed path does not touch |
| `verify_pe.py` | **Structure**: `.pdata` validity, unwind coverage of relocated code, branches into overwritten bytes | Whether the program computes the right answer |
| `selftest_pe_reject.py` | **Robustness**: a structurally broken PE is refused, not crashed on | Whether a *valid* PE is handled correctly |

The structural check exists because the behavioural one is blind to the two
defects that actually break obfuscated binaries in the field: relocated code
with no `RUNTIME_FUNCTION` entry (fatal only when an exception or stack walk
crosses it), and a branch that lands on a byte the obfuscator filled with junk
(fatal only when that branch is taken). Both hide in code a smoke test never
reaches, so a green `match_check.py` alone is not evidence of correctness.

**Platform:** `match_check.py` needs Windows + a built `ObfuGuard.exe`.
`verify_pe.py` is pure file analysis and runs anywhere (needs `capstone`).

## Layout

```
binary_test/
├── auto_test.py                # drive ObfuGuard over the corpus
├── create_ObfuGuard_obfu.py    # self-obfuscation smoke test (the tool only)
├── match_check.py              # behavioural oracle
├── verify_pe.py                # structural verifier
├── selftest_verify_pe.py       # self-test for the verifier (synthetic PEs)
├── selftest_pe_reject.py       # malformed PEs must be refused, not crash
├── build_tests.ps1             # rebuild the corpus from source (MSVC)
├── input.txt                   # shared stdin, used when a program has no inputs/
├── exception_throw/
│   ├── exception_throw.cpp     # source is committed for new programs
│   └── exception_throw.exe     # produced by build_tests.ps1
├── helloworld/
│   ├── helloworld.exe
│   ├── helloworld.pdb
│   ├── helloworld.cff.exe
│   └── helloworld.junk.exe
├── factorial/
└── ... (~60 directories)
```

> Older corpus directories ship `.exe` + `.pdb` only -- no source. Programs added
> from now on commit their `.cpp` so the corpus can be rebuilt; run
> `build_tests.ps1` to produce the `.exe`/`.pdb` pairs.

## Sample programs (real directories)

| Category | Examples |
|----------|----------|
| Basic I/O | `helloworld`, `fizzbuzz`, `tell_story`, `append_text` |
| Math | `factorial`, `armstrong_number`, `gcd_cal`, `lcm`, `power_cal`, `x_power_y`, `sum_to_n`, `sum_digit` |
| Arrays / search | `linear_search`, `avg_array`, `even_array`, `merge_array`, `reverse_array` |
| Strings | `Caesar_cipher`, `check_palindrome`, `check_anagrams`, `reverse_strings`, `count_char` |
| Patterns | `pyramid`, `draw_diamond`, `draw_rec`, `right_triangle` |
| Control | `condition`, `switch_case`, `loop`, `functions`, `compare` |
| Misc | `flip_coin`, `roll_dice`, `traffic_light`, `simple_struct`, `binary_CFF`, `binary_normal` |
| **Regression targets** | `exception_throw`, `exception_nested`, `shared_tail` |

### Regression targets

These three exist to fail when the obfuscator breaks something a trivial console
program would never notice:

| Program | Exercises | Breaks when |
|---------|-----------|-------------|
| `exception_throw` | `throw` across three RAII frames | a moved function has no `RUNTIME_FUNCTION`, so unwinding treats it as a leaf |
| `exception_nested` | nested handlers, rethrow, catch funclets | a catch funclet inside the parent's range is stranded by the move |
| `shared_tail` | `/OPT:ICF`-folded tails, long local `jmp rel32` | a branch targets a non-entry address that was overwritten with junk |

Full list: every subdirectory of `binary_test/` that contains a `.pdb`.

## Scripts

Paths are **repo-relative**. Override the tool:

```powershell
$env:OBFUGUARD_EXE = "D:\build\ObfuGuard.exe"
```

Default: `<repo>\x64\Release\ObfuGuard.exe`.

### `auto_test.py`

Runs CFF (menu `1`) and junk auto (menu `2` → `1`) for each program that has a PDB.

```powershell
cd binary_test
python auto_test.py
```

### `match_check.py`

Compares stdout of original vs `.cff.exe` vs `.junk.exe` (feeds `input.txt` if present).

```powershell
python match_check.py
```

### `selftest_pe_reject.py`

Twelve PE32+ files that are each wrong in one specific way -- truncated, bad
signature, `e_lfanew` past EOF or negative, `SizeOfImage` of zero, raw data
past EOF, a section whose `VirtualAddress` lands inside the headers. The tool
may reject any of them, but it may not die on a signal, hang, or trip a
sanitizer.

```bash
python3 selftest_pe_reject.py ./build/ObfuGuard
```

`section_va_one` is a regression test for a crash found by fuzzing: the image
mapper's bounds checks only asked whether a section's bytes would *fit* in the
buffer, and a `VirtualAddress` of 1 fits -- it just lands in the middle of the
DOS header. The copy destroyed `e_lfanew` and the next `get_nt()` followed the
wreckage off the end of the buffer. Build with
`-fsanitize=address,undefined` to get the most out of this script.

### `create_ObfuGuard_obfu.py`

Self-obfuscation smoke test: run the tool on `ObfuGuard.exe`, then check obfuscated copies still start and exit on menu `0`.

```powershell
python create_ObfuGuard_obfu.py
```

## Edge cases

`binary_exeption/`:

| File | Purpose |
|------|---------|
| `test_no_pdb.exe` / `.cpp` | PE without usable PDB |

## Manual single-target test

```powershell
.\ObfuGuard.exe
# mode 1 or 2, path to target.exe

.\target.exe < binary_test\input.txt > o.txt
.\target.cff.exe < binary_test\input.txt > c.txt
fc o.txt c.txt
```

## Adding a program

1. `mkdir binary_test\my_prog`  
2. `cl /Zi /Fe:binary_test\my_prog\my_prog.exe my_prog.cpp`  
3. `python auto_test.py` / `match_check.py`  

## Failure modes

| Symptom | Likely cause |
|---------|----------------|
| CFF skips many funcs | Jump tables or blacklist |
| Junk inject count low | Section limit |
| stdout mismatch | RNG, time, or real bug — investigate |
| “ObfuGuard executable not found” | Build tool or set `OBFUGUARD_EXE` |
| PDB missing | Recompile with `/Zi` |

## See also

- [user-guide.md](user-guide.md)  
- [benchmarking.md](benchmarking.md)  


## Multiple inputs per program

`match_check.py` runs each program once per input file:

```
binary_test/my_program/
├── my_program.cpp
├── my_program.exe
└── inputs/
    ├── 01_typical.txt
    ├── 02_empty.txt
    └── 03_error_path.txt
```

When a program has no `inputs/` directory the shared `binary_test/input.txt` is
used. Adding an input that drives the *error* path is usually worth more than
another happy-path case: that is where obfuscation damage hides.

## Structural verification

```powershell
# one pair
python verify_pe.py loop\loop.exe loop\loop.cff.exe

# the whole corpus
python verify_pe.py --suite
```

Checks performed:

1. **PE structure** - section raw data within the file, `SizeOfImage` covers the
   last section and is `SectionAlignment`-aligned.
2. **`.pdata` validity** - entries sorted ascending by `Begin` (the unwinder
   binary-searches the table), `End > Begin`, and both the entry and its
   `UNWIND_INFO` mapped.
3. **Unwind coverage** - every new executable section holding relocated code has
   at least one `RUNTIME_FUNCTION` entry.
4. **Branch targets** - no direct `E8`/`E9` branch in relocated code lands on a
   byte that differs from the original image unless that address is a function
   entry (where the trampoline/stub lives).

Exit code is 0 only when every check passes.

> **The corpus is built, not committed.** Every `binary_test/<name>/` holds
> `<name>.cpp`; run `build_tests.ps1` to produce the `.exe` + `.pdb` pairs, then
> `auto_test.py` to obfuscate them. No binary under `binary_test/` is tracked,
> so what the gates judge is always output of the build in front of you.
>
> It was not always so: the repository used to ship 240 `.exe`/`.pdb` files
> (81 MB) from a 2025 build, of which only three had sources. They failed the
> structural checks, could not be regenerated, and nobody could say what they
> were supposed to test. They are gone; the sources that replace them are
> deterministic by construction, because `match_check.py` compares stdout.
>
> `create_ObfuGuard_obfu.py` does *not* build the corpus: it obfuscates
> `x64/Release/ObfuGuard.exe` itself and never walks `binary_test/`.
>
> `--with-source` on `auto_test.py`, `match_check.py` and `verify_pe.py`
> restricts a run to folders that carry a source. It now matches everything,
> and stays as the guard that keeps a gate from judging a stray binary.

## Continuous integration

`.github/workflows/ci.yml` has three jobs that run on every push, fastest first.

| Job | Runner | Time | What it proves |
|-----|--------|------|----------------|
| `harness` | Linux | ~10 s | the Python tooling byte-compiles, `selftest_verify_pe.py` passes all **17** cases, and the empty-suite gate really fails |
| `portable-compile` | Linux | ~10 s | `pe/` and the parts of `common/` that need no vcpkg library compile under `g++ -Wall -Wextra -Werror`, and `pe_format.h`'s layout `static_assert`s hold |
| `linux-build` | Linux | ~25 s warm, ~6 min cold | the **whole tool** builds with CMake + vcpkg off Windows, refuses twelve malformed PEs without crashing, runs, and produces structurally sound output for a PE that ships no PDB |
| `build` | Windows | ~4 min | the full tool builds with MSVC, refuses the same twelve malformed PEs, the 63 corpus programs build, both engines run over all of them, and both gates judge that output |

The split between the last two is deliberate. Linux can build the tool and
check the *structure* of what it emits, but it cannot run a Windows PE, so it
cannot answer whether the output still behaves like the original. Windows
answers that. Neither job alone is sufficient and together they cover both
questions.

The two fast Linux jobs exist because a 15-minute feedback loop is the wrong
tool for a type error. Four of the five compile blockers found while this branch
was developed would have been caught by `portable-compile` in seconds.

In the `build` job the obfuscation step is `continue-on-error` with a final
"Obfuscation result" step that fails the job. That is deliberate: when one engine
fails, the gates still run against whatever the other produced, so a red run
still reports something about the output instead of stopping at the first error.

Only folders holding `<name>/<name>.cpp` take part (`--with-source`), so a gate
can only ever judge output of that same build, never the committed artifacts.
