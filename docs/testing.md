# Testing

## Overview

ObfuGuard ships **77** hand-written C++ programs under `binary_test/`, plus 200 generated ones under `binary_test/generated/`, each with:

- Original `name.exe`  
- Matching `name.pdb`  
- Prebuilt `name.cff.exe` / `name.junk.exe` (optional; regenerate with scripts)  

Several independent checks run over the corpus:

| Script | What it proves | What it cannot see |
|--------|----------------|--------------------|
| `match_check.py` | **Behaviour**: exit code + stdout + stderr match the original, on every input | Anything the executed path does not touch |
| `verify_pe.py` | **Structure**: `.pdata` validity, unwind coverage of relocated code, branches into overwritten bytes | Whether the program computes the right answer |
| `selftest_pe_reject.py` | **Robustness**: a structurally broken PE is refused, not crashed on | Whether a *valid* PE is handled correctly |
| `stress_linux.py` | **Environment**: hostile paths, read-only output, truncated stdin, memory caps, concurrent runs | Anything about the PE itself |
| `stress_synthetic_pe.py` | **Limits**: legal images sitting on boundaries the corpus never reaches | Whether ordinary binaries work |
| `stress_chained.py` | **Reentrancy**: obfuscating output the tool itself produced | A single pass over a compiler-made PE |
| `selftest_determinism.py` | **Reproducibility**: `OBFUGUARD_SEED` pins the output, and leaving it unset does not | Whether the output is *correct*, only whether it repeats |
| `match_check.ps1` | **Behaviour, without Python**: the `match_check.py` oracle on a bare Windows box | Anything Windows cannot run |

The structural check exists because the behavioural one is blind to the two defects that actually break obfuscated binaries in the field: relocated code with no `RUNTIME_FUNCTION` entry (fatal only when an exception or stack walk crosses it), and a branch that lands on a byte the obfuscator filled with junk (fatal only when that branch is taken). Both hide in code a smoke test never reaches, so a green `match_check.py` alone is not evidence of correctness.

**Platform:** `match_check.py` needs Windows + a built `ObfuGuard.exe`. `verify_pe.py` is pure file analysis and runs anywhere (needs `capstone`).

## Layout

```
binary_test/
├── auto_test.py                # drive ObfuGuard over the corpus
├── create_ObfuGuard_obfu.py    # self-obfuscation smoke test (the tool only)
├── match_check.py              # behavioural oracle
├── verify_pe.py                # structural verifier
├── selftest_verify_pe.py       # self-test for the verifier (synthetic PEs)
├── selftest_pe_reject.py       # malformed PEs must be refused, not crash
├── stress_linux.py             # hostile paths, output dirs, stdin, limits, races
├── stress_synthetic_pe.py      # legal PEs built to sit on the tool's limits
├── stress_chained.py           # obfuscate the tool's own output, both orders
├── selftest_determinism.py     # OBFUGUARD_SEED must pin the output
├── sweep_seeds.py              # every gate again, under many different seeds
├── chain_corpus.py             # both engines chained over the whole corpus
├── selftest_terminal_games.py  # the games' terminal interface, through a pty
├── verify_elf.py               # structural verifier, ELF (x86-64, aarch64)
├── verify_arm32.py             # structural verifier, 32-bit ARM (.ARM.exidx)
├── selftest_arm32_synthetic.py # a hand-built ELF32 ARM image, no toolchain needed
├── selftest_arm32_neighbours.py # a second function beginning inside the jump over the first
├── selftest_build_parity.py    # CMake and the MSVC project must list the same sources
├── selftest_i386_pic.py        # an i386 program that computes its own address, run before and after
├── selftest_elf_jumptable.py   # a switch must still reach every one of its cases
├── selftest_elf_scan.py        # branches past data in .text, and the memory finding them takes
├── selftest_elf_shared.py      # a .so must still dlopen and answer the same
├── selftest_elf_aarch64.py     # both engines on aarch64, and the refusals
├── survey_aarch64.py           # the engines' arithmetic, before any image is read
├── sweep_elf.py                # the ELF engines over a generated corpus
├── sweep_aarch64.py            # sixty generated aarch64 programs, eight shapes
├── mobile_corpus.py            # real Android libraries off Maven Central
├── generate_corpus.py          # build the generated ELF corpus
├── match_check.ps1             # the behavioural oracle with no Python installed
├── window_check.ps1            # the games' windows must open and keep drawing
├── build_tests.ps1             # rebuild the corpus from source (MSVC)
├── build_generated.ps1         # rebuild the generated corpus (MSVC)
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
└── ... (77 program directories, plus generated/)
```

> Older corpus directories ship `.exe` + `.pdb` only -- no source. Programs added from now on commit their `.cpp` so the corpus can be rebuilt; run `build_tests.ps1` to produce the `.exe`/`.pdb` pairs.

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
| **Release-binary shapes** | `game_loop`, `simd_math`, `virtual_scene`, `state_machine`, `physics_exceptions`, `deep_recursion`, `thread_pool`, `asset_cache` |
| **Playable games** | `game_raycast`, `game_snake`, `game_tetris` |
| **Regression targets** | `exception_throw`, `exception_nested`, `shared_tail` |

### Regression targets

These three exist to fail when the obfuscator breaks something a trivial console program would never notice:

| Program | Exercises | Breaks when |
|---------|-----------|-------------|
| `exception_throw` | `throw` across three RAII frames | a moved function has no `RUNTIME_FUNCTION`, so unwinding treats it as a leaf |
| `exception_nested` | nested handlers, rethrow, catch funclets | a catch funclet inside the parent's range is stranded by the move |
| `shared_tail` | `/OPT:ICF`-folded tails, long local `jmp rel32` | a branch targets a non-entry address that was overwritten with junk |

### Release-binary shapes

The rest of the corpus demonstrates one language feature per program, so every one of them has the same shape: a few dozen functions, none tiny, none enormous, no SIMD, no threads, no vtables, no jump tables. A game is none of those, and neither is any real release binary. These eight exist for what they cost the obfuscator, not for what they compute. All are deterministic and run in under 0.1 s.

| Program | The shape it brings | Why it is hard |
|---------|--------------------|----------------|
| `game_loop` | fixed-timestep simulation, 8000 frames, 128 entities, seeded xorshift | a hot loop that *executes* whatever the obfuscator damages, with floats live in XMM across calls |
| `simd_math` | SSE2 intrinsics held across call boundaries | forces MSVC to spill XMM6-15 and emit `UWOP_SAVE_XMM128` prologue codes |
| `virtual_scene` | deep hierarchy, virtual dispatch, `dynamic_cast` | vtable slots are pointers the loader fixes up; two overrides are written identically so `/OPT:ICF` folds them onto one address |
| `state_machine` | a dense 32-way and a 26-way `switch` | jump tables of RVAs in `.rdata` pointing *into* the function, which the obfuscator must therefore refuse to move |
| `physics_exceptions` | throws unwound through a dozen RAII frames, translated and rethrown | handler-class unwind at depth: scope tables hold RVAs of the original body |
| `deep_recursion` | an 8 KB frame, 150 live frames, a run-time-sized frame | `__chkstk` in the prologue, `UWOP_ALLOC_LARGE`, and a frame pointer (`UWOP_SET_FPREG`) |
| `thread_pool` | `std::thread`, `thread_local`, atomics | a TLS directory full of absolute addresses the loader reads *before* `main` |
| `asset_cache` | maps, sets, strings, sorting | ~900 functions, many under 16 bytes, several folded by ICF |

### Playable games

Everything else in the corpus is a batch job: it starts, computes, prints and exits. A game is a binary the operating system calls **back into** -- the window procedure is a function pointer handed to `user32`, and every keystroke and repaint arrives as a call from outside the image. That is the one control transfer an obfuscator cannot find in any call graph, and nothing else here produces it.

| Program | What it is | What it brings |
|---------|------------|----------------|
| `game_raycast` | fixed-point raycaster, 24x24 map, per-column DDA into a 320x200 framebuffer | an inner loop run 320 times a frame, so damage is *executed* rather than merely present |
| `game_snake` | ring buffer indexed modulo its capacity, direction state machine, wall and self collision | a computed-index write and a jump table every frame |
| `game_tetris` | seven pieces x four rotations in 112 bytes of `.rdata`, wall kicks, hard drops | a line clear that rewrites the board in place, where damage leaves a plausible board rather than a crash |

Each runs three ways, and the mode is chosen from whether stdin is a terminal because the harnesses pass no arguments:

| | |
|---|---|
| stdin redirected | a scripted deterministic session, checksums on stdout, no window. This is what CI compares. Redirected means a pipe, a file **or the null device**: `_isatty()` answers "is this a character device", and `NUL` is one, so `game.exe < NUL` used to open a window and wait forever for a keystroke nothing could send. `stdin_is_tty()` asks `GetConsoleMode` instead, and both interface gates now check it. |
| a terminal | play it: a real window on Windows, a real ANSI UI on Linux with no X11 and no curses |
| `--selftest` / `--play` | force either |

The shared platform lives in `binary_test/game_platform.h` -- window, message pump, terminal renderer, self-test harness -- and is compiled into each game rather than linked, because what matters is the shape of the code inside each image.

What the games cost the obfuscator beyond the callback itself:

- **A throw inside the window procedure, caught inside it.** The OS unwinder walks `.pdata` for frames entered by a call from `user32`. It is deliberately not allowed to escape: on x64 that crosses a kernel callback boundary, which the OS may treat as fatal.
- **The self-test drives the real window procedure**, through a message-only window that needs no desktop, by both `SendMessage` and the posted-then-pumped `DispatchMessage` path. Without that, CI would skip the interesting half. The `messages` line in the output is the checksum of what the procedure did, and `match_check` compares it like any other.
- **Fixed point throughout the raycaster**: 16.16, 64-bit intermediates, a sine table built from integer terms rather than `libm`. Measured rather than hoped for -- all three games produce the same frame checksums under g++ on Linux and MSVC on Windows, and the same again after obfuscation by either engine:

| | `rolling` | `messages` |
|---|---|---|
| `game_raycast` | `6512075c2427b443` | `cce51c0b7db8444e` |
| `game_snake` | `cb858360026cbae6` | `cce51c0b7db8444e` |
| `game_tetris` | `2b3f124a6c2b2ea5` | `cce51c0b7db8444e` |

  Identical for the original, the `.cff` build and the `.junk` build, with the obfuscation done on Linux and the running done on Windows. The `messages` column is the same across games because the scripted message sequence is shared; what matters is that obfuscation did not change it.

Full list: every subdirectory of `binary_test/` that contains a `.pdb`.

## Running all of them

`binary_test/run_gates.py <tool>` runs every gate in `binary_test` and prints one line each.

It does not hold a list of which gates exist. It globs `selftest_*.py` and `sweep_*.py`, and a file it finds that is not in its `how_to_run` map stops the run instead of being skipped, so adding a gate forces a line saying what arguments it takes. That is the whole reason it exists: a commit went out that broke the MSVC build, `selftest_build_parity.py` had been saying so since the first time that happened, and the thirteen gates run by hand before pushing did not include it. Five red CI runs followed, every one of them the same unresolved external.

A gate that cannot run here says `skipped` and is counted apart from the ones that passed, because a gate that found no cross-compiler is not evidence of anything.

Everything runs on Linux, including the two that used to need CI. The ARM32 cross-compiler is not in the distribution's repositories here and there is no root to install one, so the toolchain is a Bootlin tarball unpacked anywhere:

```
curl -LO https://toolchains.bootlin.com/downloads/releases/toolchains/armv7-eabihf/tarballs/armv7-eabihf--glibc--stable-2025.08-1.tar.xz
tar -xf armv7-eabihf--glibc--stable-2025.08-1.tar.xz
python3 binary_test/run_gates.py build/ObfuGuard \
  --arm32-compiler .../bin/arm-buildroot-linux-gnueabihf-g++ \
  --arm32-sysroot  .../arm-buildroot-linux-gnueabihf/sysroot
```

`selftest_arm64_sdata8.py` needs an aarch64 sysroot and a clang, because it is testing what clang emits and gcc will not emit it. The same site serves the aarch64 toolchain, and clang need not be installed system-wide:

```
curl -LO https://toolchains.bootlin.com/downloads/releases/toolchains/aarch64/tarballs/aarch64--glibc--stable-2025.08-1.tar.xz
tar -xf aarch64--glibc--stable-2025.08-1.tar.xz

python3 binary_test/run_gates.py build/ObfuGuard \
  --arm64-sysroot .../aarch64-buildroot-linux-gnu/sysroot \
  --arm64-linker  .../bin/aarch64-buildroot-linux-gnu-g++
```

Twenty gates, about four and a half minutes, of which `sweep_elf.py` is four.

A gate that cannot run says so and is counted apart, which is right on a machine missing a toolchain and wrong on CI, where the job installs everything the gate asks for first. So the workflow treats `skipped:` from those gates as a failure. That rule found its first dead gate immediately: `selftest_workflow_yaml.py` had been skipping locally for want of PyYAML, in runs that otherwise read as twenty passes.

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

**67** PE32+ images, each wrong in one specific named way, run through both engines. The mutations are structure-aware rather than random: each aims at a field the tool must trust before it can read anything.

| Group | Cases | Examples |
|-------|-------|----------|
| whole file | 8 | empty, truncated, all zeros, seeded noise, not a PE at all |
| `e_lfanew` | 7 | past EOF, negative, zero, unaligned, inside the DOS header |
| COFF header | 7 | zero sections, 0xFFFF sections, `SizeOfOptionalHeader` of 0 or 0xFFFF, i386, ARM64 |
| optional header | 16 | PE32 magic, `SizeOfImage` zero/tiny/max/unaligned, alignment of 0 or 0x1234, entry point past the image |
| section table | 12 | `VirtualAddress` of 1, in the headers, past the image, unaligned, overflowing 32 bits; raw pointer past EOF; two sections at one VA |
| data directories | 12 | each of EXPORT/IMPORT/EXCEPTION/BASERELOC/DEBUG/TLS pointed past the image, and given a 4 GB size |
| `.pdata` contents | 5 | all `0xFF`, Begin after End, UNWIND_INFO past the image, descending entries |

```bash
python3 selftest_pe_reject.py ./build/ObfuGuard
```

Two properties, not one. The tool may reject any image -- that is the point -- but it may not die on a signal, hang, or trip a sanitizer. And when it decides an input *is* processable it writes a file, so that file has to be readable too.

The second property only works stated as a **difference**. A malformed input carries its own defects into the output: an image whose IMPORT directory points past the image produces an image whose IMPORT directory points past the image, and that is the tool faithfully copying a field. So each defect is keyed by its message with the numbers blanked, and only kinds absent from the input count. Of the 44 files produced from malformed inputs, none is broken in a way its input was not.

`section_va_one` and `section_va_in_header` are regression tests for a crash found by fuzzing: the image mapper's bounds checks only asked whether a section's bytes would *fit* in the buffer, and a `VirtualAddress` of 1 fits -- it just lands in the middle of the DOS header. The copy destroyed `e_lfanew` and the next `get_nt()` followed the wreckage off the end of the buffer. Build with `-fsanitize=address,undefined` to get the most out of this script.

### `stress_linux.py`

47 cases attacking everything *around* the input: the path, the output directory, stdin, the memory limit, and concurrency.

| Group | Examples |
|-------|----------|
| the path | spaces, unicode, a leading dash, a tab, 3 KB long, a symlink, `..`, relative, a trailing slash, a directory, `/dev/null`, unreadable, a symlink loop, a FIFO, empty, past `PATH_MAX`, an embedded NUL |
| the output | read-only directory, output name taken by a directory, read-only existing output |
| stdin | empty, EOF mid-prompt, invalid menu, 20 000 newlines, 1 MB of junk, binary noise, a megabyte-long line |
| limits | `ulimit -v 262144`, `ulimit -n 32` |
| concurrency | 8 instances on 8 copies in one directory, 8 instances on the *same* file |

```bash
python3 stress_linux.py ./build/ObfuGuard
```

It found three defects the first time it ran. A symlink loop, a path past `PATH_MAX` and a megabyte-long line all reached `std::filesystem`'s throwing overloads in `get_file_input()`, and neither mode function's `try` block nor `main()` was above them, so the process died on `std::terminate`. All three are reachable by typing at the prompt. See `ObfuGuard/main.cpp`.

`memory_capped_256mb` is skipped on a sanitizer build: ASan reserves tens of terabytes of address space for its shadow map before `main()`, so `ulimit -v` stops it starting at all.

### `stress_synthetic_pe.py`

Fourteen legal PE32+ images built to order, each sitting on a limit the 77 compiler-produced programs never approach, run through both engines. Runs on Windows too -- the limits live in shared code, so the answer must match.

| Image | Why |
|-------|-----|
| no functions | an empty `.pdata` is not an error, just nothing to do |
| **a function split by chained unwind** | one function described by two `RUNTIME_FUNCTION`s, the second chained to the first. Neither range may be touched: the function cannot move as one block, and moving half of it hangs the program. This is the regression for the bug the Windows VM found |
| one function | the smallest input either engine can act on |
| 2 000 / 20 000 functions | junk mode adds a section per function; `PE_MAX_SECTIONS` must hold |
| 1-byte and 4-byte bodies | one byte short of a five-byte `jmp rel32` |
| 5-byte bodies | exactly a trampoline; the first size that works |
| a 1 MB function | relocate the small ones, leave the giant |
| 93 sections, and `PE_MAX_SECTIONS` | three below the cap, and at it |
| adjacent bodies, no padding | an off-by-one lands in a neighbour, not in alignment |
| a body filling its section | any read past its end leaves the section |
| **a header with no slack** | junk mode reaches the end, cannot fit the rebuilt exception directory, and must throw the output away rather than ship relocated code with no unwind data |

```bash
python3 stress_synthetic_pe.py ./build/ObfuGuard
```

Each case records both engines' outcome and why: `output` means a file that passes the full structural gate, `refused` means the tool declined and wrote nothing. `either` appears twice and only where the outcome turns on a tunable size estimate rather than a structural limit. The cap is read out of `ObfuGuard/constants.h` rather than written here, so the test cannot drift from the tool.

### `stress_chained.py`

Every other suite hands the tool a PE a compiler made. This one hands it a PE *the tool* made: seventy-odd one-function sections, a rebuilt exception directory in `.0Pdata` rather than `.pdata`, trampolines where function entries used to be, and a section budget already mostly spent. Nothing in the corpus looks like that, and it is the one input shape the tool is guaranteed to meet in the field, because people chain passes.

| Chain | Outcome | Why |
|-------|---------|-----|
| `cff -> cff` | refused | `.0Cff` already exists; the image is already flattened |
| `cff -> junk` | output | junk mode relocating bodies that flattening rewrote |
| `junk -> cff` | output | flattening bodies junk mode moved into sections of their own |
| `junk -> junk` | refused | the section budget is spent, and on a small image the rebuilt exception directory would hold **duplicate Begin RVAs** -- which breaks `RtlLookupFunctionEntry`'s binary search, so the output is discarded rather than written |
| any third pass | refused | one guard or the other |

```bash
python3 stress_chained.py ./build/ObfuGuard
```

Each stage is judged against the file it was *given*, not against the original: the question at each step is whether that step was sound, and `verify_pe.py`'s model is pairwise. The suite uses `binary_exeption/test_no_pdb.exe` plus up to two corpus binaries if they happen to be built, so it covers one shape on Linux CI and three on Windows.

### `selftest_determinism.py`

Both engines are random by design, so two runs over one input give two different binaries. `OBFUGUARD_SEED` pins the stream, and every run prints the seed it used so a failure can be replayed from its own log.

`OBFUGUARD_ARM32_MAX_MOVES` caps how many bodies the 32-bit ARM engine may move. Replaying a failure is not the same as reducing one: the seed makes a bad image reproducible, and the cap makes it bisectable. The branch bug above was found by halving this until the output stopped crashing -- works at 3, crashes at 4 -- which named one body out of twenty-eight in six runs.

Four properties, because three of them can hold while the feature is useless:

| Property | What its absence would mean |
|----------|-----------------------------|
| same seed twice -> byte-identical | the seed is decorative |
| two seeds -> different output | the seed never reaches that engine |
| no seed -> still different | obfuscation stopped being random for everyone who does not set it |
| a seed that is not a number -> a loud warning | the run looks repeatable and is not |

```bash
python3 selftest_determinism.py ./build/ObfuGuard
```

The seed means the same thing on both hosts, and the `fingerprint-match` job proves it: `linux-build` and `build` each obfuscate the same committed PE with the same seed, publish a SHA-256 per engine, and that job fails the build if they disagree. It is a gate rather than two numbers in two logs because the hosts disagreed twice, for unrelated reasons, and neither showed up any other way:

- `cfflattening` seeded a `std::default_random_engine`, which is implementation-defined. `common/rng.h` is now `std::mt19937` with its own bounded draw and Fisher-Yates shuffle, since `std::shuffle` and `std::uniform_int_distribution` are not portable either.
- `sort_functions_by_size_desc` compared on size alone. That is not a total order, `std::sort` is not stable, and junk mode takes the first N off the list — so **which** functions got relocated depended on the standard library. 432 of 94720 bytes apart, one relocated function. Ties now break on RVA.

CI deliberately does **not** pin a seed for the other suites: a fixed seed would stop them exploring. Reproducing a CI failure means copying the seed out of that run's log.

### `cff_unwind/` and the frame-slot engine

`binary_test/cff_unwind/` was written before the engine it exists to judge, and that order was the point: an oracle written afterwards gets tuned until it passes. It drives exceptions and stack walks through relocated frames, counting destructors per frame — a frame unwound incorrectly does not run them, so it changes a printed number instead of crashing some of the time on some machines.

What it guards: control-flow flattening used to refuse any function whose unwind data carries prolog codes, which is 98% of a real image. The dispatcher kept its state with `push rax; pushfq`, which moves RSP while those codes insist the frame has not moved. It now keeps that state inside the frame the function already allocates, so RSP never moves at all.

|  | flattened |
|---|---|
| `game_tetris`, 416 functions | 4 → **250** |
| `big_objects`, 1998 functions | 15 → **1444** |

On by default; `OBFUGUARD_CFF_FRAME=0` restores the old engine, and CI tests that way back rather than the default, which every other step already covers.

Two defects on the way there, both invisible to every structural check and both found by running the binaries on Windows:

- the allocation was widened in the instruction and not in the unwind code, so every flattened frame was described 16 bytes from where it is. `verify_pe.py` gained `check_frame_allocation` — decode the prologue, read the code, compare two numbers — *before* the fix, so it could fail on the binary that hung.
- displacements were rewritten across the whole function, including the prologue, where MSVC spills register parameters into the caller's home space at addresses that do not move. `append_text` looped forever on a parameter it had written to the wrong slot.

### `sweep_seeds.py`

Every other gate judges one run of the obfuscator, and that run used one seed. A user who does not set `OBFUGUARD_SEED` gets a random 64-bit one, so *"the tool works"* is a claim about the whole seed space, not about the seed CI happened to draw. A shuffle that is wrong one time in thirty passes thirty runs out of thirty-one and breaks a user's binary the first time they try it.

This re-runs the structural verifier — and, where the binaries can execute, the behavioural oracle — over the whole corpus once per seed.

```bash
python3 sweep_seeds.py --tool ./build/ObfuGuard --corpus binary_test --seeds 32
python3 sweep_seeds.py --seed-list 16294208416658607535 --only game_tetris
```

Seeds come from splitmix64 over the index, so `--seeds 16` means the same sixteen 64-bit values on every host and a failure reproduces from its index alone; feeding `0,1,2,…` straight in would be reproducible too, but every seed would sit in the bottom few bits of a space users draw from uniformly.

The sweep also sees a property no single-seed run can. Each output's digest is recorded per seed, and an engine whose digests never move is an engine that ignores the seed: it emits the same pattern for every user, which is the one thing an obfuscator must not do. Per-program invariance is legitimate — a program with nothing worth transforming has nothing to vary — so only a whole engine that never moves is a failure.

Which corpus a host sweeps is not the same question on both. `binary_test/` holds 180 `.exe` files on a developer's disk and **none at all in a fresh checkout** — they are build output, not tracked — so the Linux job sweeps the one PE this repository ships, deeply (24 seeds), via `--inputs`. The corpus-wide sweep belongs to the Windows job, which builds the corpus a few steps earlier in the same run.

Each (seed, program) pair works in its own directory, with the input hardlinked rather than copied: the corpus's PDBs alone are 400 MB, and 32 seeds of copies would be 13 GB of writes to measure nothing.

### `chain_corpus.py`

`stress_chained.py` proves a chained pass is *structurally* sound, over one binary, pairwise. What had never happened is **running** the result. A binary that survives cff and then junk has had its code moved twice, its exception directory rebuilt twice and its section table filled twice, and whether it still behaves like the program the compiler produced is a different question from whether each step was sound.

```bash
python3 chain_corpus.py --tool ./build/ObfuGuard --corpus corpus --out /tmp/chains
```

It writes the chained corpus laid out as a corpus of its own — `<name>/<name>.exe` beside the chained result, named for the engine that ran last — so `match_check.ps1` can run it on a Windows host knowing nothing about chaining.

Measured over the 74 programs the corpus then held, both working orders, seed pinned:

| | chained | refused | unsound | behaviour on Windows |
|---|---|---|---|---|
| `cff` → `junk` | 74 | 0 | 0 | **75 match / 0 mismatch** |
| `junk` → `cff` | 74 | 0 | 0 | **75 match / 0 mismatch** |

### `selftest_terminal_games.py`

The games pick their mode from `isatty(stdin)`. Every gate that has ever run them redirected stdin, so every gate took the deterministic self-test branch, and the interactive half — raw mode, the ANSI frame writer, the input decoder, the terminal restore on the way out — has never once been executed. A pty is the only way in.

```bash
python3 selftest_terminal_games.py --build
```

Per game it asserts that frames arrive and keep arriving, that the picture changes while it runs (a frozen frame is a hang that draws), that `q` is honoured and the process exits 0, and that the cursor is shown again on the way out so the terminal is usable afterwards. Verified by mutation: pointed at programs that draw nothing, all four assertions fire.

### `window_check.ps1`

The Windows counterpart, and the half of each game no redirected-stdin gate can reach: `CreateWindowExW`, a message loop, and `StretchDIBits` straight onto the window DC every frame. A binary whose code has been moved can pass every structural check and still fail to put a picture on screen.

```powershell
powershell -ExecutionPolicy Bypass -File window_check.ps1 -Root binary_test -ShotDir shots
```

It finds the window by its registered class, **not** by `MainWindowHandle` — these are console programs that also open a window, and that handle is the console's; using it captures a console window and reports a blank game. Then it posts keys at the real window procedure and reads pixels back **off the window's own DC**, not off the screen: on a headless VM the monitor reads back black, and a blanked monitor and a dead renderer look identical through `CopyFromScreen`.

Requirements per binary: the window exists with the class and title the source names, more than one colour in it, pixels that change between grabs, and `WM_CLOSE` honoured with exit 0. Verified by mutation: a corpus program wearing a game's name fails on "the process exited before showing one".

### `match_check.ps1`

The behavioural oracle on a machine with no Python. Same comparison as `match_check.py` -- exit code, stdout and stderr, byte for byte, over every input, with Windows crash codes named -- in PowerShell 5.1.

```powershell
powershell -ExecutionPolicy Bypass -File match_check.ps1 `
    -Root C:\corpus -SharedInput C:\corpus\input.txt
```

This exists because of an asymmetry that cost real bugs. Linux can build the tool and check the **structure** of its output, and cannot run a Windows PE at all. So Linux-built output had never been executed anywhere. Carrying it to a Windows VM and running this script found six corpus programs that hung or fell silent while passing every structural gate -- a function split across chained `.pdata` ranges, relocated half at a time. See the `function_split_by_chained_unwind` case in `stress_synthetic_pe.py` for the regression that now pins it.

A run that compares nothing exits 1: a green report from a harness that found no binaries looks exactly like success.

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

When a program has no `inputs/` directory the shared `binary_test/input.txt` is used. Adding an input that drives the *error* path is usually worth more than another happy-path case: that is where obfuscation damage hides.

## The ELF harnesses

The ELF engines have their own gates, because an ELF failure does not look like a PE one. There is no `.pdata` to check; there is `.eh_frame`, a sorted search table the unwinder binary-searches, and a `PT_GNU_EH_FRAME` that has to point at it.

```bash
# one pair, or a whole corpus
python3 binary_test/verify_elf.py original obfuscated
python3 binary_test/verify_elf.py --suite --corpus <dir>

# the engine over a corpus, each binary re-run AND re-read
python3 binary_test/sweep_elf.py --tool ./build/ObfuGuard --engine junk <binaries...>

# a switch must still reach every one of its cases
python3 binary_test/selftest_elf_jumptable.py --tool ./build/ObfuGuard

# a .so must still dlopen and answer the same
python3 binary_test/selftest_elf_shared.py --tool ./build/ObfuGuard
```

`verify_elf.py` is the structural half, written before the engine it judges: untouched sections byte-identical, an FDE at every moved body's new address, a sorted search table that goes on counting what it contains, no relocation pointing into a body that moved, every direct branch in relocated code landing on a mapped address, and every `STT_FUNC` symbol still holding its first eight bytes. That last one exists because an engine once filled a moved body's whole FDE range, and an FDE's range is not a promise that it holds one function.

`sweep_elf.py` re-runs and re-reads each binary, because the ELF work has already produced defects only one of those could see: a mis-sized displacement every structural check passed and the processor rejected, and a cold fragment that ran fine until something jumped into the middle of it. It compares behaviour using two copies under the same basename in different directories, so a program that prints `argv[0]` — `grep` does — does not report its own name as a difference.

The last two exist because passing is cheap in the wrong way. A jump table rebuilt at the wrong base still starts, still runs `main`, and answers correctly for every case the program happens to take, so `selftest_elf_jumptable.py` builds switches whose every case *is* exercised and compares whole output rather than an exit code. A library damaged in a way the loader tolerates still opens and still answers most calls, so `selftest_elf_shared.py` `dlopen`s it the way a program would and calls every export across its whole input range.

Two more scripts build the wide corpus rather than check it: `generate_corpus.py` writes 200 large, varied programs into `binary_test/generated/` — 60 to 1200 functions each, frame sizes spanning `UWOP_ALLOC_SMALL` to `UWOP_ALLOC_LARGE`, jump tables, vtables, funclets, ICF-foldable twins — kept out of `binary_test/*/` so every gate's directory scan does not grow by two hundred. `build_generated.ps1` builds them with MSVC in parallel, one working directory per build, because two hundred programs at three to five seconds each is a quarter of an hour serially. `.github/workflows/corpus.yml` runs both weekly and on demand; it is not part of CI and is not meant to be.

## The aarch64 harnesses

Both ELF engines read aarch64 as well as x86-64, and the aarch64 half needs checks the PE harnesses have no equivalent of, because the failure modes are different. On a fixed-width machine an immediate written into the wrong field does not fail to decode: it decodes as a different address. And a flattener that gets a dispatcher wrong usually does not produce wrong output -- it produces none, because the state matches no arm and control goes round for ever.

```bash
# the engines' arithmetic, before any image is read
python3 binary_test/survey_aarch64.py --self-test

# both engines, four optimisation levels, a dlopened library, and the
# refusals: ten assembled instructions' worth of answers, then real ones
python3 binary_test/selftest_elf_aarch64.py --tool ./build/ObfuGuard

# sixty generated programs across eight code shapes
python3 binary_test/sweep_aarch64.py --tool ./build/ObfuGuard --count 60
```

Each skips cleanly, and says so, when `aarch64-linux-gnu-gcc` and `qemu-aarch64` are not installed. `survey_aarch64.py --self-test` needs neither, which is why it runs in the Python harness job on every pull request while the other two run only where the tool is built.

Three of these checks exist because a gate that had quietly stopped detecting anything still printed a green result:

- **`verify_elf.py` knew only the x86 `jmp rel32`.** On aarch64 it recovered no moved bodies and checked nothing, while reporting `0 failing`. It reads the aarch64 trampoline now, including the BTI landing pad in front of it.
- **Running and verifying both pass on a body that was merely copied.** The self-test counts `msr nzcv, x17` in the output and requires at least one per function the tool said it flattened.
- **Each engine must show it did something.** Verified by making the flattener report zero and watching the run fail.

One of these checks could not be written in C at all. The indirect branch an engine must refuse -- a switch whose table holds offsets from the table rather than from a byte inside the function -- is a shape neither gcc nor clang emits on aarch64, so no generated program contains one. It is written by hand in assembly inside `selftest_elf_aarch64.py`, and both engines have to leave it alone and say an indirect branch is why.

Without it the engines could trust every indirect branch and the suite would not notice: forging exactly that passes every other check. The reason is worth knowing. An engine that moves a body leaves the original bytes where they were, so even a stale jump table lands on code that still works. What it does not leave behind is the FDE, so that code is no longer described to any unwinder. The damage is to unwinding, not to the answer, which is why only a test aimed at the gate itself can see it.

`sweep_aarch64.py` exists because variety is what finds a bad encoder, and the measurement says so rather than the argument. Turning every `msr nzcv, x17` into a nop -- the dispatcher forgetting to put the flags back before entering a block -- changes the answer in 12 of 38 generated programs. It changed nothing at all in the self-test's single program until that program was given a dense switch, which is what every one of those twelve had.

## Real libraries off the shelf

The generated corpus answers "does the tool handle the shapes a compiler produces". It cannot answer "does it handle the shapes the world ships", because the generator only emits what it was taught to emit. A library pulled off Maven Central was built by someone else, years ago, with flags nobody here chose, and it is the only kind of input that finds the assumptions this project did not know it was making.

```bash
# downloads four pinned artifacts, obfuscates every .so in them, verifies each result
python3 binary_test/mobile_corpus.py --tool ./build/ObfuGuard

# keep what it downloaded, and write the per-run table
python3 binary_test/mobile_corpus.py --tool ./build/ObfuGuard \
    --corpus /tmp/corpus --csv /tmp/mobile.csv

# re-run against a corpus already on disk, downloading nothing
python3 binary_test/mobile_corpus.py --tool ./build/ObfuGuard --offline /tmp/corpus
```

The four artifacts are pinned by sha256, not by version alone: Maven Central is immutable in policy, and the digest is what makes that a fact rather than a promise. They are `org.conscrypt:conscrypt-android` (Google's BoringSSL JNI bridge, shipped in all four Android ABIs), `net.zetetic:sqlcipher-android` (encrypted SQLite, the kind of library an app most wants obfuscated), `com.bytedance.android:shadowhook` (an inline hook runtime, with hand-written aarch64 among the compiler's output), and `org.xerial:sqlite-jdbc` (the same sources built for bionic, glibc, musl and FreeBSD, which is what separates an ABI problem from a libc one). Together they are 32 shared objects across seven machine types.

Everything downloaded is treated as data. The archives are opened with `zipfile`, only `.so` members are extracted, member names are flattened rather than trusted as paths, and nothing extracted is ever executed by the harness.

For every library and both engines, the script asserts four things:

- the tool never claims success without producing a file. A run that exits 0 must leave a non-empty output behind.
- a refusal says why. Exiting non-zero with nothing on stderr tells a caller that something went wrong and nothing about what.
- every output it does produce passes `verify_elf.py`, the same structural gate the generated corpus goes through.
- the tool does not crash. A signal, or an exit code no path returns, is a failure however the input was shaped.

What it deliberately does not assert is which libraries succeed. A refusal with a stated reason is a correct answer -- a 32-bit image genuinely cannot be taken by a 64-bit engine, and an image with no spare program header genuinely has nowhere to map new code -- and pinning the list would turn every honest refusal into a test failure. A floor stands in its place, because a tool that refused everything would satisfy all four invariants: at least twelve runs must produce a verified output.

The numbers, measured on the pinned set: 64 runs over 32 libraries, **18 produced an output and all 18 passed `verify_elf.py`**, and the other 46 refused with a stated reason. By ABI, every real arm64-v8a and x86_64 library in the set was obfuscated by both engines and verified -- `libconscrypt_jni.so`, `libsqlcipher.so`, `libshadowhook.so` and `libsqlitejdbc.so`. The 32-bit images (armeabi-v7a, x86, armv6, armv7) are refused by name, as are ppc64 and riscv64.

Structure is not behaviour, so the aarch64 results were also loaded. `dlopen` with `RTLD_NOW` under `qemu-aarch64` maps the image, resolves every relocation eagerly rather than lazily, and runs `DT_INIT_ARRAY`; the original and both obfuscated variants of the glibc aarch64 `libsqlitejdbc.so` all load and resolve an exported symbol. The Android builds cannot be loaded on a glibc host at all -- the unmodified originals fail the same way, against `/lib/x86_64-linux-gnu/libm.so` -- so that is a limit of the host, not a result about the tool.

The gate was checked against the bug it was written for before it was trusted. Pointed at the tool built from the commit before the fix, it exits 1 and names four failures, every one of them `exited 0 and wrote nothing`; pointed at the fixed tool over the same corpus on disk, it exits 0. A gate that cannot fail proves nothing, and this one was made to fail on demand first.

This is not wired into CI. It needs the network, and a job that fails when Maven Central is slow would make a red tick mean two different things. Run it by hand after a change to either ELF engine.

## A check with nothing to catch is not a check that passes

`verify_elf.py` has a check named `check_entries_survive`, for a branch from one function into the first bytes of another. The engines are supposed to leave such a body alone, and for a long time they looked for the branches with one pass that ended at the first bytes in `.text` that would not decode. The check reads them another way, body by body from each described start, so it does not share that blind spot: on five libraries it found fifteen branches landing inside a jump, in outputs every other check had passed.

`verify_elf.py` has a check named `check_functions_survive`, for a hazard that is real and invisible: a function with no FDE of its own, sitting inside another function's described range. In a static glibc binary `_dl_tlsdesc_undefweak` is at `0x463800` inside the FDE at `0x4637f9`; on aarch64 the FDE for `_start` covers `__wrap_main` the same way. Both are reached through a pointer, so neither is a branch target anything can follow, and an engine that fills a moved body's whole range erases them. `_dl_tlsdesc_undefweak` only runs for an undefined weak TLS symbol, so running the program proves nothing either.

The check read eight bytes at every function symbol that was not itself an FDE start. On i386 that is too many: `__x86.get_pc_thunk.dx` is four bytes -- `mov (%esp),%edx; ret` -- and the next function begins immediately after it. `libwebp-imageio.so` for x86 failed on exactly that, with the thunk itself untouched and the four bytes past it holding a trampoline the next function was entitled to. A symbol is now compared over its own length, and never past the start of the next thing the image describes.

Relaxing a check invites the question of whether it still catches anything, so the obvious mutation was tried: make the engine fill each moved body's whole range with `0xCC` instead of writing five bytes of trampoline. It passed. **That proved nothing** -- across all 141 libraries in the corpus, the number of function symbols sitting inside another function's FDE range is **zero**. The corpus has never exercised this check at all; it was written from two binaries that are not in it.

So the case was built. One spare symbol in `libwebp-imageio.so`'s symbol table was repointed to eight bytes inside a 399-byte body the engine relocates, with `st_size` zeroed, and both engines run against the result:

| | verdict |
|---|---|
| the engine as it ships | passes |
| the engine filling each moved range | **`deregister_tm_clones at 0x9ad8 was overwritten`** |

The relaxation is strictly narrower than what it replaced and loses nothing: it shrinks the compared span only when the symbol's own size says it owns fewer bytes, or when another symbol or FDE starts inside the eight. What it gives up is bytes that were never the symbol's to begin with.

## From the smallest library in the corpus to the largest

"Does it handle binaries of every size" is a question with an answer, so here it is measured rather than asserted. The five smallest and two largest libraries of every machine in the pinned corpus, run through the junk engine:

| Machine | Smallest it obfuscates | Largest | Bodies moved at each end |
|---|---|---|---|
| 32-bit ARM | **5,448 B** | 59.1 MB | 1 → 539 |
| i386 | 6,420 B | 83.3 MB | 14 → 94,327 |
| x86-64 | 7,872 B | 80.3 MB | 6 → 100,751 |
| aarch64 | 8,080 B | 76.1 MB | 11 → 35,406 |
| MIPS32 | 130.6 KB | 130.6 KB | 152 (one library) |
| MIPS64 | 150.3 KB | 150.3 KB | 118 (one library) |

Size is not the limit at either end. A 5.4 KB library with one movable function is obfuscated, and so is an 83 MB one with ninety-four thousand. The ARM figure is new: before the four-byte trampoline the smallest 32-bit ARM library the engine took was 38.7 KB.

Below that floor there is nothing to refuse. The two smallest files in the corpus are 1,112 and 704 bytes, both named `libshadowhook_nothing.so`, and both have a `.text` of **zero bytes**. One is turned away for having no `PT_GNU_EH_FRAME` and the other for having no `.ARM.exidx`, which is the correct answer in each case: a file with no code in it records no function boundaries because it has no functions.

What does stop the tool is the machine, not the size. Six of them have no engine of any kind, and every library built for one is refused at every size from 51 KB to 21.7 MB:

| Machine | In the corpus | Why |
|---|---|---|
| ppc64le | 6 | no engine; the junk engine reads x86-64 and i386 |
| riscv64 | 4 | no engine |
| s390x | 3 | no engine, and big-endian besides |
| ppc64 | 1 | no engine, and big-endian |
| ppc (32-bit) | 1 | no engine, and big-endian |
| sparc32plus | 1 | no engine, and big-endian |
| loongarch64 | 1 | no engine |

None of these is an Android ABI, and none is a target the project claims. They are in the corpus because the artifacts that ship Android libraries ship desktop and server ones in the same jar, and refusing them with a reason is the point.

A size in the working range is also no guarantee on its own. Three of the non-Linux `libsnappyjava` builds -- FreeBSD x86, FreeBSD x86-64, SunOS x86 and SunOS x86-64, between 40 and 48 KB -- are refused for structure rather than machine: two have no `PT_GNU_EH_FRAME`, so there is no unwind table to rebuild, and two have no `PT_NOTE`, so there is no spare program header to map new code through.

## What the corpus covers, and what it does not

The pinned corpus is 21 artifacts, 141 libraries, 282 engine runs. The last full sweep: **186 obfuscated and structurally verified, 96 refused with a reason, 0 verification failures.** This line used to read 178, 104 and 0, and the 178 was wrong: the script counted every output as verified and printed the failures further down, and there were three. All three pass now, and the script counts the two apart.

Of those 141 libraries, 79 are built for an Android ABI. **77 of the 79 are obfuscated by at least one engine; 52 by both.** The two that no engine takes hold no executable byte between them:

| Library | ABI | `.text` | Unwind entries | Sized `STT_FUNC` | Why |
|---|---|---|---|---|---|
| `libshadowhook_nothing.so` | arm64-v8a | **0 B** | 0 | 0 | no code at all; the whole file is 1,112 bytes |
| `libshadowhook_nothing.so` | armeabi-v7a | **0 B** | 0 | 0 | no code at all; the whole file is 704 bytes |

Neither is a limitation: a library whose `.text` is zero bytes has nothing to obfuscate, and the tool saying so is the correct answer. **Every Android native library in this corpus that contains a single executable byte is obfuscated by at least one engine, and 52 of 79 by both.**

This table used to have five rows. The other three came out one at a time and what moved each is recorded below, because none of the reasons generalises.

One correction belongs here rather than in a commit message, because it was written into this file and was wrong: the two MIPS `libjnidispatch.so` were described as a gap with no engine behind them. There has been a MIPS junk engine since `elf_mips_junk.cpp` was written, and the sweep takes both -- mips64 at 150,256 bytes of code and mips at 130,556, each obfuscated and each passing `verify_mips.py`. (Until the sweep was corrected, mips64 was in fact handed to `verify_elf.py`, which read it as x86 and passed it without checking anything.) The row saying otherwise predated the engine and was carried forward without being checked against the sweep that was sitting next to it. Only the flattener refuses them, because it has no MIPS engine at either width.

`libimagepipeline.so` is obfuscated now and was not. It is 5,448 bytes of code in eighteen described bodies, and the thing that had refused four of them was the branch scan reading Thumb bytes as ARM: with each body read in its own instruction set, **not one of its eighteen is refused for being entered below the top**, and the junk engine moves two. What stops the rest is unrelated and real -- 6 with an indirect branch or a label table, 6 whose instruction set cannot be established at all, 3 not four-byte aligned, 1 branching outside its own body.

It had also been the one place the word-alignment filter had a real chance of mattering, 3 of 18 bodies being a sixth of the library. Lifting it was tried and all three moved straight to another refusal, two to a label table and one to sitting outside the program's own code section, so the filter stays.

`libsqlitejdbc.so` was the one worth coming back to, and it has been. All seven of its index entries are `EXIDX_CANTUNWIND`, and one of them spans 1,044,616 of its 1,044,684 bytes of code: the index exists only to say "do not unwind here", which is what a C library built without exceptions looks like. Read literally that is one body the size of the library, which nothing can move. Inside such a span there is no unwind contract to break, so the reader now splits it on `.dynsym`'s sized functions and nowhere else -- a span with real rules keeps whatever the table said, because there the table is the authority and a symbol is not. With a pinned seed that is **libtorrent4j 347 to 399 bodies, libopencv_java490 for ARMv7 805 to 1009, and libsqlitejdbc from refused to obfuscated**, with all 27 obfuscatable ARM32 libraries in the corpus still passing `verify_arm32.py` and none failing.

That is narrower than trusting symbols over unwind data generally, which was measured and rejected: It is compiled without exceptions, so `.ARM.exidx` describes 7 functions out of a megabyte of code, while the symbol table sizes 63. Finding functions through symbols instead of unwind data would be a different engine, so the question is what it would buy, and the answer was measured before anything was built:

- Across the 139 images in the corpus, sized function symbols that **no** unwind entry already covers number **31,184, against 2,190,862 that unwind data describes -- 1.4%**. **114 of the 139 images gain nothing at all**, and the images that gain most are s390x and ppc, which have no engine of any kind.
- For `libsqlitejdbc.so` itself: 52 symbols of 48 bytes or more, covering **14,216 bytes of its 1,044,684-byte `.text`, or 1.4%**. The rest of that megabyte is SQLite's own static functions, stripped. Symbol discovery would flip the library's verdict from refused to obfuscated while obfuscating one part in seventy of it.

So symbols do not replace unwind data anywhere the unwind data says anything. They are read only where it says there is nothing to say.

Flattening refuses 50 of the 91 mobile runs, and 61 of the 128 refusals across the whole sweep come from one fact: **there is no 32-bit flattening engine**, so every `armeabi-v7a` and `x86` library is refused by it. Those libraries are not uncovered -- junk injection takes them -- but they get one engine rather than two. What it would take to change that is in [control-flow-flattening.md](control-flow-flattening.md).

## Structural verification (PE)

```powershell
# one pair
python verify_pe.py loop\loop.exe loop\loop.cff.exe

# the whole corpus
python verify_pe.py --suite
```

Checks performed:

1. **PE structure** - section raw data within the file, `SizeOfImage` covers the last section and is `SectionAlignment`-aligned.
2. **`.pdata` validity** - entries sorted ascending by `Begin` (the unwinder binary-searches the table), `End > Begin`, and both the entry and its `UNWIND_INFO` mapped.
3. **Unwind coverage** - every new executable section holding relocated code has at least one `RUNTIME_FUNCTION` entry.
4. **Branch targets** - no direct `E8`/`E9` branch in relocated code lands on a byte that differs from the original image unless that address is a function entry (where the trampoline/stub lives).
5. **RIP-relative operands** - a displacement that moved with its instruction must still resolve to the same absolute address.
6. **Verbatim-copy equivalence** - a body reached by an entry trampoline to a section base was copied, not rewritten, so it must decode to the same program: same instruction count, same mnemonics, same lengths, and every direct branch reaching the *same instruction* -- rebased when the original target was inside the body, unchanged when it was outside. Checks 4 and 5 both skip past a stream that has diverged; this is the one that fails on it, and the only one that catches an intra-function `rel32` copied without adjustment, because such a branch still lands inside relocated code and is therefore "valid" to check 4.
7. **Base relocations** - the tool does not clone `.reloc` entries and relies on its gate to refuse any function that needs one. No byte inside a relocated copy may need a fixup the copy does not have, and the original table may not lose entries. An uncloned fixup is silent on a binary that loads at its preferred base and fatal on every ASLR build that gets rebased.
8. **Data directories** - everything the loader reads before the entry point: directories inside the image, an entry point in an executable section, and a debug record that stays inside its own section. (`SECURITY` is exempt: alone among the sixteen it holds a file offset, not an RVA.)
9. **Chained-split functions** - a function described by several `RUNTIME_FUNCTION`s (a primary plus continuations carrying `UNW_FLAG_CHAININFO`) must be left entirely alone. It cannot move as one block, and relocating the primary copies half a function and fills the rest with junk. Measured against output from before the fix, this flags **52 of the 63** programs the corpus then had; running them on Windows caught **6**. The other 46 had the same damage on a path the test input never walked, which is the argument for a structural gate stated in numbers.
10. **Untouched sections** - no original section but `.text` may change.

Exit code is 0 only when every check passes.

> **The corpus is built, not committed.** Every `binary_test/<name>/` holds `<name>.cpp`; run `build_tests.ps1` to produce the `.exe` + `.pdb` pairs, then `auto_test.py` to obfuscate them. No binary under `binary_test/` is tracked, so what the gates judge is always output of the build in front of you.
>
> It was not always so: the repository used to ship 240 `.exe`/`.pdb` files (81 MB) from a 2025 build, of which only three had sources. They failed the structural checks, could not be regenerated, and nobody could say what they were supposed to test. They are gone; the sources that replace them are deterministic by construction, because `match_check.py` compares stdout.
>
> `create_ObfuGuard_obfu.py` does *not* build the corpus: it obfuscates `x64/Release/ObfuGuard.exe` itself and never walks `binary_test/`.
>
> `--with-source` on `auto_test.py`, `match_check.py` and `verify_pe.py` restricts a run to folders that carry a source. It now matches everything, and stays as the guard that keeps a gate from judging a stray binary.

## Continuous integration

`.github/workflows/ci.yml` has five jobs and **every one of them runs on every push and pull request**. `gh workflow run ci.yml --ref <branch>` re-runs the same five by hand; it does not unlock anything extra.

Four of them used to be manual, and five steps inside the Windows job were skipped on a push, so a commit's green tick and a hand-triggered green tick looked identical while covering different work — the same failure mode this suite exists to catch. Minutes are free on a public repository and the full run is about eleven minutes, so the distinction bought nothing and is gone. Fastest first.

| Job | Runner | Time | What it proves |
|-----|--------|------|----------------|
| `harness` | Linux | ~10 s | The Python tooling byte-compiles, `benchlib.py --self-test` proves the benchmark suite's corpus-discovery rules, `survey_aarch64.py --self-test` proves the aarch64 arithmetic before any image is read, `selftest_verify_pe.py` passes all **31** cases, and the empty-suite gate really fails |
| `portable-compile` | Linux | ~10 s | `pe/` and the parts of `common/` that need no vcpkg library compile under `g++ -Wall -Wextra -Werror`, and `pe_format.h`'s layout `static_assert`s hold |
| `fingerprint-match` | Linux | ~15 s | the same seed over the same input gives byte-identical output on both hosts, for both engines |
| `linux-build` | Linux | ~2 min warm, ~7 min cold | the **whole tool** builds with CMake + vcpkg off Windows, refuses 67 malformed PEs, survives 47 hostile paths/stdins/limits/races, handles or cleanly refuses 14 boundary images, proves `OBFUGUARD_SEED` pins the output, chains both engines over its own output, produces structurally sound output for a PE that ships no PDB, holds up over **24 different seeds** on it, drives all three games through a real pty, proves a switch still reaches every case after its body moves, that a shared library still loads and answers the same, that an aarch64 program and library survive both engines, and that sixty generated aarch64 programs do too |
| `build` | Windows | ~8 min | the full tool builds with MSVC, refuses the same 67 malformed PEs, answers the same 14 boundary images, proves the seed means the same thing under MSVC, chains passes over three binaries, the 77 corpus programs build, both engines run over all of them, both gates judge that output, **3 further seeds** are checked structurally *and* behaviourally, both engines are chained over the whole corpus, and all three games open a real window that is still drawing |

Neither job can run a Windows PE that Linux produced. That is the one question CI does not answer, and `match_check.ps1` on a Windows VM is how it gets answered by hand; doing so once already found a defect every automated gate had passed.

The split between the last two is deliberate. Linux can build the tool and check the *structure* of what it emits, but it cannot run a Windows PE, so it cannot answer whether the output still behaves like the original. Windows answers that. Neither job alone is sufficient and together they cover both questions.

The two fast Linux jobs exist because a 15-minute feedback loop is the wrong tool for a type error. Four of the five compile blockers found while this branch was developed would have been caught by `portable-compile` in seconds.

In the `build` job the obfuscation step is `continue-on-error` with a final "Obfuscation result" step that fails the job. That is deliberate: when one engine fails, the gates still run against whatever the other produced, so a red run still reports something about the output instead of stopping at the first error.

Only folders holding `<name>/<name>.cpp` take part (`--with-source`), so a gate can only ever judge output of that same build, never the committed artifacts.

## Verifying 32-bit ARM output

`verify_elf.py` cannot judge an `armeabi-v7a` library, and the reason is the reason the ARM32 engine exists at all: it looks for `.eh_frame`, and a shipping 32-bit ARM library does not have one. Handed one anyway it would find no unwind information, recover no moved bodies, and report success having checked nothing.

`binary_test/verify_arm32.py` restates the same checks against `.ARM.exidx`:

```bash
python3 binary_test/verify_arm32.py original obfuscated
```

It reads the obfuscated image's `PT_ARM_EXIDX`, pairs each trampoline with the body it points to, and then checks that no byte of a moved body changed except inside a branch the engine was entitled to rewrite, that every direct branch still points where it pointed before the move, that every moved body has an index entry at its new address, that the rebuilt table is sorted, that every prel31 offset resolves where it should when recomputed from the table's own position, that `PT_ARM_EXIDX` covers the table exactly, that each vacated entry is now `EXIDX_CANTUNWIND`, that each trampoline decodes to a load of the right destination with the interworking bit set when and only when the body is Thumb, and that no relocation writes a pointer into a body that moved.

`mobile_corpus.py` picks the verifier by machine, so a mixed download is checked correctly without being told which library is which.

### What it was measured against

A verifier that cannot fail is worth nothing, so four plausible engine bugs were injected one at a time into a correct output and the verifier run on each: an unsorted table, a `PT_ARM_EXIDX` left pointing at the original index, a trampoline with its Thumb bit cleared, and one flipped byte in a moved body. All four were caught, each by the check written for it.

The second of those was not hypothetical. It was a real bug, found by this verifier on the engine's first run: `ElfWriter::file_offset_of` bounds its answer by the size of the file as it was read, so every address in the appended region returned false, the retarget loop broke, and `PT_ARM_EXIDX` went on naming the old table. The engine reported 39 relocated bodies and wrote an image whose index described none of them. The lookup goes through the section list now, and the writer fails loudly rather than breaking out of the loop.

## Running 32-bit ARM output, not only reading it

Every check above is structural. Structure is not behaviour, and on this engine the gap between them was a segfault.

With all the structural checks passing and the whole `armeabi-v7a` corpus verified, an `armhf` build of busybox was obfuscated and run under `qemu-arm`. It printed `hello` and then crashed on everything else: `sha256sum`, `sort`, `awk`, `gzip`, all of it, signal 11. The verifier had said every check passed, and it was right about everything it checked.

Bisecting with `OBFUGUARD_ARM32_MAX_MOVES` narrowed it to the fourth body moved, 28 bytes at `0x17f24`, whose second instruction is `bl #0x9e510`. A `BL` immediate is relative to PC. The engine had checked that the new address could still reach the old target -- and then copied the bytes unchanged, so the branch kept its old displacement and called something about 790 KB from the function it meant. That check establishes the branch *could* be re-encoded and does not re-encode it.

Branches out of a moved body are now assembled again for the new address and verified instruction by instruction. The verifier gained the check that would have caught it: every direct branch in a moved body has to point where the same branch pointed before. Reverting one branch to a stale target in a working output is caught with `the branch at offset 18 ... went to 0x12560 and now goes to 0x13560, 4096 bytes from where it should`.

### What the behavioural test covers

Seventeen workloads through both copies of busybox under `qemu-arm` -- hashing, sorting, `awk`, `sed`, `gzip`, `tar`, `dd`, shell arithmetic -- comparing stdout, stderr and exit status. All seventeen are identical, where before the fix sixteen of them were signal 11.

That the program survives is not by itself proof that the moved code ran. Tracing the `sha256sum` run with `qemu-arm -d in_asm` and filtering for addresses in the appended region shows execution entering it at ten distinct addresses across four of the relocated bodies -- `0x160050` among them, which is the body at `0x17f24` whose branch caused the crash.

### Why this is not a CI gate

It needs an `armhf` binary and there is no cross-compiler on the development host, so the sample is downloaded from Ubuntu ports and pinned by sha256. CI has no network for it. `selftest_arm32_synthetic.py` is the gate instead: it builds its own ARM32 image out of hand-encoded Thumb and needs nothing from outside. It is a narrower test, and it is the one that can run on every push.

### A limit worth naming

A C program compiled without exceptions has almost no `.ARM.exidx`. The `armhf` build of `gzip` has exactly one entry, so the engine refuses it and says so. This is not a defect in the engine; it is what the format records. Android native libraries are overwhelmingly C++, which is why the same measurement over 39 shipping `armeabi-v7a` libraries finds 419,317 entries.

## Two build systems, one list of files

`selftest_build_parity.py` compares the sources in `CMakeLists.txt` against those in `ObfuGuard/ObfuGuard.vcxproj`, both directions, and checks that every file either one names is in the tree.

It exists because the 32-bit ARM engine was added to `CMakeLists.txt` and not to the project file. It built clean on Linux, passed every gate, ran against three dozen shipping libraries, and broke the Windows build with `LNK2001: unresolved external symbol ... elf_arm32_inject_junk` -- a definition that was sitting in the repository the whole time, in a file Windows was never told to compile.

The check takes seconds and needs no compiler, so it runs in CI before anything that does. Removing the three ARM32 sources from a copy of the project file reports all three by name and exits 1.

## A prologue that ends on a call

`binary_test/selftest_cff_prologue_call.py` builds an x86-64 program whose functions end their preserved prefix on a direct `call`, flattens it, and runs it.

The shape is written in assembler with the CFI rules placed by hand, because no compiler on a Linux build host reliably emits it. gcc puts a rule in the epilogue, which pushes the last rule to the end of the function and takes it past the depth the engine accepts; clang usually stops after the prologue, which leaves the call as the last thing preserved. The Android libraries that exposed this are clang's.

It is run rather than read. With the prologue copied verbatim, as the engine did before, the program segfaults before writing a byte -- `rc=-11`, empty output -- against six lines and `rc=0` when the prefix is repaired. Ten library builds in `selftest_elf_shared.py` all passed while this was broken, which is why the gate exists separately.

## Running i386 output, not only reading it

i386 runs natively on an x86-64 kernel, so unlike `armeabi-v7a` there is no emulator between the test and the answer.

`selftest_i386_pic.py` assembles a small i386 program with the assembler, links it `-nostdlib` with raw syscalls, runs it, obfuscates it and runs it again. Every function in it obtains its own address the way clang does -- `call` to the next instruction, `pop`, then an add -- and uses the result to find its own message. A body moved without correcting that add produces a pointer that is wrong by the distance moved, and the program writes nothing. That is what it does with the repair removed, and the test reports the difference.

The host needs no clang, no 32-bit libc and no emulator: `gcc -m32 -c` and `ld -m elf_i386` are enough, and both ship with ordinary binutils on an x86-64 machine.

`selftest_elf_shared.py --cflags=-m32` points the exhaustive library-call rig at i386. That one does need 32-bit libc to link its driver; where it is absent the test says it did not run and exits nonzero, so a missing toolchain cannot be mistaken for a pass.

Beyond the gates, the i386 engine was measured against Debian's `xz` and `liblzma.so.5`: nineteen workloads, output and exit code compared byte for byte, obfuscating the library and the executable separately. All nineteen matched in both cases. The inputs are generated once with a fixed seed -- an earlier version of that rig made them from `/dev/urandom` on every run and reported eleven differences that were entirely its own.

## A trampoline that holds an address is wrong in a shared library

Found while building the MIPS engine, and present in the 32-bit ARM engine since it was written.

Both engines left a jump behind at the address a body moved from, and both wrote the body's new **link-time** address into it. Every Android `.so` is `ET_DYN`: the loader maps it at a bias of its choosing and adds that bias to every address in it. A jump naming `0xdf000` goes to `0xdf000`, not to `bias + 0xdf000`, and nothing fixes it up -- the word sits in `.text` and no relocation covers it. Measured on an obfuscated `armeabi-v7a` library: 213 trampolines, 213 absolute addresses, **0 of them relocated at load time**, in an image whose `e_type` is `ET_DYN`.

Every structural check passed on that output, and was right about everything it checked. What no check did was run it somewhere other than where it was linked.

### Why it was not caught

`selftest_arm32_synthetic.py` builds an `ET_DYN` image and never executes it. The behavioural evidence for the ARM32 engine was an `armhf` build of busybox, which is a fixed-address executable: there the link-time address is the run-time address and the trampoline is correct. The bug is invisible in exactly the kind of program that was used to look for it.

The MIPS engine had the same shape, and the first version of its synthetic test had the same blind spot -- an `ET_EXEC` image that ran perfectly after obfuscation. Declaring the same bytes `ET_DYN` turned a clean run into `rc=-11`.

### What replaced it

Neither engine can name an address, so both compute one.

| | before | after |
|---|---|---|
| ARM32 Thumb | `LDR.W PC, [PC, #0]` + address, 8 bytes | `LDR.W IP, [PC, #4]` / `ADD IP, PC` / `BX IP` + distance, 12 bytes |
| ARM32 ARM | `LDR PC, [PC, #-4]` + address, 8 bytes | `LDR IP, [PC, #0]` / `ADD PC, PC, IP` + distance, 12 bytes |
| MIPS | `lui` / `ori` / `jr $at` + address, 16 bytes | `lui` / `ori` / `addu $at, $at, $t9` / `jr $at` + distance, 20 bytes |

A distance between two points in one image is the one thing a load bias does not change. On ARM the program counter supplies the other end, and `IP` is the register AAPCS reserves for exactly this. On MIPS there is no PC-relative form to use, so the trampoline adds `$t9`, which position-independent MIPS guarantees holds the callee's address -- the same guarantee the body's own `$gp` arithmetic already depends on. A body that something enters by a direct branch rather than through the GOT has no such guarantee and is now refused in a relocatable image.

A plain relative branch would have been shorter and does not reach: Thumb's `B.W` spans 16 MB and `libpytorch_jni.so` would need 108 MB.

### What it costs

The first answer was twelve bytes everywhere, and that cost bodies of 8 to 11 bytes -- 4,399 of the 410,182 index entries in the 32-bit ARM corpus, 1.07% -- and two libraries entirely. The second answer costs nothing: a relative branch is four bytes and reaches whenever the appended region is within 16 MB, which in a library of ordinary size it always is, and the twelve-byte form stays for the rest.

| | `libsqlcipher.so` bodies moved | 33 ARM images |
|---|---|---|
| eight-byte absolute, before today | 213 | 27 verified, 6 refused -- every output broken under a load bias |
| twelve-byte computed | 199 | 25 verified, 8 refused |
| four bytes where it reaches | **256** | **28 verified, 0 failing, 5 refused** |
| plus splitting code the index never described | 256 | **31 verified, 0 failing, 2 refused** |

### Why the record matters

The 27 that the twelve-byte form replaced were not 27 working libraries. They were 27 that passed every structural check and would have crashed the moment a loader put them anywhere but where they were linked. Trading two of them for correctness was the right trade; keeping both by measuring the reach before paying for it was better still, and the only reason the second answer was looked for is that the first one's cost had been written down.

### The gate that would have caught it

`binary_test/selftest_arm32_run.py` builds a position-independent `ET_DYN` ARM32 image -- six Thumb functions, each finding its message through a PC-relative `ADR` and called through a PC-relative `BL` -- runs it under `qemu-arm`, obfuscates it, and runs it again. Putting the old absolute trampoline back makes it fail with signal 11 and no output.

## Running 32-bit MIPS output, not only reading it

`binary_test/selftest_mips_synthetic.py` is the only ELF gate that executes what the engine produced. It builds a MIPS32 little-endian program, runs it under `qemu-mipsel`, obfuscates it, runs it again, and requires the same six lines and the same exit code.

There is no MIPS cross-compiler on the build host or on a GitHub runner, and none is wanted: keystone assembles the instructions and the script writes the ELF header, the three program headers, `.eh_frame`, `.eh_frame_hdr` and the six section headers around them. What is tested is the engine, not a toolchain's habits.

Three things had to be fixed before it worked, all of them keystone's conventions rather than the engine's: `li` of a value over 16 bits silently becomes two instructions and moves everything after it, so every operand in the generated program is a fixed-width form; keystone fills delay slots itself, so no `nop` is written; and `jal label` expands into the position-independent call sequence, which needs a `$gp` the program never sets up, so calls go through `lui`/`ori`/`jalr $t9` instead — which is also the convention the engine depends on.

### What the test covers that the corpus cannot

The MIPS library in the corpus has 161 functions holding **1,576 PC-relative branches that stay inside their own body, exactly 1 that leaves one, and no `j` or `jal` at all**. Of the 152 bodies the engine moves, **1,249 branches, every one of them internal**. An internal branch needs no repair, so a corpus run that passes says nothing about the two paths where the engine actually rewrites or has to reason about an instruction.

So the synthetic image ends each function with a jump out of itself to a shared epilogue that no FDE covers and that therefore never moves — through `beq` in half of them and `j` in the other half.

### Three deliberate breakages, and what caught them

| Breakage | `verify_mips.py` on the real library | the synthetic test |
|---|---|---|
| the relative branch is not re-encoded | **passed** | caught: output reordered and truncated |
| `j` treated as if it were relative | not reached | caught: SIGSEGV after two lines |
| the trampoline's low half dropped | caught: jumps outside the appended region | caught: SIGILL, nothing written |

The first row is the reason the second column exists.

### Four images, not one

The gate builds its program four ways: o32 and n64, each as `ET_EXEC` and as `ET_DYN`. Two things change what the engine writes and each has a wrong answer that still runs.

| mutation | 32-bit ET_EXEC | 32-bit ET_DYN | 64-bit ET_EXEC | 64-bit ET_DYN |
|---|---|---|---|---|
| the relative branch is not re-encoded | caught | caught | caught | caught |
| `j` treated as if it were relative | caught | n/a | caught | n/a |
| the trampoline's low half dropped | caught | caught | caught | caught |
| the trampoline names an address | passes | caught | passes | caught |
| `daddu` written as `addu` | passes | passes | passes | **caught** |

The last row is why the fourth image exists. `addu` adds the low 32 bits and sign-extends; qemu maps an n64 `ET_DYN` image above 4 GB, so there and only there the two differ.

One mutation that was tried and proved vacuous: writing the 8-byte FDE pointer as four. The output was byte-for-byte identical, because the field's upper four bytes already held the sign extension a negative distance needs. The engine writes all eight regardless, which is correct whichever way the body moved; this image simply cannot tell the difference.

### What verify_mips.py checks

Each moved body against the body it came from: that the sixteen bytes left behind are a `lui`/`ori`/`jr $at`/`nop` trampoline naming an address in the appended region and touching no other register; that the new FDE covers the same length; that the copy decodes end to end; that it keeps no indirect jump through anything but `$ra` or `$t9`; that every branch names the same place, moved with the body if it pointed inside it and unmoved if it pointed out; that no `j` or `jal` changed 256 MB region; that the rebuilt search table indexes every FDE and is sorted; and that nothing in executable memory changed outside a trampoline.

Two of its own first readings were wrong and the engine was right: a branch into the body's own interior is supposed to move with the body, and the rebuilt header's table is `DW_EH_PE_datarel`, measured from the section rather than from the entry. Read as `pcrel` the addresses are plausible and sorted and every one of them is 12 to 24 bytes past the function it names.

