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

The structural check exists because the behavioural one is blind to the two defects that actually break obfuscated binaries in the field: relocated code with no `RUNTIME_FUNCTION` entry (fatal only when an exception or stack walk crosses it), and a branch that lands on a byte the obfuscator overwrote — the five bytes of a jump in junk mode, the whole span in flattening, which still pads (fatal only when that branch is taken). Both hide in code a smoke test never reaches, so a green `match_check.py` alone is not evidence of correctness.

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
├── crafted_pe.py               # builds a PE32+ one instruction at a time, for the six below
├── selftest_pe_frame.py        # flattening a frame, over the frames no compiler writes
├── selftest_pe_branches.py     # a branch that cannot be encoded costs its function, not the run
├── selftest_pe_inbound.py      # a body nothing goes into, wherever that something is
├── selftest_pe_duplicates.py   # two exception entries at one address, in both orders
├── selftest_pe_junk_body.py    # a move costs the five bytes of the jump and nothing else
├── selftest_pe_junk_names.py   # the added section is named after nothing already there
├── stress_linux.py             # hostile paths, output dirs, stdin, limits, races
├── stress_synthetic_pe.py      # legal PEs built to sit on the tool's limits
├── stress_chained.py           # obfuscate the tool's own output, both orders
├── selftest_determinism.py     # OBFUGUARD_SEED must pin the output
├── sweep_seeds.py              # every gate again, under many different seeds
├── chain_corpus.py             # both engines chained over the whole corpus
├── github_corpus.py            # released binaries fetched from GitHub: Rust, C, C++, Go, two MSVC PEs, one Mach-O
├── selftest_obfuscate_both.py  # the one option runs both engines, flattener first, leaving one file
├── selftest_windows_cases.py   # a program whose work is in its DLLs, and one with a window, on a real Windows guest
├── selftest_terminal_games.py  # the games' terminal interface, through a pty
├── verify_elf.py               # structural verifier, ELF (x86-64, aarch64)
├── verify_arm32.py             # structural verifier, 32-bit ARM (.ARM.exidx)
├── verify_arm64_cff.py         # walks a flattened aarch64 body and its original side by side
├── verify_arm32_cff.py         # the same for flattened 32-bit ARM output
├── verify_mips.py              # structural verifier, MIPS at both widths
├── verify_mips_cff.py          # the same for flattened MIPS output
├── verify_i386_cff.py          # the same for flattened i386 output
├── selftest_mips_cff.py        # a hand-built MIPS image, flattened and run under qemu
├── selftest_i386_cff.py        # a hand-built i386 image, flattened and run
├── selftest_elf_unwind.py      # an exception raised in a flattened library, caught outside it, four machines
├── attack_elf_cff.py           # puts a flattened body's original control flow back, and says how much came
├── selftest_elf_opaque_state.py # the attack against both builds: all of the plain one, none of the defended one
├── ghidra/measure_difficulty.py # how much harder Ghidra finds the output, measured rather than claimed
├── ida/measure_ida.py          # the same measurement from IDA Pro, so the claim does not rest on one decompiler
├── selftest_arm32_synthetic.py # a hand-built ELF32 ARM image, no toolchain needed
├── selftest_arm32_neighbours.py # a second function beginning inside the jump over the first
├── selftest_arm32_cold_entry.py # a described range entered below its top, which then unwinds
├── selftest_arm32_shapes.py    # shapes both 32-bit ARM engines have to get right, and 46 kinds of damage
├── sweep_arm32.py              # clang- and gcc-built 32-bit ARM programs, all of them throwing, in all three modes
├── selftest_elf_redzone.py     # the x86-64 dispatcher must keep its state where the body keeps nothing
├── selftest_i386_pic.py        # an i386 program that computes its own address, run before and after
├── selftest_elf_jumptable.py   # a switch must still reach every one of its cases
├── selftest_elf_scan.py        # branches past data in .text, and the memory finding them takes
├── selftest_elf_shared.py      # a .so must still dlopen and answer the same
├── selftest_elf_aarch64.py     # both engines on aarch64, and the refusals
├── selftest_arm64_cff.py       # twelve shapes the aarch64 flattener has to take, and twelve kinds of damage
├── survey_aarch64.py           # the engines' arithmetic, before any image is read
├── sweep_elf.py                # both ELF engines over programs of the machine it runs on
├── sweep_aarch64.py            # sixty generated aarch64 programs, eight shapes and an interpreter
├── sweep_libraries.py          # real shared libraries, flattened and then actually called into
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

It does not hold a list of which gates exist. It globs `selftest_*.py` and `sweep_*.py`, and a file it finds that is not in its `how_to_run` map stops the run instead of being skipped, so adding a gate forces a line saying what arguments it takes. That is the whole reason it exists: a commit went out that broke the MSVC build, a gate had been saying so since the first time that happened, and the thirteen gates run by hand before pushing did not include it. Five red CI runs followed, every one of them the same unresolved external.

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

Fifty-one gates, one after another. `run_gates.py` prints each gate's own seconds as it goes. `sweep_elf.py` was the long one, seven and a half minutes of CI, because `echo`, `head`, `wc` and `sort` are one eleven-megabyte program under four names where coreutils is built that way, and it did that one four times. It tells programs apart by the file now, and puts several through at once with `--jobs`, as `sweep_arm32.py` does.

A gate that cannot run says so and is counted apart, which is right on a machine missing a toolchain and wrong on CI, where the job installs everything the gate asks for first. So the workflow treats `skipped:` from those gates as a failure. That rule found its first dead gate immediately: `selftest_workflow_yaml.py` had been skipping locally for want of PyYAML, in runs that otherwise read as twenty passes.

## Scripts

Paths are **repo-relative**. Override the tool:

```powershell
$env:OBFUGUARD_EXE = "D:\build\ObfuGuard.exe"
```

Default: `<repo>\build\Release\ObfuGuard.exe`.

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

### The crafted-PE gates

Six gates build PE32+ images one instruction at a time, around a shape no compiler was asked to produce; four of them share `binary_test/crafted_pe.py`, as `stress_synthetic_pe.py` does. They have the same spine: the unusual function must be either transformed correctly or left alone with a reason in the report, every ordinary function in the image must still be transformed — a tool that refuses the whole file is not being careful — and every function is called before and after and has to give the same answers. On x86-64 Linux the images are also run: they import nothing, so the test maps them away from their preferred base, applies the relocations the way the loader would, and calls in. Elsewhere only the bytes are checked, and the gate says so.

#### `selftest_pe_frame.py`

Flattening a function with a stack frame means making the frame sixteen bytes bigger, and everything that says how big it is has to change together: the `sub rsp` at the top, every `add rsp` on the way out, each operand reaching above the frame, and the unwind codes that describe all of it to Windows. Nineteen cases, one unusual frame each among seven that are not: a home-space operand after the frame is given back, branches after it is gone and into code after it is gone, a function that can return before it has one — what a compiler makes of `if (!p) return 0;`, whose branch sits in front of the first push and gets four bytes longer in the copy — a push in the middle of a body, a displacement AVX-512 stores divided, an instruction reached both with the frame and without it, and an `UNWIND_INFO` with 255 codes in it. The build this started from fails sixteen of the nineteen.

```bash
python3 selftest_pe_frame.py ./build/ObfuGuard
```

#### `selftest_pe_branches.py`

A flattened body goes to a section of its own, megabytes from where it was, so a branch leaving it for an address that did not move has that much further to go and the short form reaches 127 bytes. Most conditions have a long form; `loop`, `loope`, `loopne` and `jrcxz` do not. All sixteen conditions, the four without a long form, and the rest. A function whose branch has a long form has to be flattened, one whose branch has not has to be left where it was with a reason, and either way the rest of the file has to come through — the pass that widens branches used to skip the ones whose target it could not find among the functions being moved, which are exactly the ones that need it, and the run then stopped with nothing written. The build before the fix fails twelve of the thirteen cases.

```bash
python3 selftest_pe_branches.py ./build/ObfuGuard
```

#### `selftest_pe_inbound.py`

A `victim`, seven ordinary functions, and one more that goes into the middle of the victim from a place the inbound gate used to miss: a function on the name blacklist, one under five bytes, a leaf the exception table does not list, another executable section, behind a constant kept among the instructions, and a reference that is not a branch at all. The victim has to stay where it is in both engines, with a reason; the rest have to move. The build this started from fails eleven of its twelve cases.

```bash
python3 selftest_pe_inbound.py ./build/ObfuGuard
```

#### `selftest_pe_duplicates.py`

Two entries of the exception table that start at the same address, in both of the orders they can have in the file. What is moved has to be the same for the two — the tool used to sort by `Begin` alone, a sort may leave equal elements in any order, and the C++ libraries of the two hosts leave them in different ones — the function described twice has to be left alone with a reason, and for every address the old table had an answer for, the new one has to give the same answer when searched the way Windows searches it. Nine shapes, eight with the pair in both orders and one more that no table can serve. The build this started from writes nothing at all for eight of them. `--write` emits one of the images, so a run on Linux and a run on Windows can be compared byte for byte, which one machine cannot show.

```bash
python3 selftest_pe_duplicates.py ./build/ObfuGuard
python3 selftest_pe_duplicates.py --write image.exe
```

#### `selftest_pe_junk_body.py`

An image with a function hidden inside another's `RUNTIME_FUNCTION` range: no entry of its own, reached only through a pointer, so no scan for branches finds it. Four questions of the junk engine — the hidden function still has its bytes and still answers when called through its pointer; every ordinary body is still moved, because refusing everything would pass the first question; an absolute address in the first five bytes of a body, after them, or running into them from in front never leaves a jump the loader will write over; and `verify_pe.py` says no to an output with the filler put back.

```bash
python3 selftest_pe_junk_body.py ./build/ObfuGuard
```

#### `selftest_pe_junk_names.py`

The section the junk engine adds must be named after nothing, and after nothing already in the image. Four questions: the names come from a fixed list whatever the program; a name the input already holds is stepped over and the section that has it keeps its bytes; a second pass over the tool's own output gets a name of its own and what comes out still answers; and symbols change nothing — the same binary with its PDB and without it gets the same section table. The last needs a PDB and only the Windows build reads one, so it takes `binary_test/<name>/<name>.exe` wherever the `.pdb` is beside it, or whatever `--with-pdb` names; on Linux it answers that question with a note.

```bash
python3 selftest_pe_junk_names.py ./build/ObfuGuard [--with-pdb a.exe b.exe ...]
```

### `selftest_elf_redzone.py`

The ELF x86-64 dispatcher writes sixteen bytes below `rsp` on every edge between blocks, and the ABI gives those bytes to the function: signal handlers keep off them, which is exactly why a frameless leaf puts its locals there. Over the corpus 298 of the 10,273 bodies the engine had flattened name bytes it was writing to. Nothing about that output looks wrong — every address mapped, every branch landed, the verifier passed, and the program returned a different number.

Two halves. Eighteen assembly shapes, one per way of using those bytes, each saying whether the engine is entitled to take it: some leave room and must be taken, in some the room cannot be shown and they must be left alone. And a few hundred generated leaves with small local arrays, at five optimisation levels, without the stack protector — which would otherwise give every one of them a frame and hide the whole class.

The assembly also carries the other things a reordered or moved body can get wrong at its edges: a `loop`, which capstone does not call a jump; a last instruction that lets control run on into the next function; and a branch back into the bytes the jump took.

On the shipped build twelve shapes answer differently and three never return. On this one every function answers what it did before. Breaking the fix nine ways, eight are caught. It runs what it builds, so it needs an x86-64 Linux host with gcc and skips anywhere else.

```bash
python3 selftest_elf_redzone.py --tool ./build/ObfuGuard
```

### `selftest_arm32_cold_entry.py`

A described range entered below its first instruction, which then unwinds — the shape the junk engine's interior-entry gate exists for, and the only gate here that produces it. Not a function called in its middle: a cold fragment. A function is split, the cold half gets an `.ARM.exidx` entry of its own and looks like a small function, and control reaches it by a branch at whatever offset that branch names, carrying the frame the hot half established. So the branch is written in assembly, because that is the only way to put a second described range in the middle of one function's control flow.

Measured: lift the interior-entry gate and leave the rebuilt index saying `EXIDX_CANTUNWIND` over the range a moved body left, and this aborts with `terminate called after throwing an instance of 'int'`. Every structural check passes on that image, and nothing else in the suite notices.

### `sweep_arm32.py`

What `selftest_arm32_synthetic.py` and `selftest_arm32_run.py` cannot cover: their images are hand-encoded Thumb, so they hold the shapes somebody thought to write. A compiler emits shapes nobody chose — literal pools in the middle of functions, constants completed by adding the pc, tail calls, switch tables, `it` blocks — at four optimisation levels and in both instruction sets. Every program throws through functions being moved and catches outside them, so a rebuilt `.ARM.exidx` that is well formed and wrong shows up as a wrong answer or a `terminate` rather than passing a structural check. Each one goes through `--cff`, `--junk` and `--obfuscate`, runs under qemu, and is read by the verifier that belongs to what was done to it; the combined output is read against the flattened one, which is what the junk engine was given.

Sixty programs are built by clang and every third of them by g++ as well. g++ describes a function in `.ARM.exidx` only when something could unwind through it, so of a program of arithmetic it describes nearly nothing; clang with `-funwind-tables` describes all of it, and that is what an Android library looks like. Needs an ARM32 cross-compiler and qemu-arm, and skips rather than passing quietly without them. Without clang it goes on with g++ alone and says so.

Every program also has an interpreter in it: a loop over byte code that goes from one operation to the next with `goto *table[op]`. Where such a jump leads is in no instruction, and for a while this engine took it for a return, concluded that nothing the function was holding was wanted any more, and kept its state in the register the table was in. The program crashed and the verifier, which made the same assumption, had nothing to say about it. Six real libraries had been read and sixty generated programs had been run without showing it. The small interpreters show it in 10 of 40 programs in each instruction set, all of them at `-O1`.

### `selftest_arm32_shapes.py`

Twenty functions written by hand, assembled once as Thumb and once as ARM, and called over 24 inputs. Fifteen of them have something in them that a flattener gets wrong easily: one comparison that two branches use, a value kept in `r12` from the first block to the last, code that reads its caller's flags, a literal pool between two blocks, an address made from the pc, a constant added to its own address, a `tbb`, a cold part that comes back into the middle, a tail call, a `goto` through a table of labels. Those fifteen have to be taken apart. The other five cannot be and have to be left alone: in one every register is in use, in one every block wants the carry of the one before, in two what a label goes on using is in the only register there would be, and in one a `tbb` finds its table through `r2`. Where a `tbb` goes is measured from itself whichever register says where its table is, so a copy of one goes somewhere else. The engine took that for a jump that leaves, until `libjingle_peerconnection_so.so` was read back. The same program goes through the junk engine, and through both again with forty megabytes of nothing between its code and what they add, because from there the jump at the top of a body is a longer one that goes through `r12`.

Then the output is damaged, 30 ways for the flattener and 16 for the junk engine: an arm of the dispatcher that leads to the wrong block, a branch on the opposite condition, a distance left as it was, an index entry that describes nothing, flags handed across the dispatcher. `verify_arm32_cff.py` or `verify_arm32.py` has to object to each, and where the damage can show when the program runs, it has to show, or it would prove nothing.

```bash
python3 selftest_arm32_shapes.py --tool ./build/ObfuGuard
```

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
| **a function split by chained unwind** | one function described by two `RUNTIME_FUNCTION`s, the second chained to the first. Neither range may be touched: the function cannot move as one block, and moving half of it hangs the program. This is the regression for the bug found by running Linux-built output on Windows |
| one function | the smallest input either engine can act on |
| 2 000 / 20 000 functions | every body goes in one section now, so this is about the exception directory and the layout rather than `PE_MAX_SECTIONS`; the cap still has to hold for the two sections a run does add |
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

Every other suite hands the tool a PE a compiler made. This one hands it a PE *the tool* made: an `.og0` holding every relocated body, a rebuilt exception directory in `.0Pdata` rather than `.pdata`, and a jump where each moved function's entry used to be with the original instructions still behind it. Nothing in the corpus looks like that, and it is the one input shape the tool is guaranteed to meet in the field, because people chain passes.

| Chain | Outcome | Why |
|-------|---------|-----|
| `cff -> cff` | refused | `.0Cff` already exists; the image is already flattened |
| `cff -> junk` | output | junk mode relocating bodies that flattening rewrote |
| `junk -> cff` | output | flattening bodies junk mode moved into a section of their own |
| `junk -> junk` | either | sound output or a refusal, never unsound output |
| `cff -> junk -> cff` | refused | a third pass hits the `.0Cff` guard |
| `junk -> cff -> junk` | either | the same question as `junk -> junk`, one pass later |

```bash
python3 stress_chained.py ./build/ObfuGuard
```

`either` is the honest expectation for a second junk pass and not a weakening. The two chains that end in one used to be `refused`, for a reason that no longer holds: the first pass spent the section budget, so a second had nowhere to put anything, and packing every body into one section gave that budget back. Refusing anyway would be wrong, because after one junk pass `.text` still holds every function the pass did not move, and those are real work. What the second pass may not touch is the bodies the first one relocated, and that is enforced directly, by refusing to relocate anything outside the primary code section, rather than by running out of sections.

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

The seed means the same thing on both hosts, and the `fingerprint-match` job proves it: `linux` and `build` each obfuscate the same committed PE with the same seed, publish a SHA-256 per engine, and that job fails the build if they disagree. It is a gate rather than two numbers in two logs because the hosts disagreed twice, for unrelated reasons, and neither showed up any other way:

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

It finds the window by its registered class, **not** by `MainWindowHandle` — these are console programs that also open a window, and that handle is the console's; using it captures a console window and reports a blank game. Then it posts keys at the real window procedure and reads pixels back **off the window's own DC**, not off the screen: on a machine with no monitor attached the screen reads back black, and a blanked monitor and a dead renderer look identical through `CopyFromScreen`.

Requirements per binary: the window exists with the class and title the source names, more than one colour in it, pixels that change between grabs, and `WM_CLOSE` honoured with exit 0. Verified by mutation: a corpus program wearing a game's name fails on "the process exited before showing one".

### `match_check.ps1`

The behavioural oracle on a machine with no Python. Same comparison as `match_check.py` -- exit code, stdout and stderr, byte for byte, over every input, with Windows crash codes named -- in PowerShell 5.1.

```powershell
powershell -ExecutionPolicy Bypass -File match_check.ps1 `
    -Root C:\corpus -SharedInput C:\corpus\input.txt
```

This exists because of an asymmetry that cost real bugs. Linux can build the tool and check the **structure** of its output, and cannot run a Windows PE at all. So Linux-built output had never been executed anywhere. Carrying it to Windows and running this script found six corpus programs that hung or fell silent while passing every structural gate -- a function split across chained `.pdata` ranges, relocated half at a time. See the `function_split_by_chained_unwind` case in `stress_synthetic_pe.py` for the regression that now pins it.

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
.\ObfuGuard.exe --cff target.exe     # or --junk, or --obfuscate for both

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
python3 binary_test/sweep_elf.py --tool ./build/ObfuGuard --engine both --jobs 4 <binaries...>

# a switch must still reach every one of its cases
python3 binary_test/selftest_elf_jumptable.py --tool ./build/ObfuGuard

# a .so must still dlopen and answer the same
python3 binary_test/selftest_elf_shared.py --tool ./build/ObfuGuard
```

`verify_elf.py` is the structural half, written before the engine it judges: untouched sections byte-identical, an FDE at every moved body's new address, a sorted search table that goes on counting what it contains, no relocation pointing into a body that moved, every direct branch in relocated code landing on a mapped address, the branches of every original function landing on bytes that were not overwritten, and every `STT_FUNC` symbol still holding its first eight bytes. `check_state_is_apart` reads the dispatcher's slot back out of its own save sequence and holds it against what the original body does below `rsp`, so a flattened body's state is checked on every verified output and not only on the shapes `selftest_elf_redzone.py` builds. It refuses a machine it cannot read rather than passing it: `mobile_corpus.py` had been handing it mips64, which it read as x86, found nothing to check in, and passed. That last one exists because an engine once filled a moved body's whole FDE range, and an FDE's range is not a promise that it holds one function.

`sweep_elf.py` re-runs and re-reads each binary, because the ELF work has already produced defects only one of those could see: a mis-sized displacement every structural check passed and the processor rejected, and a cold fragment that ran fine until something jumped into the middle of it. It compares behaviour using two copies under the same basename in different directories, so a program that prints `argv[0]` — `grep` does — does not report its own name as a difference.

Over 350 programs out of this machine's `/usr/bin` the hard part turned out to be not comparing the two runs but knowing when the comparison means anything, and three kinds of program had to be taken out of the verdict before a real failure could be seen among them. A program that does not agree with itself is not evidence either way: `mcookie` prints a random number, `free` prints how much memory is in use, `lshw` and `filan` and `coresched` and `lsclocks` report whatever the machine is doing at the time. The original is therefore run twice before the output is run at all, and once more afterwards if the two disagree, because a quantity that moves every few seconds -- `fastfetch`'s uptime, `gnudf`'s free disk -- will sit still across two runs and move across the third. The second of the two reference runs is of a copy padded with zeros to the obfuscated file's length, because growing the file is the one difference the engine cannot avoid making and `gnudu` prints the size of its own directory. And a program that never stops printing is stopped: `devnag` prompts `input file: ` forever when its standard input is already at end of file, two and a half gigabytes in five seconds, which captured into memory is enough to have the whole sweep killed; `cacademo` is the other one. With all three in place the sweep over those 350 programs reports **0 failing with junk injection, 47 of them the question cannot be asked of, and 0 failing with flattening, 107 with nothing eligible and 27 unaskable.**

The last two exist because passing is cheap in the wrong way. A jump table rebuilt at the wrong base still starts, still runs `main`, and answers correctly for every case the program happens to take, so `selftest_elf_jumptable.py` builds switches whose every case *is* exercised and compares whole output rather than an exit code. A library damaged in a way the loader tolerates still opens and still answers most calls, so `selftest_elf_shared.py` `dlopen`s it the way a program would and calls every export across its whole input range.

Seven shapes go through that rig, and the seventh is built with `--build-id=none -fcf-protection=none` so that it has no `PT_NOTE` at all — which is what musl's toolchain and the BSD ones emit, and what 17 runs over the measured corpus were once refused for. With no note segment to spend, the only way the output can say where the appended code is mapped is to move the program header table into the region and add the entries there, so this is the shape that exercises that path. It is checked three ways rather than one: the input is refused outright if the compiler kept a `PT_NOTE`, since the shape would then be the ordinary path under a second name; the output's `e_phoff` has to differ from the input's, or no table moved; and then the library is `dlopen`ed and called across its whole input range like every other shape, because a table the loader cannot find is a library that does not open. Against the build before the move existed, those two pairs fail with "no `PT_NOTE` to convert" and the rest pass.

Two more scripts build the wide corpus rather than check it: `generate_corpus.py` writes 200 large, varied programs into `binary_test/generated/` — 60 to 1200 functions each, frame sizes spanning `UWOP_ALLOC_SMALL` to `UWOP_ALLOC_LARGE`, jump tables, vtables, funclets, ICF-foldable twins — kept out of `binary_test/*/` so every gate's directory scan does not grow by two hundred. `build_generated.ps1` builds them with MSVC in parallel, one working directory per build, because two hundred programs at three to five seconds each is a quarter of an hour serially -- it needs `pwsh` rather than `powershell`, since `ForEach-Object -Parallel` is PowerShell 7 and 5.1 cannot bind the call at all. `.github/workflows/corpus.yml` runs both weekly and on demand; it is not part of CI and is not meant to be.

## The aarch64 harnesses

Both ELF engines read aarch64 as well as x86-64, and the aarch64 half needs checks the PE harnesses have no equivalent of, because the failure modes are different. On a fixed-width machine an immediate written into the wrong field does not fail to decode: it decodes as a different address. And a flattener that gets a dispatcher wrong usually does not produce wrong output -- it produces none, because the state matches no arm and control goes round for ever.

```bash
# the engines' arithmetic, before any image is read
python3 binary_test/survey_aarch64.py --self-test

# both engines, four optimisation levels, a dlopened library, and the
# refusals: ten assembled instructions' worth of answers, then real ones
python3 binary_test/selftest_elf_aarch64.py --tool ./build/ObfuGuard

# the shapes that decide whether a body may be flattened, run, read and then damaged
python3 binary_test/selftest_arm64_cff.py --tool ./build/ObfuGuard

# sixty generated programs across eight code shapes, with an interpreter in each
python3 binary_test/sweep_aarch64.py --tool ./build/ObfuGuard --count 60
```

Each skips cleanly, and says so, when `aarch64-linux-gnu-gcc` and `qemu-aarch64` are not installed. `survey_aarch64.py --self-test` needs neither, which is why it runs in the Python harness job on every pull request while the others run only where the tool is built.

Three of these checks exist because a gate that had quietly stopped detecting anything still printed a green result:

- **`verify_elf.py` knew only the x86 `jmp rel32`.** On aarch64 it recovered no moved bodies and checked nothing, while reporting `0 failing`. It reads the aarch64 trampoline now, including the BTI landing pad in front of it.
- **Running and verifying both pass on a body that was merely copied.** The self-test has `verify_arm64_cff.py` read the output, and requires it to find as many bodies behind a dispatcher as the tool said it flattened.
- **Each engine must show it did something.** Verified by making the flattener report zero and watching the run fail.

One of these checks could not be written in C at all. A switch whose table holds offsets from the table rather than from a byte inside the function is a shape neither gcc nor clang emits on aarch64, so no generated program contains one. It is written by hand in assembly inside `selftest_elf_aarch64.py`. The junk engine moves a body whole and has to leave this one alone, and say an indirect branch is why. The flattener has to take it: it does not move the cases, it leaves them where the table says they are.

`sweep_aarch64.py` exists because variety is what finds a bad encoder, and the measurement says so rather than the argument. A dispatcher that counts down with `subs` instead of `sub`, and so destroys the flags one block hands to the next, changes the answer in 26 of the 60 generated programs. Each output is also read by `verify_arm64_cff.py`, which covers the paths the 81 inputs do not take.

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

Structure is not behaviour, so the aarch64 results were also loaded. `dlopen` with `RTLD_NOW` under `qemu-aarch64` maps the image, resolves every relocation eagerly rather than lazily, and runs `DT_INIT_ARRAY`; the original and both obfuscated variants of the glibc aarch64 `libsqlitejdbc.so` all load and resolve an exported symbol. The Android builds cannot be loaded against glibc -- the unmodified originals fail the same way, against `/lib/x86_64-linux-gnu/libm.so` -- which for a long time was written down here as a limit of the host. It is not one, and `selftest_android_bionic.py` below loads them with Android's own linker instead.

The gate was checked against the bug it was written for before it was trusted. Pointed at the tool built from the commit before the fix, it exits 1 and names four failures, every one of them `exited 0 and wrote nothing`; pointed at the fixed tool over the same corpus on disk, it exits 0. A gate that cannot fail proves nothing, and this one was made to fail on demand first.

This is not wired into CI. It needs the network, and a job that fails when Maven Central is slow would make a red tick mean two different things. Run it by hand after a change to either ELF engine.

## The loader the moved table was written for

Every other ELF gate loads with glibc or musl, and neither of them is the loader an Android library meets. Bionic is, and bionic is the one that had to be reasoned about rather than tested when the program header table learned to move: given no `PT_PHDR`, it works the table's address out itself, from the first `PT_LOAD` whose file offset is zero plus `e_phoff`, then checks the answer lands inside a loaded segment and **refuses the library when it does not** -- which a moved table makes certain. The `PT_PHDR` the engine writes is what it reads instead. That was an argument from reading bionic's source, and the project's standard is a measurement.

`selftest_android_bionic.py` is the measurement. It needs no device, no emulator and no KVM: unpack an Android system image, point `qemu-aarch64` at the directory, and run the linker out of it on a program the NDK built.

`sdkmanager` is one way to get the image and is not the only one, nor the reproducible one: it always serves the newest revision, so a run a month later is a run against a different linker. Google's package index names the exact archive and its SHA-1, and fetching that directly needs no Android SDK, no JDK and no `sdkmanager` at all. What the measurements below were taken against:

| What | Archive | SHA-1 |
|---|---|---|
| NDK r30 | `https://dl.google.com/android/repository/android-ndk-r30-linux.zip` | `5107f898313790e449e87eee2183d9a20602dee9` |
| `system-images;android-34;default;arm64-v8a` | `https://dl.google.com/android/repository/sys-img/android/arm64-v8a-34_r04.zip` | `d9f2011131919abe952814e041f16f317242c3fa` |

Both are listed, with those checksums, in `repository2-3.xml` and `sys-img/android/sys-img2-3.xml` under the same host, which is where to look when these go stale.

```sh
sdkmanager "system-images;android-34;default;arm64-v8a"
IMG=$ANDROID_HOME/system-images/android-34/default/arm64-v8a/system.img
7z x -o/tmp/a "$IMG" 1.super.img && 7z x -o/tmp/a /tmp/a/1.super.img system.img
mkdir -p /tmp/root/system/bin /tmp/root/system/lib64
debugfs -R "dump /system/bin/bootstrap/linker64 /tmp/root/system/bin/linker64" /tmp/a/system.img
for f in libc.so libdl.so libm.so libdl_android.so; do
  debugfs -R "dump /system/lib64/bootstrap/$f /tmp/root/system/lib64/$f" /tmp/a/system.img
done
chmod +x /tmp/root/system/bin/linker64
python3 binary_test/selftest_android_bionic.py --tool ./ObfuGuard --root /tmp/root \
    --cc <ndk>/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android21-clang
```

`run_gates.py` takes the same two through `OBFUGUARD_ANDROID_ROOT` and `OBFUGUARD_ANDROID_CC`, alongside `OBFUGUARD_ARM32_CXX`, `OBFUGUARD_ARM32_SYSROOT`, `OBFUGUARD_ARM64_SYSROOT`, `OBFUGUARD_ARM64_LD` and `OBFUGUARD_ARM64_CLANG` for the five cross-compiled gates beside it. None of the six needs a compiler installed under the name its own default expects -- a toolchain unpacked anywhere will do -- and a host that sets all seven runs the whole suite rather than six-sevenths of it.

`OBFUGUARD_I686_CXX` and `OBFUGUARD_I686_SYSROOT` are a ninth and tenth, and `OBFUGUARD_MIPSEL_CXX` and `OBFUGUARD_MIPSEL_SYSROOT` an eleventh and twelfth, for `selftest_elf_unwind.py`. That gate wants a C++ toolchain with exceptions on each of four machines, which is a different and much rarer thing from the 32-bit assembler `selftest_i386_cff.py` and `selftest_i386_pic.py` get by with; for aarch64 it reuses `OBFUGUARD_ARM64_LD` and `OBFUGUARD_ARM64_SYSROOT`, and the two cross machines also want `qemu-aarch64` and `qemu-mipsel` on the path. Its x86-64 machine needs nothing but a working compiler and runs everywhere, so an unset pair costs a quarter of a gate rather than a whole one.

Android 34's image is a GPT holding a `super.img` holding the filesystem, which is why it is unpacked twice; the real `linker64` is in `bootstrap`, because the one in `/system/bin` is a symlink into an APEX. Nothing is mounted and nothing needs root.

Five shapes are built, among them the two Android has that other toolchains do not -- a 16 KB maximum page size and RELR-packed relocations. Each is then made into three libraries: as the NDK wrote it, with its `PT_NOTE` blanked to `PT_NULL`, and with both its `PT_NOTE` and its `PT_PHDR` blanked. The blanking is there because the NDK always writes a `.note.android.ident` and a `PT_NOTE` over it, so the shape that forces the table to move cannot be asked for with a compiler flag; `--build-id=none` does not produce it, which is worth knowing because it looks as though it would.

Both engines run over all fifteen, and each output must do three things: `dlopen` under bionic and print the same bytes as the input across every export's whole input range, move its `e_phoff` when the input had no note segment, and -- the half that makes the rest mean something -- **be refused by bionic once its `PT_PHDR` is blanked**, with bionic's own words:

```
dlopen failed: "...nophdr.so" loaded phdr 0x7bf03e4477f0 not in loadable segment
```

Measured: **27 library and engine pairs loaded by Android's own linker, 0 failing**, and every one of the twenty with a moved table refused when its `PT_PHDR` was taken away. The three that did not run are `O0` with the flattening engine, which states its reason. Without that second direction the gate would only show that nothing broke; with it, the entry is shown to be the thing that carried the library.

What it does not cover: `armeabi-v7a`. Google's `arm64-v8a` images ship no 32-bit bionic, and the newest `armeabi-v7a` image is API 24, whose linker hangs under `qemu-arm` -- on a `futex` after bionic's old allocator reads `/sys/devices/system/cpu/online` and sees this machine's 44 cores. A plain `hello world` built by the NDK hangs there too, so it is the pair of them and not the tool. The loader code that matters here, `linker_phdr.cpp`, is the same for both word sizes.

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

A size in the working range is also no guarantee on its own. Two of the non-Linux `libsnappyjava` builds -- SunOS x86 and SunOS x86-64, between 40 and 48 KB -- are refused for structure rather than machine: neither has a `PT_GNU_EH_FRAME`, so there is no unwind table to rebuild and a rebuilt one would be read by nothing. The FreeBSD pair beside them used to be refused for a second structural reason, having no `PT_NOTE` to map new code through; both are taken now, because the program header table moves instead.

## What the corpus covers, and what it does not

The pinned corpus is 21 artifacts, 141 libraries, 282 engine runs. The last full sweep, which is from before the two ARM flatteners were written again: **186 obfuscated and structurally verified, 96 refused with a reason, 0 verification failures.** This line used to read 178, 104 and 0, and the 178 was wrong: the script counted every output as verified and printed the failures further down, and there were three. All three pass now, and the script counts the two apart.

Of those 141 libraries, 79 are built for an Android ABI. **77 of the 79 are obfuscated by at least one engine; 52 by both.** The two that no engine takes hold no executable byte between them:

| Library | ABI | `.text` | Unwind entries | Sized `STT_FUNC` | Why |
|---|---|---|---|---|---|
| `libshadowhook_nothing.so` | arm64-v8a | **0 B** | 0 | 0 | no code at all; the whole file is 1,112 bytes |
| `libshadowhook_nothing.so` | armeabi-v7a | **0 B** | 0 | 0 | no code at all; the whole file is 704 bytes |

Neither is a limitation: a library whose `.text` is zero bytes has nothing to obfuscate, and the tool saying so is the correct answer. **Every Android native library in this corpus that contains a single executable byte is obfuscated by at least one engine, and 52 of 79 by both.**

This table used to have five rows. The other three came out one at a time and what moved each is recorded below, because none of the reasons generalises.

One correction belongs here rather than in a commit message, because it was written into this file and was wrong: the two MIPS `libjnidispatch.so` were described as a gap with no engine behind them. There has been a MIPS junk engine since `elf_mips_junk.cpp` was written, and the sweep takes both -- mips64 at 150,256 bytes of code and mips at 130,556, each obfuscated and each passing `verify_mips.py`. (Until the sweep was corrected, mips64 was in fact handed to `verify_elf.py`, which read it as x86 and passed it without checking anything.) The row saying otherwise predated the engine and was carried forward without being checked against the sweep that was sitting next to it. The flattener refused them too until `elf_mips_cff.cpp` was written; it now takes them.

`libimagepipeline.so` is obfuscated now and was not. It is 5,448 bytes of code in eighteen described bodies, and the thing that had refused four of them was the branch scan reading Thumb bytes as ARM: with each body read in its own instruction set, **not one of its eighteen is refused for being entered below the top**, and the junk engine moves two. What stops the rest is unrelated and real -- 6 with an indirect branch or a label table, 6 whose instruction set cannot be established at all, 3 not four-byte aligned, 1 branching outside its own body.

It had also been the one place the word-alignment filter had a real chance of mattering, 3 of 18 bodies being a sixth of the library. Lifting it was tried and all three moved straight to another refusal, two to a label table and one to sitting outside the program's own code section, so the filter stays.

`libsqlitejdbc.so` was the one worth coming back to, and it has been. All seven of its index entries are `EXIDX_CANTUNWIND`, and one of them spans 1,044,616 of its 1,044,684 bytes of code: the index exists only to say "do not unwind here", which is what a C library built without exceptions looks like. Read literally that is one body the size of the library, which nothing can move. Inside such a span there is no unwind contract to break, so the reader now splits it on `.dynsym`'s sized functions and nowhere else -- a span with real rules keeps whatever the table said, because there the table is the authority and a symbol is not. With a pinned seed that is **libtorrent4j 347 to 399 bodies, libopencv_java490 for ARMv7 805 to 1009, and libsqlitejdbc from refused to obfuscated**, with all 27 obfuscatable ARM32 libraries in the corpus still passing `verify_arm32.py` and none failing.

That is narrower than trusting symbols over unwind data generally, which was measured and rejected: It is compiled without exceptions, so `.ARM.exidx` describes 7 functions out of a megabyte of code, while the symbol table sizes 63. Finding functions through symbols instead of unwind data would be a different engine, so the question is what it would buy, and the answer was measured before anything was built:

- Across the 139 images in the corpus, sized function symbols that **no** unwind entry already covers number **31,184, against 2,190,862 that unwind data describes -- 1.4%**. **114 of the 139 images gain nothing at all**, and the images that gain most are s390x and ppc, which have no engine of any kind.
- For `libsqlitejdbc.so` itself: 52 symbols of 48 bytes or more, covering **14,216 bytes of its 1,044,684-byte `.text`, or 1.4%**. The rest of that megabyte is SQLite's own static functions, stripped. Symbol discovery would flip the library's verdict from refused to obfuscated while obfuscating one part in seventy of it.

So symbols do not replace unwind data anywhere the unwind data says anything. They are read only where it says there is nothing to say.

Flattening refuses 50 of the 91 mobile runs, and 61 of the 128 refusals across the whole sweep come from one fact: **there is no 32-bit flattening engine**, so every `armeabi-v7a` and `x86` library is refused by it. Those libraries are not uncovered -- junk injection takes them -- but they get one engine rather than two. What it would take to change that is in [control-flow-flattening.md](control-flow-flattening.md).

## How much bigger, and how much more tangled

"More obfuscated" is a claim, and size and complexity are things a claim can be measured against, so `measure_growth.py` measures them. It decodes every executable section of an image -- every `SHF_EXECINSTR` section that is not `SHT_NOBITS`, which is where both engines put what they add, `.text.cold` and `.text.unlikely` included -- and counts the same five things before and after:

| What | How it is counted |
|---|---|
| file bytes | the size of the file |
| executable bytes | the bytes of those sections |
| instructions | every instruction capstone decodes in them |
| basic blocks | distinct addresses that begin one: a branch target, and whatever follows a branch or a return |
| cyclomatic | decision points plus the number of functions, which is McCabe's number summed over the image |

Neither engine adds or removes a symbol, so the function count is the same in both images and all of the difference in the last row is decisions.

Nothing here follows an entry point and nothing reads a symbol's size. Both are deliberate. A flattened function's blocks are reached through a switch on a state variable, so a measurement that walked the call graph would see the dispatcher and none of the blocks it dispatches to; and neither engine updates `st_size`, so a measurement that trusted it would read the new code as part of whatever function it was written after.

The instruction count is not trusted but checked, against a second implementation: over the three sample images `objdump -d` finds **447, 680 and 578** instructions and this finds 447, 680 and 578.

```sh
# one engine over a corpus, eight images at a time
python3 measure_growth.py --tool ./ObfuGuard --engine junk --jobs 8 <libraries...>
```

The corpus is the 133 original libraries of the pinned set -- original because the first attempt was pointed at the directory the sweeps write into and measured 189 `_junk.so` and `_cff.so` files from earlier runs, which is measuring what obfuscation does to something already obfuscated. Each image is compared against itself, so nothing here depends on two libraries being alike. The median and the quartiles are reported rather than the mean, because one 83 MB library would otherwise speak for all of them, and the p-value is a two-sided sign test: how often a coin would land the same way this many times running.

Junk injection, over the **110** of the 133 it takes:

| | median | quartiles | range | |
|---|---|---|---|---|
| file bytes | **+60.3%** | +31.5% to +75.9% | +0.5% to +157.2% | p < 0.001 |
| executable bytes | **+85.4%** | +25.8% to +94.7% | +0.0% to +100.9% | p < 0.001 |
| instructions | **+86.9%** | +25.9% to +96.9% | +0.0% to +100.9% | p < 0.001 |
| basic blocks | **+88.4%** | +28.3% to +99.6% | +0.1% to +111.3% | p < 0.001 |
| cyclomatic | **+76.6%** | +23.4% to +87.5% | +0.0% to +99.8% | p < 0.001 |

Flattening, over the **77** it takes:

| | median | quartiles | range | |
|---|---|---|---|---|
| file bytes | **+5.7%** | +3.1% to +13.0% | +0.6% to +281.2% | p < 0.001 |
| executable bytes | **+4.6%** | +1.5% to +12.3% | +0.0% to +371.7% | p < 0.001 |
| instructions | **+4.5%** | +1.6% to +12.3% | +0.0% to +344.5% | p < 0.001 |
| basic blocks | **+5.7%** | +2.2% to +11.9% | +0.0% to +280.2% | p < 0.001 |
| cyclomatic | **+4.5%** | +2.0% to +9.5% | +0.0% to +238.1% | p < 0.001 |

These are whole-image figures and should be read as such: the denominator is the entire library, everything the engine left alone included. That is why the two engines look so unlike each other. Junk injection asks almost nothing of a body -- an unwind entry and somewhere to put a jump -- so it reaches most of an image and roughly doubles the instructions in it, with an upper end near +100% because what it writes is about the size of what it copies. Flattening asks a great deal of a body and refuses the ones it cannot rewrite, so across a megabyte of SQLite a handful of flattened functions move the whole-image number by a few per cent; where it does take most of an image the same measurement reads **+371.7% of executable bytes and +344.5% instructions**. The median says what to expect of an arbitrary library, not what the transform does to a function it accepts.

The floor is real too. No image in either table came out smaller or simpler on any of the five measurements: the lowest figure anywhere is +0.0%, an image whose engine moved one body or two out of hundreds of thousands. The sign test drops exact ties and asks only of the rest how surprising the direction is, which is why a table whose range starts at +0.0% still reports p < 0.001.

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
4. **Unwind lookups** - every address the old exception table had an answer for gets the same answer from the new one, searched the way `RtlLookupFunctionEntry` searches it. Where entries overlap, which one a binary search meets first depends on how many entries there are, so a table that keeps every old entry and only adds to them can still change what is found.
5. **Branch targets** - no direct `E8`/`E9` branch in relocated code lands on a byte that differs from the original image unless that address is a function entry (where the jump or stub lives).
6. **References into a moved body** - the same question asked of the code that *stayed*, which is where a branch the engine never saw lives: in a function it did not read, because a list said it was not to be moved.
7. **RIP-relative operands** - a displacement that moved with its instruction must still resolve to the same absolute address.
8. **Verbatim-copy equivalence** - a body reached by an entry jump to a section base was copied, not rewritten, so it must decode to the same program: same instruction count, same mnemonics, same lengths, and every direct branch reaching the *same instruction* -- rebased when the original target was inside the body, unchanged when it was outside. Checks 5 and 7 both skip past a stream that has diverged; this is the one that fails on it, and the only one that catches an intra-function `rel32` copied without adjustment, because such a branch still lands inside relocated code and is therefore "valid" to check 5.
9. **Chained-split functions** - a function described by several `RUNTIME_FUNCTION`s (a primary plus continuations carrying `UNW_FLAG_CHAININFO`) must be left entirely alone. It cannot move as one block, and relocating the primary leaves half a function behind a jump. Measured against output from before the fix, this flags **52 of the 63** programs the corpus then had; running them on Windows caught **6**. The other 46 had the same damage on a path the test input never walked, which is the argument for a structural gate stated in numbers.
10. **Base relocations** - the tool does not clone `.reloc` entries and relies on its gate to refuse any function that needs one. No byte inside a relocated copy may need a fixup the copy does not have, and the original table may not lose entries. An uncloned fixup is silent on a binary that loads at its preferred base and fatal on every ASLR build that gets rebased.
11. **Data directories** - everything the loader reads before the entry point: directories inside the image, an entry point in an executable section, and a debug record that stays inside its own section. (`SECURITY` is exempt: alone among the sixteen it holds a file offset, not an RVA.)
12. **Frame allocation** - a relocated prologue's `sub rsp` is decoded and held against the `UWOP_ALLOC_SMALL` that describes it. Widening one and not the other describes every frame in the function 16 bytes from where it is.
13. **Frame release** - and the other end: what each `add rsp` leaves over is compared with what it left over in the original, so a copy whose release grew while its allocation did not is caught rather than returning to whatever is sixteen bytes away.
14. **Saved registers** - each relocated prologue is run, where it put each register is noted, and that is compared with the unwind code for it. MSVC keeps up to four registers in the 32 bytes the caller leaves for the function it calls, and those codes count from rsp like every other: with the allocation widened and them left alone, a stack walk finds every return address and then hands the caller's handler an `rbx` read from sixteen bytes below where `rbx` was put.
15. **Prologue offsets** - every push and allocation is over by the byte its unwind code names, and not before. That count is how the unwinder knows which of a prologue's instructions have run for a thread stopped inside it, so an engine that lengthens any instruction of the prologue has to move every code after it. MSVC puts a branch in front of the first push when a function can return before it needs a frame, and a branch is the instruction that gets longer.
16. **Untouched sections** - no original section but `.text` may change.
17. **Code outside the jumps** - every byte of the original code that changed has to be part of a jump into a section the engine added. A `RUNTIME_FUNCTION`'s extent is not a promise that it holds one function, and the filler that used to follow the jump erased whatever else was in the range. The jump also has to stay a jump: a base relocation touching its five bytes sends every caller elsewhere when the image does not get its preferred base. Flattening still pads, so this one is not asked of its section.
18. **What the image names still answers** - pointers, exports, the entry point and branches between bodies are followed to see that each still finds the byte it had, or the first byte of a jump. An address *inside* a jump's five bytes is a change the check above allows and a place nothing may enter.
19. **Section names** - a section the tool added must be on its fixed list and must not take a name the image already had. Two sections of one name are legal and the loader does not mind; whoever looks a section up by name does, the tool included.

Exit code is 0 only when every check passes.

> **The corpus is built, not committed.** Every `binary_test/<name>/` holds `<name>.cpp`; run `build_tests.ps1` to produce the `.exe` + `.pdb` pairs, then `auto_test.py` to obfuscate them. No binary under `binary_test/` is tracked, so what the gates judge is always output of the build in front of you.
>
> It was not always so: the repository used to ship 240 `.exe`/`.pdb` files (81 MB) from a 2025 build, of which only three had sources. They failed the structural checks, could not be regenerated, and nobody could say what they were supposed to test. They are gone; the sources that replace them are deterministic by construction, because `match_check.py` compares stdout.
>
> `create_ObfuGuard_obfu.py` does *not* build the corpus: it obfuscates `build/Release/ObfuGuard.exe` itself and never walks `binary_test/`.
>
> `--with-source` on `auto_test.py`, `match_check.py` and `verify_pe.py` restricts a run to folders that carry a source. It now matches everything, and stays as the guard that keeps a gate from judging a stray binary.

## Continuous integration

`.github/workflows/ci.yml` has four jobs, and every trigger runs all of them: a push to `main`, a pull request, and `gh workflow run ci.yml --ref <branch>` by hand. `main` takes a commit only when all four are green on exactly that commit in a pull request; a run started by hand on a branch does not count towards that. A push to `main` that changes only documents starts nothing.

| Job | Runner | Time | What it proves |
|-----|--------|------|----------------|
| `linux` | Linux | ~27 min | The scripts byte-compile and the benchmark and survey scripts pass their self-tests. The parts that need no library compile under `g++ -Wall -Wextra -Werror`. The whole tool builds with CMake and vcpkg, and `run_gates.py --require-all` runs every gate in `binary_test/`, 32-bit ARM, aarch64, MIPS and i386 under qemu included. Then 47 hostile paths, stdins, limits and races, 14 boundary images, chained passes, and a PE that ships no PDB. Then the tool is built again with the address and undefined-behaviour sanitizers, and both reject suites and three end-to-end ones go through that build. Leak detection is off, because LIEF and the vcpkg libraries leak at exit by design |
| `build` | Windows | ~14 min | The tool builds with MSVC, the 77 corpus programs build, both engines run over all of them, and the output is read and run: exit code, stdout and stderr against the original, more seeds, both engines chained, and three games that have to open a window and draw in it. The suites of malformed and boundary images run here too |
| `macos` | macOS | under 1 min | The Mach-O scripts against what Apple's toolchain produced a minute before: small programs are flattened, scattered, signed again and run |
| `fingerprint-match` | Linux | ~5 s | The same seed over the same PE gives byte-identical output on both hosts. Runs when `linux` and `build` passed |

The times are those of one run on `main` with a warm cache. A first build of the vcpkg libraries adds about ten minutes to either of the first two; vcpkg is pinned in `VCPKG_COMMIT`, and the cache is keyed on that.

Steps that do not need each other run even when one before them failed, so one red run says everything that is wrong and not only the first thing.

### The Linux job, before pushing

```bash
python3 .github/ci_local.py
```

This reads the steps out of `ci.yml` and runs them in a container with the same Ubuntu and the same packages as the runner, on a clone of the last commit. Needs docker. It exists because a branch went up after every gate had passed on a machine whose 32-bit ARM compiler came with another libc: Ubuntu's `_start` is written differently, the junk engine broke it, and four steps were red. `--only <text>` runs the building steps and those with the text in their name. The macOS and the Windows job cannot be run this way.

Neither job can run a Windows PE that Linux produced. That is the one question CI does not answer, and `match_check.ps1` on Windows is how it gets answered by hand; doing so once already found a defect every automated gate had passed.

It has now been answered over the whole corpus rather than one binary. The 77 programs were built inside a Windows guest that has no Visual Studio at all -- `x86_64-w64-mingw32-g++ 16.2.0` out of w64devkit, so **not one of them ships a PDB** and every function boundary the tool used came from the exception directory. They were obfuscated on Linux, both engines, **154 outputs and nothing refused**; `verify_pe.py` read all 154 pairs on Linux and passed every one, having recovered **345,613 relocated bodies from their trampolines, every one with a matching `RUNTIME_FUNCTION`**, compared **5,405,141 instructions** of relocated code, re-checked **3,658,098 direct branches** and **167,318 RIP-relative operands**, looked up **989,614 addresses in the old exception table and the new**, and found **0 bytes changed that belong to no jump**. Then all three variants went back into the guest and `match_check.ps1` ran them: **156 comparisons, 0 mismatches**, the three programs whose output varies by design skipped and nothing else. The three windowed games are in that 156 -- no original timed out, so none of them was quietly skipped, and a variant that hung would have been a failure rather than a skip.

To repeat it, on a Windows machine with w64devkit and nothing else, and a Linux machine with the tool built:

```sh
# on Windows: build the corpus, no PDB and no MSVC needed
for /d %d in (binary_test\*) do x86_64-w64-mingw32-g++ -std=c++20 -O2 -o %d\%~nd.exe %d\%~nd.cpp
# the three games need -lgdi32 -luser32 as well

# on Linux: both engines over every one of them, then read what came out
./ObfuGuard --cff  <path>.exe                  # flattening
./ObfuGuard --junk <path>.exe < /dev/null      # junk injection, every function
python3 binary_test/verify_pe.py --suite --corpus <dir>

# back on Windows: does it still behave
powershell -ExecutionPolicy Bypass -File match_check.ps1 -Root <dir> -SharedInput <dir>\input.txt
```

What that does not cover is MSVC. These are mingw images, with mingw's prologues and mingw's idea of a chained unwind entry, and the Windows CI job is what reads the MSVC corpus. The two answer different halves: CI builds with MSVC and runs what MSVC built, and this answers whether the *Linux* build's output behaves, which is the half no runner can reach.

The split between the last two is deliberate. Linux can build the tool and check the *structure* of what it emits, but it cannot run a Windows PE, so it cannot answer whether the output still behaves like the original. Windows answers that. Neither job alone is sufficient and together they cover both questions.

In the `build` job the obfuscation step is `continue-on-error` with a final "Obfuscation result" step that fails the job. That is deliberate: when one engine fails, the gates still run against whatever the other produced, so a red run still reports something about the output instead of stopping at the first error.

Only folders holding `<name>/<name>.cpp` take part (`--with-source`), so a gate can only ever judge output of that same build, never the committed artifacts.

## Verifying 32-bit ARM output

`verify_elf.py` cannot judge an `armeabi-v7a` library, and the reason is the reason the ARM32 engine exists at all: it looks for `.eh_frame`, and a shipping 32-bit ARM library does not have one. Handed one anyway it would find no unwind information, recover no moved bodies, and report success having checked nothing.

`binary_test/verify_arm32.py` restates the same checks against `.ARM.exidx`:

```bash
python3 binary_test/verify_arm32.py original obfuscated
```

It reads the obfuscated image's `PT_ARM_EXIDX`, pairs each trampoline with the body it points to, and then checks that no byte of a moved body changed except inside a branch the engine was entitled to rewrite, that every direct branch still points where it pointed before the move, that every moved body has an index entry at its new address, that the rebuilt table is sorted, that every prel31 offset resolves where it should when recomputed from the table's own position, that `PT_ARM_EXIDX` covers the table exactly, that no entry the image had says anything new, that each copy is described as its original was, that each trampoline decodes to a branch or a load of the right destination with the interworking bit set when and only when the body is Thumb, and that no relocation writes a pointer into a body that moved.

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

There was a gate here comparing the sources in `CMakeLists.txt` against those in `ObfuGuard/ObfuGuard.vcxproj`, both directions. Windows builds with CMake now and there is no second list to drift from, so the gate and the project file went together.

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


## How hard the output is to read, measured with a decompiler rather than asserted

Everything else here asks whether the output still works. This asks the other question, the one the transform exists for: is it harder to read afterwards? `binary_test/ghidra/measure_difficulty.py` answers it with Ghidra's headless analyser standing in for a reverse engineer. It imports each binary, lets auto-analysis run, then decompiles every function and records how many functions were found, how many decompiled and how many failed, how many lines of C came out, the cyclomatic complexity of each, and how long the decompiler spent. It runs original and obfuscated through the same pipeline and prints the ratio.

It needs Ghidra, which this repository does not ship and CI does not install, so it is not a gate: `--ghidra`, `--limited` and `--jdk` are required and the run stops with a readable message when one is missing. `--pair LABEL ORIGINAL OBFUSCATED` can be given more than once, and `--reaggregate` recomputes the table from the cached dumps without starting Ghidra again.

Three things had to be got right before the numbers meant anything, and each was found by a number that was obviously wrong.

Cyclomatic complexity first. Ghidra's p-code control flow graph has no virtual exit node, so the textbook `E - N + 2` reports 1 for a seven-armed switch. The script counts decision points instead, `1 + Σ max(0, out_degree - 1)` over the decompiled function's basic blocks.

Then the jump left behind. Both transforms leave a five-byte jump where the body was; Ghidra calls that a thunk on MIPS and does not on x86-64, where it decompiles the relocated body a second time under the old symbol. Counted, that inflated one pair to 2.45x the lines and reported six dispatchers for three flattened functions. A body of five instructions or fewer that is one unconditional jump with no call and no conditional is now counted separately and left out of the content metrics.

Then what counts as a dispatcher at all. The detector reads the decompiled C and asks for a loop -- an infinite-loop header or a backward `goto`, which is how Ghidra renders many flattened MIPS bodies -- together with one variable compared against three or more distinct constants and assigned three or more distinct constants. Against ground truth it finds 2 of 2 and 3 of 3, none in either unobfuscated original, none in the junk-injected build, and one pre-existing state machine in libffi's code which it flags identically in both halves.

### What it measured

| pair | decompiled lines | summed complexity | decompiler time | dispatchers found |
|---|---|---|---|---|
| mipsel, purpose-built library | 226 → 296 (1.31x) | 35 → 46 (1.31x) | 0.13s → 0.19s | 0 → 2 |
| mipsel, real library, 3 bodies taken | 7206 → 7580 (1.05x) | 1153 → 1223 (1.06x) | 2.90s → 5.98s | 1 → 5 |
| x86-64 flattening | 223 → 344 (1.54x) | 39 → 62 (1.59x) | 0.16s → 0.27s | 0 → 3 |
| x86-64 junk injection | 223 → 213 (0.96x) | 39 → 39 (1.00x) | 0.16s → 0.19s | 0 → 0 |
| i386, purpose-built library, 1 body taken | 263 → 300 (1.14x) | 43 → 50 (1.16x) | — | 0 → 1 |
| i386, `libsqlcipher.so`, 18 bodies taken | 570399 → 571241 (1.00x) | 89931 → 90085 (1.00x) | — | 37 → 55 |

Whole-binary figures are flat because flattening takes two to four functions out of eleven to a hundred and forty-four. Per function actually transformed, measured in the same run:

| function | lines | complexity |
|---|---|---|
| `collatz`, mipsel | 24 → 69 (2.88x) | 5 → 11 (2.20x) |
| `fnv`, mipsel | 17 → 42 (2.47x) | 2 → 7 (3.50x) |
| `collatz`, x86-64 | 26 → 69 (2.65x) | 5 → 13 (2.60x) |
| `classify`, x86-64 | 24 → 75 (3.12x) | 7 → 16 (2.29x) |
| `fnv`, x86-64 | 24 → 51 (2.12x) | 3 → 9 (3.00x) |
| three bodies in the real library | 151 → 481 (3.19x) | 30 → 88 (2.93x) |
| `collatz`, i386 | 24 → 61 (2.54x) | 5 → 12 (2.40x) |
| seventeen bodies in `libsqlcipher.so` | 2691 → 3404 (1.26x) | 311 → 441 (1.42x) |

So flattening costs a reader **two to three and a half times the decompiled lines and the branching complexity, on the functions it takes, and nothing at all on the rest** -- except on i386, where it costs about half that.

That exception is the same thing that costs i386 most of its coverage, measured from the other end. The bytes up to the last unwind rule are kept verbatim, and on i386 that rule sits a median of 98 per cent of the way through the body, so what the dispatcher gets to shuffle is a short tail of a function whose beginning the reader can still read straight down. The seventeen bodies above come out at 1.26x the lines where three MIPS bodies come out at 3.19x, and the dispatcher count is the sharper signal on i386: 18 bodies flattened, 18 new dispatcher loops, 37 to 55. Junk injection costs a reader nothing by these measures, which is the honest reading of 0.96x lines and 1.00x complexity: it moves bodies and breaks static cross-references, which is a different thing from making the code that is found harder to follow.

Two results worth not overselling. **The decompiler failed on nothing**, in any of the six binaries: flattening makes Ghidra's output longer and more tangled, not absent. And wall-clock time is dominated by JVM startup and auto-analysis, so it is roughly flat and occasionally lower for the obfuscated file; the decompiler-only time in the table is the sharper number.

One result the metrics point at without capturing: on both flattened MIPS bodies Ghidra emits `void` functions that drop the return value. The flattened `fnv` walks the string and contains no hash arithmetic at all. The decompiled C there is not merely harder to read, it is quietly wrong -- and the same library, swapped in for the original and run under `qemu-mipsel`, prints the same bytes as before.
