# ObfuGuard

**Binary obfuscation tool** for research and software protection: Windows PE (x86-64), 64-bit ELF (x86-64 and aarch64), and 32-bit ARM ELF (Android `armeabi-v7a`).

ObfuGuard transforms compiled binaries at the machine-code level — Windows PE32+ on x86-64, ELF64 on x86-64 and aarch64, and ELF32 on ARM, executables and shared libraries alike. It increases reverse-engineering cost while aiming to preserve program behavior.

What separates it from a plain code mover is that it refuses to produce a binary it cannot keep **exception-safe**. Relocating compiled code silently invalidates the x64 unwind data that `.pdata` describes; ObfuGuard classifies every function's `UNWIND_INFO` first, skips what cannot be honoured at a new address, and rebuilds the exception directory so each relocated body keeps its own `RUNTIME_FUNCTION`.

A matching **PDB** is preferred — it supplies function names, which the blacklist matches on. Without one, function boundaries are read from the exception directory instead, so a binary that ships no PDB can still be processed.

| | |
|---|---|
| **Version** | 4.2.0 |
| **License** | MIT |
| **Target** | Windows PE32+ (x86-64); ELF64 on x86-64 and aarch64; ELF32 on ARM (Android `armeabi-v7a`), both transforms, and on i386, junk injection only. Statically linked ELF images are named and refused. |
| **Build** | Windows (MSVC v143 / VS 2022) **and Linux** (g++/clang + CMake). See [Installation](docs/installation.md). |
| **Linux caveat** | PDB reading needs DbgHelp, so off Windows function bounds come from the exception directory instead and names are synthetic — which makes the name blacklist inert there. The four structural gates do not use names and are unaffected. |
| **Author** | [sondt99](https://github.com/sondt99) |

---

## Features

| Mode | What it does | Targets |
|------|----------------|---------|
| **Control Flow Flattening (CFF)** | Basic blocks → shuffled dispatcher state machine (flags preserved: the red zone on x86-64, `x16`/`x17` on aarch64, `r12` on 32-bit ARM and only where the body never touches it) | PE x86-64 · ELF x86-64 · ELF aarch64 · ELF ARM 32-bit |
| **Junk Code + Trampoline** | Relocate functions to new sections; trampoline + neutral junk at the original address | PE x86-64 · ELF x86-64 · ELF i386 · ELF aarch64 · ELF ARM 32-bit · ELF MIPS 32- and 64-bit |

There are nine engines. The two PE engines are x86-64 only. On ELF, flattening has three -- x86-64, aarch64, and 32-bit ARM, which reads `.ARM.exidx` rather than `.eh_frame` and is the only 32-bit flattener on any machine -- and junk injection has four: x86-64 with i386, aarch64, 32-bit ARM, and MIPS at both widths. MIPS and i386 are junk only.

Between them the engines cover every ABI Android has ever shipped: `arm64-v8a`, `armeabi-v7a`, `armeabi`, `x86`, `x86_64`, and the `mips` and `mips64` the NDK dropped in r17.

Also included:

- Shared **function discovery** (`PE + PDB`) for both modes  
- **Blacklist** of CRT/runtime symbols (file-configurable + built-in defaults)  
- Jump-table detection (CFF skips unsafe functions)  
- Section-limit awareness for junk injection  
- Benchmark and behavioral test suite under `benchmark/` and `binary_test/`  
- Hardened PE parsing, CFG/CET-friendly build flags (see `CHANGELOG.md`)

---

## Requirements

The **target** is a Windows PE32+ binary or a 64-bit ELF image. The **host** has to match neither: a PE and an ELF are file formats, not operating systems, and everything here reads and writes bytes. ObfuGuard builds and runs on Linux, and CI proves it on every push rather than claiming it.

| | Windows host | Linux host |
|---|---|---|
| Toolchain | Visual Studio 2022, MSVC v143 | g++ or clang with C++20, CMake |
| Libraries | vcpkg (`x64-windows`) | vcpkg (`x64-linux`), or distro packages |
| Target input | `.exe` **+ matching `.pdb`** when you have one, or any 64-bit ELF | `.exe` alone — **no PDB needed** — or any 64-bit ELF |
| Function discovery | DbgHelp reads the PDB, so functions keep their real names | the exception directory (`.pdata`), so names are synthetic `sub_<rva>` |
| ELF discovery | the symbol table and `.eh_frame` — no PDB, no DbgHelp, same on either host | the same |
| Output | an obfuscated `.exe` beside the input | byte-for-byte the same `.exe`, under the same `OBFUGUARD_SEED` |

DbgHelp is the one genuinely Windows-only dependency, and `CMakeLists.txt` excludes it elsewhere. Losing it costs **names**, not capability: the name blacklist is inert on Linux, while every structural safety gate works from the image itself and is unaffected.

### Libraries (vcpkg)

```powershell
# Windows
vcpkg install 'capstone[core,x86,arm,arm64]:x64-windows' keystone:x64-windows lief:x64-windows asmjit:x64-windows zydis:x64-windows
```

```bash
# Linux
./vcpkg/vcpkg install --triplet x64-linux 'capstone[core,x86,arm,arm64]' keystone lief asmjit zydis
cmake -B build -S . -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_TOOLCHAIN_FILE="$PWD/vcpkg/scripts/buildsystems/vcpkg.cmake"
cmake --build build -j"$(nproc)"
```

One binary in, one binary out, on either host — the menu takes its two answers on stdin, so it scripts:

```bash
printf '1\n/path/to/target.exe\n'    | ./build/ObfuGuard   # control flow flattening
printf '2\n/path/to/target.exe\n1\n' | ./build/ObfuGuard   # junk / trampoline
# -> /path/to/target.cff.exe  and  /path/to/target.junk.exe
```

| Library | Role |
|---------|------|
| Zydis | Disassembly (PE CFF) |
| AsmJit | Code generation helpers (CFF) |
| Capstone | Disassembly + reloc (PE junk, and all five ELF engines: x86-64, aarch64, and 32-bit ARM) |
| Keystone | Assemble junk snippets |
| LIEF | PE rewrite (junk) |
| DbgHelp | PDB symbols (Windows SDK) |

---

## Build

```powershell
git clone https://github.com/sondt99/ObfuGuard.git
cd ObfuGuard
# Open ObfuGuard.sln → Configuration: Release | Platform: x64 → Build
```

Output: `x64\Release\ObfuGuard.exe` (plus dependency DLLs from vcpkg app-local copy).

Full steps: [docs/installation.md](docs/installation.md).

### Prebuilt binaries

Build output is **not committed**. Each tagged release carries a `ObfuGuard-<tag>-win-x64.zip` (tool + runtime DLLs + `blacklist_default.txt`) and a `SHA256SUMS.txt`, produced by [`.github/workflows/release.yml`](.github/workflows/release.yml):

> **Releases** → pick a tag → download the zip → verify the checksum.

---

## Quick start

```powershell
.\x64\Release\ObfuGuard.exe
```

```
========================================
         ObfuGuard Tool - sondt
========================================

Select obfuscation mode:
  1. Control Flow Flattening
  2. Insert Junk Code - Trampoline
  0. Exit
```

1. Choose **1** (CFF) or **2** (junk).  
2. Enter the path to the PE or ELF image (quotes allowed for drag-and-drop).  
3. For junk mode on a **PE**, choose **auto** or **manual** function selection. The ELF engines run straight through and never ask.  
4. Output is written next to the input:
   - CFF → `name.cff.exe`  
   - Junk → `name.junk.exe`

Detailed walkthrough: [docs/user-guide.md](docs/user-guide.md).

---

## How it works (high level)

```
  target.exe + target.pdb
            │
            ▼
   FunctionDiscovery  ──► PE (pe64) + PDB (DbgHelp)
            │
            ▼
   FunctionFilter     ──► size + blacklist (CRT / runtime)
            │
     ┌──────┴──────┐
     ▼             ▼
  CFF engine    Junk / trampoline
  (Zydis)       (Capstone + Keystone + LIEF)
     │             │
     ▼             ▼
  .0Cff section  per-function sections + trampolines
     │             │
     └──────┬──────┘
            ▼
     *.cff.exe / *.junk.exe
```

### Control Flow Flattening

1. Discover and filter functions.  
2. Disassemble with Zydis; split basic blocks.  
3. Shuffle the dispatcher compare order; build a **dispatcher** using a state in `eax`/`rax` and `pushfq`/`popfq`.  
4. Relocate flattened code into a new **`.0Cff`** section; leave `jmp` stubs in `.text`.  
5. Optionally encode entry-point metadata for research entry-point tricks.

### Junk + trampoline

1. Discover and filter functions (auto: size-sorted; manual: interactive).  
2. Cap how many functions run by PE **section limit** (~96 with safety margin).  
3. Relocate each body (prefer **PDB size**, not first-`RET` only).  
4. Patch original site with junk + **`jmp rel32`** trampoline.  
5. **One** LIEF layout build for the batch (performance).

Technical detail: [docs/control-flow-flattening.md](docs/control-flow-flattening.md), [docs/junk-code-injection.md](docs/junk-code-injection.md).

---

## Safety gates

Moving compiled code is only sound when nothing else still points at where it used to be. Before either engine touches the image, four structural gates run. None of them look at a function's name, so they work whether or not a PDB was available:

| Gate | Rejects | Why |
|------|---------|-----|
| **Unwind** | functions whose `UNWIND_INFO` cannot be honored at the new address | the x64 unwinder resolves RIP through `.pdata`; code with no entry is treated as a *leaf*, so any exception or stack walk crossing it unwinds a frame that is not one |
| **Inbound branch** | functions branched into at a **non-entry** address | only the entry keeps a trampoline/stub; MSVC `/OPT:ICF` folds identical tails, so a sibling function can jump into the middle of a body that is about to be overwritten |
| **Indirect jump** | functions containing `jmp rax`, `jmp [table]` or a register tail call | the destination is computed at runtime from the original layout, and a `switch` table in `.rdata` still holds RVAs of blocks that are about to be filled with junk. Indirect `call` is allowed: it returns to the following instruction |
| **Base relocation** | functions whose body contains a relocation site | the copy would keep preferred-base absolute addresses while the loader fixes up the original site, which is now junk. Measured across the test corpus: 2314 relocation sites, 1 inside executable code, **0 of 8781 functions rejected** — the gate is close to free |

Consequences differ per mode, because they move code differently:

- **Junk/trampoline** copies the body verbatim, so prolog-only unwind data stays valid for the copy. Those functions stay eligible, and after the output is written the exception directory is rebuilt so each relocated body gets its own `RUNTIME_FUNCTION` entry.
- **CFF** rewrites the instruction stream, so prolog unwind codes describe code that no longer exists. No rewrite is possible, so those functions are skipped — which is why CFF coverage is much lower than junk coverage.

The CLI prints what was skipped and why. To disable the gates for research:

```powershell
$env:OBFUGUARD_UNWIND_POLICY = "permissive"
```

This restores the pre-gate behaviour and produces binaries that crash on any exception crossing a moved frame. See [CHANGELOG.md](CHANGELOG.md) for the measured coverage impact.

### Flattening a function that has a frame

Control-flow flattening used to refuse any function whose unwind data carries prolog codes, which is 98% of a real binary: on a 416-function image it flattened 4. The reason was narrower than it looked. The dispatcher kept its state with `push rax; pushfq`, which moves RSP, while the prolog unwind codes insist the frame is where the prologue left it -- so a stack walk arriving between two blocks would rebuild it 16 bytes off.

The dispatcher now keeps that state inside the frame the function already allocates. `sub rsp, N` becomes `sub rsp, N+16`, the matching `add rsp, N` follows, `UWOP_ALLOC_SMALL` is widened to match, and the 16 new bytes sit at the top of the enlarged allocation -- which was below RSP before and therefore belonged to nobody. Every local keeps the displacement it had; only operands reaching *above* the frame, which are stack arguments and the return address, move with it.

|  | flattened |
|---|---|
| `game_tetris`, 416 functions | 4 → **250** |
| `big_objects`, 1998 functions | 15 → **1444** |

On by default. `OBFUGUARD_CFF_FRAME=0` restores the old engine, which flattens only functions with no frame to describe:

```powershell
$env:OBFUGUARD_CFF_FRAME = "0"
```

### Repeating a run

Both engines are random by design, so obfuscating the same input twice gives two different binaries. Every run prints the seed it used:

```
[seed] 17205349535359057394 (random; set OBFUGUARD_SEED to this value to repeat this run)
```

Setting that value back pins the output byte for byte:

```powershell
$env:OBFUGUARD_SEED = "17205349535359057394"   # or 0x... ; both parse
```

Useful for diffing two builds, for shipping a reproducible binary, and above all for turning "it crashed once" into a file somebody can open.

The seed means the same thing on Linux and on Windows, and CI measures that rather than assuming it: both jobs obfuscate the same committed PE with the same seed and a third job fails the build if the hashes differ. Getting there took two fixes that nothing else would have found — `cfflattening` used `std::default_random_engine`, which is implementation-defined, and functions were ordered by size alone with an unstable `std::sort`, so the two toolchains relocated slightly different sets. `common/rng.h` is now `std::mt19937` with a bounded draw and a Fisher-Yates shuffle written out, because `std::shuffle` and `std::uniform_int_distribution` are not portable either.

A seed that can be pinned is also a seed that can be *swept*. Every other gate judges one run, and that run used one seed, so "it works" was a claim about the seed space tested at a single point — and a user who sets nothing draws a random one. `binary_test/sweep_seeds.py` re-runs the gates once per seed: **32 seeds over the 74 programs the corpus then held, both engines, on Linux: 4736 obfuscations, none failing**, every program's output distinct under all 32, and the same 32 seeds checked again on Windows by running the binaries — **4800 comparisons of exit code, stdout and stderr, all matching**.

---

## Proof of concept

### CFF

| Before | Target | After (IDA CFG) |
|--------|--------|-----------------|
| ![before](PoC/cff/before.png) | ![target](PoC/cff/target.png) | ![CFG](PoC/cff/CFG_after.png) |

### Junk / trampoline

| Before | Trampoline site | Relocated + junk |
|--------|-----------------|------------------|
| ![before](PoC/junkcode/junkcode_before.png) | ![origin](PoC/junkcode/origin_rva_after.png) | ![after](PoC/junkcode/binary_after.png) |

---

## Project layout

```
ObfuGuard/
├── ObfuGuard.sln
├── ObfuGuard/                 # C++20 tool sources
│   ├── main.cpp               # CLI
│   ├── constants.h
│   ├── blacklist_default.txt
│   ├── common/                # discovery, filtering, safety gates, .pdata rebuild
│   ├── pe/                    # pe64 manual PE map + section create
│   ├── elf/                   # the ELF half: elf_index, elf_writer, elf_unwind,
│   │                          # elf_jumptable, elf_cff, elf_junk (x86-64),
│   │                          # elf_arm64, elf_arm64_cff, elf_arm64_junk (aarch64),
│   │                          # elf_arm_exidx, elf_arm32, elf_arm32_junk (ARM 32-bit)
│   ├── pdbparser/             # DbgHelp PDB
│   ├── obfuscatecff/          # CFF engine
│   ├── cfflattening/          # Flattening algorithm
│   ├── junkcode/              # TrampolineInjector + JunkCodeManager
│   └── func2rva/              # Interactive RVA helpers
├── binary_test/               # 77 programs + auto_test / match_check,
│                              # verify_pe / verify_elf / verify_arm32,
│                              # the ELF sweeps and mobile_corpus
├── CMakeLists.txt             # the Linux build, and an alternative on Windows
├── benchmark/                 # Static / runtime / RE-time scripts
├── docs/                      # Full documentation
├── PoC/                       # Screenshots
├── CHANGELOG.md
└── SECURITY.md
```

Architecture: [docs/architecture.md](docs/architecture.md).

---

## Documentation

| Doc | Description |
|-----|-------------|
| [docs/README.md](docs/README.md) | Doc index |
| [Overview](docs/overview.md) | Goals, scope, features |
| [Installation](docs/installation.md) | VS, vcpkg, build |
| [User guide](docs/user-guide.md) | CLI usage |
| [CFF](docs/control-flow-flattening.md) | Flattening pipeline |
| [Junk code](docs/junk-code-injection.md) | Trampoline + junk |
| [Architecture](docs/architecture.md) | Modules and data flow |
| [API reference](docs/api-reference.md) | Public classes / APIs |
| [Testing](docs/testing.md) | `binary_test` suite |
| [Benchmarking](docs/benchmarking.md) | Evaluation scripts |
| [FAQ](docs/faq.md) | Troubleshooting |

---

## Testing

```powershell
cd binary_test
# Optional: $env:OBFUGUARD_EXE = "D:\path\to\ObfuGuard.exe"
powershell -File build_tests.ps1   # rebuild corpus from source (needs MSVC)
python auto_test.py                # run CFF + junk on suite
python match_check.py              # exit code + stdout + stderr vs original
python verify_pe.py --suite        # unwind coverage + branch-target safety
```

`match_check.py` proves behaviour on the paths it executes; `verify_pe.py` proves structure the behavioural check cannot see. Run both.

Paths are repo-relative; override with `OBFUGUARD_EXE`. Details: [docs/testing.md](docs/testing.md).

---

## Security & ethics

- Use only on binaries you own or are authorized to modify.  
- Obfuscated PE files may trigger AV/EDR false positives.  
- Do not use ObfuGuard to hide malware.  

Reporting: [SECURITY.md](SECURITY.md).

---

## Changelog

See [CHANGELOG.md](CHANGELOG.md) (Semantic Versioning). Recent highlights (v4.x):

- Symmetric discovery/filter pipeline for CFF and junk  
- Safer PE validation and section creation  
- PDB-sized junk relocation; batch LIEF rebuild  
- Configurable blacklist file + CFF eligibility filtering  

---

## License

MIT License — Copyright (c) 2025 Thai Son Dinh (sondt). See [LICENSE](LICENSE).
