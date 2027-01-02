# ObfuGuard

> Post-compilation binary obfuscation for Windows PE and ELF, with structural safety gates and a verifier for every engine.

[![CI](https://github.com/sondt99/ObfuGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/sondt99/ObfuGuard/actions/workflows/ci.yml)
[![Release](https://github.com/sondt99/ObfuGuard/actions/workflows/release.yml/badge.svg)](https://github.com/sondt99/ObfuGuard/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![C++20](https://img.shields.io/badge/C%2B%2B-20-blue.svg)](CMakeLists.txt)
[![Version](https://img.shields.io/badge/version-5.0.0-informational.svg)](CHANGELOG.md)

ObfuGuard rewrites machine code inside an already-linked binary so that static analysis and decompilation cost more, while the program keeps doing what it did. It takes an executable or a shared library, not source. It runs on Windows and on Linux, and either host writes both formats.

What separates it from a plain code mover is that it refuses to produce an image it cannot keep correct. Moving compiled code silently invalidates the unwind data an exception needs, the tables a `switch` reads, and every pointer that still names the old address. ObfuGuard checks each of those before it touches a function, leaves alone what it cannot show to be safe, and says in its output how many bodies it left and why.

```
                        ┌──────────────────────────────┐
   binary in  ───────►  │  discover · filter · gate    │
   (.exe / .so)         └──────────────┬───────────────┘
                           ┌───────────┴───────────┐
                           ▼                       ▼
                  control flow flattening     junk + trampoline
                           │                       │
                           └───────────┬───────────┘
                                       ▼
                        rebuild unwind tables, write output
                                       ▼
                     binary out + a reason for every refusal
```

## Contents

- [Supported targets](#supported-targets)
- [Install](#install)
- [Usage](#usage)
- [How it works](#how-it-works)
- [Safety gates](#safety-gates)
- [What it looks like](#what-it-looks-like)
- [Measured results](#measured-results)
- [Testing](#testing)
- [Project layout](#project-layout)
- [Documentation](#documentation)
- [Security and ethics](#security-and-ethics)
- [License](#license)

## Supported targets

Two transforms, eleven engines. An engine reads one container and one instruction set, because what is sound on one is wrong on another.

| Container | Machine | Control flow flattening | Junk + trampoline |
|---|---|:---:|:---:|
| PE32+ | x86-64 | yes | yes |
| PE32 | x86 | refused | refused |
| ELF64 | x86-64 | yes | yes |
| ELF64 | aarch64 | yes | yes |
| ELF32 | ARM (`armeabi-v7a`) | yes | yes |
| ELF32 | i386 | yes | yes |
| ELF32/64 | MIPS, both widths, little-endian | yes | yes |

Executables and shared libraries both. Between them the engines cover every ABI Android has shipped: `arm64-v8a`, `armeabi-v7a`, `armeabi`, `x86`, `x86_64`, and the `mips` and `mips64` the NDK dropped in r17.

What runs here was run on x86-64 Windows and Linux, and everything for another machine under qemu. Nothing in this repository has been tried on a phone. `selftest_android_bionic.py` loads arm64 libraries with Android's own linker and libc, also under qemu.

**Experimental, and not in the `ObfuGuard` binary:** arm64 Mach-O, through `binary_test/macho_obf.py`, which flattens and then scatters as the tool does for ELF and PE, or `binary_test/macho_cff.py` and `binary_test/macho_junk.py` for one engine at a time. A moved function keeps its unwind description, so an exception still passes through it. By default they refuse a function that catches or cleans up as an exception passes, and one the linker describes with an FDE; `--move-unwinding` takes those as well, and is only right for a program in which nothing ever unwinds, such as C, or Rust built with `panic=abort`. The output has to be signed again. CI runs small programs of its own through them on a Mac; no released program has been run on one.

**Not supported, deliberately:** a program linked with `-static`. It finds its unwind tables through addresses the linker put into the code, so a rebuilt table would be read by nothing, and the image is refused. A static PIE has the program header a table is found through, and is taken.

A matching **PDB** is optional for PE. With one, functions keep their real names, which is what the name blacklist matches on; without one, bounds come from the exception directory and names are synthetic.

## Install

### Prebuilt

From 5.0.0 on, a [release](https://github.com/sondt99/ObfuGuard/releases) carries two archives and `SHA256SUMS.txt`, built by [`release.yml`](.github/workflows/release.yml). The releases before it have no files, and none of them has the ELF engines.

| Archive | Runs on |
|---|---|
| `ObfuGuard-<version>-win-x64.zip` | Windows 10 or later, x86-64. Everything it needs is in it, Microsoft's C++ runtime included |
| `ObfuGuard-<version>-linux-x86_64.tar.gz` | Linux on x86-64 with glibc 2.34 and the libstdc++ of GCC 12, or later: Ubuntu 22.04, Debian 12, and newer |

Unpack it and run the tool where it is. Either archive takes both formats. What the libraries in it are licensed under is in `THIRD-PARTY-NOTICES.txt`.

### Build from source

Dependencies come from [vcpkg](https://github.com/microsoft/vcpkg): Capstone, LIEF, AsmJit, Zydis. DbgHelp, used only for PDB symbols, ships with the Windows SDK and is excluded elsewhere.

**Linux**

```bash
git clone https://github.com/sondt99/ObfuGuard.git && cd ObfuGuard
git clone --depth 1 https://github.com/microsoft/vcpkg.git && ./vcpkg/bootstrap-vcpkg.sh -disableMetrics
./vcpkg/vcpkg install --triplet x64-linux 'capstone[core,x86,arm,arm64,mips]' lief asmjit zydis
cmake -B build -S . -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_TOOLCHAIN_FILE="$PWD/vcpkg/scripts/buildsystems/vcpkg.cmake"
cmake --build build -j"$(nproc)"
```

No part of `capstone[core,x86,arm,arm64,mips]` is optional. The port has no default features, and a machine that is left out builds without a word and is refused when the tool runs.

**Windows**

```powershell
git clone https://github.com/sondt99/ObfuGuard.git; cd ObfuGuard
git clone --depth 1 https://github.com/microsoft/vcpkg.git; ./vcpkg/bootstrap-vcpkg.bat -disableMetrics
./vcpkg/vcpkg.exe install 'capstone[core,x86,arm,arm64,mips]:x64-windows' lief:x64-windows asmjit:x64-windows zydis:x64-windows
cmake -B build -S . -A x64 -DCMAKE_TOOLCHAIN_FILE="$pwd/vcpkg/scripts/buildsystems/vcpkg.cmake"
cmake --build build --config Release --parallel
```

The tool is `build/ObfuGuard` on Linux and `build\Release\ObfuGuard.exe` on Windows. CI builds it on both, at the vcpkg commit named in [`ci.yml`](.github/workflows/ci.yml), and fails when the two write different bytes for the same input and seed. More on either host: [docs/installation.md](docs/installation.md).

## Usage

```bash
./build/ObfuGuard --obfuscate /path/to/libnative.so   # flatten, then inject junk
./build/ObfuGuard --cff       /path/to/libnative.so   # control flow flattening alone
./build/ObfuGuard --junk      /path/to/libnative.so   # junk + trampoline alone
```

The output is written beside the input.

| Option | ELF | PE |
|---|---|---|
| `--obfuscate` | `libnative_obf.so` | `target.obf.exe` |
| `--cff` | `libnative_cff.so` | `target.cff.exe` |
| `--junk` | `libnative_junk.so` | `target.junk.exe` |

`--junk` on a PE asks whether to pick functions automatically or by hand, and takes them all when there is no input to read; nothing else asks anything. Without an argument the tool shows a menu with the combined run in it and asks for the path.

`--obfuscate` is the one to use. The order is fixed: after the junk engine has been through a file the flattener refuses it, because there is a jump where each function began.

Every run ends with how many bodies were transformed and a breakdown of the rest by reason:

```
Flattened 2505 of 3344 eligible function(s).
  2310 of them only because their unwind rules were written again for the new layout.
  left alone: 644 with an exception handler, 113 reached through an indirect jump, 70 whose unwind rules reach too far in, 11 whose blocks do not agree about the frame, 477 branching out of the prologue, 186 with too few blocks, 8 entered below the top, 47 with nowhere below rsp shown to be free for the state, 2495 of a shape this does not emit.
Rebuilt 81 switch table(s), 1183 case(s), each case entering the dispatcher.
```

That is `--cff` on `libconscrypt_jni.so` for `x86_64`, from conscrypt-android 2.10.0. The functions left alone run as they did and read as they did, so the breakdown says how much of a file is still in the open.

### Environment variables

| Variable | Effect |
|---|---|
| `OBFUGUARD_SEED` | Pins the random choices, so the same input gives the same bytes. Without it a PE run draws a seed and prints it, and an ELF run uses the same one every time: two builds of a library are only shuffled differently when this is different. |
| `OBFUGUARD_CFF_FRAME` | `0` restores the PE flattener that refuses any function with a frame to describe. |
| `OBFUGUARD_CFF_SECTION_MAX` | The most bytes the PE flattener may reserve for its section, instead of ten million. |
| `OBFUGUARD_OPAQUE_STATE` | `1` makes the ELF x86-64 flattener compute the number of the next block instead of writing it down. Bigger and slower. |
| `OBFUGUARD_UNWIND_POLICY` | `permissive` disables the PE unwind gate. For research only: the result crashes on any exception crossing a moved frame. |
| `OBFUGUARD_ARM32_MAX_MOVES` | Caps how many 32-bit ARM bodies may move, to bisect an image down to the one body that breaks it. |

A seed that can be pinned is a seed that can be swept, and `binary_test/sweep_seeds.py` re-runs the gates once per seed rather than trusting the one a single run drew.

## How it works

### Control flow flattening

The basic blocks of a function are cut apart, shuffled, and put back behind a dispatcher that decides at run time which one comes next, so the order they sit in no longer says anything about the order they run in.

The dispatcher needs somewhere to keep the number of the next block, and must not disturb the flags or what the unwind data says about the frame. Each machine answers that differently:

| Machine | Where the number is | The flags |
|---|---|---|
| ELF x86-64 | sixteen bytes below `rsp` that the body is shown not to use | saved there as well |
| ELF aarch64 | the first of eight temporaries that no block reads before writing it | never touched: the dispatcher counts down |
| ELF 32-bit ARM | the first register that no dispatched block reads before writing it | destroyed, so a block that wants them is written out behind the one that sets them |
| ELF i386 | a register that is dead wherever a block begins | dead there too, or the body is refused |
| ELF MIPS | `$at`, which the ABI keeps for the assembler | there are none |
| PE x86-64 | a slot at the top of the function's own frame, made sixteen bytes bigger | saved there as well |

Unwind rules are read by address, so moving blocks would make them wrong. They stay right in one of two ways: the bytes up to the last rule stay at the front in their old order, or the rules are written again for the new layout. ELF engines do the second where the first would leave too little to shuffle, and aarch64 always does. 32-bit ARM has one rule for a whole function, and it holds wherever the blocks are.

### Junk + trampoline

Each eligible body is copied into one added section and the original entry gets a jump to the copy, so the function's address no longer holds the function. Branches, PC-relative operands and recovered switch tables are re-encoded for the new address, and the unwind index is rebuilt so the copy is described where it now lives.

Only the bytes the jump occupies are overwritten, and nothing else in the range the unwind entry describes. That extent is not a promise that it holds one function: in a static glibc image a 25-byte entry covers a second function that nothing branches to, and in a PE a function reached only through a pointer in `.rdata` sat inside another's range. Filling either range erased a function that still worked, and no structural check saw it.

Detail: [docs/control-flow-flattening.md](docs/control-flow-flattening.md), [docs/junk-code-injection.md](docs/junk-code-injection.md).

## Safety gates

A body is transformed only when every reference to it can be shown to still mean the same thing afterwards. None of the gates read a function's name, so they work with or without a PDB.

| Gate | Leaves alone | Because |
|---|---|---|
| **Unwind description** | a body whose rules cannot be honoured at the new address | an exception or a stack walk crossing a frame nobody describes unwinds something that is not there |
| **Interior entry** | a body another function branches into below its first byte | only the first byte gets the jump; the branch would land inside it |
| **Indirect branch** | a body whose branch destination is computed from the old layout | a `switch` table still holds the addresses the blocks used to have |
| **Self-reference** | a body naming its own bytes, through a literal pool or a PC-relative address | those bytes are about to be somewhere else |
| **Relocation** | a body the loader writes into | the loader fixes up the original site, which no longer holds the code |
| **Scratch state** | a body already using the register or the stack bytes the dispatcher needs | the two would overwrite each other, and the program would compute something else without crashing |

Each refusal is counted and printed by name. The counts are the measurement: a gate that refuses everything is as useless as one that refuses nothing, and the breakdown is what makes the difference visible.

## What it looks like

Control flow flattening, as a decompiler sees it before and after:

| Before | Target function | After |
|---|---|---|
| ![before](PoC/cff/before.png) | ![target](PoC/cff/target.png) | ![after](PoC/cff/CFG_after.png) |

Junk and trampoline: the entry keeps its address and holds a jump, and the body is somewhere else.

| Before | The entry afterwards | The relocated body |
|---|---|---|
| ![before](PoC/junkcode/junkcode_before.png) | ![entry](PoC/junkcode/origin_rva_after.png) | ![body](PoC/junkcode/binary_after.png) |

## Measured results

**How many functions are flattened**, by the engines as they are now.

| Target | Files | Flattened | Of |
|---|---|---:|---:|
| ELF aarch64 | nine Android libraries | 19,988 | 33,026 functions (61%) |
| ELF 32-bit ARM | six Android libraries | 31,882 | 74,990 functions (43%) |
| ELF x86-64 | five programs of a desktop Linux | 9,137 | 24,090 functions (38%) |
| PE x86-64 | 28 images | 5,546 | 45,192 functions (12%) |

Most of what is left of the Android libraries has fewer than three blocks, is smaller than sixteen bytes, or has an exception handler. Every function flattened in them was read back against its original, down every path, 3.8 million instructions in all, and none was wrong.

**What it does to a function.** angr's cyclomatic complexity of a flattened function rises by a median of 200% on ELF x86-64 and 164% on PE. The junk engine leaves it where it was: it adds jumps and no decisions. What it changes is where the code is.

**What it costs.** With both engines, medians over the same files:

| Target | File size | Running time |
|---|---:|---:|
| ELF x86-64 | +108% (94 to 121) | from no difference to 11.6 times as long |
| PE x86-64 | +72% (50 to 83) | 2.6 times as long for the Python distribution |

The time depends on whether the inner loop of the program was flattened: `sha256sum` runs as fast as it did, `wc`, which is the same file, takes more than eleven times as long. The junk engine alone never cost more than 12.4%. The two ARM flatteners are newer than these measurements: what they cost in time and what they do to a graph has not been measured. Method, every table and what was wrong in earlier ones: [benchmark/README.md](benchmark/README.md). What each engine leaves and why: [docs/control-flow-flattening.md](docs/control-flow-flattening.md).

## Testing

```bash
pip install capstone pyelftools pyyaml keystone-engine
python3 binary_test/run_gates.py ./build/ObfuGuard              # every gate this machine has the tools for
python3 .github/ci_local.py                                     # the whole Linux job of CI, in a container
python3 binary_test/mobile_corpus.py --tool ./build/ObfuGuard   # 141 real libraries, downloaded
```

```powershell
cd binary_test
powershell -ExecutionPolicy Bypass -File build_tests.ps1   # needs cl.exe on PATH
python auto_test.py --with-source       # both engines over every program
python match_check.py --with-source     # exit code, stdout and stderr against the original
python verify_pe.py --suite --with-source
```

The suite is in two halves and both are needed. `match_check.py` and the selftests run the output and compare what it computes. The `verify_*.py` scripts, one for each container and machine, read the output and check what running it cannot show: that untouched sections are byte-identical, that every moved body is described where it now lives, that no branch leaves the mapped image, and that nothing was overwritten that something else still points at.

A gate that finds no cross compiler or no qemu says so and is counted apart from the ones that passed.

Details: [docs/testing.md](docs/testing.md).

## Project layout

```
ObfuGuard/
├── ObfuGuard/              C++20 sources
│   ├── main.cpp            the command line
│   ├── common/             discovery, filtering, safety gates, .pdata rebuild
│   ├── pe/                 manual PE map and section creation
│   ├── pdbparser/          DbgHelp PDB reading (Windows)
│   ├── obfuscatecff/       PE flattening engine
│   ├── cfflattening/       the flattening algorithm itself
│   ├── junkcode/           PE trampoline injector
│   ├── func2rva/           the address of a function in a PE, by name or number
│   └── elf/                the ELF half. Shared: elf_index, elf_writer, elf_unwind,
│                           elf_arm_exidx, elf_jumptable, elf_scan. Engines: elf_cff and
│                           elf_junk (x86-64, the second also i386), elf_i386_cff,
│                           elf_arm64_*, elf_arm32_*, elf_mips_*
├── binary_test/            the program corpus, the selftests, and the verifiers
├── benchmark/              size, running time and complexity measurement
├── docs/                   full documentation
├── PoC/                    screenshots
├── packaging/              what a release is packed and tried with
├── .github/                the CI workflows, and ci_local.py to run one here
└── CMakeLists.txt          the build, for both hosts
```

## Documentation

| Doc | What is in it |
|---|---|
| [Overview](docs/overview.md) | goals, scope, what the tool is not |
| [Installation](docs/installation.md) | toolchains, vcpkg, building on either host |
| [User guide](docs/user-guide.md) | the CLI, step by step |
| [Control flow flattening](docs/control-flow-flattening.md) | the pipeline, per machine, with the refusal counts |
| [Junk code injection](docs/junk-code-injection.md) | trampolines, what each container writes, and why |
| [Architecture](docs/architecture.md) | modules and data flow |
| [API reference](docs/api-reference.md) | the public classes |
| [Testing](docs/testing.md) | the suite, the corpus, and the measurements |
| [Benchmarking](docs/benchmarking.md) | the evaluation scripts |
| [FAQ](docs/faq.md) | troubleshooting |
| [CHANGELOG](CHANGELOG.md) | what changed, and what it was measured at |

## Security and ethics

Use ObfuGuard only on binaries you own or are authorized to modify. Do not use it to conceal malware. Obfuscated files may trigger antivirus and EDR false positives, which is a reason to test in an environment you control.

Obfuscation raises the cost of analysis. It does not make a binary safe against a skilled reverse engineer, and nothing here should be the only thing standing between an attacker and a secret.

Reporting a vulnerability: [SECURITY.md](SECURITY.md).

## License

MIT — Copyright (c) 2025 Thai Son Dinh (**sondt**), [github.com/sondt99](https://github.com/sondt99). See [LICENSE](LICENSE). The libraries it is built with have their own licences, all of them permissive; a release lists them in `THIRD-PARTY-NOTICES.txt`.
