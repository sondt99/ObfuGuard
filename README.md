# ObfuGuard

> Post-compilation binary obfuscation for Windows PE and ELF, with structural safety gates and a verifier for every transform.

[![CI](https://github.com/sondt99/ObfuGuard/actions/workflows/ci.yml/badge.svg)](https://github.com/sondt99/ObfuGuard/actions/workflows/ci.yml)
[![Release](https://github.com/sondt99/ObfuGuard/actions/workflows/release.yml/badge.svg)](https://github.com/sondt99/ObfuGuard/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![C++20](https://img.shields.io/badge/C%2B%2B-20-blue.svg)](CMakeLists.txt)
[![Version](https://img.shields.io/badge/version-4.2.0-informational.svg)](CHANGELOG.md)

ObfuGuard rewrites machine code inside an already-linked binary so that static analysis and decompilation cost more, while the program keeps doing what it did. It takes an executable or a shared library, not source, and it works on Windows and on Linux for either target format.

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
| PE32 | x86 | no, named and refused | no, named and refused |
| ELF64 | x86-64 | yes | yes |
| ELF64 | aarch64 | yes | yes |
| ELF32 | ARM (`armeabi-v7a`) | yes | yes |
| ELF32 | i386 | yes | yes |
| ELF32/64 | MIPS, both widths | yes | yes |

Executables and shared libraries both, on either host. Between them the engines cover every ABI Android has shipped: `arm64-v8a`, `armeabi-v7a`, `armeabi`, `x86`, `x86_64`, and the `mips` and `mips64` the NDK dropped in r17.

Flattening on 32-bit ARM reads `.ARM.exidx` rather than `.eh_frame`; the i386 and MIPS flatteners read `.eh_frame` like the 64-bit ones.

**Experimental, and not in the `ObfuGuard` binary:** arm64 Mach-O, through `binary_test/macho_obf.py`, which flattens and then scatters as the tool does for ELF and PE, or `binary_test/macho_cff.py` and `binary_test/macho_junk.py` for one engine at a time. A moved function keeps its unwind description, so an exception still passes through it. What they refuse by default is a function that catches or cleans up as an exception passes, and one the linker describes with an FDE. In jq and eighteen C and C++ libraries that leaves 98% of what can be moved; in a Rust program it can leave very little. `--move-unwinding` takes the rest as well, and is only right for a program in which nothing ever unwinds -- C, or Rust built with `panic=abort`. The output has to be re-signed.

**Not supported, deliberately:** statically linked images, which have no `PT_GNU_EH_FRAME` for a rebuilt unwind table to be found through, and are named and refused rather than written without a usable description.

A matching **PDB** is optional for PE. With one, functions keep their real names, which is what the name blacklist matches on; without one, bounds come from the exception directory and names are synthetic.

## Install

### Prebuilt

Build output is not committed. Each tagged release carries `ObfuGuard-<tag>-win-x64.zip` (tool, runtime DLLs, `blacklist_default.txt`) and `SHA256SUMS.txt`, produced by [`release.yml`](.github/workflows/release.yml). Download from **Releases**, then verify the checksum.

### Build from source

Dependencies come from [vcpkg](https://github.com/microsoft/vcpkg): Capstone, Keystone, LIEF, AsmJit, Zydis. DbgHelp, used only for PDB symbols, ships with the Windows SDK and is excluded elsewhere.

**Linux**

```bash
git clone https://github.com/sondt99/ObfuGuard.git && cd ObfuGuard
git clone --depth 1 https://github.com/microsoft/vcpkg.git && ./vcpkg/bootstrap-vcpkg.sh -disableMetrics
./vcpkg/vcpkg install --triplet x64-linux 'capstone[core,x86,arm,arm64]' keystone lief asmjit zydis
cmake -B build -S . -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_TOOLCHAIN_FILE="$PWD/vcpkg/scripts/buildsystems/vcpkg.cmake"
cmake --build build -j"$(nproc)"
```

`capstone[core,x86,arm,arm64]` is not optional and no part of it is: the port declares no default features, so a plain `capstone` builds a library that cannot read half the images here.

**Windows**

```powershell
vcpkg install 'capstone[core,x86,arm,arm64]:x64-windows' keystone:x64-windows lief:x64-windows asmjit:x64-windows zydis:x64-windows
# cmake -B build -S . -A x64 -DCMAKE_TOOLCHAIN_FILE=vcpkg/scripts/buildsystems/vcpkg.cmake
# cmake --build build --config Release
```

Output lands in `build/ObfuGuard` or `build\Release\ObfuGuard.exe`. The same CMake file works on Windows if you prefer it to the solution. Changing anything that does not touch the ELF half needs none of these libraries: [docs/installation.md](docs/installation.md) has the dependency-free build the fast CI job uses, and the full steps for both hosts.

The same source builds on both hosts, and CI proves it on every push rather than claiming it: a Linux job, a Windows job, and a third that fails the build if the two produce different bytes from the same input and seed.

## Usage

The tool is a menu that reads two answers from stdin, so it runs interactively or from a script.

```
$ ./build/ObfuGuard
========================================
         ObfuGuard Tool - sondt
========================================

Select obfuscation mode:
  1. Obfuscate (flatten, then inject junk)
  0. Exit
```

```bash
./build/ObfuGuard --obfuscate /path/to/libnative.so   # both, in the order that works
./build/ObfuGuard --cff       /path/to/libnative.so   # control flow flattening alone
./build/ObfuGuard --junk      /path/to/libnative.so   # junk + trampoline alone
printf '1\n' | ./build/ObfuGuard --junk /path/to/target.exe   # a PE, picking functions automatically
```

The output is written beside the input: `libnative_obf.so` for a combined run, and `libnative_cff.so` or `libnative_junk.so` when one engine is asked for on its own; on PE the names are `target.cff.exe` and `target.junk.exe`. `--junk` on a PE asks whether to pick functions automatically or by hand, which is the one question left; the ELF engines run straight through.

The two are not alternatives and not interchangeable in order. Flattening first and then injecting leaves a program behaving as it did -- measured over forty x86-64 programs, run and compared byte for byte -- while the other order is refused by the flattener, because the junk engine leaves a branch where the prologue was.

Every run ends with how many bodies were transformed and a breakdown of the rest by reason:

```
Flattened 195 of 649 eligible function(s).
  left alone: 644 with an exception handler, 11 reached through an indirect jump, 2765 whose unwind rules reach too far in, 347 branching out of the prologue, 86 with too few blocks, 8 entered below the top, 6 with nowhere below rsp shown to be free for the state, 2494 of a shape this does not emit.
Rebuilt 17 switch table(s), 318 case(s), each case entering the dispatcher.
```

That is `libconscrypt_jni.so` for `x86_64`, and the breakdown is the point: a run that transformed a fifth of what it looked at is exactly when somebody wants to know what happened to the rest.

### Environment variables

| Variable | Effect |
|---|---|
| `OBFUGUARD_SEED` | Pins the random choices, so the same input gives the same bytes. Every run prints the seed it drew. |
| `OBFUGUARD_CFF_FRAME` | `0` restores the PE flattener that refuses any function with a frame to describe. |
| `OBFUGUARD_UNWIND_POLICY` | `permissive` disables the PE unwind gate. For research only: the result crashes on any exception crossing a moved frame. |
| `OBFUGUARD_ARM32_MAX_MOVES` | Caps how many 32-bit ARM bodies may move, to bisect an image down to the one body that breaks it. |

A seed that can be pinned is a seed that can be swept, and `binary_test/sweep_seeds.py` re-runs the gates once per seed rather than trusting the one a single run drew.

## How it works

### Control flow flattening

The basic blocks of a function are cut apart, shuffled, and put back behind a dispatcher that decides at run time which one comes next, so the order they sit in no longer says anything about the order they run in.

The dispatcher needs somewhere to keep its state and the flags without disturbing what the unwind data promises about the frame. Each machine answers that differently: on ELF x86-64 it uses sixteen bytes below `rsp`, in a slot the body itself is shown not to use; on aarch64 it needs a register only between the end of one block and the start of the next, takes the first of eight temporaries that no block reads before writing it, and counts down with instructions that leave the flags alone, so nothing is saved at all; on 32-bit ARM it uses `r12` where the body leaves it free, and refuses when there is nowhere to keep the state without moving `sp`; on MIPS it uses `$at`, which the ABI reserves for the assembler, so nothing is saved and no frame grows, and refuses a block that carries a value in it across an edge; on i386, where there is no red zone, no reserved register and nothing unused -- measured over 2,548 bodies, not one leaves a general register untouched from end to end -- it walks liveness backwards over the block graph and takes a register that is dead wherever a block begins, along with the flags; on PE it widens the function's own stack allocation and takes a slot from the top of it, rewriting `UWOP_ALLOC_SMALL` to match.

Everywhere but on aarch64, where all of a body is reordered and its rules are always written again, the bytes up to and including the last unwind rule stay verbatim at the front, so those rules keep meaning what they meant. That front is grown further when something in it branches into the part about to be reordered, until the target is inside it: the copy is contiguous and in order, so a branch within it still reaches what it reached. Over the 31 Android x86 libraries in the corpus, 110,432 of the 211,976 bodies that are otherwise the right shape have such a branch, and without this every one of them would be refused.

What this front costs is the measured ceiling on every engine that keeps one, and it costs i386 the most. System V on i386 passes arguments on the stack, so the compiler emits a `DW_CFA_def_cfa_offset` for every `push` before every call. Over 540,777 bodies in that corpus the last rule sits a median of 168 bytes in, which is a median of 98 per cent of the way through the body, and 533,524 of them have a rule past their first byte. It leaves 364,750 i386 bodies alone for that one reason, more than every other reason put together, and it shortens what the dispatcher gets to shuffle in the ones it does take. Lifting it means generating a fresh unwind program for the new layout rather than preserving the old one, which would lift it for all four flatteners that read `.eh_frame` at once; it is not done here.

### Junk + trampoline

Each eligible body is copied into one added section and the original entry gets a jump to the copy, so the function's address no longer holds the function. Branches, PC-relative operands and recovered switch tables are re-encoded for the new address, and the unwind index is rebuilt so the copy is described where it now lives.

Only the bytes the jump occupies are overwritten, and nothing else in the range the unwind entry describes. That extent is not a promise that it holds one function: in a static glibc image a 25-byte entry covers a second function that nothing branches to, and in a PE a function reached only through a pointer in `.rdata` sat inside another's range. Filling either range erased a function that still worked, and no structural check saw it.

The added section is named `.og0`, or the first number free in an image that already has one. Naming it after the function it held, as this used to, collided with a section an input already had.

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

The pinned mobile corpus is 21 artifacts, 141 libraries, 282 engine runs, from real Android and JNI packages. The figures below are the whole corpus, run on this revision.

| | |
|---|---|
| Obfuscated and structurally verified | **203** |
| Refused with a stated reason | **79** |
| Verification failures | **0** |

Of the 141, **79 are built for an Android ABI: 77 are obfuscated by at least one engine, 52 by both.** The two that no engine takes are the same file for two ABIs, and its `.text` is zero bytes.

These are structural results. Behaviour is proven separately, on programs and libraries the suite builds and runs, because a structural check passes a binary that computes the wrong answer: that is how the red-zone and the branch-scan defects got as far as they did.

Numbers and method: [docs/testing.md](docs/testing.md).

## Testing

```bash
python3 binary_test/run_gates.py ./build/ObfuGuard          # every gate, Linux
python3 binary_test/mobile_corpus.py --tool ./build/ObfuGuard --offline <dir>   # a corpus of real libraries
```

```powershell
cd binary_test
python auto_test.py        # both modes over the program corpus
python match_check.py      # exit code, stdout and stderr against the original
python verify_pe.py --suite
```

The suite is in two halves and both are needed. `match_check.py` and the selftests run the output and compare what it computes; `verify_pe.py`, `verify_elf.py`, `verify_arm32.py`, `verify_arm32_cff.py` and `verify_mips.py` read the output and check what the behavioural half cannot see — that untouched sections are byte-identical, that every moved body is described where it now lives, that no branch leaves the mapped image, and that nothing was overwritten that something else still points at.

Details: [docs/testing.md](docs/testing.md).

## Project layout

```
ObfuGuard/
├── ObfuGuard/              C++20 sources
│   ├── main.cpp            the CLI, one entry point per engine
│   ├── common/             discovery, filtering, safety gates, .pdata rebuild
│   ├── pe/                 manual PE map and section creation
│   ├── pdbparser/          DbgHelp PDB reading (Windows)
│   ├── obfuscatecff/       PE flattening engine
│   ├── cfflattening/       the flattening algorithm itself
│   ├── junkcode/           PE trampoline injector
│   └── elf/                the ELF half: readers (elf_index, elf_writer, elf_unwind,
│                           elf_arm_exidx, elf_jumptable, elf_scan), and the engines
│                           elf_cff / elf_junk (x86-64, i386), elf_arm64_*  (aarch64),
│                           elf_arm32_* (32-bit ARM), elf_mips_junk (MIPS)
├── binary_test/            the program corpus, the selftests, and the verifiers
├── benchmark/              static, runtime and reverse-engineering-time measurement
├── docs/                   full documentation
├── PoC/                    screenshots
├── CMakeLists.txt          the CMake build, for both hosts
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

MIT — Copyright (c) 2025 Thai Son Dinh (**sondt**), [github.com/sondt99](https://github.com/sondt99). See [LICENSE](LICENSE).
