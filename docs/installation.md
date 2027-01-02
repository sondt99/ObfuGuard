# Installation

## Prerequisites

ObfuGuard builds and runs on **Windows and Linux**, and targets two formats: a Windows PE32+ binary, or an ELF image for x86-64, aarch64, 32-bit ARM, i386 or MIPS. Neither target is tied to the host you build on — they are file formats.

| Requirement | Windows | Linux |
|-------------|---------|-------|
| Toolchain | Visual Studio 2022, MSVC v143, C++20 | g++ 11+ or clang 14+, C++20 |
| Build system | CMake 3.21+ | CMake 3.21+ |
| Libraries | Zydis, Capstone (x86, arm, arm64 and mips), Keystone, LIEF, asmjit — via vcpkg | the same five, via vcpkg |
| PDB reading | DbgHelp, from the Windows SDK | **not available** — see below |

### The one real difference: function names

`pdbparser` is the only genuinely Windows-only part of the tool, because it reads PDBs through DbgHelp. CMake excludes it off Windows and `FunctionDiscovery` falls back to `functions_from_pdata()`, which reads function bounds straight out of the exception directory. Every non-leaf x64 function has a `RUNTIME_FUNCTION` carrying `Begin` and `End`, which is address and size — all the engines need.

What you lose is **names**, which are synthesised as `sub_<rva>`. The blacklist matches on names, so on Linux it matches nothing and the tool says so when it starts. The four structural gates — unwind class, inbound branches, indirect jumps, base relocations — do not look at names and are unaffected; they are also the stronger protection of the two. `FunctionDiscovery::names_are_real()` reports which source was used.

This also means a binary that ships **no PDB at all** can be processed on either host, which was previously impossible.

---

## Building on Linux

```bash
git clone --depth 1 https://github.com/microsoft/vcpkg.git
./vcpkg/bootstrap-vcpkg.sh -disableMetrics
./vcpkg/vcpkg install --triplet x64-linux \
    'capstone[core,x86,arm,arm64,mips]' keystone lief asmjit zydis

cmake -B build -S . -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_TOOLCHAIN_FILE="$PWD/vcpkg/scripts/buildsystems/vcpkg.cmake"
cmake --build build -j"$(nproc)"

./build/ObfuGuard
```

`capstone[core,x86,arm,arm64,mips]` is not optional, and no part of it is: the vcpkg port declares no default features, so every architecture is opt-in. A plain `capstone` builds a library where `cs_support(CS_ARCH_X86)` is false and `cs_open` returns `CS_ERR_ARCH`. Leave out `arm64` and you get one that reads x86-64 and refuses every aarch64 image at the same call. Leave out `arm` -- the 32-bit one, which is a separate feature from `arm64` and easy to assume is included in it -- and the armeabi-v7a engine reports "this build has no arm support" on every Android 32-bit library. Leave out `mips` and every MIPS body is refused. In each case the build succeeds, the binary runs, and only the engine that needed that architecture is missing.

If capstone is already installed with the wrong features, `vcpkg install` will not add them. It reports success, leaves the existing build in place, and `cs_support` goes on returning false for the architecture you just asked for. Remove it first:

```bash
./vcpkg/vcpkg remove capstone --triplet x64-linux --recurse
./vcpkg/vcpkg install --triplet x64-linux 'capstone[core,x86,arm,arm64,mips]' keystone lief asmjit zydis
```

CI builds at one commit of vcpkg, `VCPKG_COMMIT` in `.github/workflows/ci.yml`. To have the same versions of the libraries, check that commit out before bootstrapping.

### Compiling just the portable modules (no libraries needed)

A full build needs the five vcpkg libraries, which take minutes to install the first time. The PE machinery and the safety gates need none of them, so when you are changing anything under `pe/` or `common/` you can get a compiler's opinion in seconds instead:

```bash
g++ -std=c++20 -Wall -Wextra -Werror -fsyntax-only -I. \
    ObfuGuard/pe/pe.cpp \
    ObfuGuard/common/reloc_index.cpp \
    ObfuGuard/common/unwind_index.cpp \
    ObfuGuard/common/pdata_builder.cpp \
    ObfuGuard/common/function_filter.cpp \
    ObfuGuard/common/pdata_functions.cpp \
    ObfuGuard/common/function_discovery.cpp \
    ObfuGuard/func2rva/func2rva.cpp
```

CI runs this before it builds anything, and it finishes in seconds rather than the ten-plus minutes a first build with vcpkg takes. Use it for fast feedback while changing anything under `pe/` or `common/`.

`pe_format.h` carries `static_assert`s on every PE structure size and offset it declares, so a layout mistake fails the build instead of mis-parsing binaries.

---

## Building on Windows

### Visual Studio 2022

1. Install VS 2022 from [visualstudio.microsoft.com](https://visualstudio.microsoft.com/).  
2. Workload: **Desktop development with C++**.  
3. Include MSVC v143 and a recent Windows SDK.

### vcpkg

```powershell
git clone https://github.com/sondt99/ObfuGuard.git
cd ObfuGuard
git clone --depth 1 https://github.com/microsoft/vcpkg.git
.\vcpkg\bootstrap-vcpkg.bat -disableMetrics
```

### Dependencies

```powershell
cd vcpkg
.\vcpkg install "capstone[core,x86,arm,arm64,mips]:x64-windows"   # see the note above
.\vcpkg install keystone:x64-windows
.\vcpkg install lief:x64-windows
.\vcpkg install asmjit:x64-windows
.\vcpkg install zydis:x64-windows
cd ..
```

Transitive packages (e.g. `fmt`, `spdlog`) may appear under `vcpkg list`.

Confirm:

```powershell
.\vcpkg\vcpkg list | findstr /i "capstone keystone lief asmjit zydis"
```

### Build

```powershell
cmake -B build -S . -A x64 -DCMAKE_TOOLCHAIN_FILE="$pwd/vcpkg/scripts/buildsystems/vcpkg.cmake"
cmake --build build --config Release --parallel
```

Primary output:

```
build\Release\ObfuGuard.exe
```

Debug builds work for development; use **Release|x64** for evaluation and tests (exception handling and hardening flags are enabled for that config in recent versions).

## Runtime DLLs

Keep these next to `ObfuGuard.exe` (vcpkg often copies them via app-local on build):

| DLL | Origin |
|-----|--------|
| `capstone.dll` | vcpkg |
| `keystone.dll` | vcpkg |
| `LIEF.dll` | vcpkg |
| `asmjit.dll` | vcpkg |
| `Zydis.dll` | vcpkg |
| `fmt.dll` / `spdlog.dll` | transitive |

## Inputs for obfuscation

For each target program:

| File | Required |
|------|----------|
| `program.exe` | Yes |
| `program.pdb` | No. With it, functions have their real names, which is what the blacklist matches on (same folder preferred; the tool also follows the CodeView path) |

To have one, compile with debug info, for example:

```powershell
cl /O2 /Zi /Fe:myapp.exe myapp.cpp
```

## Optional: blacklist file

Ship-time defaults live in:

```
ObfuGuard\blacklist_default.txt
```

At runtime ObfuGuard looks for this file under common paths (working directory, `ObfuGuard/`, next to the target PE). If missing, built-in CRT/runtime names are used. Format: one symbol per line; `#` comments; optional `big:Name` for large-binary-only exclusions.

See [junk-code-injection.md](junk-code-injection.md#function-blacklist).

## Verify install

```powershell
cd build\Release
.\ObfuGuard.exe
# Choose 0 to exit
```

Then run the suite (with a built tool):

```powershell
cd ..\..\binary_test
powershell -ExecutionPolicy Bypass -File build_tests.ps1
python auto_test.py --with-source
python match_check.py --with-source
```

Override binary path if needed:

```powershell
$env:OBFUGUARD_EXE = "D:\path\to\ObfuGuard.exe"
```

## Common build problems

| Symptom | Fix |
|---------|-----|
| Missing headers (Zydis, LIEF, …) | Install all five packages with `:x64-windows`, and pass the vcpkg toolchain file to CMake |
| Unresolved external symbols | Match **x64** platform to vcpkg triplet; rebuild `Release\|x64` |
| Missing DLL at run time | Copy vcpkg app-local DLLs next to `ObfuGuard.exe` |
| PDB not found | The run goes on without names. To have them, put `name.pdb` beside the target, built with `/Zi` |

More troubleshooting: [faq.md](faq.md).
