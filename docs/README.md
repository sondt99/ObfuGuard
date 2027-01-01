# ObfuGuard Documentation

Official documentation for **ObfuGuard** — a post-link binary obfuscation tool for Windows PE (x86-64) and ELF at both widths (x86-64, aarch64, 32-bit ARM, i386, and MIPS at either width) — Control Flow Flattening and junk-code trampolines.

**Current line:** v4.2.0 · C++20 · MSVC (VS 2022) or g++/clang + CMake · Release|x64  

## Contents

| Document | Description |
|----------|-------------|
| [Overview](overview.md) | Purpose, features, supported PE and ELF formats |
| [Installation](installation.md) | VS 2022, vcpkg, build, runtime DLLs |
| [User Guide](user-guide.md) | Interactive CLI for CFF and junk modes |
| [Control Flow Flattening](control-flow-flattening.md) | CFF algorithm and PE layout |
| [Junk Code Injection](junk-code-injection.md) | Trampoline relocation, blacklist, batch inject |
| [Architecture](architecture.md) | Modules, `common/`, dependency graph |
| [API Reference](api-reference.md) | Classes and public entry points |
| [Testing](testing.md) | `binary_test/` suite and scripts |
| [Benchmarking](benchmarking.md) | Static / runtime / RE-time benchmarks |
| [FAQ](faq.md) | Common issues and limits |

## Quick start

```powershell
# Dependencies (once)
vcpkg install "capstone[core,x86,arm,arm64]:x64-windows" keystone:x64-windows lief:x64-windows asmjit:x64-windows zydis:x64-windows

# cmake --build build --config Release
.\build\Release\ObfuGuard.exe
```

You need a **64-bit PE**, or an **ELF** for x86-64, aarch64, 32-bit ARM, i386 or MIPS; every one of them has both transforms. A PDB is optional: without one, PE function bounds come from the exception directory and names are synthetic. A PE32 is named and rejected.

## Related repo files

| Path | Role |
|------|------|
| [../README.md](../README.md) | Project landing page |
| [../CHANGELOG.md](../CHANGELOG.md) | Version history |
| [../SECURITY.md](../SECURITY.md) | Security policy |
| [../LICENSE](../LICENSE) | MIT |

## License

MIT — Copyright (c) 2025 Thai Son Dinh (sondt).
