# ObfuGuard Documentation

ObfuGuard rewrites machine code in a finished binary: control flow flattening, and junk code with trampolines. It takes a Windows PE for x86-64, and an ELF for x86-64, aarch64, 32-bit ARM, i386 or MIPS.

**Version:** 5.0.0 · C++20 · CMake, with MSVC (VS 2022) on Windows and g++ or clang on Linux

## Contents

| Document | Description |
|----------|-------------|
| [Overview](overview.md) | Purpose, features, supported PE and ELF formats |
| [Installation](installation.md) | Toolchains, vcpkg, building on either host, runtime DLLs |
| [User Guide](user-guide.md) | The command line, what each run prints, what is skipped |
| [Control Flow Flattening](control-flow-flattening.md) | How each machine's engine works, and what it refuses |
| [Junk Code Injection](junk-code-injection.md) | Trampoline relocation, blacklist, batch inject |
| [Architecture](architecture.md) | Modules, `common/`, dependency graph |
| [API Reference](api-reference.md) | Classes and public entry points |
| [Testing](testing.md) | `binary_test/` suite and scripts |
| [Benchmarking](benchmarking.md) | The evaluation scripts; the tables are in [benchmark/README.md](../benchmark/README.md) |
| [FAQ](faq.md) | Common issues and limits |

## Quick start

Build it as [the README](../README.md#install) says, then:

```bash
./build/ObfuGuard --obfuscate /path/to/libnative.so      # Linux
```

```powershell
.\build\Release\ObfuGuard.exe --obfuscate C:\path\to\target.exe
```

A PDB is optional: without one, the bounds of the functions in a PE come from the exception directory and their names are made up. A 32-bit PE and a program linked with `-static` are refused.

## Related repo files

| Path | Role |
|------|------|
| [../README.md](../README.md) | Project landing page |
| [../CHANGELOG.md](../CHANGELOG.md) | Version history |
| [../SECURITY.md](../SECURITY.md) | Security policy |
| [../LICENSE](../LICENSE) | MIT |

## License

MIT — Copyright (c) 2025 Thai Son Dinh (sondt).
