# ObfuGuard tutorial (short)

This file is a pointer. Full documentation lives under **`docs/`**.

| Step | Document |
|------|----------|
| Install VS + vcpkg + build | [docs/installation.md](docs/installation.md) |
| Run CFF / junk modes | [docs/user-guide.md](docs/user-guide.md) |
| How CFF works | [docs/control-flow-flattening.md](docs/control-flow-flattening.md) |
| How junk works | [docs/junk-code-injection.md](docs/junk-code-injection.md) |
| Project landing | [README.md](README.md) |

## Minimal run

```powershell
# After Release|x64 build
.\build\Release\ObfuGuard.exe
# 1 = Obfuscate: flatten, then inject junk (x64 PE + PDB)
# 0 = Exit

# or ask for one of them by name, which is what the test suite does
.\build\Release\ObfuGuard.exe --cff  input.exe
.\build\Release\ObfuGuard.exe --junk input.exe   # on PE this asks which functions to take
```

Output: `input.obf.exe` from the menu, or `input.cff.exe` and `input.junk.exe` when an engine is asked for on its own, beside the input PE.
