# Architecture

## Repository layout

```
ObfuGuard/
├── ObfuGuard.sln
├── ObfuGuard/                      # Tool (C++20)
│   ├── main.cpp                    # CLI, ELF/PE sniff, arch detect, routing to five engines
│   ├── constants.h                 # Named limits and section names
│   ├── blacklist_default.txt       # Optional blacklist seed file
│   ├── common/
│   │   ├── pe_format.h             # PE32+ layouts off Windows (+ size asserts)
│   │   ├── function_info.h         # FunctionInfo { name, pdb_offset, rva, size, frame_slot_* }
│   │   ├── function_discovery.*    # PDB when available, else .pdata
│   │   ├── pdata_functions.*       # function bounds from the exception directory
│   │   ├── function_filter.*       # blacklist, size filter, interactive select
│   │   ├── unwind_index.*          # .pdata/UNWIND_INFO classification + gates
│   │   ├── branch_target_index.*   # inbound non-entry branches, indirect jumps
│   │   ├── reloc_index.*           # base relocation sites inside function bodies
│   │   ├── eligibility.*           # composes all four gates, reports what/why
│   │   ├── pdata_builder.*         # rebuilds the exception directory, both PE engines
│   │   ├── frame_slot.*            # can CFF borrow 16 bytes of the function's own frame?
│   │   ├── rng.*                   # one seeded stream per decision (OBFUGUARD_SEED)
│   │   └── byte_access.h           # unaligned load/store + signed-displacement arithmetic
│   ├── pe/                         # pe64: VA-mapped PE, create_section, save
│   ├── elf/                        # The ELF half: five engines, three architectures
│   │   ├── elf_index.*             # ELF64 sniff, e_machine, .eh_frame/FDE index
│   │   ├── elf_writer.*            # append-only sections, PT_NOTE -> PT_LOAD
│   │   ├── elf_unwind.*            # rebuilds .eh_frame/.eh_frame_hdr for moved bodies
│   │   ├── elf_jumptable.*         # recovers a switch table from the code around it
│   │   ├── elf_cff.*               # x86-64 flattening (state in the red zone)
│   │   ├── elf_junk.*              # x86-64 relocation + trampoline
│   │   ├── elf_arm64.*             # aarch64 instruction layer: branches, adrp, BTI
│   │   ├── elf_arm64_cff.*         # aarch64 flattening (state in x16, NZCV in x17)
│   │   └── elf_arm64_junk.*        # aarch64 relocation + trampoline
│   ├── pdbparser/                  # DbgHelp Sym* API (Windows only)
│   ├── obfuscatecff/               # CFF engine
│   ├── cfflattening/               # Flatten algorithm + x86_opcodes
│   ├── junkcode/                   # TrampolineInjector, JunkCodeManager
│   └── func2rva/                   # RVAResolver (alias FunctionInfo)
├── binary_test/                    # 77 sample programs + generated/ + scripts
├── benchmark/                      # Evaluation Python scripts
├── docs/                           # This documentation
├── PoC/                            # Screenshots
├── binary_exeption/                # Edge cases (e.g. no PDB)
└── x64/Release/                    # Built tool + DLLs (local)
```

## Symmetric mode pipeline

```
                    ┌──────────────────────┐
                    │      main.cpp        │
                    │  menu + path checks  │
                    └──────────┬───────────┘
                               │
                    ┌──────────▼───────────┐
                    │ FunctionDiscovery    │
                    │  pe64 + pdbparser    │
                    └──────────┬───────────┘
                               │
                    ┌──────────▼───────────┐
                    │ FunctionFilter       │
                    │  size + blacklist    │
                    └──────────┬───────────┘
                               │
                    ┌──────────▼───────────┐
                    │ apply_safety_gates   │
                    │  unwind_index +      │
                    │  branch_target_index │
                    │  (per engine mode)   │
                    └──────────┬───────────┘
                 ┌─────────────┴─────────────┐
                 ▼                           ▼
        ┌─────────────────┐        ┌─────────────────────┐
        │  pe64 + CFF     │        │ LIEF + Capstone +   │
        │  obfuscatecff   │        │ Keystone junk path  │
        │  cfflattening   │        │ TrampolineInjector  │
        └────────┬────────┘        └──────────┬──────────┘
                 │                            │
                 │                            ▼
                 │              ┌─────────────────────────┐
                 │              │ rebuild_exception_       │
                 │              │ directory (.0Pdata)      │
                 │              │ runs on the saved file   │
                 │              └─────────────┬───────────┘
                 ▼                            ▼
           *.cff.exe                     *.junk.exe
```

Both PE engines end in a `.pdata` stage. Flattening cannot carry prolog unwind codes over verbatim, so a function with a frame is admitted only when the dispatcher's state fits inside the frame it already allocates (`common/frame_slot.*`); the rebuild then emits a widened `UNWIND_INFO` for it through `MovedFunction::unwind_override`. `OBFUGUARD_CFF_FRAME=0` restores the stricter rule, where only functions needing no unwind data are flattened.

The two ELF engines share none of that path — no PDB, no `pe64`, no `apply_safety_gates`:

```
ELF input
      │
      ├── 64-bit ─────────────────────────────────────────────────┐
      │                                                           │
      │   ObfuGuard::ElfIndex      program headers, symbols, .eh_frame FDEs
      │         │                  (refuses anything with no PT_GNU_EH_FRAME)
      │         ▼
      │   ObfuGuard::ElfWriter     append-only: new sections, PT_NOTE -> PT_LOAD
      │         │
      │         ├── x86-64 ──► elf_cff / elf_junk        (+ elf_jumptable)
      │         └── aarch64 ─► elf_arm64_cff / _junk     (through elf_arm64)
      │         │
      │         ▼
      │   ObfuGuard::rebuild_unwind   .0ehfrm + .0ehhdr, PT_GNU_EH_FRAME repointed
      │
      └── 32-bit ARM ─────────────────────────────────────────────┐
                                                                  │
          ObfuGuard::ArmExidxIndex    .ARM.exidx through PT_ARM_EXIDX
                │                     (there is no .eh_frame to read on this machine)
                ▼
          ObfuGuard::ElfWriter        the same writer, in its ELF32 width
                │
                └── elf_arm32_junk    (through elf_arm32: mode, fixups, trampolines)
                │
                ▼
          arm32::rebuild_exidx        .ARM.exidx.0, PT_ARM_EXIDX repointed
      │
      ▼
 <stem>_cff<ext>  /  <stem>_junk<ext>
```

Each ELF engine carries its own gates and reports a count per refusal reason, so a run says not only how many bodies it left alone but why.

## Module responsibilities

### `main.cpp`

- Banner and menu (`0` / `1` / `2`)  
- File existence checks; strip quotes from paths  
- ELF64 sniff and `e_machine` check first, then ELF32 and its `e_machine`, then PE magic / machine detection; a 32-bit ARM image is routed to the engine written for it, an i386 one to the same junk engine that reads x86-64, and anything else 32-bit is refused by name rather than reported as a missing MZ signature  
- **ELF path:** `ElfIndex` → `ElfWriter` → one of four 64-bit engines → `rebuild_unwind`; or `ArmExidxIndex` → `ElfWriter` → `elf_arm32_junk` → `rebuild_exidx` for 32-bit ARM  
- **CFF path:** discovery → filter → `pe64` → `obfuscatecff` → save  
- **Junk path:** discovery → auto/manual → `JunkCodeManager`  

### `common/`

| Type / API | Role |
|------------|------|
| `FunctionInfo` | Canonical symbol record |
| `FunctionDiscovery` | One PE+PDB load; fills RVAs |
| `filter_functions` | Eligibility |
| `load_blacklist_file` / `ensure_blacklist_loaded` | External + built-in lists |
| `select_functions_interactive` | Manual multi-select UI |

### `pe/` — `pe64`

- Read PE into raw buffer + **VA-mapped** image (`SizeOfImage`)  
- Validate MZ, PE signature, optional-header magic, AMD64, size bounds  
- `create_section` with max-section and header-space checks  
- `save_to_disk` for CFF outputs  

### `pdbparser/`

- `SymInitialize` / `SymLoadModuleEx` / `SymEnumSymbols`  
- CodeView directory or `.pdb` sibling fallback  
- Dedup offsets with `unordered_set`  
- Cleanup via destructor (`SymCleanup`)  

### `obfuscatecff/` + `cfflattening/`

- Zydis disassembly and relative analysis  
- Block build, shuffle, dispatcher  
- Relocate, fix short jumps, compile stubs into `.text`  
- Rebuild `inst_id_index` after flattening  

### `junkcode/`

| Class | Role |
|-------|------|
| `TrampolineInjector` | LIEF PE, relocate, trampoline, batch layout |
| `JunkCodeManager` | Auto/manual orchestration only |

Engines Capstone/Keystone are held for the injector lifetime.

### `func2rva/`

- `FuncToRVA::FunctionInfo` = **`using` alias** of `ObfuGuard::FunctionInfo`  
- Interactive helpers still used for some manual RVA workflows  

## Data flow notes

1. **CFF** needs a second `pe64` instance after discovery (discovery’s PE is destroyed with SymCleanup before the engine mutates a fresh map).  
2. **Junk** uses LIEF for mutation; discovery still uses `pe64` + DbgHelp once.  
3. Constants live in `constants.h` (`PE_MAX_SECTIONS`, `MAX_JUNK_ITERATIONS`, `CFF_SECTION_SIZE`, …).  

## Build / security-related project settings

Recent releases enable (where configured in the `.vcxproj`):

- `/std:c++20`  
- `/W4`, Control Flow Guard, CET/high-entropy VA on Release|x64  
- Exception handling enabled on Release|x64 (required for try/catch)  

Exact flags: see `ObfuGuard/ObfuGuard.vcxproj` and `CHANGELOG.md`.

## Extension points

| Goal | Where to start |
|------|----------------|
| New junk patterns | `TrampolineInjector::get_random_junk_instruction` |
| Stricter filters | `function_filter.cpp` / `blacklist_default.txt` |
| CFF dispatcher shape | `cfflattening.cpp` |
| Non-interactive CLI | `main.cpp` argument parsing (currently interactive only) |

## See also

- [api-reference.md](api-reference.md)  
- [overview.md](overview.md)  
