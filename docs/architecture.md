# Architecture

## Repository layout

```
ObfuGuard/
├── ObfuGuard/                      # Tool (C++20)
│   ├── main.cpp                    # CLI, ELF/PE sniff, arch detect, routing to nine engines
│   ├── constants.h                 # Named limits and section names
│   ├── blacklist_default.txt       # Optional blacklist seed file
│   ├── common/
│   │   ├── pe_format.h             # PE32+ layouts off Windows (+ size asserts)
│   │   ├── function_info.h         # FunctionInfo { name, pdb_offset, rva, size, frame_slot }
│   │   ├── function_discovery.*    # PDB when available, else .pdata
│   │   ├── pdata_functions.*       # function bounds from the exception directory
│   │   ├── function_filter.*       # blacklist, size filter, interactive select
│   │   ├── unwind_index.*          # .pdata/UNWIND_INFO classification + gates
│   │   ├── unwind_codes.h          # the one walk over an UNWIND_INFO's code array
│   │   ├── branch_target_index.*   # every reference the code makes into a body, indirect jumps
│   │   ├── reloc_index.*           # base relocation sites inside function bodies
│   │   ├── eligibility.*           # composes the gates, reports what/why, reason by reason
│   │   ├── pdata_builder.*         # rebuilds the exception directory, both PE engines
│   │   ├── frame_slot.*            # can CFF borrow 16 bytes of the function's own frame?
│   │   ├── rng.*                   # one seeded stream per decision (OBFUGUARD_SEED)
│   │   └── byte_access.h           # unaligned load/store + signed-displacement arithmetic
│   ├── pe/                         # pe64: VA-mapped PE, create_section, save
│   ├── elf/                        # The ELF half: nine engines, five architectures
│   │   ├── elf_index.*             # ELF64 sniff, e_machine, .eh_frame/FDE index
│   │   ├── elf_writer.*            # append-only sections, PT_NOTE -> PT_LOAD, a moved table, or the last segment grown
│   │   ├── elf_unwind.*            # rebuilds .eh_frame/.eh_frame_hdr for moved bodies
│   │   ├── elf_jumptable.*         # recovers a switch table from the code around it
│   │   ├── elf_scan.h              # is this a branch, does it leave the body, does the body run on
│   │   ├── elf_cff.*               # x86-64 flattening (state in a free slot below rsp)
│   │   ├── elf_junk.*              # x86-64 and i386 relocation + trampoline
│   │   ├── elf_i386.*              # i386 instruction layer: the get_pc_thunk idiom both engines read
│   │   ├── elf_i386_cff.*          # i386 flattening (state in a register dead wherever a block begins)
│   │   ├── elf_arm64.*             # aarch64 instruction layer: branches, adrp, BTI
│   │   ├── elf_arm64_cff.*         # aarch64 flattening (state in a register free between blocks)
│   │   ├── elf_arm64_junk.*        # aarch64 relocation + trampoline
│   │   ├── elf_arm_exidx.*         # .ARM.exidx through PT_ARM_EXIDX, and its rebuild
│   │   ├── elf_arm32.*             # 32-bit ARM instruction layer: fixups, trampolines, the rebuilt index
│   │   ├── elf_arm32_flow.*        # what a 32-bit ARM instruction reads, writes and leads to; the walk over a body
│   │   ├── elf_arm32_functions.*   # where the functions are, inside a shared index entry too, and the set of each
│   │   ├── elf_arm32_emit.*        # the few encodings written here bit by bit
│   │   ├── elf_arm32_cff.*         # 32-bit ARM flattening (state in a register no block reads before writing it)
│   │   ├── elf_arm32_junk.*        # 32-bit ARM relocation + trampoline
│   │   ├── elf_mips.*              # MIPS instruction layer: widths, delay slots, what capstone's groups miss
│   │   ├── elf_mips_cff.*          # MIPS flattening (state in $at, which the ABI reserves)
│   │   └── elf_mips_junk.*         # MIPS at both widths, relocation + trampoline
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
└── build/Release/                  # Built tool + DLLs (local, CMake multi-config)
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
        │  pe64 + CFF     │        │ LIEF + Capstone     │
        │  obfuscatecff   │        │ junk path           │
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

The nine ELF engines share none of that path — no PDB, no `pe64`, no `apply_safety_gates`:

```
ELF input
      │
      ├── reads .eh_frame ────────────────────────────────────────┐
      │                                                           │
      │   ObfuGuard::ElfIndex      program headers, symbols, .eh_frame FDEs
      │         │                  (refuses anything with no PT_GNU_EH_FRAME)
      │         ▼
      │   ObfuGuard::ElfWriter     append-only: new sections, PT_NOTE -> PT_LOAD, a moved table, or the last segment grown
      │         │
      │         ├── x86-64 ──► elf_cff / elf_junk        (+ elf_jumptable)
      │         ├── i386 ────► elf_i386_cff / elf_junk   (junk is the same engine, in its ELF32 width)
      │         ├── aarch64 ─► elf_arm64_cff / _junk     (through elf_arm64)
      │         └── MIPS ────► elf_mips_cff / elf_mips_junk  (either width)
      │         │
      │         ▼
      │   ObfuGuard::rebuild_unwind   .eh_frame.1 + .eh_frame_hdr.1, PT_GNU_EH_FRAME repointed
      │
      └── 32-bit ARM ─────────────────────────────────────────────┐
                                                                  │
          ObfuGuard::ArmExidxIndex    .ARM.exidx through PT_ARM_EXIDX
                │                     (there is no .eh_frame to read on this machine)
                ▼
          ObfuGuard::ElfWriter        the same writer, in its ELF32 width
                │
                └── elf_arm32_cff / _junk   (through elf_arm32_functions, elf_arm32_flow and elf_arm32)
                │
                ▼
          arm32::rebuild_exidx        .ARM.exidx.0, PT_ARM_EXIDX repointed
      │
      ▼
 <stem>_cff<ext>  /  <stem>_junk<ext>
```

Flattening reads three of these machines — x86-64, aarch64 and 32-bit ARM — and junk injection all five. Where a dispatcher keeps its state is what separates the flatteners, and [control-flow-flattening.md](control-flow-flattening.md) has the answer each machine gives.

Each ELF engine carries its own gates and reports a count per refusal reason, so a run says not only how many bodies it left alone but why.

## Module responsibilities

### `main.cpp`

- Banner and menu (`0` / `1` / `2`)  
- File existence checks; strip quotes from paths  
- ELF64 sniff and `e_machine` check first, then ELF32 and its `e_machine`, then PE magic / machine detection; a 32-bit ARM image is routed to the two engines written for it, an i386 one to its own flattener and to the same junk engine that reads x86-64, a MIPS one of either width to the two MIPS engines, and anything else 32-bit is refused by name rather than reported as a missing MZ signature  
- **ELF path:** `ElfIndex` → `ElfWriter` → one of the seven engines that read `.eh_frame` → `rebuild_unwind`; or `ArmExidxIndex` → `ElfWriter` → `elf_arm32_cff` / `elf_arm32_junk` → `rebuild_exidx` for 32-bit ARM  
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
- Relocate, widen the branches that no longer reach, compile stubs into `.text`  
- Rebuild `inst_id_index` after flattening  

Where a branch goes is settled in one place, against the address it had in the original, and the layout is repeated until everything reaches. A branch leaving the function for an address that stays put needs its long form most of all, the new body being megabytes away. `loop`, `loope`, `loopne` and `jrcxz` have no long form at all: a function holding one that leaves it is put back where it was and counted, and the run goes on rather than ending with nothing written. The same now holds for every other reason the engine can decline a function, which is what `get_left_out()` reports.

### `junkcode/`

| Class | Role |
|-------|------|
| `TrampolineInjector` | LIEF PE, relocate, trampoline, batch layout, one added section per run |
| `JunkCodeManager` | Auto/manual orchestration only |

One Capstone handle is held for the injector's lifetime. There is no Keystone handle any more: the engine assembles nothing but the `jmp rel32` it writes over a moved body's first five bytes.

### `func2rva/`

- `FuncToRVA::FunctionInfo` = **`using` alias** of `ObfuGuard::FunctionInfo`  
- Interactive helpers still used for some manual RVA workflows  

## Data flow notes

1. **CFF** needs a second `pe64` instance after discovery (discovery’s PE is destroyed with SymCleanup before the engine mutates a fresh map).  
2. **Junk** uses LIEF for mutation; discovery still uses `pe64` + DbgHelp once.  
3. Constants live in `constants.h` (`PE_MAX_SECTIONS`, `CFF_SECTION_SIZE`, `JUNK_SECTION_PREFIX`, `MIN_TRAMPOLINE_PATCH_SIZE`, …).  

## Build / security-related project settings

Recent releases enable (where configured in `CMakeLists.txt`):

- `/std:c++20`  
- `/W4`, Control Flow Guard, CET/high-entropy VA on Release|x64  
- Exception handling enabled on Release|x64 (required for try/catch)  

Exact flags: see `CMakeLists.txt` and `CHANGELOG.md`.

## Extension points

| Goal | Where to start |
|------|----------------|
| What a moved body leaves behind | `TrampolineInjector::create_trampoline` — today the five bytes of the jump, and nothing else |
| Stricter filters | `function_filter.cpp` / `blacklist_default.txt` |
| CFF dispatcher shape | `cfflattening.cpp` |
| Non-interactive CLI | `main.cpp` argument parsing (currently interactive only) |

## See also

- [api-reference.md](api-reference.md)  
- [overview.md](overview.md)  
