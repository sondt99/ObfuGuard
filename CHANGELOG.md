# Changelog

All notable changes to ObfuGuard are documented in this file.
Format follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

> **Build status:** the C++ changes below were written and reviewed statically.
> No MSVC/Windows SDK/vcpkg toolchain was available in the environment they were
> authored in, so they have **not been compiled or run**. Build and run
> `binary_test/match_check.py` plus `binary_test/verify_pe.py` before release.

### Fixed (correctness)
- **Junk: intra-function `rel32` branches were redirected into destroyed code.**
  `get_and_relocate_original_function_code` recomputed every `E8`/`E9`
  displacement to the *old* absolute target, including branches whose target is
  inside the function being moved. Since `create_trampoline` fills the whole
  original body with junk, every long local jump landed in junk. The body is
  copied with instruction lengths preserved, so these displacements are now left
  untouched (source and target move by the same delta).
  Verified on the committed `ObfuGuard.junk.exe`: 2 of 73 direct branches in
  relocated code pointed at overwritten bytes (`0xf5f9`, `0x42664`).
- **CFF: partial decode no longer silently truncates a function.**
  `create_functions` stopped at the first undecodable byte but `compile()` still
  overwrote the whole PDB-reported body, destroying the tail. The function is now
  skipped and its stale `runtime_addr_track` entries are removed.
- **CFF: `rel8`/`rel16` displacements are range-checked.** They were narrowed with
  `static_cast`, silently redirecting control flow when flattening pushed a
  short jump out of range.

### Added (safety gates)
- `common/unwind_index.*` — parses `IMAGE_DIRECTORY_ENTRY_EXCEPTION` and
  classifies each function's `UNWIND_INFO` (trivial / prolog-only / handler /
  chained / malformed).
- `common/branch_target_index.*` — records every direct branch target in known
  code, so functions that are branched into at a **non-entry** address can be
  rejected instead of corrupted (MSVC `/OPT:ICF` tail folding produces these).
- `common/eligibility.*` — composes both gates per engine and reports what was
  skipped and why.
- Both modes now run the gates before touching the image. Measured impact on
  `ObfuGuard.exe` (1357 unwind entries): only **1%** of functions are trivially
  safe, while **58%** are prolog-only. CFF therefore rejects prolog-only
  functions (flattening cannot carry prolog codes); junk mode accepts them
  because the body is copied verbatim.
- `OBFUGUARD_UNWIND_POLICY=permissive` restores the previous unchecked behaviour
  for research use, with a warning.

### Added (verification)
- `binary_test/verify_pe.py` — structural verifier for produced binaries:
  `.pdata` ordering/bounds, unwind coverage of relocated code, and direct
  branches that land on overwritten bytes. This is the regression gate for the
  two defects a stdout comparison cannot see.
- `binary_test/build_tests.ps1` — rebuilds the test corpus from source with the
  PDBs ObfuGuard needs. The corpus previously shipped as `.exe` only.
- Test programs with sources: `exception_throw`, `exception_nested` (unwinding
  and catch funclets) and `shared_tail` (ICF-folded tails, long local jumps).
- `match_check.py` now compares **stderr** as well as stdout and exit code, runs
  every input in a program's `inputs/` directory, and names Windows crash codes.
- `.github/workflows/ci.yml` — Windows build + corpus build + behavioural and
  structural checks; a fast Linux job byte-compiles the harness.

### Added (unwind coverage for relocated code)
- `common/pdata_builder.*` — after junk mode writes the output, the exception
  directory is rebuilt so every relocated body gets its own
  `RUNTIME_FUNCTION {new_rva, new_rva + length, original UnwindInfoAddress}`.
  This is sound because the body is copied byte-for-byte: `UNWIND_INFO` prolog
  codes are offsets *within* the function, not absolute addresses.
  Functions with `UNW_FLAG_EHANDLER` / `UNW_FLAG_UHANDLER` / `UNW_FLAG_CHAININFO`
  are skipped — their scope tables store RVAs of the original body.
- The combined table is sorted by `Begin` and checked for duplicate `Begin`
  RVAs, because `RtlLookupFunctionEntry` binary-searches it and a duplicate
  makes the result depend on probe order.
- Works on the finished file rather than through LIEF, so it does not depend on
  a particular LIEF version's data-directory API. Writes atomically via a
  temporary file; on any failure the output is **deleted**, since a binary with
  relocated code and no unwind data is worse than no output at all.
- One section slot (`PE_RESERVED_PDATA_SECTIONS`) is now reserved in the
  injection budget for the rebuilt directory.
- The algorithm was prototyped in Python and validated against a real
  `loop.junk.exe` before being written in C++: that run is what surfaced the
  duplicate-`Begin` hazard now guarded against.

### Known gaps
- **CFF still cannot carry unwind data.** Flattening rewrites the instruction
  stream, so prolog unwind codes describe code that no longer exists and no
  rewrite is possible. CFF therefore only accepts functions that need no unwind
  data (~1% of a typical binary). This is inherent to the technique, not a bug.
- The `.exe`/`.pdb` files committed under `binary_test/` were produced by a
  v4.0-era build and fail `verify_pe.py`. Regenerate them with
  `build_tests.ps1` + `create_ObfuGuard_obfu.py`.

### Repository hygiene
- Untracked MSBuild intermediates (`ObfuGuard/x64/**`: `.tlog`, `.obj`,
  `vc143.pdb`, 62 files), `ObfuGuard.vcxproj.user` and `binary_test/app.log`.
- Removed `binary_exeption/heap_dbf`, a stray Linux ELF binary.
- Rewrote `.gitignore`; it previously only listed an already-tracked path.
  `x64/Release/` stays tracked on purpose (shipped tool + vcpkg DLLs).
- Added SPDX/copyright headers to all 19 C++ sources (UTF-8 BOMs preserved).
- Pinned `benchmark/requirements.txt` (was the single unversioned token `angr`).
- Corrected stale `pushf`/`popf` references in `README.md`,
  `docs/overview.md` and `docs/control-flow-flattening.md`; the engine has used
  `PUSHFQ`/`POPFQ` since 4.2.0.

## [4.2.0] - 2026-08-10

### Fixed (multi-agent review follow-up)
- **CFF graph**: transition rewrite iterates all blocks (not shuffle `end()-1`); unconditional JMPs get dispatcher targets
- **CFF x64 flags**: use `PUSHFQ`/`POPFQ` instead of 16-bit `pushf`/`popf`
- **CFF memory safety**: bounds-check relocate/writes; fail if expanded code exceeds section; PDB offset/size bounds; `uint64` size estimate with hard fail on overflow/cap
- **CFF jump expand**: shift only following instructions; fail closed on unmapped short conditionals
- **CFF messaging**: save before success; report actually flattened count; entry-point metadata disabled until stub is wired
- **PE**: fail on unmappable sections; checked section arithmetic; recompute `SizeOfImage` on save without underflow
- **PDB**: hardened debug-directory walk, NUL-bounded CodeView path, sibling fallback, reject UNC; unload module on destroy
- **Junk**: fail closed on out-of-range rel32/RIP-rel; refuse partial PDB-sized copies; JMP-first trampoline; volatile-only junk pool; section-limit user note; min size unified to `MIN_FUNCTION_SIZE`
- **Product**: junk mode rejects 32-bit PE with clear error (docs aligned)
- **Tests**: `match_check` compares exit codes + stdout; skip missing variants; nondeterministic allowlist

### Performance / quality
- Filter computes large-binary flag once per run
- Blacklist search includes directory of running EXE (Windows)

## [4.1.0] - 2026-08-10

### Fixed
- **Junk relocation truncation**: prefer PDB function size instead of stopping at the first `RET` (early-return functions no longer lose body code)
- **CFF padding RNG**: replace leftover unseeded `rand()` in `obfuscatecff::compile` with `std::mt19937`
- **PE validation**: require `IMAGE_NT_SIGNATURE` and 64-bit optional header magic in `pe64` constructor
- **PE section creation**: enforce `PE_MAX_SECTIONS`, empty-section-table guard, header space checks, SizeOfImage cap
- **Blacklist file**: load `blacklist_default.txt` at runtime (with built-in fallback); remove duplicate JunkCodeManager blacklist tables
- **obfuscate_entry_point**: honor the flag when encoding entry point into the CFF section
- **Test scripts**: resolve paths relative to repo root; support `OBFUGUARD_EXE` env override
- **CFF inst_id_index stale after flattening**: rebuild map after dispatcher inserts (correct jump fixups)
- **CFF flattened CRT/runtime**: filter blacklisted/tiny functions before CFF (same rules as junk mode)
- **Blacklist false positive**: no longer ban mid-name underscores (`sum_to_n` etc. stay injectable)

### Changed
- Thread PDB sizes through trampoline inject APIs
- Use `constants.h` for remaining magic numbers (junk scan/iteration limits, alignments, PDB load base, format buffer)
- Unify `FuncToRVA::FunctionInfo` as alias of `ObfuGuard::FunctionInfo`
- Update `docs/testing.md` inventory to match real `binary_test/` programs

### Performance
- **Junk multi-inject**: one LIEF layout build for all functions (was rebuild-per-function)
- Reuse Capstone/Keystone engines across relocate/trampoline calls
- CFF section size estimated from filtered functions (cap at 10MB) instead of always reserving 10MB
- PDB symbol dedup uses `unordered_set` (was O(n) scan per symbol)
- Faster maps: `inst_id_index` / runtime address track use `unordered_map`
- PE load avoids full-file double-buffer copy; section grow uses move semantics
- Quiet default junk logging (summary line per function instead of full hex dumps)

## [4.0.0] - 2026-08-02

### Added
- **Symmetric architecture**: shared `common/` module for function discovery
  - `FunctionDiscovery` class — single PE+PDB load for both modes
  - `FunctionFilter` utilities — shared blacklist filtering, size filtering, interactive selection
  - `FunctionInfo` struct — canonical function descriptor used by both CFF and Junk modes
- Named x86 opcode constants (`x86_opcodes::PUSH_RAX`, etc.) in CFF dispatcher
- `constants.h` with named constants for all magic numbers
- `blacklist_default.txt` — documented default function blacklist
- `[[nodiscard]]` attributes on 12 error-returning functions
- GitHub Issue Templates (bug report, feature request, refactor — YAML forms)
- Pull Request template with testing checklist
- 28 color-coded GitHub labels (priority, type, component, risk, status)
- Comprehensive `docs/` documentation (11 files)

### Changed
- **Both modes now follow the same pipeline**: validate → discover → engine → save
- Junk mode PE loading reduced from 2-4 redundant loads to 1 discovery + 1 LIEF
- `JunkCodeManager::run_auto/manual_injection_mode` accept pre-discovered function list
- `obfuscatecff` refactored: removed `using namespace asmjit`, static counters → instance members
- `TrampolineInjector` refactored: removed redundant raw pointer, unused `force_64_bit` param
- Replaced `srand`/`rand` with `std::mt19937` + `std::uniform_int_distribution`
- Replaced `clock()` with `std::chrono::steady_clock`
- Replaced all C-style casts with `static_cast`/`reinterpret_cast` in CFF engine
- `pe64::align()` and `pe64::get_path()` marked `const`
- `find_instruction_by_id` uses `inst_id_index` map (O(log n) vs O(n))
- `fix_relative_jmps` has recursion depth limit (max 100)
- Junk instruction pool is `static const` (was rebuilt every call)
- Extracted `patch_junk_region()` helper from duplicated trampoline code
- Extracted `display_function_table()` from duplicated func2rva code
- Renamed `ctfflattening` → `cff_flattening` (typo fix)
- Renamed `DetectPEArchitecture` → `detect_pe_architecture` (naming consistency)
- `cfflattening.cpp` includes its own header
- `#define NOMINMAX` moved to vcxproj preprocessor definitions
- `__declspec(safebuffers)` wrapped in `#ifdef _MSC_VER`

### Fixed
- **Corrupting junk instructions**: `shl`/`shr` pairs lose bits, `mov r8,r9` swap clobbers registers — replaced with safe `rol`/`ror` and `push`/`pop` patterns
- **func_id mismatch**: instructions were assigned wrong function ID due to post-increment bug
- **Deterministic shuffle**: CFF block shuffle was unseeded, producing same permutation every run
- **Undefined behavior**: writing through `const` pointer (`jmp_shell`), reading uninitialized `is_64_bit`
- **Silent blacklist bug**: missing comma caused `"fegetenv""srand"` string concatenation
- **Build config**: exception handling disabled in Release|x64 (making try/catch dead code)
- **RootNamespace**: was "Alcatraz" (leftover from fork)
- **PE parser safety**: buffer overflow risks from unchecked header fields, broken `align()`, unsafe `_stricmp` on section names
- **PDB parser**: resource leaks (`SymCleanup` not called on error paths), logic bug in fallback path, unbounded debug directory loop, static ID counter leak
- **CFF**: `is_first_instruction` never set to `true` after flattening, unchecked `find_if` results
- **Overflow check**: always-false `signed int` comparison replaced with `int64_t`
- Dead `std::cout << ""` output removed
- Duplicate entries in blacklist sets removed
- Duplicate junk instruction pattern removed

### Security
- Enabled Control Flow Guard (`/guard:cf`) in all build configurations
- Added CET Shadow Stack (`/CETCOMPAT`) for Release|x64
- Added High Entropy ASLR (`HighEntropyVA`) for Release|x64
- Raised warning level from `/W3` to `/W4` across all configurations
- Added `SizeOfImage` upper bound validation (512 MB max)
- Added bounds checks on PE section `memcpy` operations
- Replaced `IMAGE_DOS_SIGNATURE` check (was multi-char constant `'ZM'`)
- Used `_strnicmp` with `IMAGE_SIZEOF_SHORT_NAME` (was unbounded `_stricmp`)

### Architecture
- New `common/` module: `function_info.h`, `function_discovery.h/.cpp`, `function_filter.h/.cpp`
- Source files properly organized in Visual Studio filters (`.cpp` → Source Files, `.h` → Header Files)

## [3.0.0] - 2025-06-25

### Added
- Binary size-aware function blacklisting for binaries > 350 KB
- Auto-limit for junk code injection mode (PE section count awareness)
- Exception handling test binaries (`binary_exeption/`)
- Detailed PDB information logging
- MSVC GitHub tools reference list
- Security policy (`SECURITY.md`)

### Changed
- Translated all Vietnamese comments and documentation to English
- Updated CFF and junk code results for all test binaries
- Increased `MAX_JUNK_ITERATIONS` from 100 to 500

### Fixed
- Junk code iteration limit causing incomplete obfuscation on larger binaries

## [2.0.0] - 2025-06-24

### Added
- Manual junk code injection mode with interactive function selection
- Function size filtering in manual junk code mode
- Bounds checking for junk code injection
- Auto-test runner (`auto_test.py`) for batch obfuscation testing
- Output mismatch checker (`match_check.py`) for behavioral validation
- Installation tutorial (`ObfuGuard_tutorial.md`)

### Changed
- Removed 5-byte function size limit in manual junk injection mode
- Refactored junk code injection logic from `main.cpp` to dedicated `junkcode.cpp` module
- Improved output formatting for junk code mode

### Fixed
- Bounds checking issues in junk code injection

## [1.0.0] - 2025-06-22

### Added
- Control Flow Flattening (CFF) obfuscation for 64-bit PE files
  - Basic block detection from conditional jumps
  - Block shuffling with random reordering
  - Dispatcher construction using `rax` state variable
  - `pushf`/`popf` CPU flag preservation
  - Jump table detection and automatic exclusion
  - Code relocation to new `.0Cff` PE section
  - Entry point obfuscation with XOR/rotation encoding
- Junk Code Injection with Trampoline technique
  - Function relocation to new PE sections
  - ~50 junk instruction patterns for 64-bit, ~20 for 32-bit
  - Multi-byte NOP padding
  - CALL/JMP rel32 and RIP-relative address fixup
  - CRT and system function blacklisting
  - Auto-inject mode for all eligible functions
- PE64 parser module with section creation and virtual address mapping
- PDB parser using Windows DbgHelp API for function discovery
- Function-to-RVA resolver combining PE and PDB parsing
- Automatic PE architecture detection (32-bit / 64-bit)
- Interactive CLI menu
- Benchmark framework
  - Static analysis benchmark with angr
  - Runtime performance benchmark
  - Reverse engineering time benchmark
  - Box plot visualization scripts
- 60 test program binaries with original, CFF, and junk variants
- Self-obfuscation capability

### Architecture
- Modular design: `pe/`, `pdbparser/`, `obfuscatecff/`, `cfflattening/`, `junkcode/`, `func2rva/`
- C++20 with MSVC v143 toolset
- Dependencies managed via vcpkg: Capstone, Keystone, LIEF, AsmJit, Zydis
