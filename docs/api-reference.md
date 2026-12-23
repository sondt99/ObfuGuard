# API Reference

Public-facing types used by ObfuGuard’s own modules. There is no installed library package; headers live under `ObfuGuard/`.

---

## Namespace `ObfuGuard`

### `struct FunctionInfo`

**Header:** `common/function_info.h`

```cpp
struct FunctionInfo {
    std::string name;
    uint32_t pdb_offset;
    uint32_t rva;
    uint32_t size;
};
```

Canonical function descriptor for discovery, filtering, and junk injection.

### `class FunctionDiscovery`

**Header:** `common/function_discovery.h`

```cpp
explicit FunctionDiscovery(const std::string& pe_path);

const std::vector<FunctionInfo>& get_functions() const;
uint32_t get_text_section_rva() const;
uint64_t get_image_base() const;
```

Loads PE via `pe64`, opens PDB via `pdbparser`, fills `FunctionInfo` list.

**Throws:** `std::runtime_error` on PE/PDB failure.

### Function filter API

**Header:** `common/function_filter.h`

```cpp
bool load_blacklist_file(const std::string& path);
void ensure_blacklist_loaded(const std::string& binary_path = "");

std::vector<FunctionInfo> filter_functions(
    const std::vector<FunctionInfo>& all_functions,
    const std::string& binary_path,
    uint32_t min_size = 5);

void sort_functions_by_size_desc(std::vector<FunctionInfo>& functions);

bool is_function_blacklisted(const std::string& func_name);
bool is_function_blacklisted_by_binary_size(
    const std::string& func_name, const std::string& binary_path);

bool select_functions_interactive(
    const std::vector<FunctionInfo>& all_functions,
    std::vector<uint32_t>& out_rvas,
    std::vector<std::string>& out_names);
```

---

### Safety gates

Composed by `apply_safety_gates()` and run before either engine touches the image.

#### `common/unwind_index.h`

```cpp
enum class UnwindClass : uint8_t { None, Trivial, PrologOnly, Handler, Chained, Malformed };
enum class UnwindPolicy : uint8_t { Safe, Permissive };

const char* to_string(UnwindClass c) noexcept;

class UnwindIndex {
public:
    struct Entry { uint32_t begin, end, unwind_rva; UnwindClass cls; };

    explicit UnwindIndex(pe64& pe);

    bool available() const noexcept;   // an exception directory was parsed
    bool malformed() const noexcept;   // present but unreadable -> gates fail closed
    std::size_t size() const noexcept;
    const std::vector<Entry>& entries() const noexcept;

    const Entry* find(uint32_t func_rva) const;          // exact Begin match
    UnwindClass classify(uint32_t func_rva) const;
    bool has_inner_entry(uint32_t func_rva, uint32_t size) const;
    bool is_inside_other_entry(uint32_t func_rva) const;
};

bool cff_unwind_allows (const UnwindIndex&, uint32_t rva, uint32_t size,
                        UnwindPolicy, std::string& reason);
bool junk_unwind_allows(const UnwindIndex&, uint32_t rva, uint32_t size,
                        UnwindPolicy, std::string& reason);
```

CFF rejects `PrologOnly`; junk accepts it, because the body is copied verbatim and `rebuild_exception_directory()` emits a matching entry for the new range.

#### `common/branch_target_index.h`

```cpp
class BranchTargetIndex {
public:
    BranchTargetIndex(pe64& pe, const std::vector<FunctionInfo>& functions);
    bool available() const noexcept;   // false when nothing could be scanned
    std::size_t reference_count() const noexcept;
    bool has_external_inbound_target(uint32_t func_rva, uint32_t func_size) const;
    uint32_t first_external_source(uint32_t func_rva, uint32_t func_size) const;
    bool has_indirect_jump(uint32_t func_rva) const;
};
```

Two gates from one scan of each function body.

`has_external_inbound_target` catches functions branched into at a **non-entry** address — MSVC `/OPT:ICF` tail folding produces these.

`has_indirect_jump` catches `jmp rax`, `jmp qword ptr [r9+rax*8]` and register tail calls, whose destination is computed at runtime from the original layout. Junk mode previously had no such gate at all — `obfuscatecff::remove_jumptables()` is CFF-only — so any function containing an MSVC x64 `switch` was relocated while its `.rdata` table still pointed at the junk-filled original blocks. Indirect `call` is deliberately **not** reported: it returns to the following instruction, so relocation does not invalidate it.

#### `common/eligibility.h`

```cpp
enum class EngineMode { ControlFlowFlattening, JunkTrampoline };

struct EligibilityReport {
    std::vector<FunctionInfo> eligible;
    std::size_t input_count;
    std::size_t rejected_unwind, rejected_inbound, rejected_indirect, rejected_reloc;
    bool unwind_index_available, unwind_index_malformed;
    bool branch_index_available, reloc_index_available;
    std::vector<std::string> samples;
};

UnwindPolicy      unwind_policy_from_env();     // OBFUGUARD_UNWIND_POLICY=permissive
EligibilityReport apply_safety_gates(const std::vector<FunctionInfo>&,
                                     const std::string& binary_path,
                                     EngineMode, UnwindPolicy);
void              print_eligibility_report(const EligibilityReport&, EngineMode);
```

#### `common/reloc_index.h`

```cpp
class RelocIndex {
public:
    explicit RelocIndex(pe64& pe);
    bool available() const noexcept;   // a base relocation table was parsed
    bool malformed() const noexcept;   // present but unreadable -> reject under Safe
    std::size_t size() const noexcept;
    bool covers(uint32_t rva, uint32_t size) const;
    uint32_t first_site(uint32_t rva, uint32_t size) const;
};
```

Rejects any function whose body contains a relocation site: the copy would keep preferred-base absolute addresses while the loader fixes up the original, now junk-filled, site. Cloning the entries to `new_rva + (site - old_rva)` is the complete fix and is deferred; across the test corpus the gate rejects 0 of 8781 functions, because x64 code addresses data RIP-relatively.

#### `common/pdata_functions.h`

```cpp
std::vector<FunctionInfo> functions_from_pdata(pe64& pe);
```

Function discovery without a PDB. Every non-leaf x64 function has a `RUNTIME_FUNCTION` carrying `Begin` and `End`, which is address and size. Entries are deduped by start address keeping the largest range, so a catch/finally funclet never shadows its parent, and names are synthesised as `sub_<rva>` — which means name-based blacklisting is inert on this path. `FunctionDiscovery::names_are_real()` reports which source was used.

#### `common/pe_format.h`

PE32+ structures for compiling off Windows. Includes `<Windows.h>` on Windows; elsewhere declares `IMAGE_DOS_HEADER`, `IMAGE_NT_HEADERS64`, `IMAGE_SECTION_HEADER`, `IMAGE_BASE_RELOCATION` and friends from the PE/COFF specification, with `static_assert`s on every size and offset. Not an API shim — these are file-format layouts, identical whatever host parses them.

#### `common/pdata_builder.h`

```cpp
struct MovedFunction   { uint32_t old_rva, new_rva, size; std::string name; };
struct PdataRebuildStats { std::size_t original_entries, emitted,
                           skipped_handler, skipped_no_entry; };

[[nodiscard]] bool rebuild_exception_directory(const std::string& pe_path,
                                               const std::vector<MovedFunction>& moved,
                                               PdataRebuildStats& stats,
                                               std::string& error);
```

Junk mode only. Runs on the **finished file**, appends `.0Pdata` holding the original table plus one `RUNTIME_FUNCTION {new_rva, new_rva + size, original UnwindInfoAddress}` per moved body, repoints the directory, and writes atomically. Fails closed; the caller deletes the output on failure.

---

## `class pe64`

**Header:** `pe/pe.h`

Manual PE32+ loader used by CFF and discovery.

```cpp
pe64(std::string binary_path);

uint32_t align(uint32_t address, uint32_t alignment) const;
std::vector<uint8_t>* get_buffer();                 // VA-mapped image
std::vector<uint8_t>* get_buffer_not_relocated(); // raw file bytes
PIMAGE_NT_HEADERS get_nt();
PIMAGE_SECTION_HEADER get_section(std::string sectionname);
PIMAGE_SECTION_HEADER create_section(
    std::string name, uint32_t size, uint32_t characteristic);
void save_to_disk(
    std::string path, PIMAGE_SECTION_HEADER new_section, uint32_t total_size);
std::string get_path() const;
```

**Constructor validation includes:** MZ, PE signature, 64-bit optional header, AMD64 machine, `SizeOfImage` bounds, section table bounds.

**`create_section`:** rejects empty section table, `NumberOfSections >= PE_MAX_SECTIONS`, insufficient header space, image size overflow.

---

## `class pdbparser`

**Header:** `pdbparser/pdbparser.h`

```cpp
struct sym_func {
    int id = -1;
    uint32_t offset = 0;
    std::string name;
    uint32_t size = 0;
    bool obfuscate = true;
    bool cff_flattening = true;
};

explicit pdbparser(pe64* pe);
~pdbparser();
std::vector<sym_func> parse_functions();
```

Uses DbgHelp. Load base: `ObfuGuard::SYM_LOAD_BASE_ADDRESS`.

---

## `class obfuscatecff`

**Header:** `obfuscatecff/obfuscatecff.h`

```cpp
explicit obfuscatecff(pe64* pe);

void create_functions(const std::vector<pdbparser::sym_func>& functions);
void run(PIMAGE_SECTION_HEADER new_section, bool obfuscate_entry_point);
uint32_t get_added_size() const;
uint32_t get_flattened_function_count() const;   // functions actually flattened
```

Nested types: `instruction_t`, `function_t` (instruction list, `inst_id_index`, `has_jumptables`, `was_flattened`).

`get_flattened_function_count()` counts only functions `apply_control_flow_flattening()` reported success for — `main.cpp` treats a count of 0 as a failed run.

Flattening implementation: `cfflattening/cfflattening.cpp` (member of `obfuscatecff`).

---

## Junk path

### `class TrampolineInjector`

**Header:** `junkcode/junkcode.h`

```cpp
TrampolineInjector();
~TrampolineInjector();

bool load_pe(const std::string& pe_path);
bool save_pe(const std::string& output_path);

bool inject_function_trampoline(uint32_t function_rva, uint32_t function_size = 0);

bool inject_multiple_function_trampolines(
    const std::vector<uint32_t>& function_rvas,
    const std::vector<std::string>& function_names,
    const std::vector<uint32_t>& function_sizes = {});

bool inject_multiple_function_trampolines_with_limit(
    const std::vector<uint32_t>& function_rvas,
    const std::vector<std::string>& function_names,
    uint32_t& actual_injected_count,
    const std::vector<uint32_t>& function_sizes = {});

uint32_t get_current_section_count() const;
uint32_t calculate_max_injectable_functions() const;
bool get_is_64_bit() const;
uint64_t get_image_base() const;

// static helpers
static bool inject_trampoline_to_function(...);
static bool inject_trampoline_to_multiple_functions(...);
static bool inject_trampoline_to_multiple_functions_smart(...);
```

`function_sizes[i]` is the PDB size for `function_rvas[i]` (0 → first-`RET` fallback).

### `class JunkCodeManager`

```cpp
static int run_auto_injection_mode(
    const std::string& input_pe_path,
    const std::string& output_pe_path,
    bool is_64_bit,
    const std::vector<ObfuGuard::FunctionInfo>& discovered_functions);

static int run_manual_injection_mode(
    const std::string& input_pe_path,
    const std::string& output_pe_path,
    bool is_64_bit,
    const std::vector<ObfuGuard::FunctionInfo>& discovered_functions);
```

Returns `0` on success, non-zero on failure.

---

## ELF path

The ELF half shares no header with the PE half. `main.cpp` sniffs ELF64 first, reads `e_machine`, and routes to one of four engines; failing that it sniffs ELF32. A 32-bit ARM image goes to the fifth engine, which injects junk through `.ARM.exidx` and has no flattening counterpart. An i386 image goes to the same junk engine as x86-64, because `.eh_frame` describes a function the same way at either width -- what differs is the header layout, the relocation shape, and that i386 has no PC-relative addressing and so computes its own address at run time.

```cpp
// elf_index.h -- read-only: program headers, symbols, .eh_frame
class ElfIndex {
    explicit ElfIndex(const std::string& path);
    bool ok() const noexcept;
    uint16_t machine() const noexcept;        // EM_386 (3), EM_X86_64 (62), EM_AARCH64 (183)
    bool is_elf64() const noexcept;           // the engines pick their width from this
    const std::string& error() const noexcept;
    const std::vector<FdeEntry>& entries() const noexcept;
};

enum class CfiClass : uint8_t { Simple, Personality, Unreadable, ... };

// elf_arm_exidx.h -- the 32-bit ARM counterpart. A shipping armeabi-v7a
// library has no .eh_frame worth reading, so function extents come from
// .ARM.exidx, reached through PT_ARM_EXIDX.
class ArmExidxIndex {
    explicit ArmExidxIndex(const std::string& path);
    bool ok() const noexcept;
    uint16_t machine() const noexcept;        // EM_ARM (40)
    const std::vector<ExidxEntry>& entries() const noexcept;
};

enum class ExidxClass : uint8_t { PlainUnwind, CantUnwind, HasPersonality, Malformed };
```

```cpp
// elf_writer.h -- append-only: no section moves, no offset is rewritten
class ElfWriter {
    explicit ElfWriter(const std::string& path);
    uint64_t add_section(const std::string& name, const std::vector<uint8_t>& content, ...);
    uint64_t next_section_vaddr(uint64_t align = 16) const;
    bool patch(uint64_t vaddr, const std::vector<uint8_t>& bytes);
    bool in_primary_code(uint64_t vaddr, uint64_t size) const;
    bool relative_pointer_inside(uint64_t lo, uint64_t hi) const;  // a table of label addresses
    bool is_elf64() const noexcept;
    uint16_t machine() const noexcept;        // which relative relocation to look for
};
```

```cpp
// elf_unwind.h -- shared by every engine that reads .eh_frame, i386 included; 32-bit ARM rebuilds .ARM.exidx instead
struct MovedBody { uint64_t old_start, new_start, size; };
bool rebuild_unwind(ElfWriter& w, const ElfIndex& idx, const std::vector<MovedBody>& moved, ...);
```

The four entry points take the same shape — an options struct in, a report struct out, each report carrying a per-reason refusal count rather than one total:

```cpp
ElfCffReport        elf_flatten(const std::string& in, const std::string& out, const ElfCffOptions&);
ElfJunkReport       elf_inject_junk(const std::string& in, const std::string& out, const ElfJunkOptions&);
ElfArm64CffReport   elf_arm64_flatten(const std::string& in, const std::string& out, const ElfArm64CffOptions&);
ElfArm64JunkReport  elf_arm64_inject_junk(const std::string& in, const std::string& out, const ElfArm64JunkOptions&);
```

`elf_jumptable.h` serves the x86-64 pair: `recover_jump_table` reconstructs a switch's table from the instructions around the indirect jump and returns a `JumpTableResult` saying whether it could, so a body is refused for a named reason rather than silently skipped.

`elf_arm64.h` is the aarch64 instruction layer. The part worth knowing at the API level is `classify_indirect`, which decides whether a `br` can be moved by walking back to whatever defined its register:

```cpp
enum class IndirectKind { Unknown, FromMemory, BaseInBody };
IndirectKind classify_indirect(csh cs, const cs_insn* insn, size_t n, size_t idx,
                               uint64_t lo, uint64_t hi);
```

`FromMemory` reads a run-time pointer, which moving cannot disturb. `BaseInBody` takes its base from an `adr` naming a byte inside the same body, so base and cases move together. Anything else is `Unknown` and refused.

## Namespace `FuncToRVA`

**Header:** `func2rva/func2rva.h`

```cpp
using FunctionInfo = ObfuGuard::FunctionInfo;

class RVAResolver {
    explicit RVAResolver(const std::string& pe_path);
    bool initialize();
    const std::vector<FunctionInfo>& get_functions_info() const;
    bool select_function_rva_interactive(uint32_t& out_rva);
    bool select_multiple_functions_rva_interactive(
        std::vector<uint32_t>& out_rvas, std::vector<std::string>& out_names);
};

bool get_rva_by_interactive_selection(...);
bool get_multiple_rvas_by_interactive_selection(...);
```

---

## Constants (`constants.h`)

| Constant | Purpose |
|----------|---------|
| `PE_MAX_SECTIONS` | 96 |
| `PE_SECTION_SAFETY_MARGIN` / `PE_RESERVED_SYSTEM_SECTIONS` | Junk budget |
| `PE_RESERVED_PDATA_SECTIONS` | Slot kept free for `.0Pdata` |
| `CFF_EXPANSION_FACTOR` | Worst-case `.0Cff` growth per byte of input |
| `MAX_PE_IMAGE_SIZE` | 512 MiB |
| `CFF_SECTION_SIZE` / `CFF_SECTION_NAME` | CFF cap / `.0Cff` |
| `CFF_DEV_SECTION_NAME` | `.0Dev` |
| `MAX_JUNK_ITERATIONS` | Junk fill loop |
| `MIN_TRAMPOLINE_PATCH_SIZE` / `MAX_TRAMPOLINE_PATCH_SIZE` | Trampoline span |
| `MAX_FUNC_SCAN_SIZE` | Relocate scan cap |
| `LARGE_BINARY_SIZE_THRESHOLD` | 350 KiB |
| `MIN_FUNCTION_SIZE` | Default min |
| `SYM_LOAD_BASE_ADDRESS` | PDB load base |

---

## CLI surface

Interactive only (no argv mode flags today). Entry: `main()` in `main.cpp`.

| Choice | Function |
|--------|----------|
| `1` | `mode_control_flow_flattening()` |
| `2` | `mode_trampoline_junkcode()` |
| `0` | Exit |

Output path helper: `build_output_path(input, ".cff"|".junk")`.
