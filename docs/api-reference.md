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
    bool frame_slot;   // the CFF gate took this one on the strength of a frame slot
};
```

`frame_slot` is set only when the CFF gate accepted the function because the dispatcher's state fits inside the frame it already allocates (see `common/frame_slot.h`). Clear means the ordinary rules applied and the engine must not widen anything. `pdbparser::sym_func` carries the same flag across to the engine.

Canonical function descriptor for discovery, filtering, and junk injection.

### `class FunctionDiscovery`

**Header:** `common/function_discovery.h`

```cpp
explicit FunctionDiscovery(const std::string& pe_path);

const std::vector<FunctionInfo>& get_functions() const;
uint32_t get_text_section_rva() const;
uint64_t get_image_base() const;
bool names_are_real() const noexcept;   // false when the names came from the exception directory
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

#### `common/unwind_codes.h`

```cpp
struct UnwindCode { std::size_t slot; uint8_t slots, op, info; };

constexpr uint8_t unwind_code_slots(uint8_t version, uint8_t op, uint8_t info) noexcept;
```

The one walk over the two-byte slots at the end of an `UNWIND_INFO`, with the sizes the x64 ABI gives. The count and the opcodes come out of the file, so the walk has to survive a file that lies: it keeps its place in a `std::size_t`, refuses an operation it does not know, and refuses one that runs past the count. The two walks it replaces kept their place in a `uint8_t`, so a `CountOfCodes` of 255 with a two-slot operation in the last slot wrapped to 0 and started again on the same bytes. They also counted one slot for every operation they did not recognise, and a payload read as operations can spell anything, so a function whose codes made no sense was flattened as though they made sense.

Opcodes 6 and 7 changed meaning between versions, which is why `version` is an argument: in version 1 they save the low half of an xmm register, near and far; version 2 took 6 to say where the epilogues are. A function with version 2 epilogue codes is left alone, because they give each epilogue's distance from the end of the function and flattening moves both.

#### `common/branch_target_index.h`

```cpp
class BranchTargetIndex {
public:
    enum class Kind : uint8_t {
        Branch,    // a direct call or jump
        Operand,   // a RIP-relative operand: something reads those bytes, or takes their address
        Possible,  // what a stretch that could not be read says if read from some byte of it
    };

    struct Reference { uint32_t target; uint32_t source; Kind kind; };

    BranchTargetIndex(pe64& pe, const std::vector<FunctionInfo>& functions,
                      const UnwindIndex& unwind);

    bool available() const noexcept;   // false when nothing could be scanned
    bool in_code(uint32_t rva, uint32_t size) const noexcept;
    std::size_t stretches() const noexcept;         // runs of code read
    std::size_t unread_stretches() const noexcept;  // those that ended on bytes that are not an instruction
    bool has_indirect_jump(uint32_t func_rva, uint32_t func_size) const;
    bool is_unreadable(uint32_t func_rva, uint32_t func_size) const;
    std::optional<Reference> reference_into(uint32_t func_rva, uint32_t func_size) const;
};
```

Several gates from one reading of the image's code. It is not a scan of the function bodies it will be asked about: `functions` is everything discovery found before any filter ran, and together with the exception directory it only says where instructions are *known* to start. The scan itself covers every executable section, because a reference it does not know about looks exactly like a reference that is not there, and the body it points into is then overwritten. The ones it used to miss were real: a jump from a blacklisted function, from one under five bytes, from a leaf the exception directory does not list, from a second executable section, and from behind a constant kept among the instructions.

Where a stretch gives out on bytes that are not an instruction, there is no way to know where code resumes, so every byte from the last known start to the next one is asked where it would go if an instruction began there. Those answers are `Kind::Possible`. A body one of them points into is left alone; a body none of them reaches has nothing to fear from the part that could not be read.

`reference_into` is the inbound gate. A target equal to `func_rva` is fine — the jump sits there — and so is a branch from the body into itself, which moves with it. An operand is not, because both engines leave the original bytes where they are. A certain reference is returned before a possible one.

`has_indirect_jump` catches `jmp rax`, `jmp qword ptr [r9+rax*8]` and register tail calls, whose destination is computed at runtime from the original layout. Junk mode had no such gate at all, so any function containing an MSVC x64 `switch` was relocated while its `.rdata` table still pointed at the original blocks. Indirect `call` is deliberately **not** reported: it returns to the following instruction, so relocation does not invalidate it.

#### `common/eligibility.h`

```cpp
enum class EngineMode { ControlFlowFlattening, JunkTrampoline };

struct EligibilityReport {
    std::vector<FunctionInfo> eligible;

    std::size_t input_count;
    std::size_t rejected_unwind;      // unwind data cannot be honored at the new RVA
    std::size_t rejected_outside;     // not wholly inside a section that holds code
    std::size_t rejected_duplicate;   // described more than once by the exception directory
    std::size_t rejected_unreadable;  // part of the body is not instructions
    std::size_t rejected_inbound;     // branched into at a non-entry address
    std::size_t rejected_operand;     // read, or pointed at, at a non-entry address
    std::size_t rejected_possible;    // as either, by code that could not be read
    std::size_t rejected_indirect;    // contains an indirect JMP (jump table / tail call)
    std::size_t rejected_reloc;       // body contains a base-relocation site
    std::size_t rejected_oversize;    // junk: body larger than MAX_FUNC_SCAN_SIZE

    std::size_t frame_slot_usable, frame_slot_no_fixups;   // CFF only, see frame_slot.h
    std::map<std::string, std::size_t> unwind_reasons;     // CFF only: reason by reason

    std::vector<std::string> samples;

    bool unwind_index_available, unwind_index_malformed;
    bool branch_index_available;
    std::size_t stretches, unread_stretches;   // how much code was searched, and how much gave out
    bool reloc_index_available;
};

UnwindPolicy      unwind_policy_from_env();     // OBFUGUARD_UNWIND_POLICY=permissive
EligibilityReport apply_safety_gates(const std::vector<FunctionInfo>& candidates,
                                     const std::vector<FunctionInfo>& discovered,
                                     const std::string& binary_path,
                                     EngineMode, UnwindPolicy);
void              print_eligibility_report(const EligibilityReport&, EngineMode);
```

`candidates` are the functions to decide about; `discovered` is everything discovery found, before the name filter or any other took something out. What may be moved is one question, and what may branch into it is another — the second has to be asked of the whole image, so the gates cannot be given the filtered list alone.

`unwind_reasons` accounts for every function in `rejected_unwind` by name of reason. `samples` names only the first few, which is what the operator sees.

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
struct MovedFunction {
    uint32_t old_rva, new_rva, size;
    std::string name;                      // diagnostics only
    std::vector<uint8_t> unwind_override;  // a replacement UNWIND_INFO, when the original no longer describes the copy
};

struct PdataRebuildStats { std::size_t original_entries, emitted,
                           skipped_handler, skipped_no_entry; };

[[nodiscard]] bool rebuild_exception_directory(const std::string& pe_path,
                                               const std::vector<MovedFunction>& moved,
                                               PdataRebuildStats& stats,
                                               std::string& error);
```

Both PE engines. Runs on the **finished file**, appends `.0Pdata` holding the original table plus one `RUNTIME_FUNCTION {new_rva, new_rva + size, UnwindInfoAddress}` per moved body, repoints the directory, and writes atomically. Fails closed; the caller deletes the output on failure.

An empty `unwind_override` means the original block still describes the copy, which is the case for any verbatim relocation. Flattening widens the prologue's allocation to make room for the dispatcher's state, so its `UWOP_ALLOC_SMALL` has to be widened with it, and the offsets of saves made into the caller's home space move by the same 16 bytes: those are measured from RSP once the frame is up, and the frame is now deeper than the registers are. Pointing the copy at the original block instead describes every frame in the function 16 bytes from where it is, which verifies clean and goes wrong the first time something unwinds through it.

The table is ordered by all three fields of an entry rather than by `Begin` alone, so one input gives one table whichever standard library sorted it, and a function the directory describes twice is left alone rather than moved on the strength of whichever entry came first. What the rebuilt table has to guarantee is not that no two `Begin` RVAs are equal — it is that Windows finds in it what it found before. Which of two overlapping entries a binary search arrives at depends on how many entries there are, and the new table has more, so the search is replayed over both tables at every address where the answer can change. An entry the search never arrives at is dropped; if any address would still get a different answer, nothing is written and the report names the address.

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
    bool frame_slot = false;   // carried from the CFF eligibility gate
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
const std::vector<ObfuGuard::MovedFunction>& get_moved() const;
const std::map<std::string, std::size_t>& get_left_out() const;
```

Nested types: `instruction_t`, `function_t` (instruction list, `inst_id_index`, `cff_flattening`, `staying`, `was_flattened`, `needs_frame_slot`, and the `FrameSlotPlan` that goes with it).

`get_flattened_function_count()` counts only functions `apply_control_flow_flattening()` reported success for — `main.cpp` treats a count of 0 as a failed run.

`get_left_out()` counts the functions that passed every gate and that the engine then found it could not move, by reason. Each is still where it was, byte for byte: a function whose edits cannot all be made is put back rather than moved half-rewritten, and the run goes on instead of ending with nothing written.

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

bool inject_multiple_function_trampolines(
    const std::vector<uint32_t>& function_rvas,
    const std::vector<std::string>& function_names,
    const std::vector<uint32_t>& function_sizes,
    uint32_t& actual_injected_count);

bool in_primary_code_section(uint32_t rva) const;
bool already_a_trampoline(uint32_t rva) const;
uint32_t get_current_section_count() const;

// static helper
static bool inject_trampoline_to_multiple_functions_smart(...);
```

`function_sizes[i]` is the full size of the body at `function_rvas[i]`, and it is required: a body whose size is not known is not moved. It used to default to zero, and zero meant copying up to the first `RET`, so a function with an early return lost everything after it.

One entry point remains. The two public ways to move a single function, and the one that moved several without reporting a count, had no caller and are gone, along with the accessors that served the section budget they carried. What is left of that budget is a plain yes or no: `room_for_a_section()` and `room_for_another_header()`, the second because two sections need two headers and LIEF makes header room only for the section it is adding.

Every body of a run goes into **one** added section, named `.og0` — `unused_section_name()` appends the first number the image does not already have, so a second pass over the tool's own output gets `.og1`. One section is enough because nothing reaches a body through its section, and the name says nothing about the input: a section named after the function it held put `DecryptPayload` in the section table as `.Decr12`, in the mode whose purpose is to make a body harder to find.

A move costs the original code the five bytes of the jump and nothing else. There is no junk pool, no fill and no Keystone handle in this engine: a `RUNTIME_FUNCTION`'s extent is not a promise that one function lives in it, and filling the rest of the range erased a second function that nothing branches to. `loader_writes_over_jump()` refuses a body whose five jump bytes are under a base relocation whatever the policy says, because such a relocation sends every caller elsewhere, and only when the image does not get its preferred base.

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

The ELF half shares no header with the PE half. `main.cpp` sniffs ELF64 first and reads `e_machine`: aarch64 and MIPS have engines of their own, anything else goes to the x86-64 pair. Failing that it sniffs ELF32 and reads that header's `e_machine`: a 32-bit ARM image has both transforms, through `.ARM.exidx` rather than `.eh_frame`; an i386 one has junk injection, through the same engine as x86-64, because `.eh_frame` describes a function the same way at either width -- what differs is the header layout, the relocation shape, and that i386 has no PC-relative addressing and so computes its own address at run time; a 32-bit MIPS one goes to the MIPS engine, which reads `.eh_frame` as well but shares nothing else. Any other 32-bit machine is named and refused rather than reported as a missing MZ signature.

Seven engines, then: flattening on x86-64, aarch64 and 32-bit ARM, junk injection on those three and on i386 and MIPS at both widths.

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

The seven entry points take the same shape — an options struct in, a report struct out, each report carrying a per-reason refusal count rather than one total:

```cpp
ElfCffReport        elf_flatten(const std::string& in, const std::string& out, const ElfCffOptions&);
ElfJunkReport       elf_inject_junk(const std::string& in, const std::string& out, const ElfJunkOptions&);
ElfArm64CffReport   elf_arm64_flatten(const std::string& in, const std::string& out, const ElfArm64CffOptions&);
ElfArm64JunkReport  elf_arm64_inject_junk(const std::string& in, const std::string& out, const ElfArm64JunkOptions&);
ElfArm32CffReport   elf_arm32_flatten(const std::string& in, const std::string& out, const ElfArm32CffOptions&);
ElfArm32JunkReport  elf_arm32_inject_junk(const std::string& in, const std::string& out, const ElfArm32JunkOptions&);
ElfJunkReport       elf_mips_inject_junk(const std::string& in, const std::string& out, const ElfJunkOptions&);
```

`elf_cff.h`'s report carries `rejected_red_zone`, which counts the bodies that were refused because nothing below `rsp` could be shown to be free for the dispatcher's sixteen bytes. The slot is chosen per body by `state_slot()` in `elf_cff.cpp`: `[rsp-24, rsp-8)` where the body leaves it alone, and otherwise every slot down to the end of the red zone. Those bytes are reserved from signal delivery, which is not the same as free — they belong to the function, and a frameless leaf keeps its locals there.

`elf_jumptable.h` serves the x86-64 pair: `recover_jump_table` reconstructs a switch's table from the instructions around the indirect jump and returns a `JumpTableResult` saying whether it could, so a body is refused for a named reason rather than silently skipped.

`elf_arm64.h` is the aarch64 instruction layer. The part worth knowing at the API level is `classify_indirect`, which decides whether a `br` can be moved by walking back to whatever defined its register:

```cpp
enum class IndirectKind { Unknown, FromMemory, BaseInBody };
IndirectKind classify_indirect(csh cs, const cs_insn* insn, size_t n, size_t idx,
                               uint64_t lo, uint64_t hi);
```

`FromMemory` reads a run-time pointer, which moving cannot disturb. `BaseInBody` takes its base from an `adr` naming a byte inside the same body, so base and cases move together. Anything else is `Unknown` and refused.

A `br` admitted as `FromMemory` names no address, so there is nothing in it to re-point. The admission pass records which branches it allowed and the emitter leaves exactly those alone; it used to call its retargeting on every instruction, and that refuses an indirect form on sight, so a body admitted here was dropped at the last moment and booked as a reference that could not reach.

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
| `PDATA_REBUILD_SECTION_NAME` | `.0Pdata`, and the marker that an image is already this tool's output |
| `JUNK_SECTION_PREFIX` | `.og`, to which the first free number is appended: `.og0`, or `.og1` over an image that has one |
| `MIN_TRAMPOLINE_PATCH_SIZE` | 5 — the `jmp rel32`, which is the least a body must hold to be moved and all that moving it overwrites |
| `MAX_FUNC_SCAN_SIZE` | Relocate scan cap |
| `LARGE_BINARY_SIZE_THRESHOLD` | 350 KiB |
| `MIN_FUNCTION_SIZE` | Default min |
| `SYM_LOAD_BASE_ADDRESS` | PDB load base |

---

## CLI surface

Entry: `main(argc, argv)` in `main.cpp`. With no argument it prints the menu; with one it does the job named and asks nothing it does not have to.

| Argument | Function | Output |
|----------|----------|--------|
| *(none)* | menu, then `mode_obfuscate()` | as `--obfuscate` |
| `--obfuscate <file>` | `obfuscate_both(path, ask=false)` | `<stem>_obf<ext>`, `<stem>.obf.exe` on PE |
| `--cff <file>` | `cff_on(path)` | `<stem>_cff<ext>`, `<stem>.cff.exe` on PE |
| `--junk <file>` | `junk_on(path, ask=true)` | `<stem>_junk<ext>`, `<stem>.junk.exe` on PE |
| `--help` | `print_usage()` | — |

| Menu choice | Function |
|-------------|----------|
| `1` | `mode_obfuscate()` |
| `0` | Exit |

`cff_on` and `junk_on` take a path rather than asking for one, which is what lets `obfuscate_both` hand the first engine's output to the second. `ask` governs the one question left: on PE the junk engine offers automatic or hand-picked function selection, and a caller that cannot answer gets the automatic one rather than a prompt nothing will read.

Output path helper: `build_output_path(input, mark + "cff"|"junk"|"obf")`, where `mark` is `_` for ELF and `.` for PE — each engine knows its own format and passes a constant; `obfuscate_both` is the one caller that has to ask, because it has to find what the previous engine wrote.
