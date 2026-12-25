# Control Flow Flattening (CFF)

## Overview

Control Flow Flattening rewrites a function so natural edges between basic blocks disappear. Blocks are **shuffled** and reconnected only through a **central dispatcher** driven by a state variable (`eax` / low part of `rax` on x86-64; `x16` on aarch64). Decompilers then show nested `while`/`if` state checks instead of clean if/else structure.

**Support:** this page documents the **PE (x86-64)** engine — `obfuscatecff/` + `cfflattening/`, section **`.0Cff`**.

Two further flattening engines exist, and they are not ports of this one: `elf/elf_cff.cpp` keeps the dispatcher state and flags in the System V red zone, and `elf/elf_arm64_cff.cpp` keeps the state in `x16` and the saved NZCV in `x17` — AAPCS64 has no red zone, but it reserves those two registers, so a function using neither lends both and SP never moves.

## Before / after (concept)

```
Original                         Flattened
────────                         ─────────
  [A]                            [push rax / pushf / mov eax, 0]
 /   \                                  |
[B]  [C]  ──►  direct edges       [Dispatcher: cmp eax, id / jne …]
 \   /                                  |
  [D]                            [block bodies in random order]
                                      each returns via mov eax, next_id; jmp dispatcher
```

PoC screenshots: `PoC/cff/`.

## Pipeline (as implemented)

### 1. Discover and filter

```cpp
ObfuGuard::FunctionDiscovery discovery(pe_path);
auto eligible = ObfuGuard::filter_functions(
    discovery.get_functions(), pe_path, ObfuGuard::MIN_FUNCTION_SIZE);
```

CRT, tiny functions, and blacklisted names are **not** flattened (avoids breaking the runtime).

### 2. Map PE and allocate `.0Cff`

```cpp
pe64 pe(binary_path);
// size ≈ sum(func.size * CFF_EXPANSION_FACTOR (20) + 256), clamped to [DEFAULT_SECTION_SIZE, CFF_SECTION_SIZE]
auto* section = pe.create_section(".0Cff", estimated_bytes,
    IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_CODE);
```

### 3. Load instructions (`obfuscatecff::create_functions`)

- Find `.text`, walk each eligible symbol with **Zydis**  
- Build `function_t` / `instruction_t` lists  
- Index `inst_id → index` and runtime address → instruction  

### 4. Analyze (`analyze_functions`)

- Detect **jump tables** (relative mem refs to image base heuristics) → mark `has_jumptables`, skip later  
- Resolve relative jump/call targets to `target_inst_id` / `target_func_id`  
- Record RIP-relative data locations  

### 5. Flatten (`apply_control_flow_flattening`)

Per function (when `cff_flattening` is true and not jump-table):

1. Collect basic-block starts from conditional jumps and short jmps  
2. Split the instruction stream into blocks  
3. Wire `next_block` / `dst_block` for fall-through and taken edges  
4. **Shuffle** blocks with a seeded RNG  
5. Prepend dispatcher prologue:
   - `push rax`  
   - `pushfq` (opcode `0x9C`; full RFLAGS in long mode, not the 16-bit `pushf` form)  
   - `mov eax, 0` (initial state)  
6. Emit per-block compare cascade: `cmp eax, block_id` / `jne` / `popfq` / `pop rax` / `jmp body`  
7. At block ends, emit transitions: `push rax` / `pushfq` / `mov eax, next` / `jmp dispatcher`  

After inserts, **`rebuild_inst_id_index`** runs so later fixups stay correct.

### 6. Relocate and fix branches

1. Assign `relocated_address` inside `.0Cff`  
2. Expand short jumps that no longer fit (`rel8` → `rel32` / 16-bit Jcc) with recursion depth limit  
3. Patch all relative immediates and write bytes into the PE buffer  
4. In original `.text`, write a **5-byte `jmp`** to the flattened body and pad the rest of the function span  

### 7. Entry-point metadata (optional)

When `run(section, obfuscate_entry_point=true)`:

- Stores a transformed `AddressOfEntryPoint` at the start of the new section (XOR + rotate with PE header fields)  
- Intended for research with a custom entry stub (`custom_main`). The CLI passes **`false`**: entry-point encoding stays off until that stub is wired (`main.cpp`, `obf.run(new_section, false)`)  

### 8. Save

```cpp
pe.save_to_disk(output_path, new_section, obf.get_added_size());
// → name.cff.exe
```

## Instruction model

```cpp
struct instruction_t {
    int inst_id;
    int func_id;
    bool is_first_instruction;
    std::vector<uint8_t> raw_bytes;
    uint64_t runtime_address;
    uint64_t relocated_address;
    ZydisDisassembledInstruction zyinstr;
    bool has_relative;
    bool isjmpcall;
    // relative { target_inst_id, target_func_id, offset, size }
    uint64_t location_of_data;
};
```

## What the ELF engine preserves, and what it has to repair

`elf/elf_cff.cpp` does not reorder a whole function. It keeps the bytes up to the last rule in the function's FDE at their original offsets and reorders everything after, because those offsets are what the unwinder reads: move the frame setup and the rules stop describing it.

Keeping the offsets is not the same as keeping the bytes. The function as a whole moves to the appended `.0cff` section, so anything in that prefix that names an address is now wrong by the distance moved -- a RIP-relative operand and a direct `call` both do. The engine therefore runs the prefix through the same instruction-by-instruction repair as every other block rather than copying it. The repair never changes an instruction's length, so the offsets the prefix is preserved for are untouched.

How much lands in that prefix is a question about the compiler rather than the program:

| Compiler | Last CFI rule | Effect |
|---|---|---|
| gcc | in the epilogue, near the end of the function | the function is past the depth this engine accepts and is refused outright |
| clang | on the frame setup, nothing after | the next instruction, often a call, is the last thing preserved |

Because no gcc on a Linux build host produces the clang shape, ten library builds' worth of behavioural testing passed while this was broken. `binary_test/selftest_cff_prologue_call.py` assembles the shape by hand and runs it.

The rebuilt switch tables sit past the code, each ending in a zero word. Nothing in a table's entries says how many there are -- the count lives in a guard branch the dispatcher moved elsewhere -- so packed back to back the tables would not be self-delimiting, and a reader walking one would run into the next and measure its first entry from the wrong base. A delta of zero points at the table itself, which is never inside the function, so a walk stops where the table does.

## The 32-bit ARM engine

Where a dispatcher keeps its state is the whole of the difference between the engines. x86-64 has no free register and uses the System V red zone. AAPCS64 has no red zone but reserves `x16` and `x17`, and a function using neither lends both. AAPCS32 gives neither: `r12` is call-clobbered, so a body that calls anything cannot keep state there, and there is no red zone to spill into. Growing the frame is not a way out either, because ARM EHABI gives a function one unwind recipe with no PC dependence -- there is no way to say "SP is four lower from here on", so a frame that moves part-way through a body cannot be described at all.

So the ARM32 engine takes the state from one of two places and refuses the body when it can have neither. A body that calls nothing uses `r12` for its whole length. A body that calls something uses a callee-saved register its own prologue already pushes and its code never touches: the push is already there, the recipe already accounts for it, and nothing about the frame changes.

Calling nothing frees `r12` from the ABI, not from the function. A leaf may use `r12` as a scratch register, and if it carries a value in one from one block to another, the transition that sits between them writes the state there and destroys it. So `r12` is taken only when the body never touches it.

A literal the body reads from inside itself travels with it: the word is copied into a pool past the last block, and the load is re-encoded in the wide form to reach the copy. Always the wide form, because a narrow Thumb literal load is two bytes and reaches 1020 bytes forward only, and letting keystone choose would decide how long a block is after the block had been placed.

Over 23 `armeabi-v7a` libraries the engine flattens **1,005 bodies across 18 of them**, and every one passes `verify_arm32_cff.py`. What still refuses most bodies, in order of how much:

| Refused for | Bodies |
|---|---:|
| smaller than 48 bytes, or not word-aligned | 131,454 |
| a personality routine | 117,868 |
| an `adr`, or an `add rX, pc` completing an address, which needs the constant adjusted by the distance that particular block moved | 63,157 |
| an instruction set that could not be established | 31,257 |
| an `it` block | 19,245 |
| nowhere to keep the state | 14,246 |
| an indirect branch | 11,443 |
| something else beginning inside the jump | 2,882 |

It was 404 bodies across 12 libraries before three refusals that protected nothing were taken out. A branch from outside into the middle of a body used to refuse it, on the grounds that flattening rewrites the interior; it writes a new body elsewhere and leaves the old one where it was, all but the jump, so that branch still runs what it always ran. A Thumb function of an odd number of halfwords is followed by a `nop`, inside the extent its index entry gives it, and that `nop` read as a block that goes nowhere. And a pointer to a Thumb function was taken for a pointer into its middle; [junk-code-injection.md](junk-code-injection.md#another-function-inside-the-jump) has that one, with the check on neighbours that both engines share.

### What the emitter learned the hard way

Keystone is not consistent about what the immediate after a branch means. Assembling at `0x200c`, `b.w #0x2046` lands on `0x2046` and `beq.w #0x2046` lands on `0x4056`: the first took the number as an address, the second as a displacement from the Thumb reading of PC. Nothing in the result says which happened.

The first emitter checked that each encoding came out the length the layout was computed from, which both of those satisfy. It flattened five of five bodies in the synthetic image and produced a program that died with `SIGSEGV`. Every branch is now written in all four plausible spellings, disassembled, and kept only when the target it decodes to is the one that was asked for. `binary_test/selftest_arm32_run.py` builds an image shaped for the flattener and runs it under `qemu-arm`; removing the target check makes that step fail with signal 11 and no output.

A conditional Thumb instruction also has to be assembled together with the `it` that covers it. On its own, keystone answers `moveq.w r12, #5` with no bytes at all rather than an error, which is what five of the six speakers were refused for before the two lines were sent as one.

## What an i386 engine would need

There is no i386 flattening engine. The obstacle is specific: the x86-64 ELF engine keeps the dispatcher's state and the saved flags in the **System V red zone**, and i386 System V has no red zone.

Two ways around it, and one of them is already ruled out by measurement:

| Approach | What it needs | Measured reach |
|---|---|---|
| Scavenge free registers | `eax` free for `lahf`/`seto`, plus one more to hold the block id | **9,123 of 397,454 i386 bodies, 2.30%** -- `eax` is in use in 388,269 of them |
| Widen the function's own frame | a `sub esp, N` in the prologue, a matching `add esp, N` on every way out, and the FDE's `DW_CFA_def_cfa_offset` rewritten to match | **19,902 of 397,454 i386 bodies, 5.01%** -- 306,171 have no `sub esp` in the prologue at all |

Both are dead, and the second is the surprise. `common/frame_slot.*` does exactly this for PE and qualifies 28,020 of 56,244 ranges there, 49.8%; on i386 the same shape is 5%. The reason is that x86-64 functions allocate their frame with `sub rsp, N` as a matter of course, while i386 ones mostly do not: 77% of these bodies never touch `esp` with a `sub` in the prologue, because they keep a frame pointer, allocate by pushing callee-saved registers, or are leaves that allocate nothing.

So an i386 flattening engine is buildable and would reach something under one body in twenty, against the one in five the x86-64 engine reaches. It would also change no library's verdict: every `x86` library in the corpus is already obfuscated by junk injection, so this is a second engine on covered libraries rather than coverage. Measured, written down, not built.

## Safety and limits

| Topic | Behavior |
|-------|----------|
| Jump tables | Function skipped (this engine). The ELF x86-64 engine recovers the table and rebuilds it so each case enters the dispatcher; one entry that does not land on an instruction inside the body disqualifies the whole body |
| Unwind class | A function whose `UNWIND_INFO` cannot be honoured at a new address is refused, unless the dispatcher's state fits inside the frame it already allocates (`common/frame_slot.*`) |
| Base relocations | A body containing a relocation site is refused: nothing clones its `.reloc` entries |
| Indirect `jmp` | Refused — the destination cannot be rewritten |
| Inbound non-entry branch | Refused — only the entry keeps a trampoline |
| `OBFUGUARD_UNWIND_POLICY=permissive` | Disables every gate above and warns. For measurement, not for shipping |
| Stack / exceptions | Flattening changes layout; SEH-heavy code may misbehave |
| Self-modifying / integrity checks | May fail after rewrite |
| Section growth | Validated against max image size and section count |
| Opcode constants | Named bytes in `cfflattening` (`x86_opcodes::*`) |

## Related sources

| Path | Role |
|------|------|
| `ObfuGuard/main.cpp` | CLI CFF mode |
| `ObfuGuard/obfuscatecff/*` | Engine orchestration |
| `ObfuGuard/cfflattening/*` | Flatten algorithm |
| `ObfuGuard/constants.h` | `CFF_SECTION_*`, `CFF_EXPANSION_FACTOR`, alignments |
| `ObfuGuard/common/frame_slot.*` | Can the dispatcher borrow 16 bytes of the function's own frame? |
| `ObfuGuard/common/eligibility.*` | The four structural gates, and the report saying what each refused |
| `ObfuGuard/elf/elf_cff.*` | ELF x86-64 flattening — state in the System V red zone |
| `ObfuGuard/elf/elf_arm64_cff.*` | aarch64 flattening — state in `x16`, saved NZCV in `x17`, SP never moves |

## See also

- [junk-code-injection.md](junk-code-injection.md) — second mode  
- [architecture.md](architecture.md) — module graph  
- [user-guide.md](user-guide.md) — how to run CFF  
