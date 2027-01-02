# Control Flow Flattening (CFF)

## Overview

Control Flow Flattening rewrites a function so natural edges between basic blocks disappear. Blocks are **shuffled** and reconnected only through a **central dispatcher** driven by a state variable (`eax` / low part of `rax` on x86-64; `x16`, or another temporary, on aarch64). Decompilers then show nested `while`/`if` state checks instead of clean if/else structure.

**Support:** this page documents the **PE (x86-64)** engine — `obfuscatecff/` + `cfflattening/`, section **`.0Cff`**.

Three further flattening engines exist, and none of them is a port of this one: `elf/elf_cff.cpp` for ELF x86-64, `elf/elf_arm64_cff.cpp` for aarch64 and `elf/elf_arm32_cff.cpp` for 32-bit ARM. What separates them is the question below.

## Where the dispatcher keeps its state

The dispatcher needs somewhere to keep a state value, and on the machines that have condition flags it needs the flags between blocks too, and it has to take them without disturbing what the unwind data promises about the frame. Each machine answers differently, and the answer is the engine:

| Machine | The sixteen bytes | What it costs |
|---|---|---|
| PE x86-64 | the top of the function's own stack allocation, widened by 16 | `sub rsp, N` becomes `sub rsp, N+16`, every `add rsp, N` that undoes it follows, `UWOP_ALLOC_SMALL` is rewritten to match, and so is every saved-register offset at or above the old frame. A prologue that makes no allocation, a large one, or more than one has no slot to take and is refused; a function with no prolog codes at all needs no slot, and is the 1.6% this engine could take before frame slots existed |
| ELF x86-64 | a slot below `rsp` that the body is shown not to use | `[rsp-24, rsp-8)` where the body leaves it alone, else each slot down to the end of the red zone. `RSP` never moves, so every CFI rule stays true. A body whose use of those bytes cannot be pinned down is refused |
| ELF aarch64 | `x16`, `x17` or one of `x10` to `x15`: whichever no block reads before writing it | Nothing. The state is written at the end of a block and used up before the next one starts, so the register only has to be nobody's in between, and the dispatcher counts down with `sub` and tests with `cbz`, which leave the flags alone. A body where all eight carry something across is refused, which is 1 in 44 of those with enough blocks |
| ELF 32-bit ARM | the first register, `r12` first, that no block the dispatcher leads to reads before writing it | Nothing in the frame, which ARM EHABI could not describe half-way through a body. The dispatcher compares, so it costs the flags: a block that wants them from the block before is written out behind it instead of being dispatched |
| ELF MIPS, both widths | `$at` | The ABI reserves it for the assembler, so no compiler keeps a value in it across an instruction it did not itself expand. Nothing is saved, no frame grows, no rule changes. That it is *usually* dead is still checked per block, because an assembler macro such as `lui $at, %hi(x)` followed by `lw $v0, %lo(x)($at)` does carry a value across a boundary |
| ELF i386 | a general register that liveness shows is dead wherever any block begins, and the flags with it | There is no red zone and the ABI reserves nothing, and over 2,548 bodies of the right shape not one leaves a register untouched end to end. So the engine proves the weaker property it actually needs rather than looking for a free register. A body where no register and the flags are dead at every block entry is refused: 4,502 of them over the measured corpus |

The ELF x86-64 engine used to write `[rsp-24, rsp-8)` unconditionally. Those are red-zone bytes, which System V keeps signal delivery out of — and that is exactly why a frameless leaf puts its own locals there, and why the engine prefers such leaves. Nothing about the output looked wrong: every address was mapped, every branch landed, the verifier passed, and the program returned a different number.

Everywhere but on the two ARMs, the bytes up to and including the last unwind rule stay at their original offsets at the front of the body, so those rules keep meaning what they meant. Where that would leave too little to reorder, the rules are written again; on aarch64 they always are, and on 32-bit ARM there is one rule for the whole body and it says the same thing wherever the blocks are.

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

- `why_it_must_stay` names the shapes the engine itself declines, each counted: an indirect `jmp`, a relative operand in a form the relocation does not know (`xbegin`, an address-size override that makes the operand EIP-relative), taking the address of the image, which is how a jump table is reached, and a branch into the middle of one of the body's own instructions  
- Resolve relative jump/call targets to `target_inst_id` / `target_func_id`  
- Record where each relative operand pointed in the image as it came in (`original_destination`), for every instruction read and not only the ones whose target turns out to be moving, so there is somewhere to go back to when it is not  

### 5. Flatten (`apply_control_flow_flattening`)

Per function (when `cff_flattening` is true and `why_it_must_stay` named nothing):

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
2. Settle where every branch goes, against the address it had in the original, and give the ones that no longer reach their long form (`rel8` → `rel32`). The layout is then laid out again, and again, until everything reaches: widening one branch moves the next. A branch whose target is not among the functions being moved is the one that needs this most, because it goes to an address that stays while the body moves megabytes away — skipping those is what used to end a whole run with nothing written  
3. `loop`, `loope`, `loopne` and `jrcxz` have no long form. A function holding one that leaves it is put back where it was, counted by reason, and the run goes on  
4. Find every edit a frame-slot function needs before making the first, so a function that cannot be flattened whole is left where it was rather than moved half-rewritten  
5. Patch all relative immediates and write bytes into the PE buffer  
6. In original `.text`, write a **5-byte `jmp`** to the flattened body and leave the rest of the function span exactly as it was  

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
    uint64_t original_destination;   // where the operand pointed in the image as it came in
};
```

`original_destination` is set for every instruction read from the image, whether or not its destination turns out to be moving too. That is the point of it: a branch whose target stays where it was still has to be written, and writing it needs the address it had.

## What the ELF engine preserves, and what it has to repair

`elf/elf_cff.cpp` used to keep the bytes up to the last rule in the function's FDE at their original offsets and reorder only what came after, because those offsets are what the unwinder reads: move the frame setup and the rules stop describing it. All four ELF engines now write the rules again for the layout they produced instead, and the section below says how -- on this engine that is **2,373 bodies flattened against 624** over the tool's own binary, with `rejected_cfi_depth` falling from 2,886 to 187.

Keeping the offsets is not the same as keeping the bytes. The function as a whole moves to the appended `.text.unlikely` section, so anything in that prefix that names an address is now wrong by the distance moved -- a RIP-relative operand and a direct `call` both do. The engine therefore runs the prefix through the same instruction-by-instruction repair as every other block rather than copying it. The repair never changes an instruction's length, so the offsets the prefix is preserved for are untouched.

How much lands in that prefix is a question about the compiler rather than the program:

| Compiler | Last CFI rule | Effect |
|---|---|---|
| gcc | in the epilogue, near the end of the function | the function is past the depth this engine accepts and is refused outright |
| clang | on the frame setup, nothing after | the next instruction, often a call, is the last thing preserved |

Because no gcc on a Linux build host produces the clang shape, ten library builds' worth of behavioural testing passed while this was broken. `binary_test/selftest_cff_prologue_call.py` assembles the shape by hand and runs it.

The rebuilt switch tables sit past the code, each ending in a zero word. Nothing in a table's entries says how many there are -- the count lives in a guard branch the dispatcher moved elsewhere -- so packed back to back the tables would not be self-delimiting, and a reader walking one would run into the next and measure its first entry from the wrong base. A delta of zero points at the table itself, which is never inside the function, so a walk stops where the table does.

## The aarch64 engine

It used to keep the state in `x16` and the flags in `x17`, and took a fifth of the functions in real Android libraries: 6,831 of 33,026 in the nine measured below. Most of what it refused had nothing to do with either register. Three things it believed were wrong.

**A state does not have to survive anything.** A block ends by writing the number of the next one and branching to the dispatcher, and there is no call and no other instruction in between. So the question is not whether a body uses `x16` but whether some block reads it before writing it, and when one does there are seven more registers to ask about. What a body *calls* is asked too: code the compiler outlined goes on using whatever its caller had in hand, and a tail call or a branch into a part that was split off is followed until the register is written. The flags need no saving either, because nothing the engine writes touches them.

**A function does not have to end in a return.** With a stack protector the last instruction is `bl __stack_chk_fail`, and in `libsqlcipher.so` 5,648 of 5,896 functions end like that. Refusing them as running off their end left 148 flattened. Whatever the walk from the entry cannot follow, or follows past the end, is sent back to the address it had.

**A switch does not have to be rebuilt.** The old bytes stay where they were, all but the jump at the top and a branch at the start of each block that something may still arrive at. A table therefore goes on naming the old addresses, the case found there runs, and at the next block it meets a branch back into the copy. The same covers a cold part jumping back into the function it was split from. The cost is that such a case is still readable as it was written; a rebuilt table would hide it and is not done here.

What is left of the prologue goes too. Blocks are dealt out by the frame they start with and each frame has a dispatcher of its own, so the rules can be written again for the whole body and nothing stays verbatim at the front.

Over nine Android arm64 libraries -- hermes, two of sqlcipher, filament, libc++, datadog, native-filters and two of shadowhook -- the engine now takes **19,988**, which is 98% of those with three blocks or more, sixteen bytes or more and no exception handler. Every one agrees with its original under `verify_arm64_cff.py`, which followed 1.6 million instructions through both. What it leaves:

| Refused for | Bodies |
|---|---:|
| fewer than three blocks | 4,997 |
| smaller than sixteen bytes | 4,393 |
| an exception handler, whose table of landing pads counts from where the body was | 3,177 |
| no register free between blocks | 465 |
| another function's entry inside it, or a first instruction that does not decode | 6 |

`verify_arm64_cff.py` shares no code with the engine and needs no map from it. It starts at the jump, walks the old body and the new one side by side down every path, and wants the same instruction on both sides at every step, a dispatcher that knows every state sent to it, nobody reading the register after a dispatcher has had it, and the same unwind rules at every instruction. `selftest_arm64_cff.py` damages an output in twelve ways and wants each of them noticed.

## The 32-bit ARM engine

This one took 35 functions out of six Android libraries. It looked for a register the whole body leaves alone, refused every `adr`, every `it` block and every switch, and saw one function where the unwind index had folded several into one entry. It was written again around what the aarch64 engine had shown, and now takes **31,882** from the same six files. Four things are different here.

**The dispatcher destroys the flags.** There is no `cbz` on a high register in Thumb and none at all in ARM, so an arm of the dispatcher is `cmp.w R, #state` and `beq.w`. Whatever the flags held is gone, and a compiler that compares once and branches twice wants them in the second block. Such a block is not dispatched: it is written out again behind each block that leads to it, and so is a block that only passes the flags on. What is left over is a function where every block but one wants the flags from before it, a long addition for instance, and that one is refused.

**What a body reaches through the pc is reached again from where it is now.** A literal is copied into a pool behind the block that loads it, and the load is written in its wide form so that its length never depends on the distance. `add rX, pc`, which is how position-independent code names its data, is kept and followed by subtractions that take the distance of the move off again without touching the flags, and an `adr` becomes the same thing. Inside an `it` block every instruction stays one instruction, so the `it` goes on covering what it covered. A `tbb`, a `tbh` or an `add pc, pc, rX, lsl #2` stays at the address it had, where its table still measures from, and the cases it leads to branch back into the copy. One that finds its table through another register is not followed, and its function is left alone.

**The index does not say where every function is.** The linker folds neighbours that unwind alike into one entry, and in these six files 74,990 functions stand behind 63,206 entries. `elf/elf_arm32_functions.cpp` takes what the symbols name, what a pointer in the data leads to and what a `bl` or `blx` calls, each of which also says which instruction set it is in, and follows the calls from there until nothing new turns up. A start nobody names takes the set of the functions on either side of it, when those two agree and it reads as code in that set from the first instruction to the last. Decoding the bytes both ways and seeing which one works, which is what both engines did before, gave the wrong answer for 90 of 34,936 functions whose set is known; this gave it for none of 35,591.

**A jump through a register can be anything.** `bx r3` at the end of a body is usually a tail call, and then nothing the function was holding matters any more except what the calling convention says. It is also how `goto *table[op]` ends, and then the next instruction to run is a label of the same function, which goes on using what was in `r12`. The first version of this engine took every such jump for a return, and a small interpreter it had flattened crashed. Now the function is asked what a label in it could want: everywhere a pointer in the data or a branch leads, every place the walk did not come to, and for a register any instruction among those that reads it. The exceptions are the jumps that cannot be one: where the return address has just come off the stack again, and the four instructions a linker writes to reach further than a branch. A label is often taken for a function of its own, because all that is known of it is an odd pointer in a table, so the question covers everything between two places the index or a symbol names.

The state is in the first register, `r12` first and `r0` last, that no block the dispatcher leads to reads before writing it. The code a body calls is asked as well, and so is whatever it leaves for. A callee-saved register counts as free once the prologue has put it away and until the epilogue takes it back. The frame never changes, which is as well, because ARM EHABI gives a function one recipe for unwinding and no way to say that half of it stands four bytes lower.

A call that does not come back is worth knowing about: the compiler puts the literal pool straight behind it, and walking on into that reads constants as instructions. `bl` followed by a constant, by another function or by what the linker fills gaps with ends the block.

Six libraries, hermes, conscrypt, realm, LiteCore, jingle and the image transcoder of fresco: **31,882 functions**, and `verify_arm32_cff.py` follows 2.23 million instructions through both versions and finds none of them wrong. What the engine leaves:

| Refused for | Functions |
|---|---:|
| fewer than three blocks | 20,396 |
| smaller than sixteen bytes | 11,252 |
| an exception handler, whose table of landing pads counts from where the body was | 7,080 |
| no register free between blocks | 2,028 |
| an instruction set nothing settles | 869 |
| flags wanted by all but one block | 687 |
| another function beginning inside the jump | 346 |
| a switch whose table could not be measured | 271 |
| anything else | 179 |

`verify_arm32_cff.py` works as the aarch64 one does, side by side from the jump at the top, and asks besides that no block behind the dispatcher reads the flags before setting them. `selftest_arm32_shapes.py` holds it to noticing fifteen kinds of damage in each instruction set, and the engine to taking fifteen shapes that go wrong easily; `sweep_arm32.py` builds sixty programs with clang and twenty of them with gcc as well, each with a small interpreter in it, flattens them and runs them. All of that runs under qemu and none of it on a phone.

## The MIPS engine

MIPS is the one machine where the dispatcher costs nothing, and the one where the *shape* of the dispatcher had to change. It has no condition flags, so there is nothing to compare a state against and nothing for a block to carry into the next -- the whole class of refusal the x86 and ARM engines need does not exist here. What it has instead is one scratch register and a `beqz`, so the chain is a chain of subtractions: `addiu $at, $at, -delta` then `beqz $at, block`, which tests one state and leaves `$at` holding the distance to the next. No second register, no constant pool. A state that matches no arm reaches a `break` and traps, rather than falling into whichever block the shuffle happened to put first.

The delay slot is the other difference, and it is treated as one unit with the branch it follows throughout: a block may not end between the two, no block may begin on a delay slot, and a branch that is replaced leaves its slot still running. Branch-likely forms, which nullify the slot when not taken, are refused rather than reasoned about, and so is anything that reads the program counter.

Over 75 MIPS test programs the engine flattens 111 bodies in 15 of them, and a purpose-built `mipsel` shared library swapped in for the original prints the same bytes under `qemu-mipsel`.

## What the i386 engine needed

i386 System V has no red zone, which is where the x86-64 ELF engine keeps the dispatcher's state and the saved flags. Two ways around that were measured before anything was built, and both came back too small to be worth it:

| Approach | What it needs | Measured reach |
|---|---|---|
| Scavenge free registers | `eax` free for `lahf`/`seto`, plus one more to hold the block id | **9,123 of 397,454 i386 bodies, 2.30%** -- `eax` is in use in 388,269 of them |
| Widen the function's own frame | a `sub esp, N` in the prologue, a matching `add esp, N` on every way out, and the FDE's `DW_CFA_def_cfa_offset` rewritten to match | **19,902 of 397,454 i386 bodies, 5.01%** -- 306,171 have no `sub esp` in the prologue at all |

The second is the surprising one. `common/frame_slot.*` does exactly this for PE and qualified 28,020 of 56,244 `.pdata` ranges there, 49.8%, when the Python prototype behind it was measured at commit `9d5280b`; on i386 the same shape is 5%. That PE figure has not been remeasured since, and the planner it describes was rewritten in `ca23631` to read a body along its paths rather than from top to bottom and to accept only the one `sub rsp` encoding there is a rewrite for, so take it as the order of magnitude it was measured for and not as today's count. The reason for the gap is that x86-64 functions allocate their frame with `sub rsp, N` as a matter of course, while i386 ones mostly do not: 77% of these bodies never touch `esp` with a `sub` in the prologue, because they keep a frame pointer, allocate by pushing callee-saved registers, or are leaves that allocate nothing.

What was wrong with both was the question. Each asks for a register that is free through the *whole* body, and the dispatcher does not need that. It writes the state register at one kind of place only -- the end of a block, on the way back to the arms -- and reads it at one other. So the register has to be dead **wherever a block begins**, which is a far weaker demand than being unused throughout, and the flags have to be dead there too rather than saved, which removes the `lahf` the first row was paying `eax` for.

`elf/elf_i386_cff.cpp` answers that question instead. It builds the block graph, runs liveness backwards over it to a fixed point, and takes the first general register that no block needs on arrival. Nothing is saved, nothing is restored, no frame grows and not one unwind rule changes. Over 31 shipping Android x86 libraries it flattens **1,288 bodies in 18 of the 31**, and only 4,502 bodies are refused for having no register dead where the dispatcher would write -- against the 388,269 the top-of-function model would have lost on `eax` alone.

Two things the liveness may not assume, both of which cost coverage and were kept anyway:

- **A call does not destroy `eax`, `ecx` and `edx`.** gcc has had `-fipa-ra` on at `-O2` for a decade and keeps values in caller-saved registers across a call to a function it can see. Compiled with the i686 toolchain this was measured on, `int driver(int n) { int keep = n * 7; return helper(n) + keep; }` carries `n` through the call in `edx`. A block that begins at that call would otherwise report `edx` dead on arrival, which is exactly where the dispatcher writes. Being honest about it costs 167 bodies of the 1,455 the unsound model took.
- **A jump out of the body hands over every general register**, because the dispatcher never puts the old value back.

What limited this engine was not the register. It was the preserved head -- the bytes up to the last unwind rule, held verbatim so those rules keep meaning what they meant. Over 540,777 bodies of 48 bytes or more in that corpus the last rule sits a median of 168 bytes in, a median of **98 per cent of the way through the body**, and 364,750 bodies were left alone for that one reason, more than every other reason put together.

### Writing the rules again, rather than preserving them

The cause turned out not to be what the shape of the number suggested. It is not a tail of `def_cfa_offset` rules for arguments pushed before calls; it is a frame-pointer function, where `def_cfa_register ebp` three bytes in stops the CFA following `esp`, the whole middle of the body is **one unchanging state**, and the deep last rule is the single `def_cfa esp+4` of the epilogue at nearly the final byte. So the head was being grown to 98% of the body to preserve a rule that only describes its last few instructions.

`cfi_read_rows` in `elf/elf_unwind.cpp` reads a CIE's initial instructions and an FDE's program into one complete frame state per offset, rather than the deltas DWARF writes them as. `cfi_settled_from` then picks the state that describes more of the body than any other, and the head only has to reach the earliest offset holding it -- the end of the prologue. Everything after is dealt out, and `cfi_for_layout` writes a new rule program against where each run of bytes landed, stating each piece's frame in full at its new offset because the bytes before it in the new layout belong to some other block.

One thing has to be true for that to be describable at all. Every block leaves through the same dispatcher arms, and a rule program is read by address, so the arms can only be described if the blocks that reach them agree about the frame. `cfi_uniform_at` asks exactly that, over the end of every block that transitions -- not over block starts, which get their own state stated outright, and not over blocks that end the function, which arrive nowhere. That last exclusion is the whole trick: it is what lets the epilogue put the frame back on its way out.

Measured over 434,485 bodies: the frame is identical at every dispatcher arrival in **91.0%**, and in 99.5% once `DW_CFA_GNU_args_size` is set aside -- which it is, because a flattened body's dispatcher holds no call site for a personality routine to read one at. Register rules disagree in 0.16%.

Regeneration is only attempted for bodies that would otherwise be refused outright, so no body that used to be taken can be lost by it. Over the same 31 libraries that gives **9,350 bodies flattened in 26 of the 31, against 1,161 in 18 before** -- eight times as many, 8,189 of them taken only because their rules were written again. Every output passes `verify_i386_cff.py` with no findings.

`elf/elf_cff.cpp` does the same thing with the same three functions; only the pieces differ, because an x86-64 body has a dispatcher that saves a register in the red zone and may have jump-table stubs appended, and those are engine-written bytes that take the shared frame like any transition. On the tool's own binary that is **2,373 bodies against 624**, 1,749 of them regenerated, 61 refused because their blocks disagree.

`elf/elf_arm64_cff.cpp` and `elf/elf_mips_cff.cpp` followed, and the only thing either added was which bytes of the copy came from which bytes of the original. On aarch64 an unconditional branch is simply dropped, so a block's kept run is one instruction short and the frame the transition needs is the one in force *at* the branch. (That engine has been written again since, and keeps no prologue at all; [above](#the-aarch64-engine).) On MIPS the branch goes and its delay slot stays, so the kept bytes are two runs rather than one and the frame the transition needs is the one *after* the slot. Over 250 aarch64 libraries that is **46,241 bodies against 40,671**, and the libraries the engine can do anything with go from 28 to **129**. Over 250 little-endian MIPS libraries it is **4,633 against 640**, in 42 libraries rather than 23.

Reading rules written for a machine the author did not have turned up one thing worth stating plainly. A MIPS CIE from gcc opens with `DW_CFA_def_cfa_register r29` and nothing before it -- half a rule, whose other half is the zero an unwinder starts from. Refusing that, which is what a strict reading of the opcode says to do, refused every MIPS body there is; `cfi_read_rows` now reads either half of a CFA on an undefined one as the half it names over a zero, and refuses only when the CFA is an expression, where there is no half to change.

`binary_test/selftest_elf_unwind.py` is what says those rules are right, on all four machines, because it is the only check that makes anything read them. It flattens a shared library whole and catches outside it, which is where a native library on a phone lives: the unwinder that has to walk out through the moved bodies belongs to a program built separately from them. A structural check cannot see any of this. Shifting one emitted CFA by four bytes leaves `verify_i386_cff.py` reporting *every check passed* on a binary that dies with SIGSEGV.

### What a decompiler makes of it, measured

Flattening more bodies is worth nothing on its own, so the question is what one of them costs a decompiler. `libzstd-jni` for arm64 -- a real Android native library, not a fixture -- was flattened whole, 228 bodies of 632 eligible, and Ghidra 12.2 was run over both images under its default analysis. Each moved body was measured against itself rather than against the library's average, which the eighteen hundred untouched functions would otherwise drown. The 228 split 107 exported, named in `.dynsym` because a shared library has to export what its callers call, and 121 with no name at all. Measuring only the named ones would have been measuring the easiest case.

| | exported (107) | unnamed (121) |
|---|---|---|
| Ghidra located it, original | 107 | 120 |
| Ghidra located it, flattened | **107** | **116** |
| decompile failures, either image | 0 | 0 |
| C lines, summed | 4,211 -> 14,260 (**3.39x**) | 4,503 -> 14,543 (**3.23x**) |
| C lines, median per body | 28 -> 81 | 29 -> 87.5 |
| cyclomatic complexity, summed | 1,080 -> 1,951 (1.81x) | 791 -> 1,674 (2.12x) |
| basic blocks | 1,031 -> 4,191 (**4.06x**) | 1,043 -> 4,255 (**4.08x**) |

**Flattening hides nothing, and stripping the name hides nothing either.** Ghidra followed 222 of the 223 trampolines it landed on through its own thunk relation, unaided, and decompiled every body with no failures. Having no symbol cost it four bodies out of 121; across all 228 that is 1.8% concealed. What the transform buys is reading cost, and it buys it evenly whether a body is named or not: three and a half times the C, four times the control-flow graph.

Two guesses about where that recovery comes from turned out to be wrong, which is worth recording because both are the kind of thing one would otherwise build against.

The first was the unwind table. These engines write an FDE per moved body naming its new address and length, which looks exactly like handing a decompiler a function list. It is not. Renaming `.eh_frame` and `.eh_frame_hdr` in place to names no loader matches, and clearing `PT_GNU_EH_FRAME` so a runtime cannot find the index either, leaves Ghidra's result **identical to the byte**: 223 bodies located, 222 followed, 223 decompiled, 28,803 lines of C both times. Nothing here is paid for in recoverability, and nothing would be bought by making the table harder to read -- which is as well, because an unwinder has to read it.

The second was the symbol table, and the 107-against-121 column above is the answer: four bodies.

What locates them is the call edge. Every one of these functions is reached by a `bl` from somewhere Ghidra already analysed, and the trampoline is what that call now points at, so following it is one step. Breaking that would mean call sites whose targets are not statically resolvable -- and the junk engine's measurement of exactly that, in `docs/junk-code-injection.md`, is a null result: Ghidra's value propagation folds a computed target as readily as a literal one and produces character-identical C. The honest position is that this transform raises the cost of reading a function, not of finding one, and saying so here is cheaper than having it found.

The counts come from one run each and are properties of Ghidra's analysis of a fixed image, so repeating it repeats them.

### Merging functions, measured before building rather than after

Every lever tried against recoverability so far came back null, and they have one thing in common: they leave the body a function, at an address, that something calls. The lever that does not is merging -- several functions compiled into one body with one entry and a selector the caller passes, so the originals have no address to find. Nothing here implements it; this is what it would buy, measured on hand-written aarch64 so the answer arrives before the work does.

Three functions with distinctive constants were built two ways from one set of macros, so the variants cannot drift: separate, and merged into a single body under a `switch` on a selector. Both libraries print identical output before and after flattening. Separate is 124 + 108 + 248 bytes; merged is 488.

| what a reader has to read to get one original | separate | merged |
|---|---|---|
| alpha | 95 lines | **401** |
| beta | 100 lines | **401** |
| gamma | 213 lines | **401** |
| whose constants appear in that text | only its own | **all three** |
| the whole library's bodies, summed | 411 lines | 402 lines |

That is the first non-null result in five attempts, and the row that carries it is the fourth. Flattening alone never blurs which function is which: each flattened body's C holds its own constants and nobody else's. Merged, one body of 401 lines holds all three, and flattening then interleaves them -- in the merged build before flattening the three arms sit in contiguous runs of the decompiled text, lines 24-30, 42-50 and 61-117; after flattening alpha's constants land at lines 71-72, beta's at 37-39 and gamma's spread across 245 of the 401.

The last row is the honest caveat. **Nothing is concealed and no code is added**: 411 lines become 402. The cost is redistributed. A reader who wants all three pays what they paid before; only one who wants exactly one pays four times over. And the call site still holds the selector as a literal -- `mov w0, #0`, `#1`, `#2` before the branch -- so how many originals there were, and which one each caller wanted, stay in plain sight.

What it would cost to build is now a number rather than an argument. Merging means rewriting every call site to pass a selector, so a body qualifies only if it is not exported, has its address taken nowhere, and is reached solely by direct calls this tool can see -- an exported function's address is the library's contract with programs that have already been built against it. Over the 227 bodies the aarch64 engine moved in `libzstd-jni`, classifying every reference Ghidra recorded: 108 are reached through the PLT or are externally visible, 5 have their address taken in code, and **114, slightly over half, would qualify** -- between them 510 call sites to rewrite, a median of 3 each and one with 69. Against that stands a correctness cliff the rest of this engine does not have: a call site missed is a library that calls into the wrong arm, where a flattening mistake at worst refuses a body.

### What an analyser written by someone else makes of it

Everything above is this project measuring itself. [Capibara](https://github.com/namberino/capibara) is not: an independent tool that reads PE and ELF for x86 and x86-64, lifts them with Ghidra's Sleigh, and scores obfuscation, with control-flow flattening among the things it scores. Its flattening score is, over a function's loops, the share of the blocks in a loop that jump back to its header; after flattening every block jumps back to the dispatcher, where an ordinary loop has only a few that do.

| | original | flattened |
|---|---|---|
| a 32-bit program, one body moved | 0.22 | 0.60 |
| `libzstd-jni` i386, 70 of 641 moved | **0.50** | 0.62 |
| this tool's own binary, 2,380 of 5,186 moved | 0.47 | 0.66 |

It detects the transform, and the headline number is nearly useless for deciding anything. The untouched i386 library already scores 0.50, so the whole separation is 0.12 wide. What separates cleanly is the score read together with the size of the function it came from: in the untouched library the functions scoring 0.6 have **five or six blocks** -- small natural loops that reach the ratio by accident -- while in the flattened one they have **thirty-one to eighty-four**, and nothing in that library is naturally both.

Two things in its report are worth keeping. The first is that these engines score around 0.6 rather than near 1.0, and the reason is the dispatcher's shape: a comparison chain is itself a run of blocks that do not jump back to the header, and they dilute the ratio. A jump-table dispatcher, which is the obvious thing to reach for, would push every engine's score toward 1.0 and be the more conspicuous of the two.

The second is the one to take seriously. Capibara records, for each conditional branch, the cheapest analysis that proves it always goes one way. Over this tool's own binary that rises from 2,963 of 171,329 branches to 8,200 of 225,329 -- **1.73% to 3.64%** -- and the part that grows is the cheapest kind: branches decided by known bits go from 120 to 3,601. Deciding a dispatcher's comparisons is how flattening is undone, so a number that doubles is worth watching even at 3.6%.

Three things it reports are not defects here, and each was checked rather than assumed. Its `anti-disassembly` counts rise with flattening, but that tracks instructions it decodes outside any executable section, 0.1% of them before and 0.6% after; it decodes from address zero in the untouched file too, so the ELF header is being read as code either way. The bodies left behind under a trampoline are not the cause: of 121,693 instructions it decoded, **none** fell in those 9,679 bytes -- the same refusal Ghidra makes. And the sample's operating system changes from `android` to `unknown`, which is the writer converting a `PT_NOTE` into the `PT_LOAD` that maps the appended bytes; clearing `PT_NOTE` alone reproduces the label change and nothing else. All 1,008 FDEs stay inside an executable segment, and `.eh_frame_hdr` stays sorted, with every entry in range.

### What the dispatcher costs an attacker, measured by attacking it

The analysers above score the shape. The question they do not answer is the only one that decides whether this transform is worth anything: can the original control flow be put back. `binary_test/attack_elf_cff.py` answers it by doing the putting back, against the x86-64 engine's own output.

It needs nothing clever. Each edge writes its next state as `mov eax, imm32` and the dispatcher reads it back through a chain of `cmp eax, imm32` / `jne`, so both halves of the mapping are literal immediates lying in the instruction stream. The script scans bytes for them: no emulation, no solver, no dataflow, and it does not even need the body to decode cleanly.

Over this tool's own binary, 2,380 moved bodies holding 31,502 original blocks and 36,437 original edges: a dispatcher was found in **every one**, 48,579 arms were read, and **48,615 of 48,615 state writes resolved to a named block. 100.0%.**

So the honest statement about the engines as they stand is that flattening costs a reader three to four times the text, and costs a writer of eighty lines of Python nothing at all. The reading cost measured further up is real and is what the transform sells; against anyone willing to write the script, the structure is not hidden, it is encoded, and the key is printed beside it.

What would change that is not more shuffling, and the obvious repairs are already known to fail. Permuting the state values leaves them literals. Encrypting them with a key in the binary is constant folding's easiest case, which `docs/junk-code-injection.md` measured for a trampoline and found folded. Deriving each state from the last by arithmetic leaves a chain that unfolds from the entry. All of them share one property: the value is determined by the program text, and constant propagation is precisely the business of computing what the text determines.

### Making the reader decide instead of read

The state has to be determined by something the program text does not settle. One shape of that was probed before proposing it: a predicate that is always false but not cheaply provable so -- `(v * (v + 1)) & 1`, the parity of two consecutive integers -- choosing between the real next state and a decoy, so that both constants are present and reading them no longer says which wins. GCC at `-O2` does not fold it: asked to compile the branch it emits `lea`, `imul` and `and` and keeps the arithmetic, where it folds `v & 0` and `(v * 2) & 1` to a constant on sight. Capibara's simplifier makes no progress on it either, reporting a simplification ratio of 1.00 over 36 operations. The honest ceiling is still a ceiling: a known-bits analysis narrows such an edge to **two** candidates rather than one, so this would buy a bit an edge against a reader and nothing at all against a debugger. It is the difference between reading and deciding, not between possible and impossible.

That shape is what `OBFUGUARD_OPAQUE_STATE=1` builds, on the x86-64 engine only, off unless asked for. Where the plain form writes `mov eax, id`, this writes seventeen bytes more:

```
8B 44 24 d   mov  eax, [rsp+slot+8]  ; the rax the save has just put there
0F AF C0     imul eax, eax           ; v squared
03 44 24 d   add  eax, [rsp+slot+8]  ; v squared plus v, so v(v+1), always even
83 E0 01     and  eax, 1             ; always zero, and not cheaply provable so
F7 D8        neg  eax                ; zero, or every bit set
25 imm32     and  eax, id ^ decoy
35 imm32     xor  eax, id            ; yields id; yields the decoy if the predicate ever held
```

Nothing but eax is touched, and the flags are already saved by the time it runs, so it needs no register the dispatcher did not already have. The decoy is another of the same body's states, so the pair a reader is left with are both states that very dispatcher matches on and neither can be dismissed by shape.

Where the value comes from is the whole of whether any of this works, and the first choice was wrong in a way worth recording. The stack pointer looked unknowable and is not: the ABI fixes its low bits, so an analysis that tracks alignment knows the parity for nothing. Ghidra does. Handed a body built that way it produced C **character-identical** to the undefended build's, with the real state sitting there as `iVar1 = 0xb` -- the predicate folded away as though none of it were there, while the eighty-line reader was still reporting 0% recovered. Measuring only against one's own attack is how a defence comes to be believed that does not work.

Three other sources were put to the same decompiler. An untouched red-zone slot, a `.bss` global and a word read out of the program's own text all survived it, left standing as `if (((v + 1) * v & 1U) != 0)`. The red-zone slot is the one taken, because the engine has already proved nothing else writes it, so it costs no storage, no relocation and no assumption. Rebuilt on it, the same body decompiles to `uVar1 = -(in_EAX * in_EAX + in_EAX & 1) & 3 ^ 1`, which is the two candidates and no way to choose.

`attack_elf_cff.py` was taught this shape before the shape was measured, so that a defence could not score well merely by being unrecognised. Over the same 2,380 bodies of this tool's own binary, it finds the same **60,275** state writes in both builds:

| | writes found | resolved to one block | left holding two |
|---|---|---|---|
| plain | 60,275 | **60,275 (100.0%)** | 0 |
| `OBFUGUARD_OPAQUE_STATE=1` | 60,275 | **0 (0.0%)** | 60,275 |

The binary goes from 24.50 MB to 25.85 MB, **5.5%** over the flattened build and twenty-one bytes an edge, and the defended build of the tool runs: asked to flatten a library, those 2,380 protected bodies produced output matching the undefended build's number for number.

It costs nothing in how conspicuous the result is, which was worth checking rather than assuming: pointed at the same library flattened both ways from the same seed, Capibara reports the same highest cyclomatic complexity of 37, the same highest flattening score of 0.60, the same 4 of 71 branches decided, and the same simplification ratio. The extra arithmetic is invisible to every shape metric it has while being the whole of what defeats the reader.

### Putting the two engines together, measured

The junk engine relocates bodies and leaves a trampoline; the flattener moves them and leaves a trampoline of its own. Whether they stack was worth asking rather than assuming, and the answer is one-directional.

Flattening first and injecting junk afterwards works: on a three-body library the junk pass relocated 4 of 5 bodies on top of the flattened image and the result ran identically. What it did not do is touch anything flattening had moved -- three bodies were left alone as `outside the program's own code section`, which is exactly where the flattener had put them. Junk in the other order refuses everything: the flattener rejected all eight bodies of a junked image, three `branching out of the prologue` and five `of a shape this does not emit`, the trampolines the junk pass leaves being precisely a prologue that branches out.

It buys nothing against this attack. A scan for the arm pattern alone, with no original file, no symbols and no FDEs, finds the same **45** dispatcher arms in the junked build as in the plain one. What junk did do was drop the attack's own body count from 3 to 1, and that is a blind spot in the reader rather than a protection: it finds bodies by comparing bytes at each original FDE, and relocating a body moves it out of that comparison's way. An attacker who scans for dispatchers instead of consulting the FDEs loses nothing.

### What this does not survive

The predicate is a bitvector tautology, and that is its ceiling. Asked whether `(v * (v + 1)) & 1` can ever be one, z3 answers `unsat` in **0.02 seconds**. Anything with a solver behind it therefore reads the state straight off; what this defeats is a reader that propagates constants, not one that proves things. Measured against three readers of rising strength, the same build gives three different answers:

| | what it gets |
|---|---|
| byte scan over the immediates | **0 of 60,275 edges**, two candidates each |
| Ghidra's decompiler | keeps the arithmetic: `-(in_EAX * in_EAX + in_EAX & 1) & 3 ^ 1` |
| an SMT solver | the predicate in 0.02 s, and with it the edge |

So the honest claim is narrow. This raises the floor from reading to proving, and the proof is cheap.

The obvious next move was costed before being built, and it is not worth building. Make the predicate rest not on arithmetic but on a word the program writes at startup, and a solver handed one function genuinely cannot settle it: asked whether such a word can be odd, z3 answers `sat`, where the parity question is `unsat`. Ghidra agrees, having already declined to assume anything about a `.bss` word. But give the same solver the one extra fact that every whole-program tool starts from -- that an uninitialised section loads as zeroes -- and the answer is `unsat` again, zero being as even as it gets. The predicate would therefore have to be written at run time by an initialiser of the engine's own, and a tool that emulates `.init_array`, which the serious ones do, runs that initialiser and is back where it started.

What that buys, then, is the step from a solver pointed at one function to a loader and an emulator pointed at the whole image. It is a real step. It is not worth a writable section, a relocation, an `.init_array` entry and the loader risk of all three across four architectures, for a predicate the same emulator then walks through. Written down, measured, and left unbuilt.

What this is not is secrecy. The right answer is still in the bytes; a reader simply cannot say which of two it is without proving the predicate or running the program, and one bit an edge falls to a debugger in a moment. What it buys is that the cheap pass no longer suffices, which is the only thing any of this was ever able to buy.

### Libraries that have been obfuscated, and then called

Everything above measures what the engine produces. None of it, until now, measured whether a real shared library still works afterwards. The corpus figures quoted for libraries counted bodies moved, which says the tool wrote a file; the sweeps that run things run programs, and a library cannot be run.

`binary_test/sweep_libraries.py` closes that. For each library it flattens a copy, then loads the original and the flattened copy in turn and calls every exported function in both, each call in a child of its own so a crash is a line of output rather than the end of the sweep. Calling an arbitrary function with zero arguments is usually wrong, and that is the point: the question is never whether a call succeeds but whether the two copies answer alike, so a function handed a null pointer that dies the same way in both is agreement, and a disagreement is a difference the engine introduced.

Two confounds had to be taken out before any number meant anything. The original is run twice unchanged, so that a library which does not agree with itself is not counted as evidence; and then once more with a megabyte taken before it loads and the heap perturbed, so that a function answering with an address gives itself away and is dropped. What survives that and still differs only in the low bits of an address is reported separately rather than as a pass or a failure, because a defect that returns a wrong number returns a wrong number, not one sixteen bytes along.

Three architectures, real libraries, every exported function called in both copies:

| | flattened and called | comparable calls | answering as the original did |
|---|---|---|---|
| x86-64, this machine's own libraries | 14 | 868 | **14 of 14** |
| aarch64 under qemu | 24 | 736 | **23 of 24** |
| mipsel under qemu | 8 | 382 | **7 of 7 that were stable enough to ask** |

The one aarch64 library that did not agree is a measurement artifact rather than a defect, and it is the reason the rule above is written the way it is. `libgcc_s.so.1` exports `__powitf2`, which returns a `__float128`: what this harness reads out of the return register was never a number, and the two readings were addresses 65,536 apart -- one byte over whatever bound a distance rule would have picked. Asking instead whether both answers simply *are* addresses settles it without a magic number, since two addresses taken from images of different sizes do not mean the same thing however far apart they land. A defect that returns a wrong integer still returns a wrong integer, and that is what the rule catches.

## Safety and limits

| Topic | Behavior |
|-------|----------|
| Jump tables | Function skipped (this engine). The ELF x86-64 engine recovers the table and rebuilds it so each case enters the dispatcher; one entry that does not land on an instruction inside the body disqualifies the whole body |
| Unwind class | A function whose `UNWIND_INFO` cannot be honoured at a new address is refused, unless the dispatcher's state fits inside the frame it already allocates (`common/frame_slot.*`) |
| Base relocations | A body containing a relocation site is refused: nothing clones its `.reloc` entries |
| Indirect `jmp` | Refused — the destination cannot be rewritten |
| Inbound non-entry branch | Refused — only the entry keeps a trampoline. The search reads every executable section, and where it meets bytes that are not instructions it asks what each of them would say if an instruction began there |
| Dispatcher state | Refused when the body already uses the register or the stack bytes that machine's dispatcher needs — see the table at the top of this page |
| A branch with no long form | `loop`, `loope`, `loopne`, `jrcxz`. The function holding one that leaves it stays where it was, counted by reason; the rest of the file is still flattened |
| Duplicate `Begin` | A function the exception directory describes twice is left alone, because which of the two entries describes it is not decided by the file |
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
| `ObfuGuard/elf/elf_cff.*` | ELF x86-64 flattening — state in a slot below `rsp` the body is shown not to use, `RSP` never moves |
| `ObfuGuard/elf/elf_arm64_cff.*` | aarch64 flattening — state in a register no block reads before writing it, flags and SP untouched |
| `ObfuGuard/elf/elf_arm32_cff.*` | 32-bit ARM flattening — state in a register no block reads before writing it, blocks that want the flags written out behind their predecessors |
| `ObfuGuard/elf/elf_arm32_flow.*`, `elf_arm32_functions.*`, `elf_arm32_emit.*` | What an instruction reads, writes and leads to; where the functions are and which instruction set each is in; and the encodings written here bit by bit |
| `ObfuGuard/elf/elf_mips_cff.*` | MIPS flattening at both widths — state in `$at`, which the ABI reserves, and a dispatcher of subtractions because MIPS has no flags |
| `ObfuGuard/elf/elf_i386_cff.*` | i386 flattening — state in a general register backward liveness shows is dead wherever any block begins |
| `ObfuGuard/elf/elf_mips.*`, `ObfuGuard/elf/elf_i386.*` | What each machine's two engines both need: MIPS instruction classification, and the i386 idiom that reads the program counter |

## See also

- [junk-code-injection.md](junk-code-injection.md) — second mode  
- [architecture.md](architecture.md) — module graph  
- [user-guide.md](user-guide.md) — how to run CFF  
