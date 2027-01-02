# Junk Code Injection (Trampoline)

## Overview

Junk injection moves a function's body out of the address its symbol names. Each selected function is:

1. **Copied** (with every relative reference re-encoded) into one added section
2. **Hooked** at the original entry with a **trampoline**: a jump to the copy, and nothing else

No junk is written at the entry and none is written over the body. The entry has to stay flag-safe, so the jump is the first thing a caller executes, which leaves no room before it; and the range an unwind entry describes is no promise that one function lives in it, so filling the rest of it erases whatever else was in there. Both are measured: see [#55](https://github.com/sondt99/ObfuGuard/issues/55) for what that leaves readable, and [#56](https://github.com/sondt99/ObfuGuard/issues/56) for the function the fill erased.

**Support:** this page documents the **PE (x86-64)** engine — `junkcode/`, `common/`, LIEF + Capstone.

Four further relocation engines exist for ELF, reached through the same menu option 2: `elf/elf_junk.cpp` (x86-64 and i386), `elf/elf_arm64_junk.cpp` (aarch64), `elf/elf_arm32_junk.cpp` (32-bit ARM) and `elf/elf_mips_junk.cpp` (MIPS at both widths). They append their own sections and rebuild `.eh_frame` rather than `.pdata`.

PoC screenshots: `PoC/junkcode/`.

## Concept

```
.text @ the original entry              added section ".og0"
──────────────────────────              ─────────────────────
 [ E9 rel32  ──────────────► ]           push rbp
 [ the original bytes, untouched ]       mov rbp, rsp
 [ ... ]                                 ...
                                         ret
```

Execution enters at the original entry and jumps to the relocated body. Everything below those five bytes is the original code, byte for byte: it is no longer reached, and it is left there because something else may be.

## Pipeline

### 1. Discover functions

```cpp
ObfuGuard::FunctionDiscovery discovery(input_pe_path);
auto all = discovery.get_functions(); // name, pdb_offset, rva, size
```

RVA is computed as:

```
rva = .text.VirtualAddress + pdb_offset
```

### 2. Filter

Shared filter: `ObfuGuard::filter_functions` / blacklist helpers.

| Rule | Auto mode | Manual mode |
|------|-----------|-------------|
| Min size | ≥ `MIN_FUNCTION_SIZE` (5) | ≥ `MIN_FUNCTION_SIZE` (5) |
| Blacklist | Yes | Yes |
| Sort | Size descending | User order (after filter) |

### Function blacklist

**File:** `ObfuGuard/blacklist_default.txt` (optional at runtime)

```
# comments and blank lines ignored
mainCRTStartup
memcpy
big:std::filesystem::exists
```

| Form | Meaning |
|------|---------|
| `Name` | Always skip |
| `big:Name` | Skip only if PE size > **350 KB** |

Search order, first file contributing at least one entry wins: CWD, `ObfuGuard/blacklist_default.txt`, `../ObfuGuard/blacklist_default.txt`, beside the target binary, the target's `ObfuGuard/` subdirectory, and the directory holding the ObfuGuard executable itself.

The **built-in** CRT/runtime sets are not a fallback: they are always loaded first, and a file **adds** to them. No file can remove a built-in entry.

**Heuristics (always):**

- Name contains `` ` ``  
- Name starts with `_`  
- Prefix `??_` (MSVC specials)  

Mid-name underscores (e.g. `sum_to_n`) are **allowed**.

### 3. Section budget

PE practically allows **96** sections. ObfuGuard keeps a safety margin:

```
max_injectable = PE_MAX_SECTIONS - PE_SECTION_SAFETY_MARGIN
                 - PE_RESERVED_SYSTEM_SECTIONS - PE_RESERVED_PDATA_SECTIONS
                 - current_sections
```

`PE_RESERVED_PDATA_SECTIONS` keeps one slot free for `.0Pdata`, the rebuilt exception directory appended after injection (`common/pdata_builder.h`). The budget is therefore `96 - 10 - 5 - 1 = 80` minus the sections already present.

Auto/smart inject takes the top N functions that fit.

### 4. Batch inject (performance)

`TrampolineInjector::inject_multiple_function_trampolines`:

| Phase | Work |
|-------|------|
| **1** | For each function: disassemble/relocate with provisional VA, create section, set content size |
| **2** | **Single** LIEF `Builder::build()` to assign final section VAs |
| **3** | Re-relocate with real VAs, write content, install trampolines |

One Capstone engine is **reused** for the whole injector lifetime.

### 5. Relocation details

`get_and_relocate_original_function_code(original_func_va, new_func_base_va, buffer, function_size)`:

- The size is **required**. It comes from the PDB where there is one, and from the exception directory where there is not, and either way it is the copy bound: a body may `ret` in the middle and go on.
- There used to be a fallback that disassembled until the first `ret` when the size was zero, and appended a synthetic `0xC3` when it found none. It had been unreachable from the CLI since [#23](https://github.com/sondt99/ObfuGuard/issues/23), but the public signature still defaulted the size to zero, which re-opened the truncation that issue closed for anyone calling the header. Both are gone ([#57](https://github.com/sondt99/ObfuGuard/issues/57)).
- Capped by `MAX_FUNC_SCAN_SIZE` (8192).
- Re-encoded for the new address: `E8`/`E9` rel32 `call` and `jmp`, every conditional branch, and RIP-relative memory operands.

### 6. Trampoline layout

At the original entry, exactly five bytes:

1. **`E9` + rel32** to the copy, at the function's first byte.
2. Nothing else. Everything below those five bytes is the original body, byte for byte.

No junk is written before the jump: the entry has to stay flag-safe, so the jump is the first thing a caller executes, and there is no room in front of it.

No junk is written after it either, and there is no junk pool in this engine any more. The engine used to fill the rest of the range the `RUNTIME_FUNCTION` described with self-cancelling patterns. That range is no promise that one function lives in it: in the test corpus a function reached only through a pointer in `.rdata` sat inside another's range, and the fill erased it. The program went on loading and crashed when that pointer was called, and every structural check passed ([#56](https://github.com/sondt99/ObfuGuard/issues/56)).

What this leaves at the old address is the point of [#55](https://github.com/sondt99/ObfuGuard/issues/55): the body is still readable where the symbol names it, and the copy is one direct jump away.

### 6a. Why the jump still names its destination

[#55](https://github.com/sondt99/ObfuGuard/issues/55) asks whether the trampoline's target should stay directly resolvable, and asks for a number rather than an assertion. Here is the number, and the decision that follows from it.

**What the mode costs a reader today.** Over 18 libraries from the pinned mobile corpus, junk mode moved 170 bodies and a twenty-line script paired every one of them back to its new address by reading the five bytes of the jump: **170 of 170, 100%**. Over 40 libraries it is **2,384 recovered**. Underneath those jumps, **99.9% of the original bytes are unchanged** (46,037 of 46,083 over the 18; 537,857 of 537,911 over the 40). So the mode costs an automated reader one indirection and costs a human none at all, because the body is still readable where the symbol names it. `binary_test/` has no script for this; it was measured with `frozen/tramp.py`, which calls `verify_elf.recover_moves` on the output alone, as a reader has it.

**What decides whether an obscured target is buildable.** `verify_elf.py`, `verify_arm32.py` and `verify_mips.py` each read a trampoline and assert where it lands; that is how the suite knows a body was not lost. A computed target has to stay resolvable by that same code, or the check stops being one. Resolvable by a verifier means a fixed shape -- and a fixed shape is one pattern for an analyst's script too, written once and then free. The constraint and the benefit are the same object: whatever the verifier can follow, so can the reader.

**What it would cost per machine.** Three of the four have a register the ABI already treats as destroyed across a veneer: `x16`/`x17` on aarch64, `r12` on 32-bit ARM, `$at` on MIPS -- and this engine's MIPS trampoline already spends `$at`. x86-64 has none at a function entry: every general register is live or callee-saved, the flags are live, and the 128 bytes below `rsp` belong to the function, which is exactly what [#64](https://github.com/sondt99/ObfuGuard/issues/64) was. So the shape could not be the same on all four, and on the machine with the most users it could not be built at all without a gate that refuses bodies it cannot find room in -- another coverage loss, measured in bodies, for a benefit measured in one-off analyst effort.

**What it buys, measured rather than argued.** Three mipsel images were built from one program: the junk engine's own output, with the direct `lui`/`ori`/`jr $at` trampoline; a copy where each target is computed, `lui`/`ori`/`addiu`/`jr`, with a per-body offset so no immediate in the instruction stream holds the address; and a third where the target exists only as a data word in the leftovers, reached through a load. All three print the same bytes under `qemu-mipsel` and exit 0, so they are the same program three ways. Ghidra 12.2 was then run on each, four times:

| | direct | computed | behind a load |
|---|---|---|---|
| relocated bodies recovered | 4 of 4 | **4 of 4** | **4 of 4** |
| decompile failures | 0 | 0 | 0 |
| decompiled C lines | 72 | 72 | 72 |
| summed complexity | 8 | 8 | 8 |
| headless wall, mean of 4 | 6.49s | 6.89s | 6.53s |

Ghidra's value propagation folds all three forms. It named every trampoline `thunk_FUN_...` in each variant, and the decompiled trampoline is character for character the same in all three. The 0.40s between the first two columns is inside the noise: those four runs span 1.0s and 1.6s respectively, and on decompiler time proper the computed form is the faster of the two.

`verify_mips.py`, meanwhile, fails outright on both obscured variants -- `the trampoline at 0x401000 is not one this knows`, then 0 of 4 bodies recovered, and then its whole second half runs over nothing and reports success for that part, which is worse than failing.

**The decision: the jump keeps naming its destination.** Obscuring it costs the verifier its one check that a moved body is still reachable, costs coverage on x86-64, and buys nothing an automated reader notices. The same pass leaves 82% of the relocated body byte-identical at the old address either way, which is the larger leak and is untouched by any of this. What would change the decision is a target derived from runtime state a static analyser cannot pin -- not a different arrangement of constants -- and that is a much larger change than this shape allows, needing a verifier that executes the computation rather than matching it.

### 7. Save

```cpp
injector.save_pe(output_pe_path); // final LIEF build + write → *.junk.exe
```

## Modes (CLI)

| Sub-mode | Class entry |
|----------|-------------|
| Auto | `JunkCodeManager::run_auto_injection_mode` |
| Manual | `JunkCodeManager::run_manual_injection_mode` |

Both receive a pre-discovered `vector<ObfuGuard::FunctionInfo>` so PDB is not reopened unnecessarily for discovery (filter may still load blacklist files).

## Limits and caveats

| Topic | Notes |
|-------|--------|
| Section count | Hard cap; remaining functions are skipped |
| Exception handling | Moving code can break EH tables for some functions |
| Position-dependent assumptions | Rare absolute address tables may need care |
| Random / time-based programs | `match_check` may differ even when logic is “correct” |
| Logging | Default: one summary line per function (not full hex dumps) |

## Related sources

| Path | Role |
|------|------|
| `ObfuGuard/common/eligibility.*` | The four structural gates, run before the injector |
| `ObfuGuard/elf/elf_junk.*` | ELF x86-64 relocation + trampoline |
| `ObfuGuard/elf/elf_arm64_junk.*` | aarch64 relocation + trampoline |

### PE sources

| Path | Role |
|------|------|
| `ObfuGuard/junkcode/junkcode.*` | Injector + manager |
| `ObfuGuard/common/function_filter.*` | Blacklist + interactive select |
| `ObfuGuard/common/function_discovery.*` | PE+PDB load |
| `ObfuGuard/blacklist_default.txt` | Default names |
| `ObfuGuard/constants.h` | Limits and thresholds |

## See also

- [control-flow-flattening.md](control-flow-flattening.md)  
- [user-guide.md](user-guide.md)  
- [testing.md](testing.md)  

## 32-bit ARM (Android `armeabi-v7a`)

The 32-bit ARM engine does the same thing as the other two -- move a function body somewhere new and leave a trampoline where it was -- and almost nothing about how it does it carries over. Three things are different, and each was measured before it was coded.

### There is no `.eh_frame` to read

The x86-64 and aarch64 engines find functions by walking `.eh_frame` through `PT_GNU_EH_FRAME`. On 32-bit ARM that finds nothing. Across 39 shipping `armeabi-v7a` libraries pulled from Maven Central -- Conscrypt, SQLCipher, OpenCV, PyTorch, RocksDB, Realm, Fresco, libc++, shadowhook and others -- only 2 had a `PT_GNU_EH_FRAME` segment at all, and the handful with an `.eh_frame` section had four bytes in it: the terminator and nothing else.

What they do have is `.ARM.exidx`, reached through a segment of its own, `PT_ARM_EXIDX` (`0x70000001`). Across those same 39 libraries it holds 419,317 entries. So the engine reads that instead.

An exidx entry is eight bytes: a prel31 offset to the function, then either `EXIDX_CANTUNWIND`, inline unwind opcodes, or a prel31 offset to `.ARM.extab`. The entries are sorted by address and the unwinder binary-searches them, which has two consequences the engine has to respect. A function's extent is not recorded anywhere -- it is the distance to the next entry's start -- and a table that is not sorted does not fail, it returns the wrong entry.

### Which instruction set a function is in is not written down

A 32-bit ARM function is either ARM or Thumb, the two are not distinguishable by inspection, and nothing in the file says which outright.

The usual answer is the `$a`/`$t`/`$d` mapping symbols in `.symtab`. In 30 of 32 shipping libraries `.symtab` is stripped. What survives is the low bit of a `FUNC` symbol's value in `.dynsym`, which is set for Thumb -- but `.dynsym` holds only exported symbols, and across the corpus that covers 20.7% of exidx entries.

For the rest, three things stand in for the symbol before anything is read out of the bytes.

The first is the calls. `BL` and `B` keep the instruction set they were fetched in and `BLX` with a label is there to change it, so a body whose set is already settled states the set of every body it reaches directly. The second is the pointers in the data: one to Thumb code is odd. What neither of them reaches lies between two functions that one of them does reach, and when those two are in the same set the one between them is as well, provided everything that runs from its first instruction, read in that set, is code a compiler could have written and comes to an end.

Decoding the body both ways and taking the reading that works, which is what this did before, is not enough by itself. It leans towards ARM: a Thumb function keeps its constants in a pool at the end of its body, a pool is not Thumb, so the Thumb reading stops short of the end and loses, while almost any four aligned bytes are some valid ARM instruction. Over conscrypt, realm and jingle there are 34,936 functions whose set a symbol, a pointer or a call states, and for 90 of them the bytes alone gave the other answer. The neighbours together with the reading gave it for none of 35,591. A function that is told both by different sources, or that lies between two that differ, is left alone and counted under "whose instruction set could not be established".

### One entry can be several functions

The linker folds neighbours that unwind alike into one entry, and every engine here used to take what an entry covers for one function. A body made of three has returns in the middle and is entered in three places, so most of them were refused, for reasons that had nothing to do with what was in them. `elf/elf_arm32_functions.cpp` finds the starts inside an entry from the same three sources that say which set a function is in, and each one is moved by itself with a copy of the entry that covers it. Of the six libraries in [control-flow-flattening.md](control-flow-flattening.md#the-32-bit-arm-engine) the junk engine now takes 38,773 functions, where it took 19,702.

### A literal pool is part of the function

ARM32 names addresses with PC-relative loads out of a pool the compiler places inside the function, usually just past its last instruction. That is a help and a trap at once. A reference that stays inside the body keeps its meaning when the body moves, because the distance is unchanged -- so most literal loads survive a move with no repair at all. A reference that leaves the body does not, and the engine refuses the body rather than rewrite it.

Deciding which is which means computing where the load reads from, and the architectural value of PC is not the instruction's address: it is the address plus eight in ARM and plus four in Thumb, rounded down to a word boundary. Using the ARM rule for Thumb code puts the computed target four bytes high. Measured over 3,715 Thumb literal loads in Conscrypt's `armeabi-v7a` build, the correct rule puts the target inside its own function 97% of the time and the wrong one 65% -- and a target computed too high can place a reference that really sits below the body inside it, which accepts a body that had to be refused.

### A branch out of the body is written again, not copied

The immediate in a `B` or a `BL` is relative to PC, so the same bytes at a new address name a different place: the old target plus the distance the body moved. A branch that stays inside the body is fine, because both ends travelled together. A branch that leaves gets a new number, written into the instruction that is there: the form, the length and the condition stay what they were. `elf_arm32_emit.cpp` knows the forms and their reach.

The result is then disassembled and its target compared with the one that was asked for, so a form this reads wrongly refuses the body instead of sending it somewhere. Keystone used to do the writing, and was compared with this over every distance each form can hold before it went: 131,326,434 in all. Capstone reads every one as what was asked for. Keystone writes the same bytes for 116,646,338 of them. For `b<c>.w`, the other 14,680,064, it aims four bytes too far, so a body that leaves through one used to be refused; that form was compared with GNU `as` in 293,664 places instead, and none differs. In the last 32 Keystone picks a wider form or gives no answer.

A conditional branch inside an `IT` block is refused outright. Its condition comes from the `IT` and not from its own encoding.

This was not the first design. The engine originally checked that the new address could still reach the old target and then copied the bytes anyway -- a check that establishes the branch *could* be re-encoded and does not re-encode it. The cost of finding that out is in [testing.md](testing.md).

### The trampolines

Two forms, in the body's own instruction set. The engine tries the short one first and uses the long one only where it does not reach.

| Mode | Short, 4 bytes | Long, 12 bytes |
|---|---|---|
| Thumb | `B.W` to the body, ±16 MB | `LDR.W IP, [PC, #4]` · `ADD IP, PC` · `BX IP` + distance |
| ARM | `B` to the body, ±32 MB | `LDR IP, [PC, #0]` · `ADD PC, PC, IP` + distance |

Both forms carry a distance, never an address. An address is wrong in any `ET_DYN` image, which every Android `.so` is: the loader adds a bias, and a word sitting in `.text` with no relocation covering it does not get it. That was a real shipped bug, and `docs/testing.md` has the measurement that found it.

A Thumb function may begin on the odd halfword. There the long form is fourteen bytes, because the distance has to be on a word and the load says `#8`; and the copy goes to an address that is odd in the same way, so that what the body loads through the pc, which is rounded down to a word, is as far away as it was.

The destination's low bit still decides the instruction set. `BX IP` reads it from the register, so the long Thumb form folds it into the stored distance; the short forms are branches that stay in the set they are already in, which is the set the body is in, so there is nothing to get wrong. Getting it wrong does not fault at the jump -- the processor switches instruction set and decodes the body as the other one.

`IP` is r12, the intra-procedure scratch register, which AAPCS lets a veneer destroy. That is what makes the long form usable at all: it needs a register, and this is the one no caller expects to survive. A label in a table of them is not entered by a caller, and looks like a small function when nothing but the table names it. So where the jump has to be the long one, a body that reads `r12` before writing it stays where it is.

### Code the index does not describe at all

`.ARM.exidx` is where this engine finds functions, so a library whose index describes almost none of its code yields almost nothing. That is not a corner case. A C library built without exceptions has nothing to unwind, and the linker emits a single terminating entry near the end of `.text` and no others. **Six of the forty 32-bit ARM libraries in the pinned corpus are shaped that way**, and the worst of them reaches a fraction of a percent of its own code:

| Library | `.text` | exidx entries | Reached by the index | Sized symbols |
|---|---|---|---|---|
| `libsqlitejdbc.so` Linux/armv7 | 842,528 B | 1 | 0.0% | 62 |
| `libwebp-imageio.so` Linux/armv6 | 288,720 B | 1 | 0.1% | 985 |
| `libwebp-imageio.so` Linux/arm | 314,192 B | 1 | 0.2% | 1,050 |
| `libwebp-imageio.so` Linux/armv7 | 296,076 B | 1 | 0.6% | 981 |

The reader already split a long `EXIDX_CANTUNWIND` span on `.dynsym`'s sized functions, because an entry covering a megabyte is the compiler saying "none of this unwinds" rather than "here is a function". The region *before* the first entry says the same thing more strongly -- nothing describes it at all -- and it is now split the same way, above the same four-kilobyte floor.

Adding entries below the first one cannot make unwinding worse. A search for an address in that region found nothing before and finds a span that says it cannot be unwound now, and both answers refuse. What changes is that the engine can see the functions.

Measured: the 32-bit ARM corpus goes from **28 verified, 0 failing, 5 refused** to **31 verified, 0 failing, 2 refused**, and the two that remain are a library whose `.text` is zero bytes and one with no `PT_NOTE` to convert. Since the program header table learned to move, the second of those is taken as well: the 33 32-bit ARM libraries now stand at **32 verified, 0 failing, 1 refused**, and the one refusal is the library with no code in it. `selftest_arm32_run.py` builds the shape and runs it: an image whose index names only `_start`, with the speakers reachable through the symbol table alone, moves all seven bodies and prints the same six lines under qemu. Remove the split and it moves one of seven.

### The index is rebuilt, not patched

Every moved body needs an entry at its new address, the table has to stay sorted, and the new bodies sit above everything the image mapped. Patching in place cannot do that, so the engine writes a whole new table: every original entry as it was, followed by one entry per moved body in address order. Every prel31 offset is recomputed against the new table's own position, and `PT_ARM_EXIDX` is re-pointed at it.

### What it refuses

A body is left alone if it has a personality routine in `.ARM.extab`, if its instruction set could not be established, if it names bytes outside itself through a PC-relative load, if it contains an indirect branch or a `TBB`/`TBH` label table, if a branch out of it would not re-encode and verify, if something arrives inside the bytes the trampoline will occupy, if it runs on into the function behind it, or if it is smaller than that trampoline. Each refusal is counted and printed, on a failed run as well as a successful one -- a library where everything was refused for one reason is saying something about the compiler that built it, and that is exactly the run where the breakdown is worth reading.

### A body nothing can unwind through may be entered from anywhere

Only the bytes the jump occupies are overwritten when a body moves, so a branch from outside landing past them still runs the instructions that were always there, at the addresses they were always at. What does not survive is the unwind table: the rebuilt index says `EXIDX_CANTUNWIND` over the range the body left, because what sits there now is a jump with no frame, and a frame executing the surviving bytes would be unwound by an entry saying it cannot be.

That is why an interior entry was refused outright -- and it is the wrong reason for a body whose entry already said `EXIDX_CANTUNWIND`. There the rebuilt index says exactly what the original said, and nothing is taken away. Measured over 23 `armeabi-v7a` libraries with a pinned seed: **14,451 bodies to 14,896**, all 22 obfuscatable ones still verifying.

A branch landing inside the jump is still refused for every body, because what it arrives at is half an instruction. The bound is twelve bytes, the longest trampoline, since which one a body gets is not known until its new address is.

## A personality routine is not a reason to refuse

An entry naming an unwind routine of the image's own was refused because the prel31 that reaches it would change meaning if the bytes holding it moved. Those bytes are in `.ARM.extab`, and `.ARM.extab` does not move. What moves is the body; the rebuilt index recomputes the word that reaches the extab entry, and the scope table beside the routine holds its try and catch ranges as offsets from the start of the function, which a whole-body move keeps true.

Measured over 23 `armeabi-v7a` libraries: **14,896 bodies to 16,212**, all 22 obfuscatable ones still verifying. `sweep_arm32.py` throws three frames deep through 25 programs' worth of moved bodies described this way and catches outside them.

The flattener still refuses them, for the reason this one does not hold against: reordering the blocks makes a contiguous try range non-contiguous.

## A vacated range keeps the rules it always had

A moved body leaves its own instructions behind, all but the few bytes the jump occupies. The rebuilt index used to write `EXIDX_CANTUNWIND` over that range, on the grounds that what sits there now is a jump and a jump establishes no frame. Nothing can unwind out of a jump -- it calls nothing -- and writing that threw the rules away for every byte past it.

The range now says what it said before. That makes a branch from outside into the middle of a vacated body work completely: the instructions are the ones that were always there, at the addresses they were always at, and they unwind by the rules they always had. The only branch that cannot work is one landing inside the jump, and that is the only branch the gate refuses now. (A branch is not the only way in; see [Another function inside the jump](#another-function-inside-the-jump).) Measured over 23 `armeabi-v7a` libraries: **16,212 bodies to 36,072**, all 22 obfuscatable ones still verifying.

`selftest_arm32_cold_entry.py` is what justified it, and it is the only thing in the suite that produces the shape. Entering a function past its prologue is not the shape -- the epilogue would pop a frame nobody pushed, and no compiler emits that. A cold fragment is: a function is split, the cold half gets an index entry of its own, and control reaches it by a branch carrying the frame the hot half established. The branch has to be written in assembly, because that is the only way to put a second described range inside one function's control flow.

With `EXIDX_CANTUNWIND` written over the vacated range, that program prints `terminate called after throwing an instance of 'int'` and aborts -- and every structural check on the same image passes. That is the whole reason this change waited for a test instead of an argument.

## What is left

## The largest refusal left, and what it would take

With the two refusals above lifted, the engine moves 16,212 bodies of the 395,379 that 23 `armeabi-v7a` libraries describe. What stops the rest, in order:

| Refused for | Bodies |
|---|---|
| entered below the top | 258,207 |
| an indirect branch or a label table | 58,129 |
| not four-byte aligned | 33,549 |
| branching outside their own body | 14,751 |
| an instruction set that could not be established | 13,117 |

Sixty-five percent of every body in the corpus is refused for being entered below its first instruction, and most of that is an artefact of how the branches are found. The scan decodes the whole of `.text` twice, once as Thumb and once as ARM, and merges the results, because which instruction set a run of bytes is in cannot be known before the bodies are classified and a branch missed through the wrong decoder is a body wrongly judged safe. Over the first six of those libraries that yields 1,888,658 distinct targets from the Thumb pass and 269,242 from the ARM pass, of which **63,470 appear in both**. These libraries are almost entirely Thumb, so the great majority of what the ARM pass contributes is a branch that is not there.

**This is now done.** The condition written here was that it needed a compiled program entered below the top of a function that then throws, with the branch written in assembly; `selftest_arm32_cold_entry.py` is that program, so the reason to wait was gone.

Each body's instruction set is settled before anything reads a branch out of it, and its range is then read in that set alone. Two cheaper ways of settling it were measured and are not usable: ARM's `$a`/`$t` mapping symbols survive in **1 of 23** of these libraries, and the interworking bit in `.dynsym` reaches only **6.9%** of bodies, because almost nothing here is exported. What does work is the decode the engine already performs to decide a body's set, moved ahead of the scan and reused rather than repeated.

Measured over twelve libraries before the change was written: **26,486 bodies refused for being entered below the top, of which 12,977 really are** -- just over half of that refusal was the other instruction set being misread. Over the 22-library set the engine moves **42,054 bodies where it moved 36,072**, 22 of 22 verifying, and the compiled sweep goes from 25 programs and 40 bodies to 40 and 165, every one of them throwing through a body it rewrote.

### Bytes no entry covers

They are still read both ways, because a PLT stub or any hand-written code the index does not describe can branch into a body. Deleting that fallback was caught by nothing when this was written, which is worth recording: the gate for it was added afterwards, not before.

Finding a shape for it took knowing why there was none. An entry's extent runs to the next entry's start and the last runs to the end of the code, so **the only true gap in an image is before the first entry** -- the synthetic's `_start` sits after every described body and is therefore inside the last one, and its branches are found either way. The eighth shape in `selftest_arm32_run.py` puts four bytes in front of the first entry that branch two bytes into the first body. They are never executed: `_start` calls every speaker at its first instruction, so the program prints the same thing whatever the engine decides, and the only thing at stake is whether the engine reads them.

Mutation-tested: skip the bytes between entries and it says `6 of 6 bodies moved, where 5 should be: the one branched into from before the first index entry has to be refused, and it is only seen if bytes no entry covers are read at all`.

## Another function inside the jump

One `.ARM.exidx` entry is not one function. The linker folds neighbours whose unwinding is identical, and the shape that matters is an empty function, `bx lr` in two bytes, with another straight after it. libc++ is full of it, because a destructor that does nothing sits beside the deleting destructor that does. A four-byte jump over the first takes the opening instruction of the second, and the gate above did not notice, because it looked for branches and there is none: the caller is another library holding the symbol, or a vtable slot, or an address the code computed.

**The junk engine cut 81 exported functions this way across 11 of 23 `armeabi-v7a` libraries, and the flattener 3 in one.** A library built to hold the shape died with `SIGSEGV` after either engine. Every structural check passed on the 23 real ones, `verify_arm32.py` included: the entry had one trampoline, one new body and one description, all correct.

`arm32::head_is_shared` now asks everything that can arrive inside the bytes a jump will occupy: a branch from another function, a function symbol, and a neighbour whose symbol was stripped, which something still calls or points at. It is asked about the jump that body will actually get, four bytes nearly always, rather than the twelve of the worst case, and both ARM32 engines ask it: the scan each used to carry a copy of is one piece of code now. `verify_arm32.py` and `verify_arm32_cff.py` both check for it independently.

### What was being refused for no reason

Two more things turned up while that was being written, and they go the other way.

- **The Thumb bit made a pointer to a function look like a pointer into it.** A pointer to Thumb code has bit 0 set, so the address of a function reads as one byte past its start, and "a pointer strictly inside the body" is how a label table is recognised. Every Thumb function with its address in a pointer table was refused as holding one.
- **RELR was not read, and neither was Android's packed stream.** A relocation in either was invisible, so a real label table described that way would have been missed. `libtorrent4j` ships RELR for three ABIs. All four encodings are read now, once per image rather than once per body asked about.

Together, over the same 23 libraries: **62,899 bodies where the engine moved 42,054**, with no function cut.

`selftest_arm32_neighbours.py` is the gate. It builds a library holding each of these shapes, calls everything in it before and after both engines, holds the engines to what they must take as well as what they must refuse, and re-encodes the same image's relocations as RELR and as APS2 to check that the decisions do not change. Thirteen separate breakages of the engine were tried against it and `selftest_arm32_run.py`, and all thirteen are caught.

### Statically linked programs

Refused by name on this machine as on the others, and for the same reason by a different route. A static program for x86-64 has no `PT_GNU_EH_FRAME`, so there is nothing to ask. A static ARM program does have a `PT_ARM_EXIDX` and ignores it: libgcc's unwinder, with no loader to ask, reads the table between `__exidx_start` and `__exidx_end`, which the linker wrote into the code. With bodies moved such a program ran correctly until it threw, and then ended in `std::terminate`. `selftest_arm32_cold_entry.py` holds both engines to refusing it.

## Two refusals that were measured and kept

Two of the gates above were tested by removing them and measuring what came back, over 23 `armeabi-v7a` libraries. Both are kept, and the reason is the same in each case.

| Gate removed | Bodies moved | Structural verification |
|---|---:|---:|
| nothing removed | 14,451 | 23 of 23 pass |
| a personality routine | 15,767 (+9%) | 23 of 23 pass |
| entered below the top | 42,629 (+194%) | 23 of 23 pass |

The index rebuild already recomputes a `prel31` to the same `.ARM.extab` from the moved entry's own position, so a personality pointer survives the move on paper, and the code demonstrably runs. What neither experiment can show is the unwinding, which is the only thing either gate is about. `verify_arm32.py` reads the table; it cannot run a personality routine, and the machine this was measured on has no ARM32 cross-compiler and no `libgcc_s.so.1` for ARM, so nothing local can. A three-times gain whose only failure mode is the one thing that cannot be observed is not a gain worth taking on reasoning alone.

`sweep_arm32.py` is the gate that would make them answerable, and it now runs on CI: real compiled programs, half of them throwing three frames deep and catching outside the functions being moved. Revisit both numbers against it rather than against this table.

### What it manages on real libraries

Before the functions inside an entry were told apart, and not measured again since: over the 32-bit ARM libraries in the pinned corpus -- 33 of them -- 32 were obfuscated and all 32 passed `verify_arm32.py`, with 67,066 bodies relocated out of 239,778 eligible and no verification failures.

| Library | Relocated | Eligible |
|---|---:|---:|
| `libtensorflowlite_flex_jni.so` | 18,167 | 55,396 |
| `libopencv_java5.so` | 7,357 | 14,852 |
| `libtorrent4j.so` | 6,525 | 14,265 |
| `libopencv_java490.so` | 6,147 | 16,401 |
| `libpytorch_jni_lite.so` | 6,131 | 46,811 |
| `libc++_shared.so` | 1,076 | 1,512 |

Two artifacts ship the same `libopencv_java5.so` for `armeabi-v7a`, under `jni/` and under `prefab/`, and both are counted; the figures for the pair are identical, as they should be.

There is one refusal left, and it is about the index: `libshadowhook_nothing.so`, which has no `.ARM.exidx` because it has no code. Until the program header table learned to move there was a second, `libsnappyjava.so` for armv7, which had no `PT_NOTE` to convert and so stopped before a single body was examined -- the shape that used to account for most of the refusals here, several of those images having thousands of eligible bodies waiting behind that one structural fact.

### Verifying the result

`binary_test/verify_arm32.py` is the ARM32 counterpart of `verify_elf.py`, restated against the index this format actually has. It checks that no byte of a moved body changed except inside a branch the engine was entitled to rewrite, that every direct branch still points where it pointed before, that every moved body has an entry at its new address, the rebuilt table is sorted, every prel31 resolves where it should, `PT_ARM_EXIDX` covers the table exactly, every entry the image had still says what it said, each copy is described as what it is a copy of was, each trampoline decodes -- as a relative branch or as a load-and-add, whichever form the engine chose -- to the right destination with the right interworking bit, and no relocation points into a body that moved. Nothing in the file says how long a function is that shares its entry with the next, so there the length is read off the copy: behind the body are only the constants that came along and what it takes to get to a multiple of sixteen.

## aarch64 (Android `arm64-v8a`): handler pointers eight bytes wide

The aarch64 engine always took a body with a personality routine -- the two pointers that travel with it are re-encoded when the CIE is copied -- but only if the personality pointer was written `sdata4`. Measured over eight `arm64-v8a` libraries, that one condition refused **10,807 of 54,348 bodies**, more than every other reason on that machine put together.

The cause is a difference between compilers, not a property of the code. A `zPLR` CIE's augmentation data begins with the encoding of its personality pointer, and the libraries in this corpus carry `0x9c`: `DW_EH_PE_indirect | DW_EH_PE_pcrel | DW_EH_PE_sdata8`. gcc writes `0x9b`, the same thing at four bytes. **clang writes eight, so every library the Android NDK built is the wide kind.** The LSDA pointer in the same CIE goes the same way: `0x1c` rather than `0x1b`.

Nothing was wrong with the refusal while the code that rewrites those pointers wrote four bytes and only four. Both sites now write the width the encoding names, and both gates accept either.

| | bodies moved | of what they describe | verifies |
|---|---|---|---|
| before | 33,429 | 61.5% | 8 of 8 |
| after | 42,485 | **78.2%** | 8 of 8 |

The same gate and the same rewriter serve the x86-64 junk engine, and it was widened with them.

### Getting a test for it

gcc does not emit `sdata8` on aarch64 at any optimisation level, under `-mcmodel=tiny`, as a shared library or statically linked -- all tried, all `0x9b`. So `binary_test/selftest_arm64_sdata8.py` compiles its object with clang and links it with the cross g++, and before using the program it reads the encoding back out of what it built: if that is not `sdata8` the gate skips rather than passing, because a test that quietly starts exercising the four-byte path still goes green, and that is worse than not having one.

Mutation-tested both ways. Write four bytes where eight are needed and the program is a SIGSEGV; narrow the gate back to `sdata4` and it names the body it refused.

### What this machine says about interior entry

Worth recording beside the ARM32 figures, because the same scan behaves completely differently here: over those eight libraries, **two** bodies were refused for being entered below the top, against 258,207 on `armeabi-v7a`. Two reasons. There is one instruction set, so the branch scan does not have to merge a Thumb pass with an ARM pass and does not invent targets; and the FDE describing a vacated range was already left in place rather than replaced, which is the fix `armeabi-v7a` needed and now has.

That scan also ended at the first word that would not decode, so it had not read all of a library with tables in its code. It reads to the end now. Over the 32 aarch64 libraries of the corpus that takes the refusals from 110 to 653, and 525 of them are in one library, `libsqlcipher.so`, where OpenSSL's tables decode as branches. No described function in that library really enters another below its top; the bodies are left alone because the scan cannot tell a table from code.

## i386

i386 needed no new engine. `.eh_frame` describes a function the same way at either width, the trampoline is the same five bytes of `jmp rel32`, and `.eh_frame_hdr` is built from four-byte entries on ELF32 and ELF64 alike. What it needed was for `ElfIndex` to read an ELF32 header, for `ElfWriter` to know that `R_386_RELATIVE` is 8 where `R_ARM_RELATIVE` is 23, and for one thing that does not exist on x86-64 at all.

### Finding out where you are

x86-64 has RIP-relative addressing: an instruction can name a nearby address directly, and moving it means fixing a displacement the instruction already carries. i386 has no such mode. A position-independent i386 function obtains its own address at run time and adds a link-time constant to reach the GOT, in one of two forms:

```
    call  __x86.get_pc_thunk.bx     # gcc: a four-byte function, `mov (%esp),%ebx; ret`
    add   $_GLOBAL_OFFSET_TABLE_, %ebx
```

```
    call  .L0$pb                    # clang: the call targets the next instruction,
.L0$pb:                             # so the pushed return address IS the program counter
    pop   %ebx
    add   $_GLOBAL_OFFSET_TABLE_, %ebx
```

Both leave the address of the instruction after the call in a register, then add a constant computed at link time from exactly that address. Move the body and the register holds an address too high by the distance moved, so the add yields the GOT plus that distance. Every global the function touches is then read from the wrong place.

The repair is one subtraction: the add's four-byte immediate becomes `imm - delta` -- but only when the address being computed lands outside the body. `call / pop / add` means "the address after the call, plus a constant". Outside the body that is an absolute address and has to be corrected for the move; inside it, it is a position within the function, a local table or label, which moved along with everything else, and correcting it would be the bug. After the add the register holds an absolute address, which does not care where the body sits — so the entire exposure is the window between obtaining the program counter and the add. The engine therefore requires the add to be the next instruction and refuses the body otherwise. Measured over five shipping i386 images, 8602 of 8617 bodies that do this have the add adjacent; 15 do not.

### Why this is not a structural question

Nothing in the output is wrong to look at. The call still targets the same place, the add is not a branch, and `verify_elf.py` reported every check passing on libconscrypt_jni with 5975 bodies relocated and the inline form unhandled — which is to say, with most of the library broken.

It was caught by measurement, not by inspection: counting which idiom each body uses showed 5467 of 6369 conscrypt bodies and 2618 of 2875 sqlcipher bodies using the inline form, in an engine that only recognised the thunk. The behavioural rig had not caught it either, because Debian builds `xz` and `liblzma` with gcc, which emits the form the engine already handled.

`binary_test/selftest_i386_pic.py` closes that gap. It assembles an i386 program whose every function obtains its own address the clang way, derives a pointer to its own message, and writes it; then it obfuscates the program and runs it. With the repair disabled the program writes nothing at all.

### Measured yields

| Library | Bodies relocated | Of eligible |
|---|---|---|
| `libconscrypt_jni.so` (Android x86) | 5975 | 6136 |
| `libsqlcipher.so` (Android x86) | 2700 | 2819 |
| `liblzma.so.5` (Debian i386) | 327 | 347 |
| `libjnidispatch.so` (Android x86) | 144 | 161 |
| `xz` (Debian i386) | 133 | 140 |

Both Debian images were exercised through nineteen workloads before and after, output and exit code compared byte for byte, running natively on an x86-64 kernel rather than under emulation. All nineteen were identical for the obfuscated library and again for the obfuscated executable.

## 32-bit MIPS

A sixth engine, `ObfuGuard/elf/elf_mips_junk.{h,cpp}`, covering the one Android ABI in the corpus that no engine read. It is the last machine among the 75 mobile libraries measured in `docs/testing.md` for which a complete engine was possible; what remains uncovered after it is three libraries whose contents are the reason, not their machine.

MIPS finds its functions where x86-64 does, in `.eh_frame`, so the index, the writer, the unwind rebuild and the trampoline bookkeeping are all shared. What is not shared is everything about what a moved instruction means.

### Why a moved body needs no repair to find the global pointer

Position-independent MIPS code reaches its globals through `$gp`, and a function builds `$gp` for itself out of `$t9` in its first three instructions:

```
lui   $gp, %hi(_gp_disp)
addiu $gp, $gp, %lo(_gp_disp)
addu  $gp, $gp, $t9
```

`_gp_disp` is a link-time constant: the distance from the function's own first byte to `_gp`. The caller is required to put the callee's address in `$t9` before transferring control, and the loader fills the GOT entry the caller reads. So after a move, the caller still loads the original address, still enters the trampoline with `$t9` holding it, and the three instructions still compute `_gp` — because `_gp_disp` was measured from the address `$t9` holds, which did not change.

This only holds while the trampoline leaves `$t9` alone. It is sixteen bytes and uses `$at`, the assembler's scratch register, which no ABI-conforming code expects to survive a call:

```
lui $at, %hi(new)
ori $at, $at, %lo(new)
jr  $at
nop
```

117 of the 161 functions in the MIPS library in the corpus build `$gp` this way in their first six instructions, and all 117 are among the bodies the engine moves.

### What a moved word can mean somewhere else

| Form | Carries | After a move |
|---|---|---|
| `beq`, `bne`, `b`, … | a signed 16-bit word distance, ±128 KB | correct as it stands if the target is inside the body; re-encoded if not; refused if the new distance does not fit |
| `j`, `jal` | 26 bits of word address, top four bits taken from the delay slot's own PC | correct as it stands, unless the move crossed a 256 MB boundary, which is refused |
| `jr`, `jalr` | a register | moved only through `$ra` (a return) or `$t9` (a call or tail-call); anything else is a dispatch whose table the engine cannot see, and is refused |

### What it does on a real library

`libjnidispatch.so` for `mips`, from the Java Native Access artifact on Maven Central, is the only 32-bit MIPS library in the corpus. It has 161 FDEs, all at least 16 bytes, median 108.

```
Relocated 152 of 160 eligible body/bodies.
Left alone (9): 7 with an indirect jump or a label table, 1 with a branch that no longer reaches, 1 entered below the first byte
```

`verify_mips.py` reads the output and reports `152 relocated bod(ies), 152 checked, 313 FDEs, 161 before; 1249 branch(es) inside a moved body, 0 leaving one, 0 j/jal`.

That last clause is the useful part, and it is why there is a synthetic test as well: the only real MIPS library available exercises neither re-encoding nor `j`, so a corpus run passing proves less than it appears to. `selftest_mips_synthetic.py` builds an image where half the functions leave through each form.

### mips64

The same engine, opened to the second width rather than copied. Everything it reasons about -- the branch forms, the jump region, which indirect jumps are safe, the `$t9` convention -- is identical at n64. Three things are not, and each needed a change somewhere else:

* The FDE's `initial_location` and `address_range` are eight signed bytes rather than four (`DW_EH_PE_pcrel_sdata8`), so `rebuild_unwind` learned to write both widths. All 149 FDEs in the mips64 library use it.
* `r_info` is packed unlike any other 64-bit machine: the symbol index in the low four bytes and three one-byte relocation types above it, the first of them in the highest byte. Reading the low byte -- what every other engine wants -- finds 0 on every entry and reports that nothing points anywhere. It is also `REL` and not `RELA` at this width, so the value the loader will bias sits at the address the entry names.
* The trampoline's add is `daddu`. `addu` adds the low 32 bits and sign-extends, which is the right answer exactly while every address fits in 32 bits, and silently the wrong one when it does not.

On `libjnidispatch.so` for `mips64`: **118 of 149 eligible bodies relocate**, and `verify_mips.py` passes all 118. The 31 left alone are 30 whose decode does not reach the end of the body and 1 whose branch would no longer reach. Unlike the 32-bit library, this one does exercise re-encoding: 652 branches inside a moved body and **2 that leave one**.

