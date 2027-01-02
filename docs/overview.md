# Overview

## What is ObfuGuard?

**ObfuGuard** is a **post-compilation** binary obfuscation tool for **Windows PE** and **ELF** images. It rewrites machine code in a finished executable so static analysis and decompilation become harder, while the program’s external behavior should stay the same.

It is **not** a source-level obfuscator. The input is a compiled binary: a PE executable, or an ELF executable or `.so`. A PE may come with its **`.pdb`**, which gives functions their real names; without one, bounds come from the exception directory.

Typical use: research, malware analysis education, and legitimate software protection experiments.

## Version context

Documentation describes the **v4.x** codebase:

- Shared `common/` discovery and filtering for both modes  
- Named constants, safer PE/PDB handling  
- Junk injection uses PDB sizes and a **batch** LIEF layout build  
- CFF only flattens **filtered** (non-CRT, large enough) functions  

See [../CHANGELOG.md](../CHANGELOG.md) for exact releases.

## Obfuscation modes

### 1. Control Flow Flattening (CFF)

- PE x86-64, and ELF on all five machines: x86-64, aarch64, 32-bit ARM, i386 and MIPS  
- Builds basic blocks, shuffles them, routes execution through a **dispatcher** driven by a state the engine has to find somewhere the unwind data does not describe -- a slot below `rsp` on x86-64, a register no block reads before writing it on aarch64 and 32-bit ARM, the ABI-reserved `$at` on MIPS, and on i386 a general register that liveness shows is dead wherever any block begins  
- Preserves CPU flags around blocks with `pushfq` / `popfq` (full 64-bit RFLAGS)  
- Relocates flattened code into a new section **`.0Cff`**  
- Leaves trampoline-style `jmp` stubs at original function starts  
- Skips functions that look like they use **jump tables**  

### 2. Junk code injection (trampoline)

- PE x86-64, and ELF on x86-64, i386, aarch64, 32-bit ARM and MIPS  
- Moves function bodies into a **new section**: one added PE section, or one appended ELF section  
- At the original entry: a jump to the new body, and nothing else. No junk is written there, on any machine: the entry has to stay flag-safe, so the jump is the first thing a caller executes. The form is the machine's own -- `jmp rel32` on x86, `B` or `B.W` or `LDR`+`ADD`+`BX` on 32-bit ARM, `B` on aarch64, `lui`/`ori`/`jr` on MIPS  
- The rest of the range the unwind entry describes is left byte for byte: that extent is no promise that one function lives in it  
- Relocates relative `call`/`jmp` and RIP-relative operands  
- **Auto** mode: all eligible functions (size + blacklist), largest first, section-limited  
- **Manual** mode: interactive multi-select by index  

## Pipelines

The two PE engines share one discovery path:

```
PE path
  → ObfuGuard::FunctionDiscovery   (pe64 + pdbparser)
  → ObfuGuard::FunctionFilter      (min size, blacklist, optional file)
  → ObfuGuard::apply_safety_gates  (unwind data, inbound branches,
                                    indirect jumps, base relocations)
  → mode-specific engine
  → output PE
```

The nine ELF engines have their own, and share none of the above — no PDB, no `pe64`, no `apply_safety_gates`:

```
ELF path
  → ObfuGuard::ElfIndex      (program headers, symbol table, and the bounds:
                              .eh_frame FDEs everywhere except 32-bit ARM,
                              which reads .ARM.exidx through PT_ARM_EXIDX)
  → ObfuGuard::ElfWriter     (append-only: new sections, PT_NOTE → PT_LOAD, a moved table, or the last segment grown)
  → elf_cff / elf_junk         (x86-64, and elf_i386_cff / elf_junk on i386)   or
    elf_arm64_cff / _junk      (aarch64, through the elf_arm64 instruction layer)   or
    elf_arm32_cff / _junk      (32-bit ARM, through elf_arm32 and elf_arm_exidx)   or
    elf_mips_cff / elf_mips_junk  (MIPS at both widths)
  → ObfuGuard::rebuild_unwind  (.eh_frame + .eh_frame_hdr beside the new code,
                              or .ARM.exidx on 32-bit ARM)
  → output ELF
```

Each ELF engine carries its own gates and reports its own count per refusal reason, so a run says not just how many bodies it left alone but why.

The PE safety gates reject functions that cannot be moved soundly regardless of their name or size — see [Safety gates](../README.md#safety-gates). They are the reason obfuscated coverage is lower than the filtered function count.

Both PE engines rebuild the exception directory after writing the output, so relocated bodies carry their own `RUNTIME_FUNCTION` entries. Flattening cannot carry prolog unwind codes over verbatim, so it instead keeps the dispatcher's state inside the frame the function already allocates and widens `UWOP_ALLOC_SMALL` to match; `OBFUGUARD_CFF_FRAME=0` restores the stricter rule, where only functions needing no unwind data at all are flattened.

| Filter rule | Behavior |
|-------------|----------|
| Min size | Below ~5–6 bytes → skip (no room for `jmp rel32`) |
| Leading `_` | Treated as internal/CRT-style → skip |
| Names with `` ` `` | MSVC specials / RTTI → skip |
| Named blacklist | CRT I/O, heap, locale, etc. (see `blacklist_default.txt`) |
| Large binary set | Extra names when PE size > 350 KB |

## Architecture support

| Feature | PE32 (x86) | PE32+ (x86-64) | ELF x86-64 | ELF aarch64 | ELF 32-bit ARM | ELF i386 | ELF MIPS |
|---|---|---|---|---|---|---|---|
| CFF | No | Yes | Yes | Yes | Yes | Yes | Yes |
| Junk + trampoline | No (blocked; needs PE32 discovery) | Yes | Yes | Yes | Yes | Yes | Yes |
| Shared libraries (`.so`) | — | — | Yes | Yes | Yes | Yes | Yes |
| Manual PE map (`pe64`) | No | Yes | — | — | — | — | — |
| LIEF PE rewrite | No | Junk path | — | — | — | — | — |

## Dependencies

| Library | Used by |
|---------|---------|
| [Zydis](https://github.com/zyantific/zydis) | PE CFF disassembly |
| [AsmJit](https://github.com/asmjit/asmjit) | CFF-related codegen support |
| [Capstone](https://github.com/capstone-engine/capstone) | PE junk disasm / reloc, and all nine ELF engines (x86-64 and i386, aarch64, 32-bit ARM, MIPS) |
| [Keystone](https://github.com/keystone-engine/keystone) | Junk assembly |
| [LIEF](https://github.com/lief-project/LIEF) | Junk PE rewrite |
| DbgHelp (Windows SDK) | PDB enumeration |

## What ObfuGuard is not

- Not a packer or crypter  
- Not a virtualization / VM-protect engine  
- Not an any-architecture tool. PE is x86-64 only; ELF is x86-64, aarch64, 32-bit ARM, i386 and MIPS, with both transforms on each  
- Not a tool for a program linked with `-static`: with no `PT_GNU_EH_FRAME` a rebuilt unwind table would be read by nothing, so such an image is refused rather than written without a usable description. A static PIE has one, and is taken  
- Not a whole-program transform. A body is moved or flattened only when every reference in it can be shown to still mean the same thing afterwards. On aarch64 the question that decides most of the remainder is where an indirect branch gets its address: proven to come from memory, or from a label inside the same body, it moves; unproven, it is left alone  
- Not a Mach-O tool, beyond three experimental scripts that take arm64 code only. They refuse a function that catches an exception or cleans up as one passes, and one described by an FDE, unless told that nothing in the program unwinds. What a full one would face is counted rather than guessed at: `binary_test/survey_macho.py` reads `__unwind_info`, and across 288 real arm64 images holding 495,087 functions, 77.8% carry a compact description that could be translated into the CFI the engines already write, against the 1.4% an `.eh_frame` reader sees. Of those, the ones in an image still holding room for a load command -- the rest cannot be given any after linking -- come to 76.3%. What a moved body is described by was the open question, and it is settled. It falls outside the range `__TEXT,__unwind_info` covers, in 258 of 258 images, and that table has a median of 12 bytes spare after it. The callback a JIT registers is never reached for it: Apple's libunwind consults that only after `_dyld_find_unwind_sections` has said no, and for an address inside a segment of a loaded image dyld says yes and hands over the image's own table. So the table is what has to change, and it can: its header holds offsets, nothing keeps them inside the section, and `macho_unwind.py` points them at a new table beside the moved code. CI throws through the result on a Mac. The same job shows the other route works for code no image owns: an exception is thrown through a copy in an anonymous mapping and caught, on the strength of CFI this tree emits.  
- Not a guarantee against skilled reverse engineers  

Always validate outputs with your own functional tests (see [testing.md](testing.md)).

## Author

Thai Son Dinh (**sondt**) — [github.com/sondt99](https://github.com/sondt99)
