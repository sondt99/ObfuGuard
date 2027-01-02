# FAQ and troubleshooting

## General

### What is ObfuGuard?

A post-link obfuscator with two modes — **control-flow flattening** and **junk + trampoline** relocation — behind eleven engines: two for Windows PE (x86-64 only), four for 64-bit ELF (x86-64 and aarch64, executables and `.so`), and five for 32-bit ELF -- both transforms on ARM (Android `armeabi-v7a`), on i386 and on MIPS. The ELF junk engine reads i386 as well as x86-64, because `.eh_frame` says the same thing at either width; flattening needed an engine of its own for each. A statically linked program is refused, having no `PT_GNU_EH_FRAME`.

What distinguishes it is that it will not emit a binary whose exception handling it has broken. Moving compiled code invalidates the x64 unwind data in `.pdata`; ObfuGuard classifies each function's `UNWIND_INFO` before touching it, skips what cannot be honoured at a new address, and rebuilds the exception directory for the bodies it does relocate.

On ELF the same rule runs against `.eh_frame`: each FDE is classified, a body with a personality routine is left alone, and a rebuilt `.eh_frame`/`.eh_frame_hdr` pair is written with `PT_GNU_EH_FRAME` repointed at it. An image with no `PT_GNU_EH_FRAME` is refused outright, because nothing would read the rebuilt table.

A **PDB** is preferred, because it supplies the function names the blacklist matches on. Without one, boundaries come from the exception directory instead.

### Will it make my software uncrackable?

No. It raises reverse-engineering cost. Determined analysts can still succeed. Treat it as one layer of a broader protection strategy.

### Will my program still work?

Usually yes for simple programs; not guaranteed for:

- Heavy SEH / C++ exceptions tied to original code layout  
- Self-checksum or self-modifying code  
- Absolute address tables that are not relocated  
- Jump tables inside functions (CFF skips these; still test)  

**Always** run your own tests after obfuscation.

### Can I apply CFF and junk to the same binary?

You can chain modes, but the second pass still needs accurate symbols/RVAs. A first-pass PE no longer has a matching PDB for the new layout. Prefer one mode per research experiment, or drive the second pass with known RVAs.

### Is Linux supported for the tool itself?

Yes. `CMakeLists.txt` builds the tool with g++ or clang, and CI proves it on every push rather than claiming it.

The one genuinely Windows-only dependency is DbgHelp, used by `pdbparser` to read PDBs. Off Windows that translation unit is excluded and function bounds come from the exception directory instead, so names are synthetic `sub_<rva>` and the name blacklist is inert there. The structural gates do not use names and are unaffected. PE mutation itself is byte manipulation and needs no Windows at all; the ELF engines run on either host.

---

## Modes and behavior

### Why is PE flattening 64-bit only?

The dispatcher and encoding assume x64 conventions (`rax`, RIP-relative patterns), and the frame slot it takes is described by an x64 `UNWIND_INFO`. A PE32 port would be a separate engine. On ELF, flattening is not 64-bit only: 32-bit ARM has an engine of its own.

### Why was 32-bit junk rejected?

That answer depends on which 32-bit image you mean.

A 32-bit **PE** is still refused. Function discovery and `pe64` require PE32+. The CLI used to print “32-bit detected” and then fail inside discovery; junk mode now fails early with a clear message. Full PE32 support needs a dedicated loader.

A 32-bit **ARM ELF** -- an Android `armeabi-v7a` library -- is not refused any more. Junk injection reads it, through `.ARM.exidx` rather than `.eh_frame`, because a shipping 32-bit ARM library does not have an `.eh_frame` worth reading: across 39 of them pulled from Maven Central, only two had a `PT_GNU_EH_FRAME` segment at all. See [junk-code-injection.md](junk-code-injection.md) for what the engine does and what it refuses.

A 32-bit **x86 ELF** goes through the junk engine that reads x86-64, because `.eh_frame` says the same things on both.

### Which 32-bit machines can be flattened?

All three: `armeabi-v7a`, `x86` and MIPS. Each needed a different answer to the same question, which is where the dispatcher keeps its state when there is no red zone to write to. ARM needs a register only between two blocks and takes the first that no block reads before writing it, MIPS uses `$at`, which its ABI reserves for the assembler, and i386 proves by liveness that a register is dead wherever any block begins, because it has neither.

Flattening still takes far fewer functions than junk injection does, and on i386 the reason is measurable: the bytes up to the last unwind rule are kept verbatim, and System V on i386 writes a rule for every argument pushed before every call, so that rule sits a median of 98 per cent of the way through the body. [control-flow-flattening.md](control-flow-flattening.md) has the counts and the reasons.

### Why does the tool leave so many armeabi-v7a functions alone?

For flattening, mostly because there is nothing to take apart: of the functions it leaves, about half have fewer than three blocks or fewer than sixteen bytes. After that come functions with an exception handler, whose table of landing pads counts from where the function was. [control-flow-flattening.md](control-flow-flattening.md#the-32-bit-arm-engine) has the counts over six libraries.

A few are left because nothing says whether they are ARM or Thumb. The `$a`/`$t` mapping symbols live in `.symtab`, which is stripped in 30 of 32 shipping libraries, and the low bit of a `.dynsym` FUNC value covers only exported symbols -- 20.7% of index entries across the corpus. Calls and pointers state the set of most of the rest, and a function between two of the same set is in that set too when it reads as code there. Where that fails the function is left alone, because guessing wrong here reinterprets the entire function rather than corrupting one pointer.

### Why are some functions not flattened?

- Blacklisted / CRT-like names  
- Too small  
- An indirect `jmp`, which is what a jump table looks like from inside the function  
- Unwind data that cannot be honoured at the new address, and no frame slot to take instead  
- Something else in the image referring to a byte inside the body rather than to its entry  
- A branch leaving the body that has no long form to widen into  
- Filter after discovery (v4.x no longer flattens every PDB symbol)  

### Why is the `.0Cff` section not always 10 MB?

Section size is **estimated** from filtered function sizes (with a hard cap at `CFF_SECTION_SIZE`). Older docs assumed a fixed 10 MB reservation.

### What is `.0Dev`?

A reserved name for entry-point related metadata / research stubs (`CFF_DEV_SECTION_NAME`). Encoding runs when `obfuscate_entry_point` is true.

### Which section do the relocated bodies go in?

One section for all of them, named `.og0` — or the first of `.og1`, `.og2` and so on that the image does not already have, so a second pass over the tool's own output gets a name of its own. One is enough because nothing reaches a body through its section.

Each body used to get a section named after it: the first four characters of the function and a number. Moving `DecryptPayload` left `.Decr12` in the section table, in the mode whose purpose is to make a body harder to find, and the number only ever kept the new names apart from each other — an input with a `.sub_1` of its own had the bodies written into it, over what it held.

### What does a move leave behind in the original code?

The five bytes of a `jmp rel32`, and nothing else.

The engine used to fill the rest of the function with instructions that do nothing, taking the length from the `RUNTIME_FUNCTION` entry. An entry's extent is no promise about what is inside it: a second function in the same range, with no entry of its own and reached only through a pointer in `.rdata`, is something no gate can see, because no branch leads to it. The fill erased it and the program crashed on the first call through that pointer. The ELF engines had already abandoned the same shape after finding `_dl_tlsdesc_undefweak` under one.

With the tail left alone, a base relocation landing in it is applied to bytes nothing reaches. One that touches the jump itself is another matter, because it sends every caller elsewhere when the image does not get its preferred base, so the engine asks about the jump's own five bytes whatever the gate policy says, and reports how many bodies it left alone for that.

### Does junk mode need the function's size?

Yes, and a body whose size is not known is not moved. The size used to default to zero, and zero meant copying up to the first `RET`, so a function with an early return lost everything after it.

### Why is junk injection faster than older versions?

Multi-function inject does **one** LIEF layout build for all new sections instead of rebuilding after every function.

---

## Blacklist

### How do I customize exclusions?

Edit or provide `blacklist_default.txt` (see [junk-code-injection.md](junk-code-injection.md)). Use `big:Symbol` for large-binary-only entries.

### Why was `sum_to_n` skipped in old builds?

A filter treated **any** underscore as dangerous. That is fixed: only **leading** `_` and backticks are heuristic skips.

---

## Build and run

### vcpkg install fails

```powershell
cd path\to\vcpkg
.\bootstrap-vcpkg.bat
.\vcpkg integrate install
.\vcpkg install "capstone[core,x86,arm,arm64,mips]:x64-windows" keystone:x64-windows lief:x64-windows asmjit:x64-windows zydis:x64-windows
```

### Missing headers / link errors

- Platform must be **x64**  
- Triplet must be **x64-windows**  
- Rebuild after `vcpkg integrate install`  

### Missing DLLs at runtime

Copy Capstone, Keystone, LIEF, AsmJit, Zydis (and fmt/spdlog if needed) next to `ObfuGuard.exe`.

### “PDB not found”

- Ensure `name.pdb` exists  
- Rebuild target with `/Zi`  
- Check CodeView path inside the PE  

### “Control Flow Flattening only supports 64-bit”

You passed a 32-bit PE. Rebuild the target as x64. On the PE side both modes need PE32+. ELF is not held to that: an Android `armeabi-v7a` library goes through both, and `x86` and MIPS through junk injection.

### “No eligible functions”

Everything was filtered (size/blacklist) or the PDB had no usable functions. Inspect symbols and blacklist.

### Section limit / few junk injections

A run adds one section for the bodies and one for the rebuilt exception directory, so the section count is a yes or no rather than a budget that caps how many functions may move. An image already close to `PE_MAX_SECTIONS` is refused outright; what reduces the count on an ordinary image is the safety gates, and the run prints what each of them refused.

### Antivirus alerts on output

New sections and trampolines look suspicious. Expected for research tools; whitelist lab machines if appropriate.

---

## Testing

### Scripts cannot find ObfuGuard

```powershell
$env:OBFUGUARD_EXE = "C:\path\to\ObfuGuard.exe"
python auto_test.py
```

### `match_check` fails on random programs

Programs that call `rand`/`time` without fixed seeds will differ. Exclude them or seed deterministically.

---

## Ethics and security

- Only obfuscate binaries you own or may modify.  
- Do not use ObfuGuard to hide malware.  
- Report tool vulnerabilities via [SECURITY.md](../SECURITY.md).  

---

## Still stuck?

1. Read [installation.md](installation.md) and [user-guide.md](user-guide.md)  
2. Check [CHANGELOG.md](../CHANGELOG.md) for behavior changes  
3. Open an issue on [github.com/sondt99/ObfuGuard](https://github.com/sondt99/ObfuGuard) with OS, VS version, sample type (x86/x64), and logs  
