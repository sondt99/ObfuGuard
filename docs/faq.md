# FAQ and troubleshooting

## General

### What is ObfuGuard?

A post-link obfuscator with two modes — **control-flow flattening** and **junk + trampoline** relocation — behind nine engines: two for Windows PE (x86-64 only), four for 64-bit ELF (x86-64 and aarch64, executables and `.so`), and three for 32-bit ELF -- both transforms on ARM (Android `armeabi-v7a`) and junk injection on MIPS. The ELF junk engine reads i386 as well as x86-64, because `.eh_frame` says the same thing at either width. A statically linked program is refused, having no `PT_GNU_EH_FRAME`, and flattening reads no 32-bit machine but ARM.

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

### Why is CFF 64-bit only?

The dispatcher and encoding assume x64 conventions (`rax`, RIP-relative patterns). A PE32 port would be a separate engine.

### Why was 32-bit junk rejected?

That answer depends on which 32-bit image you mean.

A 32-bit **PE** is still refused. Function discovery and `pe64` require PE32+. The CLI used to print “32-bit detected” and then fail inside discovery; junk mode now fails early with a clear message. Full PE32 support needs a dedicated loader.

A 32-bit **ARM ELF** -- an Android `armeabi-v7a` library -- is not refused any more. Junk injection reads it, through `.ARM.exidx` rather than `.eh_frame`, because a shipping 32-bit ARM library does not have an `.eh_frame` worth reading: across 39 of them pulled from Maven Central, only two had a `PT_GNU_EH_FRAME` segment at all. See [junk-code-injection.md](junk-code-injection.md) for what the engine does and what it refuses.

A 32-bit **x86 ELF** goes through the junk engine that reads x86-64, because `.eh_frame` says the same things on both.

### Which 32-bit machines can be flattened?

ARM and no other: `armeabi-v7a` has both transforms, `x86` and MIPS have junk injection only. Flattening emits new instructions rather than moving existing ones, and on a machine whose constants live in literal pools inside the functions being rewritten, that is a larger problem than relocating a body intact. It takes far fewer functions than junk injection does; [control-flow-flattening.md](control-flow-flattening.md) has the counts and the reasons.

### Why does the tool leave so many armeabi-v7a functions alone?

The commonest reason, by a distance, is that it could not establish whether a function is ARM or Thumb. Nothing in a stripped library states this outright: the `$a`/`$t` mapping symbols live in `.symtab`, which is stripped in 30 of 32 shipping libraries, and the low bit of a `.dynsym` FUNC value covers only exported symbols -- 20.7% of index entries across the corpus. For the rest the engine decodes the body both ways and accepts the answer only when exactly one decode consumes the whole body. When both work, it leaves the function alone rather than guess, because guessing wrong here reinterprets the entire function rather than corrupting one pointer.

### Why are some functions not flattened?

- Blacklisted / CRT-like names  
- Too small  
- Detected jump tables  
- Filter after discovery (v4.x no longer flattens every PDB symbol)  

### Why is the `.0Cff` section not always 10 MB?

Section size is **estimated** from filtered function sizes (with a hard cap at `CFF_SECTION_SIZE`). Older docs assumed a fixed 10 MB reservation.

### What is `.0Dev`?

A reserved name for entry-point related metadata / research stubs (`CFF_DEV_SECTION_NAME`). Encoding runs when `obfuscate_entry_point` is true.

### Why one PE section per junk function?

Simplifies relocation and trampolines. Cost: PE section count (~96). The tool auto-limits inject count.

### Why does junk prefer PDB size over first `ret`?

Early `return` paths leave more of the function after the first `ret`. Using PDB size avoids truncating multi-exit functions.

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
.\vcpkg install "capstone[core,x86,arm,arm64]:x64-windows" keystone:x64-windows lief:x64-windows asmjit:x64-windows zydis:x64-windows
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

Normal for large function counts. Prefer manual selection of critical functions or reduce inject set.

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
