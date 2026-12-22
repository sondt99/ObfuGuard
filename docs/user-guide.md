# User Guide

## Launch

From a directory that contains the tool and its DLLs:

```powershell
.\ObfuGuard.exe
```

```
========================================
         ObfuGuard Tool - sondt
========================================

Select obfuscation mode:
  1. Control Flow Flattening
  2. Insert Junk Code - Trampoline
  0. Exit
Enter your choice (0-2):
```

Paths may be entered with surrounding quotes (Windows drag-and-drop).

## Prerequisites for every run

1. **Input binary** — a 64-bit PE, or a 64-bit ELF (x86-64 or aarch64, executable or `.so`), that you are allowed to modify  
2. **PDB** — *optional, and only on the PE path.* With one, functions keep their real names and the name blacklist works. Without one, bounds come from the exception directory and names are synthetic `sub_<rva>`, so the blacklist matches nothing; every structural gate still applies, because none of them look at names  
3. **Architecture**  
   - PE: **x86-64 only**, both modes — a PE32 is rejected early  
   - ELF: **x86-64 and aarch64**, both modes; **32-bit ARM** (Android `armeabi-v7a`), junk injection only. A 32-bit x86 ELF is refused by name, flattening has no 32-bit engine on either machine, and a statically linked 64-bit program is refused for having no `PT_GNU_EH_FRAME`

## Mode 1 — Control Flow Flattening

### Steps

1. Select `1`.  
2. Enter the path to a **64-bit** PE, or to a 64-bit ELF. An ELF is routed to its own engine — aarch64 and x86-64 have separate ones — and writes `<stem>_cff<ext>` rather than `<stem>.cff.exe`. An ELF output carries the input's execute bits, so an executable in gives an executable out; a `0644` library stays `0644`.  
3. ObfuGuard will:
   - Detect architecture (rejects non-x64)  
   - Discover functions via `FunctionDiscovery`  
   - **Filter** CRT/runtime and tiny functions  
   - Reserve a **`.0Cff`** section sized from remaining code (capped; not always 10 MB)  
   - Flatten eligible functions; skip jump-table suspects  
   - Entry-point metadata encoding exists behind a flag the CLI passes as `false` (the custom entry stub is not wired)  
   - Write **`<stem>.cff.exe`** next to the input  

### Example

```
=== Control Flow Flattening Mode ===
Enter PE or ELF file path for CFF: C:\work\target.exe
Control Flow Flattening Mode: Detected 64-bit PE
Successfully analyzed 180 function(s) from the PDB.
Eligible for CFF after filtering: 42 function(s).
Safety gates (CFF): 38 of 42 function(s) remain.
Running Control Flow Flattening Mode (524288 byte section reservation)

Successfully control-flow-flattened 42 function(s).
Output saved to: C:\work\target.cff.exe
Control Flow Flattening mode completed in 0.85 seconds.
```

### What is skipped

Name and size filters run first:

- Functions on the blacklist (or with leading `_` / `` ` ``)  
- Functions smaller than the minimum size  

Then four structural gates, which reject far more and are the reason a run often reports a small fraction of what it analysed (`common/eligibility.cpp`):

- **Unwind class** — a function whose `UNWIND_INFO` cannot be honoured at a new address. For CFF this is the dominant refusal, unless the dispatcher's state fits in the frame the function already allocates (see `OBFUGUARD_CFF_FRAME`)  
- **Base relocations** — a body containing a relocation site, because nothing clones its `.reloc` entries  
- **Indirect `jmp`** — a jump table or a register tail call, whose destination cannot be rewritten. On PE the function is skipped; the ELF x86-64 engines recover the table instead and rebuild it  
- **Inbound non-entry branch** — something branches into the middle of the body, and only the entry keeps a trampoline  

Junk adds one more: a body past `MAX_FUNC_SCAN_SIZE` (8192 bytes) is refused up front, so it does not consume one of the section slots.

`OBFUGUARD_UNWIND_POLICY=permissive` disables the gates and prints a warning. It exists for measurement, not for shipping.

### Output artifacts

| Item | Description |
|------|-------------|
| `*.cff.exe` | Flattened PE |
| Section `.0Cff` | Relocated flattened code |
| `.text` stubs | `jmp` into `.0Cff` (+ pad bytes) |

## Mode 2 — Junk code + trampoline

### Steps

1. Select `2`.  
2. Enter the path to a 64-bit PE, or to a 64-bit ELF — the prompt reads `Enter input PE or ELF file path:`.  
3. Choose sub-mode:

```
Select injection mode:
  1. Auto-inject functions
  2. Manually choose multiple functions
Enter your choice (1 or 2):
```

### Auto (`1`)

1. Discover all PDB functions.  
2. Filter by size (min **`MIN_FUNCTION_SIZE`** = 5 bytes, in both the auto and manual paths) and blacklist.  
3. Sort by size descending.  
4. Inject until PE **section budget** is exhausted.  
5. Write **`<stem>.junk.exe`**.

### Manual (`2`)

1. Print a table: No. | RVA | PDB offset | Size | Name.  
2. Enter comma-separated numbers (e.g. `1,3,8`) or `0` to cancel.  
3. Re-filter selection (min size **5**).  
4. Inject with the same section-aware engine.

### Output artifacts

| Item | Description |
|------|-------------|
| `*.junk.exe` | Injected PE |
| New sections | One per injected function (short name derived from symbol) |
| Original RVA | Trampoline: `E9 rel32` first, then junk / multi-byte NOPs |

Batch layout: all new sections are created, **one** LIEF rebuild assigns VAs, then bodies are re-relocated and trampolines installed.

## Blacklist customization

Edit or place `blacklist_default.txt`:

```
# comment
mainCRTStartup
memcpy
big:std::filesystem::exists
```

- Plain lines → always excluded  
- `big:Name` → excluded only when the PE is larger than **350 KB**  
- Built-in defaults are **always** loaded. A blacklist file **adds** to them; it cannot remove an entry  

## Verifying results

### Functional

```powershell
# Prefer your real inputs; suite uses binary_test\input.txt when present
.\target.exe < input.txt > out_orig.txt
.\target.cff.exe < input.txt > out_cff.txt
fc out_orig.txt out_cff.txt
```

Automated suite: [testing.md](testing.md).

### Static (optional)

Load `*.cff.exe` / `*.junk.exe` in IDA/Ghidra and confirm:

- CFF: dispatcher loops and state compares  
- Junk: `jmp` at old RVA, body in a new section with extra neutral ops  

## Tips

| Tip | Why |
|-----|-----|
| Keep PDB next to EXE | Fastest symbol resolution |
| Prefer Release builds of targets | Smaller, fewer weird debug edges |
| Test after each mode | Obfuscation is never risk-free |
| Large apps + junk | Section limit caps inject count |
| Do not flatten untested third-party code | Always run regression tests |

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Success (or clean exit from menu `0`) |
| `1` | Validation error, no eligible functions, inject/CFF failure, invalid menu choice |

## Next

- Algorithms: [control-flow-flattening.md](control-flow-flattening.md), [junk-code-injection.md](junk-code-injection.md)  
- Internals: [architecture.md](architecture.md)  
- Problems: [faq.md](faq.md)
