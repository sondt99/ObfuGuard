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
  1. Obfuscate (flatten, then inject junk)
  0. Exit
Enter your choice (0-1):
```

Paths may be entered with surrounding quotes (Windows drag-and-drop).

The menu offers one thing because the two engines are not alternatives: an image that has been through both is what this is for, and which order to run them in is measured rather than chosen. Flattening first and then injecting leaves a program behaving exactly as it did; the other way round, the flattener refuses the image, because the junk engine leaves a branch where the prologue was.

Either engine can still be asked for alone, by name rather than from the menu:

```
ObfuGuard --obfuscate <file>    flatten, then inject junk     -> <stem>_obf<ext>
ObfuGuard --cff       <file>    flatten only                  -> <stem>_cff<ext>
ObfuGuard --junk      <file>    inject junk only              -> <stem>_junk<ext>
ObfuGuard --help
```

A combined run leaves one file: the intermediate is removed, because two would leave the question of which to ship. An earlier `_cff` of the same file is left as it was. If one engine refuses the image the other still runs, and only both refusing is a failure.

## Prerequisites for every run

1. **Input binary** — a 64-bit PE, or an ELF executable or `.so` for one of the machines below, that you are allowed to modify. ELF32 is not a bar in itself: i386, 32-bit ARM and MIPS32 all have engines  
2. **PDB** — *optional, and only on the PE path.* With one, functions keep their real names and the name blacklist works. Without one, bounds come from the exception directory and names are synthetic `sub_<rva>`, so the blacklist matches nothing; every structural gate still applies, because none of them look at names  
3. **Architecture**  
   - PE: **x86-64 only**, both modes — a PE32 is rejected early  
   - ELF: **x86-64, aarch64, 32-bit ARM** (Android `armeabi-v7a`), **i386 and MIPS**, all five in both modes. A program linked with `-static` is refused, because nothing in it would find a rebuilt unwind table; a static PIE is taken

## Control Flow Flattening, on its own

The menu runs both engines. To run this one alone, ask for it by name: `ObfuGuard --cff <file>`.

### Steps

1. Run `ObfuGuard --cff <file>`, or pick `1` at the menu to get this followed by the junk engine.  
2. The path is a **64-bit** PE, or to an ELF for x86-64, aarch64 or 32-bit ARM. An ELF is routed to the engine written for its machine — the three have nothing in common but the writer — and writes `<stem>_cff<ext>` rather than `<stem>.cff.exe`. An ELF output carries the input's execute bits, so an executable in gives an executable out; a `0644` library stays `0644`. A 32-bit ELF of any other machine is named and refused, with a line saying which transforms its machine does have.  
3. ObfuGuard will:
   - Detect architecture (rejects non-x64)  
   - Discover functions via `FunctionDiscovery`  
   - **Filter** CRT/runtime and tiny functions  
   - Reserve a **`.0Cff`** section sized from remaining code (capped; not always 10 MB)  
   - Flatten eligible functions, and leave where they are the ones it finds it cannot move, with a count per reason  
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
  - 4 skipped: unwind data cannot be honored at the new address
Running Control Flow Flattening Mode (524288 byte section reservation)

Successfully control-flow-flattened 38 function(s).
Output saved to: C:\work\target.cff.exe
Control Flow Flattening mode completed in 0.85 seconds.
```

### What is skipped

Name and size filters run first:

- Functions on the blacklist (or with leading `_` / `` ` ``)  
- Functions smaller than the minimum size  

Then the structural gates, which reject far more and are the reason a run often reports a small fraction of what it analysed. Each prints its own line, with a count (`common/eligibility.cpp`):

- **Unwind class** — a function whose `UNWIND_INFO` cannot be honoured at a new address. For CFF this is the dominant refusal, unless the dispatcher's state fits in the frame the function already allocates (see `OBFUGUARD_CFF_FRAME`). The run breaks this one down reason by reason, so the count is not one number for a dozen different problems  
- **Outside the code** — a body not wholly inside a section that holds code  
- **Described twice** — a function the exception directory gives two entries. Which of them describes it is not decided by the file, so it is left alone  
- **Not instructions** — a body that could not be read to its end  
- **Inbound non-entry branch** — something branches into the middle of the body, and only the entry keeps a jump  
- **Read, or pointed at, below the entry** — the same, for a RIP-relative operand rather than a branch. Both engines leave the original bytes where they are, so an operand naming them still works; it is the *body* that may not move  
- **Possibly either** — what a stretch of bytes that could not be read would say if an instruction began somewhere in it  
- **Indirect `jmp`** — a jump table or a register tail call, whose destination cannot be rewritten. On PE the function is skipped; the ELF x86-64 engines recover the table instead and rebuild it  
- **Base relocations** — a body containing a relocation site, because nothing clones its `.reloc` entries  

Junk adds one more: a body past `MAX_FUNC_SCAN_SIZE` (8192 bytes) is refused up front.

Where the gates let a function through and the engine then finds it cannot move it — a branch with no long form, an edit it cannot make — the function stays where it was, is counted by reason, and the run goes on.

`OBFUGUARD_UNWIND_POLICY=permissive` disables the gates and prints a warning. It exists for measurement, not for shipping.

### Output artifacts

| Item | Description |
|------|-------------|
| `*.cff.exe` | Flattened PE |
| Section `.0Cff` | Relocated flattened code |
| `.text` stubs | `jmp` into `.0Cff`, the bytes under it untouched |

## Junk code + trampoline, on its own

Likewise: `ObfuGuard --junk <file>`.

### Steps

1. Run `ObfuGuard --junk <file>`.  
2. The path is a 64-bit PE, or an ELF for x86-64, aarch64, 32-bit ARM, i386 or MIPS at either width.  
3. On a PE, choose which functions. A script can answer on standard input; with nothing there to read, every eligible function is taken. An ELF never reaches the question:

```
Select injection mode:
  1. Auto-inject functions
  2. Manually choose multiple functions
Enter your choice (1 or 2):
```

### Auto (`1`)

1. Discover all PDB functions.  
2. Filter by size (min **`MIN_FUNCTION_SIZE`** = 5 bytes, in both the auto and manual paths) and blacklist.  
3. Sort by size descending, ties broken on RVA so the list does not depend on the standard library.  
4. Move every body that passed the gates, all of them into one added section. The section count is a yes or no asked once, not a budget that decides how many functions may go: an image with no room for the body section and the rebuilt exception directory is refused outright.  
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
| New sections | `.og0` for every relocated body, plus `.0Pdata` for the rebuilt exception directory. `.og1`, `.og2` and so on where the image already holds the name |
| Original RVA | `E9 rel32`, five bytes, and nothing after it: the rest of the original body is left exactly as it was |

Batch layout: the section is created, **one** LIEF rebuild assigns VAs, then bodies are re-relocated and the jumps installed. What varies from run to run is the order of the copies inside the section, drawn from the seeded generator.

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
- Junk: a `jmp` at the old RVA, the original instructions still behind it, and the body itself in `.og0`  

## Tips

| Tip | Why |
|-----|-----|
| Keep PDB next to EXE | Fastest symbol resolution |
| Prefer Release builds of targets | Smaller, fewer weird debug edges |
| Test after each mode | Obfuscation is never risk-free |
| Large apps + junk | The gates, not the section count, decide how many bodies move; read the breakdown the run prints |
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
