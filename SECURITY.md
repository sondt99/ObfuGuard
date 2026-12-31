# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 4.2.x (latest) | :white_check_mark: |
| 4.1.x | :x: |
| 4.0.x | :x: |
| 3.0.x | :x: |
| 2.0.x | :x: |
| 1.0.x | :x: |

## Important Notice

ObfuGuard is a **binary obfuscation research tool**. It modifies Windows PE and Linux ELF binaries at the machine code level — PE on x86-64, ELF on x86-64 and aarch64, executables and shared libraries alike. Please be aware of the following:

- Only use ObfuGuard on binaries you own or have explicit permission to modify
- Obfuscated binaries may trigger antivirus/EDR false positives due to structural changes (new sections, relocated code, entry point modification)
- Do not use ObfuGuard to conceal malicious software. This tool is intended for legitimate software protection and academic research

## Reporting a Vulnerability

If you discover a security vulnerability in ObfuGuard, please report it responsibly:

1. **Email:** Contact the maintainer at the email listed in the GitHub profile [@sondt99](https://github.com/sondt99)
2. **GitHub Issues:** For non-sensitive bugs, open an issue at [github.com/sondt99/ObfuGuard/issues](https://github.com/sondt99/ObfuGuard/issues)

### What to include

- Description of the vulnerability
- Steps to reproduce
- Affected version(s)
- Potential impact

### Response Timeline

- **Acknowledgment:** Within 7 days
- **Assessment:** Within 14 days
- **Fix/Patch:** Depends on severity; critical issues will be prioritized

## Known Considerations

### Binary Integrity

ObfuGuard modifies binary structure extensively. The following changes are expected and not considered vulnerabilities.

**On PE:**

- New PE sections (`.0Cff` for flattened code, one `.og0` for every relocated body in junk mode, and `.0Pdata` for the rebuilt exception directory)
- A rewritten `IMAGE_DIRECTORY_ENTRY_EXCEPTION` and a zeroed `CheckSum`
- Relocated function code
- Increased binary size

The entry point is **not** currently modified: the encoding path exists but the CLI passes `obfuscate_entry_point = false` until the custom entry stub is wired. `.0Dev` is only ever *read* (it is recognised in existing input), never created.

**On ELF:**

- A new section holding the relocated or flattened code (`.text.unlikely` or `.text.cold`), appended past every existing one — nothing is moved and no existing offset is rewritten
- A rebuilt unwind pair, named after the sections they duplicate (`.eh_frame.1` and `.eh_frame_hdr.1`), with the image's `PT_GNU_EH_FRAME` repointed at the new header. The original `.eh_frame` is left in place and simply stops being the one the unwinder reads
- One added `PT_LOAD` segment, converted from a spare `PT_NOTE` entry so the program header table need not grow. Its alignment is taken from the image's own headers rather than assumed, so a device with 16 KB pages can still map the result
- In a shared library with no `PT_NOTE` to spend — what musl's toolchain and the BSD ones emit — the program header table is copied into the appended region instead and given its new entries there, plus a `PT_PHDR` when the image had none. `e_phoff` is then the one thing in the original headers that changes; the old table's bytes are left where they were, so no address the image mapped holds anything different. A program is refused rather than rewritten this way, because the kernel locates the table by file offset and cannot be told it moved
- A jump written over the start of each moved body, in the machine's own form: five bytes of `jmp rel32` on x86, four of `b` on aarch64 and on 32-bit ARM, and on MIPS four instructions that build the address in `$at` and jump through it. The rest of the original bytes are left untouched

### PDB File Handling

ObfuGuard loads PDB files using the Windows DbgHelp API. Only process PDB files from trusted sources, as malformed PDB files could potentially cause unexpected behavior.

### Third-party Dependencies

ObfuGuard depends on several third-party libraries. Security issues in these dependencies should be reported to their respective maintainers:

| Library | Repository |
|---------|-----------|
| Capstone | [github.com/capstone-engine/capstone](https://github.com/capstone-engine/capstone) |
| Keystone | [github.com/keystone-engine/keystone](https://github.com/keystone-engine/keystone) |
| LIEF | [github.com/lief-project/LIEF](https://github.com/lief-project/LIEF) |
| AsmJit | [github.com/asmjit/asmjit](https://github.com/asmjit/asmjit) |
| Zydis | [github.com/zyantific/zydis](https://github.com/zyantific/zydis) |
