# Changelog

All notable changes to ObfuGuard are documented in this file. Format follows [Semantic Versioning](https://semver.org/).

## [5.0.0] - 2027-01-02

ObfuGuard takes ELF now: executables and shared libraries for x86-64, aarch64, 32-bit ARM, i386 and little-endian MIPS, with both transforms on each, which covers every ABI Android has shipped. 4.2.0 took a Windows PE and nothing else. The tool builds and runs on Linux as well as on Windows, and either host takes both formats.

What changed for somebody who used 4.2.0: it is run with one option and one file, `--obfuscate`, `--cff` or `--junk`, and the menu has one entry, which flattens and then injects junk. A PDB is optional. The Visual Studio project is gone, and both hosts build with CMake. The junk engine writes one section named `.og0` where it used to write one for each function.

Known limits. On a PE the flattener takes about 12% of the functions, because of what Windows unwind data allows. What is for a machine other than x86 has been run under qemu and not on a phone. A program linked with `-static` and a 32-bit PE are refused. Mach-O is arm64 only and a set of experimental scripts, not part of the tool. Flattening costs time where a program spends it, from nothing to more than ten times as much, and it does not hide the original from somebody who writes a tool against it.

### Changed (no library under the GPL any more)

- **Keystone is gone.** It was the one dependency under GPLv2, and it wrote two things, both in the 32-bit ARM junk engine: the distance in a branch that leaves a body and the one in a load of a constant. Those are written here now, in the form the instruction has. Over every distance each form can hold, 131 million, Capstone reads back what was asked for and Keystone wrote the same bytes, except for `b<c>.w`, which it aimed four bytes too far and which agrees with GNU `as`. One function of `libconscrypt_jni.so` is taken that was not, because Keystone answers a wide load with a narrow one when the distance fits. The other outputs of six libraries in three modes are the same bytes.

- **`--junk` on a PE works from a script that gives it no input.** It asks which functions to take, and failed when there was nothing to read an answer from. It takes all of them now, as the other options always have.

- **An ARM program linked in the upper half of the address space had the branches inside its functions taken for branches out of them.** Capstone gives an address as a signed number, and the 32-bit ARM engines read it as it came. What they wrote worked, and went back into the original body at the first branch.

- **A release has a Linux archive, the licences of everything in it, and is tried before it is published.** `release.yml` had never run. Started by hand it builds both archives, unpacks them on machines that have nothing of the build on them, obfuscates a program with each and runs what comes out, the tool itself included, and touches no release. `--version` prints the version.

### Added (arm64 Mach-O, as experimental scripts)

- **`binary_test/macho_junk.py` scatters a body and `binary_test/macho_cff.py` flattens one.** Both take function starts from `LC_FUNCTION_STARTS`, write the new code into an `__OBFU` segment, and overwrite only the first instruction of the original, so anything that jumps into the middle of a body still finds it. The flattener's blocks are the original instructions in the original frame: nothing is pushed and no offset changes.

- **`binary_test/macho_obf.py` is both engines over one image, joined per function rather than run in turn.** Run in turn, the second script finds each flattened function's entry already replaced by a branch and scatters the dead original behind it, and it wants a second segment command out of header padding that is scarce enough for one. Here the flattener's output for a function is what the other engine scatters, in one segment. jq has 660 bodies flattened and scattered and 806 scattered only. `selftest_macho_obf.py` checks the scattering against the flattened code and the flattened code against the original, each with that engine's own checker.

- **What moves keeps its unwind description.** `__unwind_info` is a table of address ranges, code in a new segment is in none of them, and an exception thrown through such a body ended the process, so until now the engines refused nearly every function Apple's linker had described, which is nearly every function. The table cannot grow where it is: the median image has 12 bytes spare after it. It does not have to. The section is seven words of header, and the index, the pages and everything else are found through offsets that nothing keeps inside the section, so `macho_unwind.py` writes a whole new table in the new segment and points the seven words at it. No section moves and no load command is added. Over jq and eighteen libraries out of a Pillow wheel the combined mode now takes 16,607 bodies by default, 8,928 of them flattened, against 16,908 with `--move-unwinding`.

- **What is still refused by default is a body that catches or cleans up, and one described by an FDE.** The first has a table of landing pads counted from where it was. So fd, which is Rust, gives 394 bodies, 179 of them flattened, by default and 2,721, 2,234 of them flattened, with `--move-unwinding`, and its output in that mode is right only until the first panic. ripgrep cannot be written at all: with the `LC_UUID` dyld insists on it is 24 bytes short of room for a segment command.

- **The number of the next block does not have to survive anything, and seeing that took the flattener from 1,781 bodies to 8,928.** It was kept on the stack because no register both survives a call and is free to take. But a block ends by writing the number and branching to the dispatcher, and there is no call between the two: a register that is nobody's for that long is enough, and inside the block it is the function's again. So it travels in x16, or in x17 or one of the temporaries when x16 is carrying something from one block to another, and the sixteen bytes of stack are gone with everything that made room for them. A body no longer needs a constant frame, which most do not have. The dispatcher counts the number down with `sub` and branches with `cbz` instead of comparing, because neither touches the flags, so a body that compares once and branches twice is not refused either.

- **`selftest_macho_unwind.py` looks addresses up the way libunwind does**, with its two binary searches and its exact match for a data area, for every range the linker described and every instruction that moved. On the macOS runner a C++ program throws through functions that were scattered, flattened and both, and prints what it printed. With the linker's own table put back it dies, and with a dispatcher that recognises no number it dies, so both the table and the flattened code are what is being run.

- **The first version looked an address up in that table by exact match, and the linker folds neighbours with the same encoding into one entry.** It reported 1,039 bodies of jq and 171 of fd as safe to move. All 1,039 and 170 of the 171 were described by the entry below them.

- **The first version of the flattener miscompiled 8 of the 173 bodies it took from jq, and its checker passed all of them.** The dispatcher compares, so it overwrites the flags, and it carries the block number in x16; four bodies took their flags from the far side of it and four used x16 or x17 themselves. The checker had been told to compare instructions and was not asked what the dispatcher destroys. Both are refused now, the checker looks for both, and it also checks where each block goes next, which it had claimed to do and did only for a conditional's fallthrough.

- **The second version kept the block number at the bottom of the frame, which is where an argument passed on the stack goes.** Everything the function addressed from sp was moved up by sixteen to make room, and its callees were not told: on Darwin every variadic argument is passed at `[sp]`, so `printf("%ld", n)` from a flattened body printed a block number. At least 16 of the 481 bodies it took from jq did that before a call to an import. Every instruction was right, the checker said so, and the program under qemu said so too, because Linux passes those arguments in registers. A third version moved the number between the locals and the saved registers, and had to read every callee for what it might count from there. Nothing in the frame moves now.

- **Code the compiler outlined takes things from its caller that no calling convention mentions.** Trying the flattener on libraries other than jq found it: in libavif 99 of 222 flattened bodies called outlined code that reads the caller's frame, and both libavif and harfbuzz have some that reads the caller's flags. With the frame and the flags left alone only registers remain, so what a body calls is read for the register the number would travel in, and a temporary is not taken where an import could be handed it: `_objc_retain_x10` is one.

- **`binary_test/selftest_macho_engines_run.py` runs what they emit.** It applies the same two functions to an aarch64 Linux program and runs it under qemu at four optimisation levels. It then switches off five rules in turn -- leaving the flags alone, what a block needs from the last one, what callees take, what a call leaves alone, and the relocation of what counts from the pc -- and each has to break the program. The macOS job covers what this cannot: the segment, the signature, the loader, the unwinder, and arguments passed the way Darwin passes them. `--reclaim` used to give up `LC_UUID`, and only starting the result showed that dyld will not run an executable without one.

### Changed (the 32-bit ARM ELF engines are new)

- **The flattener takes 31,882 functions out of six Android libraries, where the old one took 35.** It wanted a register the whole body leaves alone and refused every `adr`, every `it` block and every switch. The number of the next block now travels in the first register no dispatched block reads before writing it, as on aarch64, and a block that wants the flags from the one before is written out behind it, because there is nothing in Thumb that compares without them. The frame does not change, which ARM EHABI could not have described.

- **The unwind index says where unwinding changes, not where functions begin.** The linker folds neighbours that unwind alike into one entry, and both engines took an entry for a function. They look for the functions inside one now, from symbols, pointers and calls, which also say which instruction set each is in. The junk engine moves 38,773 functions of the same six files where it moved 19,702.

- **`verify_arm32_cff.py` reads every flattened body against its original**, down every path, sharing no code with the engine: 2.23 million instructions over the six libraries, none wrong, and the junk and the combined output of all six pass `verify_arm32.py`. `selftest_arm32_shapes.py` writes twenty shapes by hand in both instruction sets, and damages the output in 46 ways that have to be noticed. `sweep_arm32.py` builds with clang as well as gcc, puts a small interpreter into every program, and runs all three modes. It runs under qemu; none of it has been on a phone.

- **Two ways the new flattener was wrong, both before it was released.** It took every jump through a register for a return, so an interpreter built on `goto *table[op]` lost what it kept in `r12`, and crashed. And it took a `tbh` whose table another register points at for one as well, when where a `tbh` goes is measured from itself: one function of `libjingle_peerconnection_so.so`, found by reading the library back. The first is asked about now and the second refused, and both are in the gate.

- **The jump to a body more than sixteen megabytes away goes through `r12`, and a body that is handed something in `r12` is left alone when it would need that one.** The junk engine did not ask.

- **`--obfuscate` deleted the `_cff` file an earlier `--cff` had left.** It is put aside and put back. And an ELF program whose only note segment is spent can be processed again: the last segment this tool added is made longer instead.

- **The junk engine moved glibc's `_start` and every program built with Ubuntu's cross compiler crashed before `main`.** That `_start` takes the address of a constant with a two-byte `adr` and adds the constant to it, and a copy carried along the body next to its own bytes makes that a different sum. It was never reached before, because the index entry it shares began somewhere else. A body that counts with such an address is left alone now: one function less in hermes, one in realm and three in jingle, and none in the other three. CI found it. The gates here had only ever been given one cross toolchain, with another libc; `verify_arm32.py` did not see it either, and asks now.

### Changed (the Linux job can be run before anything is pushed)

- **`python3 .github/ci_local.py` runs the Linux job of `ci.yml` in a container**, reading the steps out of that file, so there is no second list to keep up. Steps that do not depend on each other run even when one before them failed, where eleven used to be skipped behind the first red one, and the job that compares the two hosts is not started when one of them is red, instead of failing for want of a file.

### Fixed (what the README said and what the tool does)

- **The published build would have refused every MIPS image.** `release.yml` built capstone without `mips`, and so did anybody who followed the README. Both name it now.

- **The README was read against the tool, line by line.** The example run was from a flattener that took 195 functions of `libconscrypt_jni.so` where the one here takes 2,505. It gave the last release credit for ELF engines that are newer than it, said that statically linked programs are refused when a static PIE is not, left out that an ELF run without `OBFUGUARD_SEED` shuffles the same way every time, and its table of results was older than four of the engines. The Windows scripts looked for the tool in `x64\Release`, where the removed Visual Studio project used to put it.

### Fixed (half of the Linux job was building what it had and testing the same file four times)

- **The vcpkg cache was found and never used.** A package is stored under a hash of everything that went into it, vcpkg's own scripts among them, and CI cloned whatever vcpkg was that day. The key did not say so: it matched, none of the sixteen packages did, all were built again, and nothing was saved because the key was there. Nine minutes of every run. vcpkg is pinned now and the pin is in the key.

- **`sweep_elf.py` went through one program four times.** Where coreutils is one binary under many names, `echo`, `head`, `wc` and `sort` are the same eleven megabytes. Programs are told apart by the file, both engines are swept, where only the junk engine was, and several go through at once.

### Changed (the aarch64 ELF flattener is a new engine)

- **It takes 19,988 of the 33,026 functions in nine Android arm64 libraries, where the old one took 6,831.** That is 98% of the functions with three blocks or more, sixteen bytes or more and no exception handler. The state is no longer promised `x16` and the flags `x17` for the length of a body: a block writes the number of the next one and branches, nothing runs in between, so the first of eight temporaries that no block reads before writing it will do, and the dispatcher counts down with `sub` and `cbz`, which leave the flags alone.

- **A function that ends in a call is not one that runs off its end.** With a stack protector the last instruction is `bl __stack_chk_fail`, which is how 5,648 of the 5,896 functions of one `libsqlcipher.so` end, and all of them were refused for it. Conditional branches out of a body, a cold part that jumps back into the middle, `adr` and constants standing between the blocks are taken as well.

- **A switch is not a reason to refuse a body, and is not rebuilt either.** The old bytes stay, all but the jump at the top and a branch at the start of each block something may still arrive at, so the table goes on naming the old addresses, the case runs there, and the next block brings it back. What that costs is written down in [control-flow-flattening.md](docs/control-flow-flattening.md#the-aarch64-engine): the case itself stays readable.

- **`verify_arm64_cff.py` reads every flattened body against its original**, side by side from the entry down every path, sharing no code with the engine and asking it for no map: the same instructions, the same conditions, a dispatcher that knows every state, a register nobody reads after a dispatcher has had it, and the same unwind rules at every instruction. `selftest_arm64_cff.py` writes by hand the twelve shapes that decide whether this is right, wants all twelve taken, and damages the output in twelve ways the reader has to notice. `sweep_aarch64.py` now reads each of its sixty programs as well as running it.

- **Rules were carried into bytes an engine wrote itself.** A dispatcher or a transition was described with whatever rules the original had for the instructions after the point it was given the state of, so an unwinder stopping there could be told of a frame one instruction too early. All four ELF flatteners describe their own bytes as one state now.

### Fixed (the per-function benchmark measured the jump an engine leaves behind, not the function)

- **Flattening was reported to make complexity fall by two thirds. It raises it, in 23,306 of 23,308 functions.** `benchmark_functions.py` matched functions by name and measured what the name pointed at, and for a function an engine has taken that is one jump to somewhere else. The suite then called these functions degraded, said 84.7% to 97.2% of what the engines changed had defeated recovery, and explained it with a claim that angr stops at the dispatcher, which it does not. 99% of the rows behind those percentages were the one jump. The jump is followed now, functions are matched by address, and a function that angr cannot follow is counted apart.

- **Over 67 images and 174,861 functions, the median flattened function goes from a cyclomatic complexity of 4 to 10, and the sum over all of them to 2.73 times what it was.** The junk engine leaves the number where it was in 84,279 of 84,315 functions, as unconditional jumps must; the whole-image number that used to be in the table rose for it only because it counted the dead original too, and it is out of the table. The combined mode has the flattener's effect on what it flattens.

- **The table has arm64 Mach-O in it**, nineteen images, from the scripts' default mode, and every row now says how many functions the technique took out of how many it was asked about. On 32-bit ARM the flattener takes 19 of 22,430.

### Changed (one option, because the two engines were never alternatives)

- **The menu offered a choice nobody should have been making.** Flattening and junk injection are not two ways of doing one thing; an image that has been through both is what this tool is for, and `chain_corpus.py` has been chaining them over the PE corpus in CI, in both orders, for as long as it has existed. The menu is now `1. Obfuscate`, which flattens and then injects, and leaves one file: `<stem>_obf<ext>` on ELF, `<stem>.obf.exe` on PE. The intermediate is removed, because two files would leave the question of which to ship.

- **Which order, measured rather than chosen.** Forty x86-64 programs were copied, rewritten and then run and compared against the original byte for byte. **Flattening and then injecting left 38 of them behaving exactly as they had, and refused the other two outright; asking for them the other way round, the flattener refused all forty.** The reason is not subtle once seen: the junk engine leaves a trampoline at a body's old address, so the prologue now ends in a branch, which is the one shape the flattener will not take. On `libhermesvm.so` for arm64 the same asymmetry is a count rather than a refusal -- **flattening first keeps 789 flattened bodies and costs the junk engine 68 of its 3,704, while going the other way turns 789 into 242**, with 2,841 bodies newly reported as branching out of the prologue.

- **The first version of that measurement said 14 of the 40 behaved differently, and it was wrong.** Every one of the differences was one to three bytes of stderr. binutils print `argv[0]` into their usage text, and the two copies were run by full path out of directories named `plain` and `work` -- five characters against four. Run as `./name` from each directory, so `argv[0]` is the same string both times, the 14 become 0. Copying under one basename into two directories, which is what `sweep_elf.py` does and documents, is not enough on its own.

- **Both engines are still reachable one at a time, by name rather than from the menu.** `--cff <file>`, `--junk <file>`, `--obfuscate <file>` and `--help`; `main` takes arguments now, where it took none. This is what the test suite uses: 45 call sites across 30 files fed `1` or `2` into the menu on standard input, and a suite that can only ask for both engines at once cannot say which of them broke when CI goes red. `--junk` still reads standard input because on PE there is one question left -- inject into every eligible function, or pick by hand -- and an ELF never reaches it.

- **A combined run where one engine refuses is not a failure.** A refusal with a stated reason is a correct answer, and the other engine may still have something to say: `libhermesvm.so` for armeabi-v7a is refused by the flattener and taken by the junk engine. Only both refusing is a failure. **`binary_test/selftest_obfuscate_both.py`** is the gate: it reads the two counts out of the output and checks that the flattener's line comes first, that one file is left and the intermediate is gone, and that the program prints what it printed -- a combined mode that quietly ran one engine would pass every other check.

- **The combined mode looked for the flattener's output under the wrong name on PE, and that failure was silent.** The engines name their outputs differently by format -- `t_cff.so` against `t.cff.exe` -- because each knows which format it writes for. The combined mode is the one caller that does not, and with the ELF suffix hardcoded it would have found nothing on PE, reported that the flattener produced nothing, and handed the junk engine the original image. It asks which format it has now.

### Added (two decompilers, two Windows shapes, and a verifier that was asking the wrong question)

- **Two decompilers agree that flattened code is harder to read. Ghidra, pooled over a static-PIE x86-64 ELF and a Windows PE: median C lines per function 43.0 to 95.5, median cyclomatic complexity 6.0 to 10.0, functions holding a dispatcher loop 32 to 1,205, and the decompiler itself spent 1.85x as long.** On `jq-windows-amd64.exe` alone the dispatcher count goes 15 to 840.

- **`binary_test/ida/measure_ida.py` asks IDA Pro the same question, because a number only one tool produces is a fact about that tool.** Over the static-PIE x86-64 pair: **median C lines 45.0 to 61.0, median cyclomatic complexity 4.0 to 8.0, functions found 1,105 to 2,406, decompile time 44.1s to 73.2s.** It writes the same JSON as the Ghidra side field for field and imports that driver's aggregation rather than restating it, so the two cannot drift into measuring different things and then be put in one table. The two disagree on magnitude and agree on direction, which is the point of running both.

- **Three ways driving IDA headless returns a wrong answer instead of an error**, each now checked rather than hoped for: IDAPython does not load without its libpython preloaded and `idat64` still exits 0 having measured nothing; `-L` leaves the previous run's log in place when a run dies early, so a stale success line reads as a fresh one -- which cost an afternoon here; and IDA asks a Hex-Rays server about the functions it is looking at, which the driver now refuses to let succeed.

- **`binary_test/selftest_windows_cases.py`: two shapes the console-output comparison cannot reach, on a real Windows guest.** A program whose work is in its DLLs, and a program with a window. Wine is not the loader being tested, and nothing is compiled in the guest -- it runs binaries, which is all that is wanted from it.

- **A program whose work is in its DLLs: the embeddable Python distribution, 31 PE files of which 21 are extension DLLs that `import` loads through LoadLibrary.** 30 obfuscated, `python3.dll` refused for being export forwarders with no code. **All 13 probes answered identically, the subprocess launch included, and the package ran 2.56x slower at 41.9% larger.** Exports came through intact: 1,699 exported names, **not one RVA moved**, and the 211 that do not point at executable code are Python's type objects, which were data exports before the tool ever saw the file.

- **A program with a window: Notepad++ portable, 7 PE files, none refused, 40.0% larger.** A GUI program whose plugin DLL failed to load keeps running and shows a window anyway, so the window is not the test: the list of modules the process actually mapped is, compared against the same list from the unobfuscated run. Every one of our four loaded modules loaded in both builds.

### Fixed (the corpus was asking the wrong verifier, again)

- **Two MIPS libraries were reported broken by a verifier that holds a moved body to being a byte-for-byte copy of the one it came from.** That is what the junk engine produces and what the flattener does not. `verify_mips.py` read the three bodies CFF moved and flattened in jna's `mips` and `mips64` `libjnidispatch.so`, found their new FDEs covering more than the originals -- **700 bytes against 420, because a flattened body is bigger** -- and called the pair broken. `verify_mips_cff.py`, which already existed, **passes every check on both files**. The engines were right and `mobile_corpus.py` was asking the wrong one. This is the same mistake the file already carried a paragraph about having made on 32-bit ARM; MIPS splits the same way and had not been given the same treatment. With the right verifier the corpus is **223 of 223**.

### Removed (the Visual Studio project, and the gate that existed because there were two of them)

- **`ObfuGuard.sln` and `ObfuGuard/ObfuGuard.vcxproj` are gone; Windows builds with CMake,** the way Linux and macOS already did. All three workflows configure with `-A x64` and the vcpkg toolchain file and build `--config Release`, so the output moved from `x64/Release/` to `build/Release/` in thirty-seven places.

- **`vcpkg integrate install` went with them.** It writes a user-wide props file that MSBuild reads to find headers, and this repository once had a workflow that failed every run for want of it. The CMake toolchain file passes those paths directly, so the step has nothing left to do.

- **`selftest_build_parity.py` is gone, and that is the point of the change rather than a casualty of it.** It existed because two build systems kept two lists of sources: the ARM32 engine was added to `CMakeLists.txt` and not to the project file, built clean on Linux, passed every gate, ran against three dozen shipping libraries, and then failed to link on Windows with `LNK2001: unresolved external symbol ... elf_arm32_inject_junk`. One build system is one list, and that whole class of defect stops being possible rather than being caught.

### Fixed (one compare cannot bound two switches, and the engines were letting it)

- **The junk engine made `/usr/bin/xz` crash.** Not refuse it, not garble a report: produce a binary that ran, compressed nothing, and jumped to an address in no mapping the process owned. Fourteen other system binaries came through byte-identical, which is what made it worth chasing rather than shrugging at.

- **Where a switch table ends is written nowhere,** so it is read back from the range check the compiler emitted before the dispatch, found by scanning back from the `lea` that loads the base. With one switch in a body that is sound. With two, the scan can walk past the compare guarding this dispatch and settle on the one guarding the other. xz has such a body: **both dispatches took their count from the same `cmp` at 0xe1c6, so both tables were written 36 entries long against an original running to 75.** The program worked until an input drove the second dispatch to index 51, which read fill and jumped.

- **Nothing downstream could notice.** The copied prefix is perfectly good; the structural verifier walks the copy until an entry stops landing on an instruction, which is exactly where the copy ends. `verify_elf.py` passed that binary with eleven checks green, including "switch tables in relocated code: 5, cases: 97" -- of which 72 cases were the two truncated tables.

- **Both engines now refuse a body whose dispatches rest on one compare,** or whose recovered tables overlap, rather than guess which compare belongs to which. The cost on xz is one body out of 83, and the 72 phantom cases go with it. The flattener carried the same exposure for the same reason and got the same rule.

- **Honest about the gate.** `selftest_elf_jumptable.py` gained a function with two dense switches of equal case count, exercised over every case and past both ends, which raises each shape from one table and 30 cases to three and 110. It does **not** reproduce the xz ambiguity: GCC gives those two switches distinct compares and the scan resolves them correctly. It is added coverage, not a regression test for this fault, and a verifier check was written for it and then removed -- from two static images, a table of thirty copied whole and a table of seventy-five copied to thirty-six are indistinguishable, so the check could only have been a guess dressed as a gate.

### Fixed (the Mach-O writer refused every real image, for two reasons, both of them fixable)

- **`macho_segment.py` stopped on `LC_LOAD_DYLINKER` and so refused all three non-Go arm64 images measured.** jq, fd and ripgrep for macOS every one of them. `0x0E` is a `dylinker_command`: a cmd, a cmdsize, and an `lc_str` counted from the start of the load command rather than from the start of the file -- the same shape as `LC_LOAD_DYLIB`, which was already in the table of commands that need nothing doing to them. The refusal was right in kind, since an unknown command might name a file position, and wrong in fact. With `0x0E` and its `LC_ID_DYLINKER` twin listed, **jq takes a segment: 841,504 bytes to 907,040.**

- **The other two stopped for want of eighty-eight bytes while carrying a hundred and twenty they do not need.** A segment command with one section is 152 bytes and has to go in the padding after the load commands, which is settled when the image is linked: fd has 104 bytes of it and ripgrep 64. But both carry `LC_UUID`, `LC_SOURCE_VERSION`, `LC_FUNCTION_STARTS`, `LC_DATA_IN_CODE` and `LC_CODE_SIGNATURE`, which are read by debuggers, by dsymutil, or by nothing -- and the signature is invalidated by the first byte written in any case. `--reclaim` gives them up, and **all three images take a segment where one did.** `LC_BUILD_VERSION` is deliberately kept: it names the platform and the minimum OS, and the loader reads both.

- **Checked rather than assumed, on the three real images:** `__TEXT` unmoved, a 65,536-byte `__OBFU` segment added, `__LINKEDIT` moved by exactly that with its address agreeing, no segment overlapping another, and `__LINKEDIT` still reaching the end of the file. The gate covers the same thing on a built image and was mutation-verified: leaving the signature command in place, closing the freed gap so section content moves, failing to decrement `ncmds`, and asking for a reclaim that does not happen -- four faults, four caught.

- **This is the writing half, and it is worth saying plainly that there is still no Mach-O engine.** Nothing yet finds bodies, flattens them and puts them in that segment. What the two halves now say together is that the obstacles are known and countable rather than open: reading covers about 99.9% of functions once the compact-unwind translation is added to the FDEs already read, writing works on every real image tried, and re-signing ad-hoc is a documented format computable off macOS rather than a step that needs Apple's tools.

### Added (what a Mach-O engine would face, counted before one is written)

- **Ported by swapping the container writer alone, this tool would find almost nothing on Mach-O.** Every engine here finds the bodies it may move through the FDEs of a DWARF unwind table, and on Mach-O that table is nearly empty by design: Apple's linker writes `__TEXT,__unwind_info`, a compact table with about thirty-two bits a function, and emits an FDE only for the bodies compact cannot describe. **Measured over 288 real arm64 images holding 495,087 functions: 7,043 FDEs. An `.eh_frame` reader finds 1.4% of the image.**

- **`binary_test/survey_macho.py` counts what is actually there.** Reading `__unwind_info` the way the system unwinder does and decoding each compact encoding: 54.3% of those functions are in FRAME mode and 23.5% in FRAMELESS, both of which carry everything a DWARF CFI program needs. **77.8% could be described, against the 1.4% an `.eh_frame` reader sees.** Of the rest, 2.3% carry no unwind information at all and 18.5% are in images that ship no `__unwind_info` section.

- **Two claims about machine code, and what checks them.** Every entry whose mode is DWARF names an FDE, so the count of those entries and the count of FDEs are read from two unrelated structures and must agree: over the corpus they do, **339 against 339, in every file**. And an entry in FRAME mode says which callee-saved pairs a body keeps and, by the convention the unwinder implements, at what displacement from the CFA -- which is checkable against the body itself. `--check` disassembles each prologue and compares. **Over 4,868 bodies where the prologue stores something this can see, not one displacement disagreed.** The remainder are bodies whose prologue was outlined into a shared helper, so there is nothing at the address to compare.

- **The translation is emitted as real DWARF CFI, and read back by something that did not write it.** `survey_macho.py` now turns a compact encoding into the CFI instruction stream an FDE would carry, and `binary_test/selftest_macho_cfi.py` wraps that stream in a CIE and an FDE and hands it to pyelftools, which shares no code with the emitter. The expected register tables in that gate are **literals written out by hand**, three of them taken from named bodies in libgit2, so nothing there asks the code under test what the answer should be. It needs no Mach-O image and no corpus, so it runs on CI.

- **The frameless rule came off the machine code, not off a description of it.** libunwind's own header, read second-hand, puts the first saved register at the stack pointer plus the frame size -- which is above the CFA, where nothing can be. Three real bodies say otherwise and agree with each other: libgit2 at `0x1cb48`, `0xc8378` and `0x19a48` put the first register of each pair at **CFA - 8 - 16i** and the second at **CFA - 16 - 16i**, exactly sixteen higher than under a frame pointer, which is the frame record a frameless body does not have.

- **Verified by mutation, after the first version of the gate failed that test.** It had compared what came back against the same functions it was testing, and taken the data alignment factor from the module under test, so three of five deliberate faults cancelled themselves out and passed. With the tables and the alignment factor written out independently, all seven fail it: a wrong data alignment factor, the short `DW_CFA_offset` opcode used for a register above 63, a frameless body given a frame-pointer body's displacements, pairs numbered by which pair they are rather than by how many precede them, a CFA at the frame pointer rather than sixteen past it, a missing `DW_CFA_same_value` for the return address, and a wrong DWARF number for `d8`.

### Added (somewhere for a Mach-O engine to put what it writes)

- **`binary_test/macho_segment.py` adds a segment to a real signed Mach-O, and 266 of the 288 images take it.** The other 22 are refused with the reason: the padding a load command needs is reserved when the image is linked, which is what `-headerpad_max_install_names` asks for, so a tool cannot supply it afterwards. Every one of the 266 reads back identically to the original -- function starts, the whole compact unwind table, every symbol name and value, and the `__text` section -- through code paths that each depend on an offset the writer had to move.

- **The design in the previous entry was wrong, and the corpus said so.** It said a new segment could go past `__LINKEDIT` and move nothing. A code signature has to end at the end of the file, and all 287 signed images do exactly that, so anything appended past `__LINKEDIT` lands after the signature. The segment goes immediately *below* `__LINKEDIT` instead, which means `__LINKEDIT` moves and every load command that names a position inside it moves too: both symbol table offsets, all five `LC_DYLD_INFO_ONLY` offsets, the six in `LC_DYSYMTAB`, and each `linkedit_data_command`. No address any body could reference changes, which is the property that makes the result checkable.

- A load command that this does not recognise is a refusal rather than a guess, because a command carrying a `__LINKEDIT` offset that nothing moved would be left pointing at whatever took its place.

- **`binary_test/selftest_macho_segment.py` builds its own Mach-O rather than reading one.** A corpus run says the result reads back the same, which is what proved the first version wrong, but a reader and a writer that share an assumption agree with each other whatever the assumption is. The gate builds an image with every offset chosen here and checks the result against arithmetic written out beside it, so it needs no corpus and runs on Linux and Windows too. **Verified by mutation, all seven caught:** inserting the load command instead of writing it into the padding, leaving `__LINKEDIT`'s file offset alone, leaving its address alone, skipping the symbol table's string offset, shifting a zero field that means a table is absent, placing the segment where it overlaps `__TEXT`, and leaving `seg_count` alone. One checked property cannot be caught that way and the file says so rather than implying otherwise: inserting the chained-fixups entry at the right index and appending it give the same array, because the entry displaced is always `__LINKEDIT`'s and `__LINKEDIT` never holds fixups.

- **The macOS job now writes as well as reads, which is the only step anywhere that finds out whether the output is a Mach-O rather than merely parses like one.** It adds a segment to a freshly built signed dylib, re-signs it with `codesign`, and has dyld load it: three functions called through `dlsym` must return what they returned before. An arm64 image with a broken signature is refused by the kernel, so this also demonstrates the re-signing half of the pipeline.

- **The same cross-check had never compared x29 or x30 either.** capstone calls them `fp` and `lr`, the comparison was keyed by name, and a register named in one list and not the other is silently in neither. So the frame record -- the two registers the mode is named for -- went unchecked through every agreement this tree has quoted, and 22,805 bodies that store nothing but those two were filed as storing nothing visible. Normalising the two names takes the count from **185,196 to 206,402**, still with no disagreement, and that line for FRAME bodies is now gone entirely. A mutation that moves the frame record is caught now and was not before.

- **The cross-check against real machine code skipped FRAMELESS bodies entirely, and nobody had noticed.** One line decided it: `if enc & MODE_MASK != MODE_FRAME: continue`. So the 185,196 agreements this tree has been quoting were all FRAME, and the slot convention for the other 116,276 functions -- 23.5% of the corpus, read off four real bodies, and contradicting the description of it that is easiest to find -- had never been put against a prologue at all. It has now: **1,839 bodies agree and none disagree**, and a new check on the stack each encoding claims agrees 2,050 times with what the prologue actually reserves.

- **Three faults in the survey cannot be caught by mutation, and each is named rather than counted.** Reading a shifted `sub sp` without its shift cancels out under FRAME, because the saves and the CFA are both measured from the same wrong stack pointer, and under FRAMELESS it needs an entry claiming a frame of four kilobytes or more -- of which the corpus holds none. And reverting the `fp`/`lr` normalisation is invisible to an exit code by its nature: it does not make the comparison wrong, it makes it smaller, and a pass-or-fail gate cannot see a check that quietly stops checking.

- **That check disagreed 44 times out of 121 before it agreed once, and the encodings were right.** A frameless prologue does not have to start at the first instruction: compilers put an early exit in front of one, so a body opens with `cbz` and reserves its stack afterwards, and a rule that stopped at the first branch never saw the `stp` at all. Nothing counts now until the stack pointer first moves, and a body whose prologue is not in view says so instead of reporting a frame of nothing. A disagreement is worth more than an agreement when it is the measurement that is wrong, and it was.

- **Renaming those checks left the exit code reading a key that no longer existed**, which a `Counter` answers with a silent zero -- so the survey would have passed while reporting disagreements. It now counts every key it raises on rather than naming one. Verified the only way worth verifying: breaking the frameless convention on purpose makes it report 88 disagreements and exit 1, and the real one exits 0.

- **A run where no image could be read exited 0.** A tally of zeroes has no disagreements in it. That is the same fault an x86_64 image found here once, answering confidently about nothing, and a mistyped path is a likelier way to meet it than a wrong architecture. Naming only unreadable images is now a failure.

- **Six load commands were classified as carrying no file offset while carrying one, and seven entries in that table were not load commands at all.** The writer's stated principle is that it refuses a command it does not recognise rather than hoping it holds none, and a table that misfiles one is worse than one that omits it: omission refuses, misfiling writes. `LC_DYLD_INFO` is `LC_DYLD_INFO_ONLY` without the bit saying dyld must understand it and has the same five offsets; `LC_DYLIB_CODE_SIGN_DRS` and `LC_LINKER_OPTIMIZATION_HINT` are both `linkedit_data_command`; `LC_NOTE` names its payload with a 64-bit offset where every other command uses 32; `LC_ENCRYPTION_INFO` and its 64-bit form say the text is encrypted, which settles the question before any arithmetic. The seven ghosts -- `0x18`, `0x1F`, `0x23`, `0x28`, `0x35`, `0x8000001D`, `0x8000001E` -- are the bare forms of commands whose real values carry `LC_REQ_DYLD`, so listing them only ever disarmed the refusal for values no linker emits. **Every entry was read out of `loader.h` this time rather than remembered**, and the five commands that are refused on purpose are now named in their own table so a deliberate refusal can be told from an unknown command. None of the six appears in the 288-image corpus, which is why nothing caught this: the corpus is evidence about the images in it.

- **The mutation suite found a test of mine that passed for the wrong reason.** The new check that an encrypted image is refused built its `LC_ENCRYPTION_INFO` with a 20-byte command, and a load command in a 64-bit image must be a multiple of eight, so the image was refused as malformed rather than as encrypted -- and went on being refused after the check it existed to test had been deleted. The 64-bit form is 24 bytes and is what a 64-bit image would carry. **Thirteen faults on the segment writer now, all caught.**

- **Two things are checked and cannot be caught by mutation, and the file says which and why** rather than quoting a count that sounds stronger. Leaving the chained-fixups array alone is correct for a reason, and the reason cannot be mutated. `LC_NOTE`'s offset is eight bytes wide, but reading four of them, adding a page and writing four back gives the same eight bytes on a little-endian machine unless the addition carries out of the low half -- which needs a file offset within a page of four gigabytes.

- **The reader is now checked against llvm-objdump over thousands of entries rather than eleven**, and the segment writer against a package nobody here built. The macOS job installs numpy, compares every `__unwind_info` entry in its twenty extension modules -- about four thousand seven hundred, from a different toolchain and a different source tree -- then grows every Mach-O in the package by a page, re-signs each, and asks Python to import it and compute something whose answer is known. The step requires at least fifteen images to have been grown, because without a floor it passes loudest when the writer refuses everything.

- A measurement worth keeping for whoever sizes this up: **whether an image can be given another load command is decided by its build system.** numpy 21 of 21, scipy 109 of 109, pandas 45 of 45, pyarrow 40 of 40, h5py 28 of 28 -- all meson or cmake. psutil, markupsafe, cffi, regex, msgpack and zstandard, all plain setuptools, 0 of 1 each. The 22 refusals in the corpus are not scattered; they are every small single-extension package in it.

- **dyld claims an address inside the added segment, and that closes a route.** `segment at 0x104e04000, dyld claims it: yes`. Apple's libunwind reaches the callback a JIT registers only after `_dyld_find_unwind_sections` has said no, so for a body moved into a new segment of a loaded image it is never consulted: the body would be undescribed with no way to describe it. This was read in libunwind's source first and is now the answer of the loader that ships, which is the only one that settles it. The step that asks is no longer allowed to fail -- it stays a gate, because a future macOS could answer differently and somebody should be told if it does.

- **What that leaves is a mapping dyld does not own, and the same job proves that works.** An exception thrown through a copy of a function in an anonymous mapping, described by nothing but the CFI emitted here, is caught. So a Mach-O engine that moves code can describe what it moved; it just cannot do it by putting the code in a segment of the image.

- **A modified, re-signed image loads on macOS and computes what it computed before.** The macOS job adds a segment to a freshly built signed dylib, re-signs it, and calls three functions through `dlsym`: `43 268 1` before, `43 268 1` after. That is the claim no amount of reading the bytes could establish, and the step that makes it is the one that found the chained-fixups fault below.

- **This reader's decoding of `__unwind_info` is identical to llvm-objdump's**, over eleven entries in three freshly built images: every address and every encoding. Two decoders written by different people from the same document, agreeing on the same bytes.

- **Apple's libunwind accepts the CFI this tree emits and unwinds through code it is the only description of.** `registered through the dynamic callback: 0`, then an exception thrown through a copy in an anonymous mapping and caught. The same program gets the same answer from libgcc on aarch64 Linux, so the translation is now checked against both unwinders that matter.

- **The segment writer corrupted the two images that carry chained fixups, and dyld found it before any check here did.** The starts array is indexed by segment, so inserting a segment looked like it needed an entry inserted to match. It does not, and the attempt is worse than nothing: that array is followed immediately by the `dyld_chained_starts_in_segment` structures it points at, not by padding, so growing it by four bytes overwrites the first of them. libquadmath has its array running to `base+48` and its first structure at `base+48` exactly. What came back from macOS was `out of range bind ordinal 251907 (max 16)` and a segmentation fault, which says nothing about where it came from.

- **Leaving that array untouched is correct, and now checked rather than assumed.** The segment goes immediately below `__LINKEDIT`, so the only entry at or above the insertion point is `__LINKEDIT`'s own; `__LINKEDIT` holds no fixups and that entry is zero, so after the shift it describes the new segment, which holds none either. The writer verifies both facts and refuses an image where they do not hold instead of writing one that loads until it does not. **A ninth check joined the corpus run and found this class of fault at once: every region any load command names inside `__LINKEDIT` -- both symbol tables, all five dyld-info streams, function starts, data in code, split info, the exports trie and the chained fixups -- must hold the same bytes after the move as before.** 265 images, all of them identical; before the fix, the two with chained fixups were not.

- **Eight mutations on the segment writer now, all caught**, the two new ones being growing that array and dropping the check that says growing it is unnecessary.

- A note for whoever meets this next: `clang++ -dynamiclib` with no linker flags gets **40 bytes** of header padding against the 152 a segment command and its section need, so a plainly built dylib is one of the images that cannot be given another load command. The macOS job builds one of each and requires the plain one to be refused.

- **An exception was thrown through machine code in an anonymous mapping whose only description is the CFI this tree emits, and it was caught.** `binary_test/macho_dynamic_unwind.py` emits a program that copies a prologue into a fresh mapping, describes it with `survey_macho.cfi_program`'s output for the compact encoding that prologue corresponds to, registers that description and throws through the copy. Nothing in the description is written by hand, so a wrong translation does not produce a disagreement to be argued about -- the handler is simply never reached. `binary_test/selftest_macho_dynamic.py` runs it on aarch64 under qemu against libgcc's unwinder, and the macOS job runs the same program against Apple's. **Verified by mutation, all five caught:** a wrong data alignment factor, a CFA at the frame pointer rather than sixteen past it, the return address register given as x29, dropping the rule for x30, and swapping where x29 and x30 are kept.

- **`binary_test/selftest_macho_objdump.py` sets this reader's decoding against llvm-objdump's over the same bytes**, which is the only check that can catch a misreading shared by the reader and everything built on it. It was a probe for one run because the shape of that output could not be checked from here; it has been seen now, so it is a gate, and a run that parses nothing fails rather than reporting that nothing disagreed. The first naive count of it said seven entries where this reader said three, and both were right: what llvm-objdump calls a function offset appears in the top level index, in the LSDA descriptors and in each second level page entry, and only the last is a function's encoding.

- **The segment is somewhere to put code, and that turns out not to be the same as somewhere code can run from.** libunwind resolves an address to an image and then reads that image's `__TEXT,__unwind_info`, so a body moved into a new segment is still inside the right image but outside the range that table covers. Measured: **258 of 258**, every single one. The obvious repair is to grow `__unwind_info` where it sits, and the measurement closes that too -- it is the last section in `__TEXT` in 226 of 287 images, but **the median image has 12 bytes after it**, and only 88 have four kilobytes.

- So moving a body on Mach-O needs the unwinder told about the new address at load time, through `__unw_add_find_dynamic_unwind_sections`, which exists for JITs and is the same problem. That is not a detour from the work here: the DWARF CFI `survey_macho.py` already emits is exactly what such a registration hands over, and the segment this release adds is where it and the moved bodies would live. What is missing is the constructor that registers them, and this is written down now so that it is a known cost rather than a surprise found after an engine exists.

### Changed

- **The corpus went from 27 images to 288, and it found a bug that 27 could not.** The first measurements came out of a single Pillow wheel. Widening to twenty wheels -- numpy, scipy, pyarrow, polars, duckdb, grpcio, cryptography, lxml and the rest -- gives 288 arm64 images holding 495,087 functions, twenty times the functions over far more toolchains and deployment targets. The headline figure did not move: an `.eh_frame` reader finds **1.4%**, to the same decimal place. Translatable went 82.8% to **77.8%** and the end-to-end figure 71.0% to **76.3%**, both now resting on a sample where one odd library cannot sway them.

- **The reader accepted x86_64 images and answered confidently about them.** Every 64-bit Mach-O begins with the same magic, so the magic alone does not say what the four mode bits in a compact encoding mean -- x86_64's `0x02000000` is `RBP_FRAME` where arm64's is `FRAMELESS`. Handed a real x86_64 extension module, the reader did not fail: it reported 76 functions, nothing translatable, and exited 0, which reads exactly like an honest no. It now checks `cputype`, names what it will not read, and `--least` counts such an image as a failure rather than as a zero. Verified by exit code against a real x86_64 wheel: alone it gives 1, mixed with an arm64 image it still gives 1, and the arm64 image alone gives 0.

- Fat images are named and skipped rather than read as though their header were a Mach-O header. Twelve of them are in the corpus.

- Across 288 images and 495,087 functions, the two independent cross-checks still hold exactly: **7,043 entries in DWARF mode against 7,043 FDEs**, no image disagreeing, and **185,196 prologues disassembled with not one displacement disagreeing** with what its encoding claims.

- **A macOS job, because everything above was read off files somebody else built.** The 288 images measured here came out of redistributed wheels: however many of them there are, they were produced by somebody else's toolchain at some point in the past, and a reader tuned to them is a reader tuned to that. A wider corpus makes a wrong rule likelier to show, but it cannot make one impossible. CI now builds dylibs on a macOS arm64 runner with five deliberately different prologue shapes at three optimisation levels, and reads those instead. `--check` disassembles each frame-pointer body there too, so a rule that only happened to fit the wheel fails on fresh output.

- **`--least N` on the survey, so an empty read cannot pass for a result.** Reading nothing prints zeroes and succeeds, which is a true answer on a developer machine and is the build having failed two steps earlier on CI. The new flag fails unless at least N functions were counted and every image could be read. Verified by exit code: a reachable floor gives 0, an unreachable one gives 1, and a file that is not a Mach-O gives 1.

- The step that compares this repo's decoding against `llvm-objdump`'s is a probe and not yet a gate, and says so. No Linux machine here has `llvm-objdump`, so the shape of its output cannot be checked before the run; it prints what the tool actually says alongside this reader's count, and the comparison gets written against that rather than against a guess.

- **Where the flattened code would go, and the number that answers whether any of this is worth doing.** The survey also reads the container. Every image measured keeps its segments contiguous in memory, so growing `__TEXT` would shift the address of everything after it, and the slack left inside `__TEXT` is four to fifteen kilobytes against a flattened body that roughly doubles. The one place that moves nothing is a new segment past `__LINKEDIT`, and that needs a load command, and **22 of the 287 have no room for one** -- as little as 48 bytes against the 152 a segment and its section need, where the median image has 5,756 to spare. That is decided when the image is linked, so a tool can only name it and refuse, the way a statically linked ELF is named and refused here. **Counting by function rather than by file: 98.5% are in an image with room, and 76.3% both have a translatable description and somewhere to put the result.** Against 1.4%.

- **285 of the 287 carry `LC_DYLD_INFO_ONLY`, and two carry `LC_DYLD_CHAINED_FIXUPS`**, whose payload holds a `seg_count` that a new segment has to be added to. On the first twenty-seven images that number was zero, and the honest reading then was that it would turn up in anything built against a newer deployment target. It did: `libquadmath.0.dylib` and `libgfortran.5.dylib`, three and four segments each, shipped inside a scipy wheel.

- The survey writes nothing and builds nothing, and its `--self-test` reads no image: it decodes a `__unwind_info` section built by hand. That covers the two mistakes that yield a plausible wrong count rather than a crash -- running the common encoding table and a page's own table together, and translating a gap in the saved-register flags as though the pairs after it moved up into the missing slot.

### Changed (the sections an engine adds no longer name the engine)

- **An obfuscated image said what had been done to it, from `readelf -S` and nothing else.** The appended sections were called `.0cff`, `.0junk`, `.0ehfrm` and `.0ehhdr`, so one command named the pass that wrote them, and running both engines left both names behind rather than hiding either. They are now `.text.unlikely` for a flattened body, `.text.cold` for a relocated one, and the rebuilt unwind pair takes the names of the sections it duplicates, which `free_name` suffixes to `.eh_frame.1` and `.eh_frame_hdr.1`. All four live in `elf_writer.h` as constants, because ten call sites across eight engines had each spelled their own.

- **What this is worth, stated so it is not mistaken for more.** It defeats a detector matching known obfuscator names. It does not defeat one asking whether an image carries an executable section appended past everything else, because it still does. The names were chosen against a count of 4,933 ELF files on one Linux system: not one carries a section name containing a digit `0`, which is what the old scheme put in every name it wrote.

- **`free_name` counted on the name holding a `0` to put its collision number in.** It replaced the first `0` in the name, so `.0junk` became `.1junk` on a second pass, and a name without a `0` would have silently produced duplicates -- the very bug `selftest_elf_chained.py` exists to catch. It now appends `.1`, `.2` and so on, which works whatever the name is. Verified on a real image: flattening then injecting junk gives `.text.unlikely`, `.eh_frame.1`, `.eh_frame_hdr.1`, `.text.cold`, `.eh_frame.2`, `.eh_frame_hdr.2`, all six distinct.

- Renaming moves no address. The section header table and `.shstrtab` are not allocated at run time, and `sqlite3_step`'s trampoline still reads `jmp 227b20` byte for byte after the change.

### Added (the library sweep is a gate, not just a script)

- **`sweep_libraries.py` was in `binary_test` and in no suite**, so it ran only when someone remembered it. It is in `run_gates.py` now, with a default corpus of three system libraries picked for being small and present anywhere -- zlib, bzip2 and expat. The glob resolves symlinks first, because `libz.so.1` and `libz.so.1.3.1` are one file and sweeping it twice measures nothing twice.

### Fixed (a MIPS call that moved kept the distance it had where it used to be)

- **Capstone's instruction groups do not answer "is this a control transfer" on MIPS, and both MIPS engines asked them.** Measured on capstone 5.0.7: `bal`, `jal`, `bgezal` and `bltzal` are in neither `CS_GRP_JUMP` nor `CS_GRP_CALL`, and of the five only `j` is in a group at all. An engine that asks the groups therefore copies a `bal` to a new address and leaves its sixteen-bit displacement alone, so the call goes to wherever that distance now points. In one corpus program the new flattener moved a `bal` whose target had been 0x3890 and the copy named 0x3f930 instead -- 245,920 bytes out, at an address the image does not map -- and `verify_mips_cff.py` caught it on its first run against real output.

- The same two reads are in `elf_mips_junk.cpp`, which ships, and the same mistake with them. **Over 78 MIPS images holding 5,187 described bodies, the build before this fix moved 2,170 of them and 238 carried a PC-relative call it had not re-encoded.** It also never reached its own region check for `jal`, because the group test refused the instruction before the check could look at it. The classification now lives in `elf_mips.cpp` as `mips_transfers`, listing the ids and asking the groups afterwards for anything the list missed; the build with it moves 1,867 bodies and not one of the 238 is among them, and `selftest_mips_synthetic.py` passes at both widths and at every address it tests.

### Added (control flow flattening for i386 and for MIPS, the two machines that had junk injection and nothing else)

- **i386.** The other four flatteners each had somewhere to put the dispatcher's state. i386 has nowhere: there is no red zone, no register the ABI reserves, and -- measured over 2,548 bodies that are otherwise the right shape -- not one leaves a general register untouched from its first instruction to its last. Widening the frame instead was measured and dropped: the CFA follows `esp` in 3,546 of the 3,596 bodies where it could be read at the end of the prologue, so every rule would have to move, and 44,762 of 150,468 bodies realign the stack with `and esp,-16` and would lose the slot anyway. What is left is liveness: the engine walks the block graph backwards to a fixed point, takes a general register that is dead wherever any block begins, and takes the flags with it. Nothing is saved, nothing is restored, and not one unwind rule changes. What that walk may assume is less than the ABI says: gcc has had `-fipa-ra` on at `-O2` for a decade and keeps values in caller-saved registers across a call to a local function, so a call is not treated as destroying eax, ecx and edx -- compiled with the i686 toolchain here, `int driver(int n) { int keep = n * 7; return helper(n) + keep; }` carries `n` through the call in `edx`, and a block that begins at that call would otherwise report `edx` dead on arrival. Being honest about it costs 1,288 bodies where the unsound version took 1,455. **Over 31 real Android `x86` libraries it flattens 1,288 bodies, in 18 of the 31**, most of them 412 in `librocksdbjni-linux32.so`; a purpose-built i386 shared library comes out with byte-identical output when it is swapped in under `qemu-i386`.

- **MIPS.** MIPS is the opposite case and pays nothing at all. `$at` is the assembler's scratch and the ABI reserves it, so no compiler keeps a value in it across an instruction it did not itself expand: the dispatcher takes it with no save, no restore, no frame growth and no unwind rule touched. The engine still checks it per block, because a macro such as `lui $at,%hi(x)` followed by `lw $v0,%lo(x)($at)` does carry a value across a boundary, and refuses the body when one does. The dispatcher is a chain of `addiu $at,$at,-delta` and `beqz`, ending in `break`, because MIPS has no condition flags to compare against and that shape needs no second register and no constant pool. Delay slots are treated as part of the branch they follow throughout. **Over 75 MIPS test programs it flattens 111 bodies, in 15 of them**; a purpose-built mipsel shared library comes out with byte-identical output when it is swapped in under `qemu-mipsel`.

- **Both engines grow the preserved head rather than refusing a prologue that branches into the part being reordered.** The bytes up to the last unwind rule have to stay where they are, so a branch from them into the shuffled part would name an address that moved. Growing the head until the target is inside it makes the branch head-internal, and a head-internal branch still reaches what it reached, because the head is copied whole and in order.

- **What the two engines will not do is the same thing the other three will not do, and it is now measured.** The bytes up to the last unwind rule stay verbatim at the front of every flattened body, so those rules keep meaning what they meant. On i386 that is nearly the whole function: over 540,777 bodies in the same corpus the last rule sits a median of 168 bytes in, which is a median of 98 per cent of the way through, and 533,524 have a rule past their first byte. It is the reason 364,750 bodies are left alone -- more than every other reason put together -- and the reason the ones that are taken come out at 1.26x the decompiled lines where three MIPS bodies come out at 3.19x. Generating a fresh unwind program for the new layout, instead of preserving the old one, would lift it for all four flatteners that read `.eh_frame` at once; it is not done here.

- **Two verifiers and two gates.** `verify_mips_cff.py` and `verify_i386_cff.py` read the output and check what running it cannot see: that the dispatcher chain reaches every block and no block is unreachable, that every transition goes to the first arm, that each moved body is described where it now lives, and that the head came through unchanged except for branches that had to be re-pointed. `selftest_mips_cff.py` and `selftest_i386_cff.py` build an image, flatten it, run both halves and compare. Each was shown to fail on a corrupted copy before it was believed -- nine of them for the MIPS verifier, three one-byte ones for the i386 verifier.

- **Both verifiers found a defect in the engine they were written for, before either engine had been committed.** On MIPS it was the capstone classification above, which the junk engine had been shipping with. On i386 it was a `call` in `libc++_shared.so` that still named a byte 21 bytes inside the body it had been copied from: clang's inline way of reading the program counter, `call .+0` and `pop`, where the emitter re-pointed the call at the old copy while the correction to the `add` behind it assumed the new one. Control would have left the flattened body through the stale original and never come back. A `call .+0` now keeps the displacement of zero it already carries, which is right because the instruction it names is still the one behind it, and any other call naming a byte of the part being reordered is refused. **Over the 31 libraries the engine flattens 1,288 bodies and all eighteen outputs pass the verifier with nothing to report.**

### Fixed (ten issues across both PE engines and three ELF ones, and six findings that had no issue)

- **An exception record with 255 codes in it kept the PE flattener busy forever (#61).** The walk over a function's unwind codes kept its place in eight bits, so a count at its largest with a two-slot operation in the last slot wrapped to 0 and began again on the same bytes. One function in eight written that way and the tool never came back, with `OBFUGUARD_CFF_FRAME=0` as well, because the plan is drawn up before the switch is read. The two walks also counted one slot for every operation they did not know, and a payload read as operations can spell any of them, so a function whose codes made no sense was flattened as though they did. `common/unwind_codes.h` holds the one walk there is now, with the sizes the x64 ABI gives, and a function with version 2 epilogue codes is left alone because those give each epilogue's distance from the end of the function and flattening moves both.

- **An exception through a flattened function restored the wrong saved registers.** No issue; found while fixing the one above. MSVC keeps up to four registers in the 32 bytes a caller leaves for the function it calls, and their unwind codes give the distance from rsp once the frame is up. The flattener widened the allocation and left those codes alone, so a stack walk still found every return address and then handed the caller's handler an `rbx` read from sixteen bytes below where `rbx` was put. **In the 64-bit launcher setuptools ships, 13 of the 15 registers its prologues save were described at the wrong address, in 6 functions.** All 15 are right now, and the only bytes of the output that changed are those 13 offsets.

- **The PE junk engine erased whatever else was in the range it had been given (#56).** After writing its jump the engine filled the rest of the body, taking the length from the `RUNTIME_FUNCTION` entry — and an entry's extent is no promise about what lies inside it. A second function in the same range, with no entry of its own and reached only through a pointer in `.rdata`, is something no gate can see, because no branch leads to it. A move now costs the original code the five bytes of the jump and nothing else, which is the rule the ELF engines already follow; the junk pool, the filling and the Keystone handle they needed are gone. **Over 74 x64 images the engine moves 48,541 bodies, the same number as before, and the old output fails the new check on all 73 it produced.**

- **One short jump to code that stayed where it was cost the whole file its flattening (#62).** The pass that gives a short branch its long form skipped the ones whose target it could not find among the functions being moved — which are the ones going to an address that stays, so they need it most. **Of six real programs, three gave no output at all**: the PyInstaller bootloader and the two 64-bit launchers distlib ships. They now have **344 of 347, 148 of 148 and 146 of 146** eligible functions flattened, and the three the old build could write come out the same to the byte. `loop`, `loope`, `loopne` and `jrcxz` have no long form: a function holding one that leaves it is put back where it was and counted, and the run goes on.

- **The junk engine wrote the names of the functions it moved into the section table (#71).** Moving `DecryptPayload` left `.Decr12` in the output, in the mode whose purpose is to make a body harder to find, and the number only ever kept the new names apart from each other — an input with a `.sub_1` of its own had the bodies written into it, over what it held. All the bodies of a run now go into one section, `.og0`, or the first of `.og1`, `.og2` and so on the image does not have. **Over 74 x64 images the engine added 4,341 sections and now adds 146**, counting the rebuilt exception directory, and moves the same 48,541 bodies.

- **A flattened function could give back more stack than it took (#63).** The planner read instructions and noted where the changes went; the flattener then looked for them again by their bytes, and the two did not look for the same thing — a `sub rsp` in its long encoding was accepted by one and skipped by the other, the `add rsp` that undoes it was not, and the function returned to whatever was sixteen bytes away from its return address. The plan now holds every edit down to the byte, the flattener finds all of them before it makes the first, and a function it could not flatten is left where it was instead of being moved "unchanged" with half its edits in it. **No real program lost a function: 26, 26, 37, 148, 146 and 344 flattened before and after**, and the three without an early return come out the same to the byte.

- **A jump the PE gate never read was taken for a jump that is not there (#67).** The inbound-branch search looked only inside the functions it was asked about, and only as far as the first byte that is not an instruction; what it had not looked at it reported as nothing found. It missed a jump from a blacklisted function, from one under five bytes, from a leaf the exception table does not list, from another executable section, from behind a constant kept in the code, and any reference that is not a jump. It now reads every executable section, and where it meets a byte that is no instruction it asks every byte from the last known start to the next one where it would go if an instruction began there. The PDB reader no longer cuts sizes down to 32 KB, which had hidden the rest of a long function and let the flattener move its first part alone. **Of six real programs five lose nothing**; in the PyInstaller bootloader one stretch of 1207 bytes cannot be read, and that costs the flattener **3 of 347** functions and the junk engine **5 of 492**.

- **Which of two exception entries was believed depended on the C++ library (#69).** Two entries may start at the same address, the PE side sorted the table by that address alone, and a sort may leave equal elements in any order — so the tool judged the function by whichever its host's standard library left first, and then threw the whole file away when the rebuilt table had two equal addresses in it. **Such an input had no output at all, in either mode.** Entries are ordered by all three of their fields now, a function described twice is left alone with a line of its own in the report, and the rebuilt table is checked by replaying the unwinder's search at every address where the answer can change. **All twelve outputs of the six real programs come out the same to the byte.**

- **The ELF x86-64 dispatcher kept its state in bytes the function owned (#64).** It wrote sixteen bytes at `[rsp-24, rsp-8)` on every edge between blocks. Those are the red zone, which the ABI gives to the function — signal handlers keep off them, which is exactly why a frameless leaf puts its locals there, and the engine takes frameless leaves by preference. Nothing about the output looked wrong: every address was mapped, every branch landed, the verifier passed, and the program returned a different number. **Over the corpus 298 of the 10,273 flattened x86-64 bodies named bytes the dispatcher was writing to.** `state_slot` now reads what the body itself does below rsp and answers with sixteen bytes nothing else uses, and a body whose use of the zone cannot be pinned down is left alone. **Over 29 x86-64 libraries the engine now flattens 10,664 bodies where it flattened 10,781, and names the 129 it declined for want of a free slot.**

- **The aarch64 flattener admitted a branch it could not write out (#65).** A `br` whose address is read from memory goes where it goes wherever the blocks end up, and the admission pass says so — but the emitter then called its retargeting on every instruction, and that refuses an indirect form on sight, so the body was dropped at the last moment and booked as a reference that could not reach, which is a different thing. The admission now records which branches it allowed and the emitter leaves those alone. **Over 23 aarch64 libraries in the mobile corpus, bodies refused for a reference that could not reach go from 827 to 0, flattened bodies from 48,112 to 48,890, and 49 are now refused under the honest counter.**

- **A moved body that ran off its end lost the thread, and `loop` was not a branch.** No issue. A body whose unwind entry ends in an ordinary instruction runs on into whatever follows, and moving it sent control into the bytes after the copy instead of into the next function; the copy now gets a jump back to the byte after the original. Capstone does not call `loop`, `loope` or `loopne` a jump, so the engine copied a body containing one and left it pointing at the address it had before. `x86_jumps`, `x86_transfers` and `x86_runs_on` in `elf_scan.h` answer all three questions in one place for both x86 engines. **Over 103 libraries no x86-64 or aarch64 body ends in an instruction that runs on, and two junk bodies contain a `loop`, both internal. The 32-bit engines are where the first shape is common: 13,198 i386 bodies end in a call and 1,372 in an add or sub of esp.**

- **A switch table in `.text` read as a branch into a body that moved.** No issue; it surfaced when two of the branches above met. One had taught the verifier to look at every reference the code that stayed makes into a body that moved; the other had taught it that MSVC keeps a switch's table in `.text`, inside the function's own range, where four entries in a row decode as whatever they decode as. The first check did not know about the second, so a table whose bytes read as a jump into a moved body failed an output that is correct. `switch_tables()` answers that question once, from the scale-four memory operands that name an address in code, and both checks stop a body at its own table.

- **The PE flattener filled the old body, the way the junk engine did before #56.** No issue; found by CI on the MSVC corpus, which only exists on the Windows runner. After writing its five-byte jump the flattener wrote a random byte over every remaining byte of the range the unwind entry gave it. That extent is no promise that it holds one function: MSVC puts switch tables inside `.text`, a chained entry can cover a neighbour that has no entry of its own, and an image names addresses in its own code through base relocations and its data directories. `check_named_code_survives` found four such addresses in `append_text.exe` alone. The jump is written and nothing else is, which costs the output nothing, because the bytes under a jump are unreachable.

- **A Thumb function with no symbol was moved as ARM, and an ARM branch written over it.** No issue; found by the corpus sweep on three `armeabi-v7a` libraries, every one of them over 45 MB. `.dynsym` names about a quarter of the bodies in a stripped C++ library and states the instruction set of those; for the rest the engine decoded the extent both ways and took whichever reading ran to the end. That test leans towards ARM, because a Thumb function's constant pool is not Thumb and stops its own reading short while almost any four aligned bytes are a valid ARM instruction. Two things replace the guess: a direct call states the set of the body it reaches, which spreads from the symbols to a fixed point and settles about another fifth of the entries, and what is still unsettled now needs the losing reading to have failed inside the first half of the body and the winning one to show a way out where the loser does not. The three libraries verify where they did not, and move about as many bodies as before, because the calls settle more than the stricter reading refuses.

- **Junk mode followed by flattening regressed and was fixed in the same batch.** Leaving the tail of a moved body alone (#56) meant the flattener read on past the jump, and one unresolved `loop` or `jrcxz` ended its run: "couldn't apply relocs" for **34 of 59** images instead of 17. That is #62, above.

### Measured (a PE built on Windows, obfuscated on Linux, and run back on Windows)

- **The one question CI cannot answer has been answered over the whole corpus.** Linux can build the tool and read the structure of the PE it emits, and cannot run it; Windows can run it and, on a machine with no Visual Studio, cannot build the tool. So the 77 corpus programs were built inside a Windows guest with `x86_64-w64-mingw32-g++ 16.2.0` -- **not one of them ships a PDB**, so every function boundary came from the exception directory -- obfuscated on Linux by both engines, and run back on Windows against their originals.

- **154 outputs, nothing refused. `verify_pe.py` passed all 154 pairs**, having recovered **345,613 relocated bodies from their trampolines, every one with a matching `RUNTIME_FUNCTION`**, compared **5,405,141 instructions** of relocated code, re-checked **3,658,098 direct branches** and **167,318 RIP-relative operands**, looked up **989,614 addresses in the old exception table and the new**, and found **0 bytes changed that belong to no jump**.

- **`match_check.ps1` in the guest: 156 comparisons, 0 mismatches**, over exit code, stdout and stderr byte for byte. The three skipped are the three whose output varies between runs by design. The three windowed games are in the 156 rather than among the skips: no original timed out, and a variant that hung would have counted as a failure, not a skip.

- This does not cover MSVC, and is not meant to. These are mingw images, with mingw's prologues and its idea of a chained unwind entry; the Windows CI job is what reads the MSVC corpus. The two answer different halves of the same question.

### Documented (two pages that had stopped describing the code, and one decision that needed a number) (#55, #58)

- **`docs/overview.md` described two ELF engines and `docs/junk-code-injection.md` drew junk in two places no engine writes any.** There are seven engines; the overview names each of them and the machines it reads, its architecture table has a column for i386 and for MIPS, and the concept diagram shows what is actually written at the old entry -- a jump and nothing else -- because the entry has to stay flag-safe and the range an unwind entry describes is no promise that one function lives in it.

- **Whether the trampoline should go on naming its destination was asked for with a measurement, and got one.** Over 18 libraries of the mobile corpus the junk mode moved 170 bodies and a twenty-line script recovered all 170 by reading the five bytes; over 40 libraries it recovered 2,384. Under those jumps **99.9% of the original bytes are unchanged**, so the body is still readable at the address its symbol names. Against that: the three ELF verifiers each read a trampoline and assert where it lands, which is how the suite knows a moved body is still reachable -- a computed target would have to stay resolvable by that code, so it would have to be a fixed shape, and a fixed shape is one pattern for a reader's script too. The constraint and the benefit are the same object. Three machines have a register the ABI already spends on a veneer and the MIPS trampoline already spends it; x86-64 has none at an entry, where the flags are live and the bytes below `rsp` belong to the function. So the jump goes on naming its destination, and the page says what would have to be true to revisit that.

### Fixed (a crafted ELF could hang the readers, make them read and write outside the file, or ask for all the memory there is) (#59, #60)

- **Every bounds check added an offset to a size and compared the sum.** Both are 64-bit fields out of the file, so an offset just under `2^64` with a small size passes and the pointer formed next is before the buffer. The name table, `.eh_frame`, the program headers and `.text` were all read that way. `elf_bounds.h` asks the question by subtraction, once -- `offset <= total && size <= total - offset` -- and every ELF reader uses it.

- **A 64-bit length in `.eh_frame` had the same hole one level down**: the end of an entry came round to a position already read, and the walk never finished while its list grew. The length is held against what is left of the section before it is used, so the walk advances by at least four every pass or the image is refused with a reason.

- **Section names were built by scanning for a NUL the table need not contain.** They are read inside the table now, and a table that ends in the middle of a name is refused.

- Reading for the same mistake found more of it. An FDE shorter than its own fields was written past its end when it was copied, and so was a CIE that ends before its personality pointer. A length inside the unwind rules could step backwards for ever. **Ten bytes of packed relocations can ask for `2^62` entries.** A pointer in `.ARM.exidx` that reaches below address zero was read four bytes before the buffer. A thousand section headers over one table read it a thousand times. A CIE, an FDE or a table that cannot be read is refused with a reason now, and an entry that is merely wrong is left alone while the others are still taken. **3,502 real ELFs were read first, and none has any of the things that are refused.** `.ARM.exidx` is read through `PT_ARM_EXIDX`, which is where the unwinder looks, rather than through the first section of that name.

### Added (malformed ELFs, one per structure the readers trust, and a sanitizer job to run them under) (#72)

- **`selftest_elf_reject.py` is what `selftest_pe_reject.py` is for the other format**: 503 images over x86-64, i386, aarch64, ARM and MIPS at both widths, each wrong in one named way, through both modes. Each image says whether it has to be refused and for what reason, whether it may be taken, or whether it is well formed and must be -- so a tool that refuses everything fails as well. Every run has a clock and a memory ceiling, because two of the defects are loops, and what is written is read back through its program headers. **The build before the fix fails 218 of the 1,006 runs: 25 pass 700 MB, 5 are still running after five seconds, 7 end in an exception**, and most of the rest take an image they should not or refuse it for something that is not true.

- **The suite was then tested against itself.** Taking a check out of the readers and running it again shows whether it holds that check; seven could go unnoticed -- a name compared with bytes past the end of the file, an augmentation letter nobody knows, an augmentation length that ends a little past its entry in a CIE and in an FDE, a CIE pointer in an entry with a 64-bit length, a section that runs past the end of the address space, and a personality pointer that four bytes no longer reach once the frame has moved. The images meant for three of them were being refused for another reason first, and the one for the section accepted any reason at all.

- **A CI job builds once with address and undefined-behaviour sanitizers and runs both reject suites and three end-to-end ones**, each under its own timeout, because the bug these catch most often is the one that does not come back. Without a sanitizer a read past the end of a mapping lands in the next mapping and the run looks fine, which is how the readers carried an out-of-bounds read and a CFI walk that never terminated at the same time. Leak detection is off: LIEF and the vcpkg libraries leak at exit by design and the reports would bury what the job is for.

- The issue's last line asks for the sanitizer job to be **required**, and it is deliberately not. No check on this repository is required to merge: work goes straight to `main` once every gate has passed on the machine it was written on, and a required check is a rule about pull requests. The job runs on every push either way, which is what makes it useful; what a branch rule would add is the inability to push past a red one, and nothing here pushes past a red one.

- The second-pass gate's CI step now fails on a half that did not run, the way the other cross-machine gates do. It has one half per machine and passes when a half cannot be built, which is the honest answer on a machine with no cross compiler and the wrong one on a runner where the aarch64 g++ and qemu are installed earlier in the same job.

### Fixed (an image that went through twice lost its first pass's unwind rules, and had two sections with one name) (#70)

- **The section a pass adds had a fixed name, so a second pass added another of the same name**, and whatever looks a section up by name got one of the two. A new section takes the first name that is free now: `.0junk`, then `.1junk`, and the same for `.0cff`, `.0flat`, `.0ehfrm`, `.0ehhdr` and `.ARM.exidx.0`, all of them through one place in `ElfWriter::add_section`.

- **The search table the unwinder reads was built again from `.eh_frame` alone.** The bodies the first pass moved are described in a section of its own that only that table names, so after a second pass none of them could be found any more and an exception thrown through one ended the program. What the old table names and `.eh_frame` does not hold is carried over now. **The malformed-ELF gate puts an image through twice for every machine: the old tool lost the rules of three functions in six on four of them.**

- **`verify_elf.py` kept sections in a dict by name** and said of a working image that a section had moved, that it had changed, and that branches into it went nowhere -- four assertions, every one of them false. Sections are paired by their place in the table now, and whether an address is mapped is asked of the program headers, so a branch that really does leave the image still fails. The verifier also holds the new search table to naming every function the old one did, which is the thing the old check could not see. The ARM verifiers pair by place as well.

- `selftest_elf_chained.py` runs a program that walks its own stack through **all four combinations of two passes, on x86-64 and on aarch64**: six of the eight produce output, every one of them passes against both its predecessors, no two sections share a name, and the verifier still refuses the image once a branch is made to leave it.

### Fixed (a 64-bit MIPS program above two gigabytes jumped into nothing on its first call) (#68)

- **The jump left where a body was took the low 32 bits of the new address and built them with `lui` and `ori`.** On a 64-bit processor `lui` sign-extends what it loads, so that is the address only below `0x80000000` -- and the GNU linker puts an n64 program at `0x120000000` unless it is told otherwise. Every body moved there was a jump to somewhere else, and nothing in the report said so. An address that is not its own low half sign-extended is built in four instructions now, a `lui` sixteen bits higher and a `dsll` to bring it down, and in a shared object, where the jump adds a distance to `$t9`, the distance is built the same way. What does not fit in 48 bits is refused and counted, through the same report every other refusal goes through.

- The gate had been building every image at `0x00400000`, where truncation is a no-op and bit 31 is clear, so it could not have seen this at any point. It now runs the program at **`0x90000000`, `0x120000000` and `0x9234560000`**, with bodies on both sides of `0x80000000`, and at `2^50`, where every body has to be refused and the count has to say so. `verify_mips.py` carries the jump out one instruction at a time instead of matching the two shapes it used to know, and finds the unwind tables through the program headers. **The two MIPS libraries of the corpus come out byte for byte as they did: a jump that was right has not changed.**

### Fixed (a moved ARM body's constants were all measured as four bytes, and two of them came out as other numbers) (#66)

- **A constant wider than a word was rewritten, and nothing said so.** A body takes the constants inside it along, and a branch that leaves it is written again for its new place, so no branch may be written over a byte that is read as a constant. The guard took every constant for four bytes. A `vldr d` and an `ldrd` read eight, and when the second half of one looked like a call it was rewritten: **a double in one build of sqlcipher and an eight-byte constant in realm came out as other numbers**. How much is read is taken from the instruction now -- the operand is the same for all of them, a pc and a displacement, so the mnemonic is the only thing that says -- and anything unrecognised is taken for the widest.

- **The two-byte Thumb `adr` was not seen at all**, because capstone gives it as a register and a number and lists no pc. One that names a byte outside the body went on naming it from where the body had been; it is refused now, and one that names a byte inside is taken as long as nothing from there on has to be rewritten. An `add` of the pc is corrected through the constant it is added to, and the register was being looked for in the wrong operand: `add r3, pc, r4` corrected whatever `r3` had been loaded with last.

- **Over 28 real libraries 18,042 moved bodies become 18,039, and the three left alone are the three that came out wrong** -- the two constants above and an `adr` in conscrypt. The other 25 libraries come out byte for byte as they did. `selftest_arm32_constants.py` is the gate: a `vldr d7, [pc, #8]` whose second half is shaped like a `bl`, the same for Thumb and ARM `ldrd`, a double running past the body's end, an `adr` inside and outside, an `adr` whose target looks like a call, and a pool word read at two widths.

### Measured (how much bigger, and how much more tangled, 133 libraries each against itself)

- **The size and complexity claims are numbers now.** `measure_growth.py` decodes every executable section of an image before and after -- `.0junk` and `.0cff` included, since that is where both engines write -- and counts file bytes, executable bytes, instructions, basic blocks, and decision points plus functions, which is McCabe's number summed over the image. Neither engine adds or removes a symbol, so the function count is identical either side and all of the cyclomatic difference is decisions. Over the 133 original libraries of the pinned corpus, **junk injection takes 110 of them and moves the median image +60.3% in file bytes, +85.4% in executable bytes, +86.9% in instructions, +88.4% in basic blocks and +76.6% in cyclomatic complexity; flattening takes 77 and moves the median image +5.7%, +4.6%, +4.5%, +5.7% and +4.5%.** Every one of the ten figures is p < 0.001 by a two-sided sign test, and no image in either set came out smaller or simpler on any of the five.

- **These are whole-image figures, and the two engines look unlike each other for a reason that is not quality.** Junk injection asks a body for an unwind entry and somewhere to put a jump, so it reaches most of an image; flattening asks a body for a shape it can rewrite and refuses the rest, so a handful of flattened functions inside a megabyte of SQLite move the whole-image number by a few per cent. Where flattening does take most of an image the same measurement reads **+371.7% of executable bytes and +344.5% instructions**.

- **The instruction count was checked against a second implementation before any of the above was believed**: on three sample images `objdump -d` finds 447, 680 and 578 instructions and the harness finds 447, 680 and 578. The first comparison said 447 against 474, and the harness was not the one that was wrong -- the shell counting objdump's output was also counting its continuation lines.

- **The first corpus the harness was pointed at was not a corpus.** `find` over the sweep directory returned 344 files, 189 of them `_junk.so` and `_cff.so` written by earlier runs, so the measurement was obfuscating what was already obfuscated. The 133 are what is left after taking those out, and the figures above are from them.

- Two of the harness's own faults were fixed before it was trusted with a number. Capstone's `disasm()` is a generator in Python and not one underneath, so a section handed over whole is decoded into one array before the first instruction comes back: an 83 MB library asked for **35 GB** and was killed for it. Decoded in 256 KB windows with sixteen bytes of overlap it asks for **340 MB**, takes the same eighty-five seconds, and returns the same 17,095,631 instructions. Block boundaries moved from Python sets to a byte per section. `--jobs` was added last and checked by running the same six libraries at one, four and eight workers: byte-identical output all three times.

### Fixed (three ways the ELF corpus sweep reported something that was not there)

- **Fifteen of 350 programs were reported as broken by a sweep where nothing was broken.** Fourteen do not agree with themselves between two runs -- `mcookie` prints a random number, `lsclocks` prints a clock, `free` prints how much memory is in use, and `sensors`, `pidstat`, `coresched`, `lshw`, `filan`, `alsabat`, `faked-tcp`, `speech-dispatcher` and `gnome-shell` each report whatever the machine is doing at the time -- and `gnudu` and `gnudd` print the size of a directory, which obfuscation grows. The original is now run twice before the output is run at all, the second time as a copy padded with zeros to the obfuscated file's length, and a program that does not match itself is counted apart rather than failed. Two runs that agree are still no promise of a third, so the original is asked up to three more times after the output rather than before it: **`fastfetch`, which prints how long the machine has been up, and `gnudf`, which prints how much room is left on the disk, each sat still across the first two runs and moved on the one after**. Fifteen failures that hid nothing would have hidden a real one.

- **A call the input itself makes to address zero was read as the flattener's mistake, in all nine of this machine's qemu user-mode emulators.** A static-pie linked against a weak undefined symbol gets a `call` to 0, behind a test of that symbol's address that never holds, and the linker is entitled to leave it that way because nothing reaches it: `qemu-or1k` holds three. The flattener copied them faithfully, every one of the nine ran identically to its original, and `verify_elf.py` failed all nine for naming an address that is mapped and not executable. The check now asks the body a relocated body was made from whether it named the same address, and counts the branch instead of failing it -- **`qemu-or1k` goes from one failure to `branches the original made to the same unreachable address: 3`**. Redirecting one of those three calls to a data address the original never names still fails the output, which is what the check was for.

- **A program that will not stop printing killed the sweep twice, 328 binaries in.** `devnag`, a Devanagari preprocessor, prompts `input file: ` forever when its standard input is already at end of file: two and a half gigabytes in five seconds. `subprocess.run` captures into memory, so the sweep asked for all of it and the kernel killed the job, taking everything it had measured with it. Output goes to a file now and a program that passes sixteen megabytes is stopped and counted with the ones the question cannot be asked of, the same as one that never returns. `cacademo` is the other one. **Both sweeps over the same 350 programs now finish: 0 failing of 350 with junk injection, 47 of them the question cannot be asked of, and 0 failing of 350 with flattening, 107 with nothing eligible and 27 unaskable.**

### Added (a library with no `PT_NOTE` has somewhere to put new code)

- **An image built without a note segment was refused by every ELF engine, whatever was in it.** The writer gets the program header for its appended code by rewriting a spare `PT_NOTE` into a `PT_LOAD`, and musl's toolchain and the BSD ones emit no `PT_NOTE` at all. There is no slack to grow the table into either: of 38 libraries checked, every one has the first section's bytes beginning at the byte the table ends on. **17 runs over the corpus stopped there, one of them after "Flattened 1755 function(s)".** The table is now copied into the appended region and given its new entries there, so `e_phoff` is the single field of the original headers that changes and the old table's bytes stay where they were. A `PT_PHDR` goes in with it when the image had none, which is what makes the move safe rather than tidy: a loader with no `PT_PHDR` to read works the address out as the first zero-offset `PT_LOAD`'s address plus `e_phoff`, and Android's then checks that answer and rejects the library outright. Every loader that finds a `PT_PHDR` prefers it; musl reads neither and looks for `e_phoff` inside some `PT_LOAD`'s file range, which the new segment covers. **All 17 now produce output that verifies** — among them `libsqlitejdbc.so` for musl aarch64 at 2472 bodies, FreeBSD aarch64 at 1755 functions flattened, and `libsnappyjava.so` for armv7. Over the whole pinned corpus of 141 libraries and 282 runs that is **203 verified, 0 failing, 79 refused**, where it was 186 and 96; compared run by run, **17 gained and none lost**, and `no PT_NOTE to convert` is no longer among the reasons anything is refused for. The 33 32-bit ARM libraries go from 31 verified and 2 refused to **32 verified and 1 refused**, and the one left is the library with no code in it.

- A program is refused instead, and says so: the kernel finds that table from its file offset as though the offset were an address, and before 5.17 reads no `PT_PHDR` while doing it, so there is no entry that could correct it. That covers a static PIE as well, which is an `ET_DYN` with no interpreter and mapped by the kernel all the same.

- `selftest_elf_shared.py` gained a seventh shape, built with `--build-id=none -fcf-protection=none` so the note segment is genuinely absent, and refuses to run at all if the compiler keeps one. It checks that `e_phoff` moved, then `dlopen`s the result and calls every export across its whole range like the other six. **The build before this fails both of its pairs with "no `PT_NOTE` to convert".** `selftest_elf_reject.py` turns its `no_note_to_convert` case from a refusal into a take, over all six machines, and adds the program and static-PIE cases that must still be refused.

- **The claim about Android's loader was an argument, and is now a measurement.** `selftest_android_bionic.py` runs the linker out of an unpacked Android system image under `qemu-aarch64`, with no device, no emulator and no KVM, and loads NDK-built libraries with it. Five shapes, among them the two other toolchains do not produce -- a 16 KB maximum page size and RELR-packed relocations -- each made into three libraries: as the NDK wrote it, with its `PT_NOTE` blanked, and with its `PT_NOTE` and `PT_PHDR` both blanked. The blanking is there because the NDK always writes a `.note.android.ident`, so `--build-id=none` does not give the shape on Android the way it does elsewhere. **27 library and engine pairs load and print the same bytes as their input, 0 failing**, and each of the 20 with a moved table is then refused by bionic once its `PT_PHDR` is blanked, with `loaded phdr ... not in loadable segment` — which is the half that shows the entry is what carried it. `armeabi-v7a` is not covered: Google's `arm64-v8a` images ship no 32-bit bionic, and the newest `armeabi-v7a` image is API 24, whose linker hangs under `qemu-arm` on a plain `hello world` as well.

### Changed (dead paths in both PE engines, and a size that is now required)

- **The PE junk engine's two public ways to move one function, and the one that moved several without a section budget, had no caller and are gone (#57).** All three defaulted the function's size to zero, and zero meant copying up to the first `RET`, so a function with an early return lost everything after it. The size is a required argument on what is left, and a body whose size is not known is refused. With that, the scan for a `RET`, the `RET` appended when there was none, and `junk_before_size` — a constant zero whose call wrote nothing — had nothing to run them. **Over 74 native x86-64 PE images, with 48,541 bodies moved, every output is the same to the byte as the build before.**

- **Dead code in the PE flattener.** A private `strcmp`, the disassembler for jitted code, the instruction printer with its formatter and buffer size, and a decoder that was set up and never used.

- **The section limit is a plain yes or no.** It used to be a budget carried through the interface with the entry point. Two sections need two headers and LIEF makes header room only for the section it is adding, so the engine now makes sure of the second header itself: an image with room for exactly one more used to get by because one of its many sections had forced the room, and with a single function it was refused.

- **The report says how many functions each refusal reason turned away.** It used to give one number for all of them, and the reason only for the first eight.

### Added (seven gates, each failing on the build its fix started from)

- `selftest_pe_frame.py` — nineteen frames no compiler was asked to write, one unusual among seven that are not, every function called before and after. **The build it started from fails sixteen of the nineteen.**
- `selftest_pe_branches.py` — all sixteen conditions, the four with no long form, and the rest. **The build before the fix fails twelve of its thirteen cases.**
- `selftest_pe_inbound.py` — a victim and eight others, one going into its middle from a place the gate used to miss. **The build it started from fails eleven of its twelve cases.**
- `selftest_pe_duplicates.py` — nine shapes, eight with the pair in both orders and one more that no table can serve. **The build it started from writes nothing for eight of them.** `--write` emits an image so a Linux run and a Windows run can be compared, which one machine cannot show.
- `selftest_pe_junk_body.py` — a function hidden inside another's `RUNTIME_FUNCTION` range, called through a pointer, plus an absolute address in front of, inside and after a jump; the images are run on x86-64 Linux, mapped away from their preferred base.
- `selftest_pe_junk_names.py` — the added section's name, for one program at two addresses, for inputs that already hold the names, and for a second pass; on Windows it also compares the section table with and without the PDB.
- `selftest_elf_redzone.py` — eighteen assembly shapes, one per way of using the bytes below rsp, and a few hundred generated leaves at five optimisation levels without the stack protector. **On the shipped build twelve shapes answer differently and three never return**; on this one every function answers what it did before. Breaking the fix nine ways, eight are caught.

- `verify_pe.py` gained the checks these fixes needed: every address the old exception table answered gets the same answer from the new one, every reference the code that stayed makes into a body that moved, a relocated frame given back in the size it was taken, each push and allocation ending where its unwind code says, each saved register where its code says, every byte of original code outside the jumps unchanged, no jump under a base relocation, what the image names still answering, and an added section's name on the tool's fixed list and not already taken. `verify_elf.py` gained `check_state_is_apart`, which reads the dispatcher's slot back out of its own save sequence and holds it against what the original body does below rsp.

- CI runs all of them: the red zone shapes and leaves on Linux, and the four PE move-whole suites and the two PE junk suites on both hosts, because the PE engines were written for Windows and that is the only host with the PDB path.

### Fixed (five engines stopped looking for branches at the first bytes that would not decode)

- **The x86-64, i386, aarch64 and MIPS engines could produce a library that crashes.** A body is left alone when another function branches in below its top, and the list of branches came from one call that decodes until something will not. Hand-written assembly keeps its tables in `.text`, so the list ended at the first table: 2.3% of the way into `librealm-jni.so`, and between 42% and 77% in eleven more. In five x86-64 libraries built with OpenSSL or something like it, the junk engine took 65 bodies that are entered from outside, and **in 15 of them the branch lands inside the jump written over the top**.

- **The same call needed 26 GB for an 80 MB library.** It keeps every instruction it decodes, at over a kilobyte each. The code is read one instruction at a time now: 26.0 GB became 0.5, 22.4 became 0.4, and every output that should not have changed is the same to the byte.

- The cost is 954 of 1,229,368 bodies for the junk engine and 334 of 67,813 for the flattener. Most of them are in one library, aarch64 `libsqlcipher.so`, where the tables themselves read as branches. Nothing tells a table from code there, so those are left alone.

- **`verify_elf.py` passed all fifteen.** It reads the branches of every original function now, and fails when one lands on bytes that were overwritten. `verify_mips.py` does the same.

- **`mobile_corpus.py` gave mips64 libraries to the wrong verifier.** It sent only 32-bit MIPS to `verify_mips.py`, and `verify_elf.py` read the rest as x86, found nothing to check and passed them. The one mips64 library in the corpus had a function moved that a branch enters without setting `$t9`, which the jump left behind needs. The engine leaves it alone now, the library goes to the right verifier, and `verify_elf.py` refuses a machine it cannot read.

- **`selftest_elf_scan.py` is new.** It runs a library of this shape through both engines on x86-64, checks the same shape on aarch64, and fails if an engine uses more than 300 MB on it. The build before this one answers with `SIGILL` and 1,226 MB.

### Fixed (a jump over a two-byte function took the next one's first instruction with it)

- **Both 32-bit ARM engines could produce a library that crashes.** One `.ARM.exidx` entry covers every neighbour whose unwinding is identical, so an empty function, `bx lr` in two bytes, and the function straight after it are one entry. A four-byte jump over the first overwrote the start of the second. Over 23 `armeabi-v7a` libraries the junk engine did this to **81 exported functions in 11 of them** and the flattener to 3 in one. Both now do it to none.

- The gate looked for branches, and nothing in the image branches there: the caller is another library holding the symbol, a vtable slot, or an address the code computed. `arm32::head_is_shared` asks about all of them, for the jump the body will actually get, and both engines share it along with the branch scan each used to carry its own copy of.

- **Every structural check passed on the broken output.** `verify_arm32.py` now reads the symbols inside each jump, and `verify_arm32_cff.py` accounts for every changed byte of `.text`.

- **`selftest_arm32_neighbours.py` is new.** It calls everything in a library built of these shapes, before and after both engines, and holds them to what they must take as well as what they must refuse.

### Fixed (a statically linked 32-bit ARM program was taken and could not throw afterwards)

- Such a program has a `PT_ARM_EXIDX` and does not use it: its unwinder reads the table between two linker symbols, so the rebuilt one was read by nothing and the first exception ended in `std::terminate`. The README said statically linked images are refused, and on this machine they were not. Both engines refuse them by name now, static PIE included. No shared library is affected.

### Changed (more 32-bit ARM functions, from refusals that protected nothing)

- **62,899 bodies where the junk engine moved 42,054, and 1,005 across 18 libraries where the flattener took 404 across 12**, over the same 23 libraries, all verifying.

- A pointer to a Thumb function has bit 0 set and read as a pointer one byte into it, which is how a label table is recognised, so every such function with its address in a table was refused.

- The flattener refused a body for the alignment `nop` after it, and for a branch from outside into its middle, which still finds the old instructions where they always were.

- **RELR and Android's packed relocations are read.** Neither was, so a label table described by one was invisible. `libtorrent4j` ships RELR for three ABIs.

### Fixed (the corpus sweep called an output verified before verifying it)

- `mobile_corpus.py` counted every output as "obfuscated and structurally verified" and printed the failures separately, further down. The last figures written here said 178 verified and 0 failures. **They were 175 and 3**: three flattened Linux builds of `libsqlitejdbc.so`, whose bodies `verify_arm32_cff.py` could not find because it read the index alone and those functions are named only by symbols. The verifier reads both now, all three pass, and the summary counts what verified and what failed on one line.

- `verify_arm32_cff.py` decoded to the end of the section for every compare it read. On `libtorrent4j` that was over half an hour and is now eight seconds, with the same answers on the 28 outputs both versions were run on.

- The commit that gave the flattener its instruction-set-aware scan (`728d13d`) said the eighth shape in `selftest_arm32_run.py` covered it. That shape ran the junk engine only. It runs both now.

### Changed (a commit that touches only documents does not run CI)

- No step reads a document, and a fifth of the last fifty runs were for commits that changed nothing else.

### Fixed (two libraries could share one row's name)

- **A library is identified by its path in the corpus, not by its filename.** The sweep called each library `so.name.replace("__", "/")`, which reads back the path only because the extractor flattens an archive member's path into the name. Twenty-eight of the 141 files in the pinned corpus share a filename with another -- `libc++_shared.so` ships in three of the AARs, at four ABIs each -- so 141 libraries were reported as 125, and the verdict kept for each collapsed name was whichever row was written last.

  Point `--offline` at a tree that was unpacked normally rather than flattened and it is worse: every build of a library collapses to one name. The new corpus directory held `libwebp-imageio.so` seven times, one per machine, under a single label. A per-ABI gap can hide inside that, which is exactly what the Android coverage report added above is supposed to find.

  The origin is now the path relative to the corpus root, which is unique by construction and names the artifact the library came from -- something the old string never did.

### Measured (the whole corpus, on the engines as they now stand)

- 282 runs over 141 libraries: **186 obfuscated and structurally verified, 96 refused with a reason, 0 verification failures.** The sweep before it: 175 verified, 3 that failed and 104 refused.

- **79 libraries are built for an Android ABI. 77 are obfuscated by at least one engine and 52 by both.** The two that are not are the same file for two ABIs, `libshadowhook_nothing.so`, whose `.text` is zero bytes: every Android library in the corpus holding a single executable byte is obfuscated.

- The difference is all 32-bit ARM flattening, from the refusals taken out above.

### Changed (the flattener reads branches the same way, and takes three more libraries)

- **404 bodies across 12 of 23 `armeabi-v7a` libraries where it flattened 93 across 9**, all 12 passing `verify_arm32_cff.py`. Three libraries it could not touch at all it now flattens.

- The flattener carried its own copy of the two-pass scan and the same phantom targets, and its gate is wider than the junk engine's: any branch into a body anywhere refuses it, which is right for something that reorders blocks. So the same correction is worth more here.

### Changed (each body's branches read in that body's own instruction set)

- **42,054 bodies across 23 `armeabi-v7a` libraries where it moved 36,072**, 22 of 22 verifying. The compiled sweep goes from 25 programs and 40 bodies to **40 and 165**, all throwing through a rewritten body, 0 failing.

- The scan read the whole code section twice, as Thumb and as ARM, and merged. Decoding Thumb bytes as ARM does not fail, it produces instructions, and many look like branches to addresses nothing branches to. Measured over twelve libraries: **26,486 bodies refused for being entered below the top, of which 12,977 really are.**

- Two cheaper ways to settle a body's set were measured and discarded: mapping symbols survive in 1 of 23 libraries, the `.dynsym` interworking bit covers 6.9% of bodies. The decode the engine already does is moved ahead of the scan and reused, so the work moves rather than doubles.

- Mutation-tested both ways. Reading a settled body in the wrong set is caught by the synthetic's interior shape. Deleting the both-ways fallback for bytes no entry covers was caught by nothing, so an eighth shape was added for it: four bytes before the first index entry that branch into the first body and are never executed. The only true gap in an image is in front of the first entry, because every entry runs to the next one's start and the last runs to the end.

### Fixed (a gate that skips on a machine built to run it is not a gate)

- Both gates added today ran the tool with its own directory as the working directory while passing `--tool` through unchanged, so CI's `./build/ObfuGuard` was looked for inside `build/`. Three older scripts already call `.resolve()`; these two did not.

- `selftest_arm64_sdata8.py` looked for libstdc++ where clang would, and Debian's cross packages put it somewhere else, so on CI it skipped with `cstdio not found` and tested nothing while the run stayed green. It now looks in the three places those headers live.

- **A skip is now a failure on CI**, for all three of the new gates: the runner installs everything each one asks for, so a skip there means the gate is decoration. Locally, where a toolchain may be missing, a skip is still the honest answer.

- `selftest_workflow_yaml.py` had the same hole and was found by it: the local run reported `skipped: PyYAML is not installed`.

### Fixed (the corpus sweep judged flattened 32-bit ARM with the junk engine's verifier)

- `mobile_corpus.py` chose a verifier by machine alone, so an armeabi-v7a library flattened by the new ARM32 engine was checked by `verify_arm32.py`, which holds a body's branches to being the same branches afterwards. That is right for a body that moved whole and wrong for one the flattener took apart.

- Measured: it reported `libzstd-jni-1.6.0-3.so` armeabi-v7a as broken, and the library then counted as one **no engine could take** -- the same sweep's junk output passes. Two libraries moved from the obfuscated column to the refused one for no reason in the engines at all.

### Changed (handler pointers eight bytes wide, which is what the Android NDK writes)

- **42,485 bodies across 8 arm64-v8a libraries where it moved 33,429**, 61.5 per cent of what they describe to 78.2, all 8 still passing `verify_elf.py`.

- The pointer reaching a personality routine, and the one reaching an LSDA, are written at whatever width the CIE's augmentation names. The rewriter wrote four bytes and the gate in front of it refused anything else. gcc writes `sdata4`; **clang writes `sdata8`, so every library the NDK built is the second kind** -- 10,807 bodies refused for that and nothing else.

- The same gate is in the x86-64 junk engine and is widened with it.

- **`selftest_arm64_sdata8.py` is new.** gcc cannot produce the shape at any optimisation level or code model, all tried, so the program is compiled by clang and linked by the cross g++. It asserts the encoding before using the program: a test that quietly starts exercising `sdata4` because a compiler changed its mind still passes, and that is worse than no test.

- Mutation-tested both ways: write four bytes where eight are needed and it is a SIGSEGV, narrow the gate back to `sdata4` and it reports the body it refused.

### Changed (a vacated range keeps the rules it always had, and interior entry stops mattering)

- **36,072 bodies across 23 `armeabi-v7a` libraries where it moved 16,212**, all 22 obfuscatable ones still passing `verify_arm32.py`.

- A moved body leaves its own instructions behind, all but the few bytes the jump occupies. The rebuilt index used to write `EXIDX_CANTUNWIND` over that range on the grounds that a jump establishes no frame. **Nothing can unwind out of a jump** -- it calls nothing -- and writing that threw the rules away for every byte past it.

- With the range still describing what it always described, a branch from outside into the middle of a vacated body works: the instructions are the ones that were always there, at the addresses they were always at, and they unwind by the rules they always had. The gate now refuses only a branch landing *inside* the jump.

- **`selftest_arm32_cold_entry.py` is new, and it is the only thing in the suite that produces this shape.** A hot half that pushes and branches into a cold half at an offset, the cold half raising an exception under itself. Entering a function past its prologue is not it -- the epilogue would pop a frame nobody pushed -- so the branch is written in assembly, which is the only way to put a second described range inside one function's control flow.

- Measured, not argued: with `EXIDX_CANTUNWIND` written over the vacated range that program prints `terminate called after throwing an instance of 'int'` and aborts, **while every structural check on the same image passes**.

- `verify_arm32.py` required `EXIDX_CANTUNWIND` at a vacated address. It now requires that the entry says what it said before, which catches both that and any other change to it.

### Changed (the junk engine moves a body that unwinds through a routine of its own)

- **16,212 bodies across 23 `armeabi-v7a` libraries where it moved 14,451 two changes ago**, all 22 obfuscatable ones still passing `verify_arm32.py`.

- The refusal said the prel31 reaching the personality routine would change meaning if the bytes holding it moved. Those bytes are in `.ARM.extab`, which does not move: the body moves, the rebuilt index recomputes the word reaching the extab entry, and the scope table beside the routine holds offsets from the start of the function, which a whole-body move keeps true.

- `sweep_arm32.py` throws three frames deep through **25 programs' worth of moved bodies described exactly that way**, catching outside them, and nothing fails. That test could not be run at all until there was an ARM32 toolchain on this machine, which is why the refusal stood.

- The flattener still refuses them, and now for the stated reason: it puts the blocks back in a different order, so a try or catch range that was contiguous is not any more.

### Changed (a body nothing can unwind through may be entered from anywhere)

- **The ARM32 junk engine moves 14,896 bodies across 23 `armeabi-v7a` libraries where it moved 14,451**, all 22 obfuscatable ones still passing `verify_arm32.py`.

- The gate that refused any body something branches into below its first instruction was refusing it for the unwind table, not the control flow: everything past the jump left behind is the code that was always there, but the rebuilt index says `EXIDX_CANTUNWIND` over the range the body left. **For a body whose entry already said `EXIDX_CANTUNWIND` that takes nothing away**, so those may now be entered from anywhere past the jump.

- A branch landing *inside* the jump is still refused, for every body however described, because what it arrives at is half an instruction. Twelve bytes, the worst-case trampoline, since which one a body gets is not known until its new address is.

- **The synthetic image gained a seventh shape** where nothing is entered at its first instruction: five bodies entered sixteen bytes in, which must move, and one entered two bytes in, which must not. Its work sits in the bytes the jump overwrites -- filling them with nops instead proved nothing, because the caller fell through the wreckage into untouched code and the program printed the right answer with the guard removed.

### Changed (the compiled ARM32 sweep runs both engines, not only the junk one)

- **`sweep_arm32.py` puts every generated program through the flattener as well.** Its synthetic gate is six hand-built bodies; this is whatever a compiler emits at four optimisation levels in both instruction sets, half of it throwing three frames deep.

- Each engine's output goes to its own verifier -- `verify_arm32.py` for a moved body, `verify_arm32_cff.py` for a flattened one -- and a program counts as covered only if the engine that touched it also produced something that verifies.

### Changed (the 32-bit ARM flattener reaches fifteen times as many bodies)

- **6 flattened bodies across 2 libraries became 93 across 9**, over the same 23 `armeabi-v7a` libraries, and all 93 pass `verify_arm32_cff.py`.

- **`pop {r4, pc}` is a return, not a pc-relative reference.** Capstone does not file it under the jump group, so the gate that refuses a body for reading the pc was refusing every function that returns that way: 1,963 bodies of the eight libraries measured, more than any other pc shape.

- **A literal a body reads from inside itself now travels with it.** The word is copied into a pool past the last block and the load is re-encoded to reach the copy, always in the wide form so the layout can be computed before anything is assembled.

- **`r12` is only taken when the body leaves it alone.** Calling nothing frees `r12` from the ABI, not from the function: a leaf may use it as a scratch register, and if it carries a value from one block to another the transition between them destroys it. `libc++_shared.so` did exactly that, and the structural check found it.

- **The synthetic image gained a sixth shape** whose bodies carry a value in `r12` across a block boundary. Every one has to be refused; with the gate removed they are flattened and the program prints `aarm:arm:arm:ararm: six` -- each `write` taking a state number for its length.

### Added (a structural check for flattened 32-bit ARM, and the first real libraries through it)

- **`binary_test/verify_arm32_cff.py`.** Running a flattened body proves it on the paths that ran. This reads every state the dispatcher tests and every state any block assigns, and says whether those two sets agree. A block that assigns a state the dispatcher never tests is a jump into the trap, and at run time it shows up only on the input that takes that path.

- **Run on real libraries, not only the synthetic image.** `libnative-imagetranscoder.so` and `libzstd-jni.so`, six flattened bodies between them, no problems. Both use the pushed-register path rather than `r12`, so the half of the design the synthetic image does not reach is covered here.

- **Both gates were shown to have teeth.** Making a transition assign a state one hundred higher than it should is caught by the structural check on a real library (eight problems named) and independently by the synthetic image under `qemu-arm`, one by reading and one by running.

### Added (control flow flattening for 32-bit ARM)

- **A fourth flattening engine, and the first on any 32-bit architecture.** `ObfuGuard/elf/elf_arm32_cff.cpp`. It finds its functions through `.ARM.exidx` the way the ARM32 junk engine does, and keeps the dispatcher's state in `r12` when the body calls nothing, or in a callee-saved register the prologue already pushes and the body never touches. AAPCS32 offers no red zone and no reserved register, and EHABI cannot describe a frame that changes part-way through a function, so those two are the only places the state can go.

- **Measured eligibility.** Of 1,518 flattenable bodies in eight `armeabi-v7a` libraries, 477 have somewhere to keep the state and 143 of those make no pc-relative reference. The engine takes the 143 today.

- **Every branch it emits is read back.** Keystone reads the immediate after `b.w` as an address and the one after `beq.w` as a displacement, and says nothing about which it did. An emitter that checked only the encoding's length flattened five of five bodies in the synthetic image and produced a program that died with `SIGSEGV`.

- **`selftest_arm32_run.py` gained an image shaped for the flattener**, built with four blocks per body and no pc-relative reference, run under `qemu-arm` before and after. Removing the branch-target check makes it fail with signal 11.

### Added (four more artifacts in the downloaded corpus)

- **`com.datadoghq:dd-sdk-android-ndk`** -- a crash reporter's native half, built to run inside a signal handler, a shape nothing else in the corpus has.
- **`com.google.android.filament`** -- a physically based renderer: C++ with heavy template expansion and vector code in all four ABIs.
- **`io.antmedia:webrtc-android-framework`** -- a second WebRTC build, the same upstream C++ through a different vendor's toolchain.
- **`org.jitsi:libjitsi`** -- thirty-one desktop objects across five platforms in one jar, which is where the engines meet shapes no Android ABI produces.

### Changed (a library with no code in it is not a library the engines failed on)

- **`mobile_corpus.py` separates "no engine took this" from "there was nothing to take".** Two Android libraries in the pinned corpus are taken by no engine, and both are `libshadowhook_nothing.so`: the only executable section is `.text`, its size is zero, and there are no function symbols with a size. The summary used to print them exactly like a library an engine had refused.

- The summary line now counts them (`... N by none, of which M hold no executable byte`) and names which is which, so the distinction is in the output rather than in a docstring.

### Changed (the documented reason the ARM32 engine refuses a library was wrong)

- **Thirty-nine of the forty ARM refusals are `PT_NOTE`, not a missing index.** The docs said the refusals were C libraries built without exceptions, so they had no `.ARM.exidx` worth reading. Measured over the 76 32-bit ARM images in the corpus, exactly one refusal is that. The other thirty-nine have no `PT_NOTE` to convert and no spare program header, so the run stops before a single body is looked at -- one of them has 23,769 bodies waiting behind that one structural fact.

- **The per-library figures were stale.** 36 images obfuscated and verified, 23,286 bodies out of 43,803 eligible, 0 verification failures.

- **Two gates were removed, measured and put back.** Allowing a personality routine moves 9% more bodies; allowing a body entered below the top moves 194% more. Both pass structural verification on all 23 libraries tested. Neither is taken, because the only thing either gate protects is the unwinding, and that is the one thing no local check can observe.

### Added (an exception had never been thrown through a body the ARM32 engine moved)

- **`binary_test/sweep_arm32.py`: compiled 32-bit ARM programs, run before and after.** The two ARM32 gates that existed build their images by hand, so those images hold the shapes someone thought to write. A compiler emits shapes nobody chose -- literal pools inside functions, constants completed by adding the pc, tail calls, switch tables, IT blocks -- at four optimisation levels and in both instruction sets.

- **Half of them throw.** The engine rewrites `.ARM.exidx`, and until now nothing anywhere ran an exception through a body it had moved: the table was checked structurally and never exercised. A table that is well formed and wrong unwinds into the wrong frame, and no structural check can tell the difference. The throw is three frames deep and the catch is outside them, because a table wrong only about the outermost frame still works at depth one.

- **CI installs `g++-arm-linux-gnueabihf`.** The comment on the hand-built gate said there was no ARM32 cross-compiler on the runner. Nothing had tried to install one.

- Each program is also handed to `verify_arm32.py`, so a run that happens to produce the same output still has to describe itself correctly.

### Added (the ARM32 engine follows a constant that completes a pc-relative address)

- **`ldr rX, .LC0` followed by `add rX, pc` is now understood and repaired.** ARM has no `adrp`, so this pair is how a compiler reaches anything outside the function, and it was the single biggest reason the engine left bodies alone: measured across four armeabi-v7a libraries, 358, 517, 2042 and 1213 refusals against 0 for every other pc-relative shape.

  The repair changes the constant, not the code. The body gets its own copy of the word and the add is left exactly as it was.

- **Whether the constant moves depends on what the pair names.** The offset is measured from the add, so an address inside the same body keeps its meaning -- both ends travel together -- while an address outside does not travel and the constant has to come back by the distance moved. Subtracting from both would break every local reference of this shape.

- **Measured.** Across 23 armeabi-v7a libraries the junk engine goes from **9,860 bodies relocated to 14,451**, every one structurally verified. The pinned 32-bit ARM corpus goes from **10,928 to 15,698**, still 31 verified, 0 failing, 2 refused.

- **`verify_arm32.py` checks the address the pair produces**, working the pair out from the disassembly on its own rather than taking the engine's word for how a constant should have changed. An address that was inside the body must follow the body; one outside must stay where it is.

- **`selftest_arm32_run.py` gained a fourth shape and now verifies as well as runs.** Half its speakers reach a message inside their own body and half reach one in a pool past every speaker, because those two want opposite treatment. Running it is not enough on its own: the engine leaves the original body behind its trampoline, so a reference that wrongly keeps naming the old address still finds what it wants and the program prints the right thing. Both directions of getting the adjustment wrong pass under qemu and are caught by the structural check.

### Fixed (a patch never lands on a byte the body reads as data)

- **The ARM32 engine no longer writes into its own constant pool.** A pool word is four bytes that may decode as a perfectly good instruction: `0x474e4c43`, four bytes of a string in `libsqlcipher`, reads in Thumb as `ldr r4, [pc, #0x10c]`, and `cs_disasm` walks straight through it. Nothing can tell code from data there, so the rule is narrower and provable -- a byte some instruction in the body loads as a literal is never written to. Branch re-encoding had the same exposure and no body in the corpus ever hit it; the guard now covers both.

- **`verify_arm32.py` checks what a literal load reads, not just that its bytes are allowed to differ.** For every word loaded through the pc it resolves the address before and after the move and compares the four bytes found there. This is the check that caught the bug above, on the first library it was run against.

- **`rejected_pcrel` is split in two.** "Naming bytes outside their own body" is a literal the body reads from a pool it does not own; "reading the pc as a plain register" is `add rX, pc` completing a PIC address, where nothing static can say what was meant. Measured across four armeabi-v7a libraries, the first is **0** and the second is 358, 517, 2042 and 1213. The pool-copying path added for the first category therefore copies nothing today; it is kept because the PIC case needs exactly that machinery, with the copied word adjusted by the distance moved.

### Added (the ARM32 engine reads code the index never described)

- **A region before the first `.ARM.exidx` entry is split on sized symbols, the same way a long `EXIDX_CANTUNWIND` span already was.** A C library built without exceptions has nothing to unwind, so the linker emits one terminating entry near the end of `.text` and no others. Six of the forty 32-bit ARM libraries in the pinned corpus are shaped like that; `libwebp-imageio.so` for armv7 reaches 0.6% of its own `.text` while its symbol table sizes 981 functions.

  Adding entries below the first one cannot make unwinding worse: a search for an address there found nothing before and finds a span that says it cannot be unwound now, and both answers refuse.

  The 32-bit ARM corpus goes from **28 verified, 0 failing, 5 refused** to **31 verified, 0 failing, 2 refused**. What is left is one library whose `.text` is zero bytes and one with no `PT_NOTE` to convert.

- **A synthesized entry carries its own class, not the neighbour's.** It says `EXIDX_CANTUNWIND`, so it is `CantUnwind`. Inheriting the class of the entry it was derived from mattered in one case: the junk engine refuses a body whose entry names a personality routine, because that pointer travels with the entry and not with the body, and an entry that inherited `HasPersonality` was skipped for a reason that was never true of it. No library in the corpus is shaped that way, so nothing measured changes; `selftest_arm32_run.py` builds the shape, and without the fix every one of the six bodies is refused.

- **`selftest_arm32_run.py` builds that shape and runs it.** A position-independent image whose index names only `_start`, with six speakers reachable through the symbol table alone, padded past the split's four-kilobyte floor and each carrying its own message as a literal pool. It moves all seven bodies and prints the same six lines under qemu. The test also now requires the exact count rather than "more than zero" -- removing the split leaves one body of seven moved, which the old check passed.

### Added (the benchmark suite says which machine every row is)

- **An `Arch` column on every CSV, and plotters that refuse to pool two machines into one box.** The suite read x86-64 and aarch64 and recorded neither; it now reads every machine an engine emits -- x86-64, aarch64, i386, 32-bit ARM, MIPS32 and MIPS64 -- and each row says which. `--arch` picks one, and a CSV holding more than one without it stops and lists them.

  This is the same rule `--format` already enforced, for a stronger reason. An aarch64 instruction is four bytes and an x86-64 one is between one and fifteen, so instruction counts, branch density and the fraction of functions angr recovers all differ by machine before any obfuscation happens. A box drawn over pooled rows is a picture of that difference wearing a technique's label.

- **On 32-bit ARM, the instruction set is read per function.** Picking capstone by machine is right for five of the six and wrong for the one that matters most: a 32-bit ARM image holds both sets, and which one a function is in is recorded nowhere but the low bit of its symbol address. Android's armeabi-v7a libraries are overwhelmingly Thumb -- `libsqlcipher.so` is 425 Thumb functions and no ARM ones -- and reading Thumb as ARM does not fail. On that library it returned **381,935 instructions where there are 739,764**, half of them missing and the other half invented, with nothing in the output saying so. Each function is now decoded in the set its own symbol names; on an all-ARM image the result is unchanged to the instruction.

- **The 32-bit ARM entry scan is split the same way.** Trying both patterns everywhere is wrong by construction whatever the hit rate looks like: a Thumb `push {..., lr}` is the halfword `0xB5xx`, and that sits inside ordinary ARM words. Scanning an all-ARM library both ways returned 169 candidates against 105 for ARM alone, and the 64 extra cannot be entries because nothing in that region is read as Thumb. What the remaining candidates are is not something the corpus can settle -- these libraries are stripped, 20 exported functions for 30 KB of code -- so the figure stays a recovery rate and is not reported as a function count.

- **Function-entry recognition per machine.** angr's CFG misses functions it never reaches, and the scan that finds the rest matched x86 prologues or, on aarch64, a masked `stp x29, x30, [sp, #-N]!`. Running either over 32-bit ARM or MIPS does not fail -- it returns the rate at which some fixed bytes happen to appear in unrelated code, and that lands in the same column as a real recovery rate. 32-bit ARM now matches `push {..., lr}` in both its Thumb and ARM encodings, MIPS matches `addiu`/`daddiu $sp, $sp, -N` with the sign bit set, and both are checked against hand-assembled encodings in the self-test CI already runs.

- Measured end to end on eight pairs across all six machines, built from the pinned mobile corpus.

### Fixed (three machines were named wrongly, and two were not named at all)

- **`0x16` is EM_S390, not PowerPC64 little-endian.** `mobile_corpus.py` called it `ppc64le`, so the corpus's three s390x libraries were reported as PowerPC; and because `ppc64` and `ppc64le` share `e_machine` `0x15` and are told apart by `EI_DATA`, four real `ppc64le` libraries were reported as `ppc64` at the same time. The table now folds endianness in where it is part of the ABI, and `loongarch64`, 32-bit `ppc` and `sparc` -- all present in the artifacts, all previously summarised as a hex number -- are named.

- **A 32-bit big-endian image was refused as "e_machine 0".** `elf32_machine` read the machine little-endian only and returned zero for anything else, which is every SPARC and 32-bit PowerPC library in the corpus. It now reads the field in the file's own byte order through a new `elf32_identify`, and the refusal says both the machine and that the image is big-endian -- a separate reason worth stating, since the machine may well be one an engine reads. Routing is unchanged: `elf32_machine` still reports zero for a big-endian image on purpose, because no 32-bit engine reads one and handing it to a reader that assumes the other byte order would be worse than refusing it.

### Changed (the ARM32 trampoline is four bytes where it reaches)

- **A relative branch, falling back to the twelve-byte form only where it does not reach.** The twelve-byte computed jump the previous entry introduced is correct everywhere and needed nowhere most of the time: within a library of ordinary size the appended region is a few megabytes away, and `B.W` spans 16 MB. So the engine emits four bytes when the branch reaches and twelve when it does not, and the floor on a body's size drops from twelve to four.

  This is better than both of the things it replaces. On `libsqlcipher.so`: 213 bodies moved under the old eight-byte absolute form that did not survive a load bias, 199 under the twelve-byte computed form, **256** now. Across the 33 32-bit ARM images in the corpus, **28 verified, 0 failing, 5 refused and 10,925 bodies moved** -- against 27 verified and 6 refused before any of today's work, when every one of those outputs would have crashed on a device.

  Which form a body gets is not known until its new address is, so the engine now drops a body that cannot hold its trampoline in a pass between assigning addresses and rebuilding the index. Doing it later, in the write loop, is what left 14 bodies described at their new address with the originals still in place and their unwind entries destroyed.

### Fixed (two verifiers that reported the wrong thing)

- **`verify_arm32.py` demanded twelve bytes to read a four-byte trampoline.** The last moved body in opencv's ARMv7 build sits ten bytes from the end of `.text`, so the read came back short and a correct trampoline was skipped: 1,049 bodies moved, 1,048 trampolines found. It now reads what is there.

- **`verify_elf.py` compared eight bytes at every function symbol.** On i386, `__x86.get_pc_thunk.dx` is four bytes and the next function begins immediately after it, so the comparison took in half of a neighbour that is entitled to a trampoline. `libwebp-imageio.so` for x86 failed on that while the thunk itself was untouched. Each symbol is now checked over its own length, and never past the start of the next thing the image describes.

### Added (the MIPS engine reads both widths)

- **mips64.** The same engine opened to n64 rather than a second one written beside it: the branch forms, the jump region, which indirect jumps are safe and the `$t9` convention are all identical at that width. Three things are not. The FDE's `initial_location` and `address_range` are eight signed bytes instead of four, so `rebuild_unwind` learned to write both -- guarded on the encoding, so no other machine's output changes. `r_info` puts the relocation type in the highest byte of eight with the symbol index in the low four, and uses `REL` rather than `RELA`, so reading it the way every other 64-bit machine is read finds nothing and reports that no pointer lands anywhere. And the trampoline's add is `daddu`: `addu` adds the low 32 bits and sign-extends, which is right exactly while every address fits in 32 bits.

  On `libjnidispatch.so` for `mips64`, **118 of 149 eligible bodies relocate** and `verify_mips.py` passes all 118. Unlike the 32-bit library this one exercises branch re-encoding: 652 branches inside a moved body and 2 that leave one.

- **`selftest_mips_synthetic.py` now builds four images** -- o32 and n64, each `ET_EXEC` and `ET_DYN` -- because each of those two choices changes what the engine writes and each has a wrong answer that still runs. Writing `addu` where `daddu` belongs passes three of the four and fails the fourth, which is the only one qemu maps above 4 GB.

### Fixed (a trampoline that names an address is wrong in a shared library)

- **The 32-bit ARM engine wrote link-time addresses into its trampolines.** Every Android `.so` is `ET_DYN`, the loader maps it at a bias of its choosing, and the word the trampoline jumped through sat in `.text` with no relocation covering it. Measured on an obfuscated `armeabi-v7a` library: 213 trampolines, 213 absolute addresses, 0 of them fixed up at load time. Every structural check passed on that output and every one of them was right about what it checked; none of them ran it anywhere but where it was linked.

  The behavioural evidence for this engine was an `armhf` build of busybox, a fixed-address executable, where the link-time address is the run-time address and the trampoline is correct. The bug was invisible in the one kind of program used to look for it.

  Both trampolines now carry a distance and get the other end from the program counter: Thumb becomes `LDR.W IP, [PC, #4]` / `ADD IP, PC` / `BX IP`, ARM becomes `LDR IP, [PC, #0]` / `ADD PC, PC, IP`, both twelve bytes instead of eight, both using the register AAPCS reserves for a veneer. A plain relative branch would have been four bytes and does not reach: Thumb's `B.W` spans 16 MB and the largest library in the corpus would need 108 MB.

  This costs bodies of 8 to 11 bytes, **4,399 of the 410,182 index entries in the 32-bit ARM corpus, 1.07%**. Over the 33 32-bit ARM images the corpus holds the result goes from 27 verified and 6 refused to **25 verified, 0 failing, 8 refused**. The 27 it replaces were not 27 working libraries.

- **The same mistake in the MIPS engine, caught before release.** Its trampoline now adds `$t9`, which position-independent MIPS guarantees holds the callee's address -- the guarantee the body's own `$gp` arithmetic already rests on. A body that something enters by a direct branch instead of through the GOT has no such guarantee and is refused in a relocatable image.

- **The ARM32 size filter did not follow the trampoline.** `min_size` was the literal 8 while the trampoline write used `arm32::trampoline_size()`; raising one without the other copied 14 bodies, described them at their new addresses and left the originals in place with their unwind entries destroyed. The filter now asks the trampoline how big it is.

- **`binary_test/selftest_arm32_run.py`**, the gate that would have caught it: a position-independent `ET_DYN` ARM32 image run under `qemu-arm` before and after. Restoring the old trampoline makes it fail with signal 11 and no output.

### Added (five more artifacts in the corpus)

- `com.couchbase.lite:couchbase-lite-android`, `com.microsoft.onnxruntime:onnxruntime-android`, `com.tencent:mmkv-static`, `io.github.webrtc-sdk:android` and `com.github.gotson:webp-imageio`, pinned by sha256 like the rest. They add 27 native libraries across all four Android ABIs plus a desktop build, a second machine learning runtime by a different vendor than pytorch, and one of the largest C++ codebases anyone ships to a phone.

  They were worth adding on their first run: `libwebp-imageio.so` for x86 is what exposed the `verify_elf.py` false positive above, and nothing in the existing 141 libraries had the two adjacent four-byte thunks that triggered it.

### Added (a sixth engine: 32-bit MIPS)

- **32-bit MIPS junk injection.** `ObfuGuard/elf/elf_mips_junk.{h,cpp}`. MIPS finds its functions in `.eh_frame`, so the index, the writer, the unwind rebuild and the trampoline bookkeeping are shared with the x86-64 engine; what is not shared is what a moved instruction means. A conditional branch carries a signed 16-bit word distance and is re-encoded when its target is outside the body, refused when the new distance does not fit. `j` and `jal` carry 26 bits of word address and take the top four bits from the delay slot's own program counter, so they are correct where they land unless the move crossed a 256 MB boundary, which is refused. `jr` and `jalr` are moved only through `$ra` or `$t9`.

  Position-independent MIPS needs no repair at all for the global pointer, which is why this was worth building. A function computes `$gp` from `$t9` and a link-time constant measured from its own first byte; the caller loads that first byte out of the GOT, so entering a trampoline at the original address leaves `$t9` holding exactly what the arithmetic expects. The trampoline is sixteen bytes through `$at`, the one register the ABI lets a call destroy. 117 of the 161 functions in the MIPS library in the corpus build `$gp` that way, and all 117 move.

  On that library -- `libjnidispatch.so` for `mips`, the only 32-bit MIPS binary in the corpus -- 152 of 160 eligible bodies relocate and `verify_mips.py` passes all 152. mips64 is refused by name, from the MIPS engine rather than the x86-64 one, so the refusal says that mips64 has a different ABI and no engine here instead of saying what some other engine happens to read.

- **`binary_test/selftest_mips_synthetic.py`**, a MIPS32 program built with keystone and executed under `qemu-mipsel` before and after, required to print the same six lines. It is built twice, `ET_EXEC` and `ET_DYN`, because the engine writes a different trampoline for each and only the second kind resembles what ships.

  It exists because the corpus cannot test what matters. The MIPS library has 1,576 PC-relative branches that stay inside their own body, exactly 1 that leaves one, and no `j` or `jal`; of the 1,249 branches in the bodies the engine moves, every one is internal and needs no repair. Removing the re-encoding entirely leaves `verify_mips.py` reporting that all 152 bodies passed. The synthetic image therefore ends half its functions with `beq` and half with `j`, both leaving the body for an epilogue no FDE covers. Three deliberate breakages were tried against it and it caught all three.

- **`binary_test/verify_mips.py`**, the structural check, wired into `mobile_corpus.py` so MIPS is no longer handed to a verifier that decodes x86. It now also reports how many branches it saw inside a moved body, leaving one, and as `j`/`jal`, so a run that exercised nothing says so rather than reporting a large number of bodies checked.

### Added (a fifth engine: Android `armeabi-v7a`)

- **32-bit ARM junk injection.** `ObfuGuard/elf/elf_arm32.{h,cpp}`, `elf_arm32_junk.{h,cpp}` and `elf_arm_exidx.{h,cpp}`, with `ElfWriter` taught to read and write ELF32 alongside ELF64. A 32-bit ARM image is routed to it instead of refused; 32-bit x86 is still refused by name, and flattening still has no 32-bit engine on either machine.

  The design was decided by measurement, not by porting the aarch64 engine. The other two engines find functions through `.eh_frame`, and on this machine that finds nothing: of 39 shipping `armeabi-v7a` libraries from Maven Central, 2 have a `PT_GNU_EH_FRAME` segment at all and the few with an `.eh_frame` section have four bytes in it. What they do have is `.ARM.exidx`, reached through `PT_ARM_EXIDX`, holding 419,317 entries across the same 39. `ArmExidxIndex` reads that, and was checked against an independently written pyelftools reader over all 419,317 entries with no differences.

  Which instruction set a body is in is the binding constraint, and nothing states it outright. `.symtab`'s `$a`/`$t` mapping symbols are stripped in 30 of 32 libraries; `.dynsym`'s interworking bit covers only exported functions, 20.7% of entries. The rest are decided by decoding the body both ways and accepting the answer only when exactly one decode consumes every byte. Both, or neither, leaves the body alone -- the wrong answer here reinterprets a whole function rather than corrupting one pointer.

Measured over the 32-bit ARM half of the downloaded corpus: **30 libraries obfuscated, all 30 passing `verify_arm32.py`, 0 verification failures**, 10,891 bodies relocated out of 33,125 eligible (32.9%), and 11 libraries refused with a reason. Every one of those eleven refusals is the same fact about the format: they are C libraries compiled without exceptions, and a C library without exceptions has no `.ARM.exidx` worth reading -- `libsqlitejdbc.so` for `arm`, `armv6` and `armv7` has one entry, `libshadowhook_nothing.so` has none. There is nothing in them to move, and the tool says so instead of inventing something.

- **`binary_test/verify_arm32.py`**, the ARM32 counterpart of `verify_elf.py`, restated against the index this format has. `binary_test/selftest_arm32_synthetic.py` builds its own ELF32 ARM image from hand-encoded Thumb, so CI has an ARM32 gate without a cross-compiler or a network. `mobile_corpus.py` now picks the verifier by machine, and its pinned corpus grew from 4 artifacts to 21.

- **`OBFUGUARD_ARM32_MAX_MOVES`** caps how many bodies may move. `OBFUGUARD_SEED` makes a bad image reproducible; this makes one bisectable, which is how the branch bug below was found in six runs.

### Added (i386)

- **The ELF junk engine reads i386.** No new engine: `.eh_frame` describes a function the same way at either width, and the trampoline is the same five bytes. `ElfIndex` was taught to read ELF32 headers and four-byte `absptr` pointers -- checked against pyelftools over 496098 FDEs in 27 shipping i386 libraries, with no disagreement -- and `ElfWriter::arm_relative_pointer_inside` became `elf32_relative_pointer_inside`, picking `R_386_RELATIVE` or `R_ARM_RELATIVE` by machine instead of being named after one of them.

- **The thing i386 has that x86-64 does not.** A position-independent i386 function obtains its own address and adds a link-time constant to reach the GOT, either by calling a four-byte thunk (gcc) or by calling the next instruction and popping the pushed return address (clang). Move the body and that constant is wrong by the distance moved. The engine subtracts the distance from the add's immediate when the computed address lands outside the body, leaves it alone when it lands inside -- that is a local label, which moved with everything else -- and refuses the body when the add is not the next instruction, which 15 of 8617 such bodies across five shipping images are.

- **Measured yields.** libconscrypt_jni 5975 of 6136, libsqlcipher 2700 of 2819, liblzma.so.5 327 of 347, libjnidispatch 144 of 161, xz 133 of 140.

### Measured (what the corpus covers)

- **The full sweep after the fixes below: 282 runs over 141 libraries, 154 obfuscated and structurally verified, 128 refused with a reason, 0 verification failures.** Exactly two runs changed from the previous sweep, and they are the two that fix repaired: `libopencv_java490.so` and `librealm-jni.so`, both x86-64 flattening, both FAIL to pass. Nothing else moved, so neither fix cost yield anywhere.

- **69 of the 75 Android-ABI libraries are obfuscated by at least one engine, 33 by both.** The six that no engine takes are measured rather than argued in `docs/testing.md`: two are `libshadowhook_nothing.so`, whose `.text` is zero bytes and which has no function symbols at all; two are MIPS, an ABI the NDK dropped in r17; and two are libraries whose format describes almost nothing -- `libimagepipeline.so` has 18 index entries, `libsqlitejdbc.so` has 7 for a megabyte of code.

### Added (a span that says it cannot be unwound is not one function)

- **The ARM32 reader splits an `EXIDX_CANTUNWIND` span on `.dynsym`'s sized functions.** A C library built without exceptions has an index that exists only to say "do not unwind here": `libsqlitejdbc.so` for Android arm has seven entries, every one of them `EXIDX_CANTUNWIND`, and one spans 1,044,616 of its 1,044,684 bytes of code. Read literally that is a single body the size of the library, which nothing can move, and the library was refused for having nothing eligible.

  Inside such a span there is no unwind contract to break -- the table already says there are no rules -- so a sized function symbol is a safe place to cut, and the synthesised entries are `EXIDX_CANTUNWIND` too, so the rebuilt table means at every address exactly what the original did. A span with real unwind rules is left alone, because there the table is the authority and a symbol is not. `.dynsym` is the source rather than `.symtab`: this library has no `.symtab` at all, and 30 of the 32 shipping ARM32 libraries measured earlier have none either.

  With `OBFUGUARD_SEED` pinned: **libtorrent4j 347 to 399 bodies, libopencv_java490 for ARMv7 805 to 1009, libsqlitejdbc for Android arm from refused to 1 of 1**, and libc++_shared unchanged. **All 27 obfuscatable ARM32 libraries in the corpus still pass `verify_arm32.py`, none failing.** Android-ABI coverage goes from 69 of 75 libraries to **70 of 75**.

  Two bugs were found and fixed while building it, both by the verifier rather than by reading. A synthesised entry inserted inside a real one shortened the real one's extent, because an entry's extent runs to the next entry -- so a body the engine then moved was the front of a function rather than a function, and `libopencv_java490` moved 208 bodies instead of 123 with branches pointing into what was left behind. A real entry now measures to the next real entry. And `verify_arm32.py` took its candidate trampoline sites from the original index alone, so a correct output read as seven unexplained bytes in `.text`; it now derives sized functions from the original image the same way.

### Measured and not built (two directions, both decided by numbers first)

- **Finding functions through symbols generally, in place of unwind data.** `libsqlitejdbc.so` for Android arm has 7 `.ARM.exidx` entries for a megabyte of code and 63 sized function symbols, which made symbol-driven discovery look like the way to cover libraries built without exceptions everywhere, not only inside a span that says it cannot be unwound. Measured across the corpus first: sized function symbols that no unwind entry already covers number **31,184 against 2,190,862 described by unwind data, 1.4%**, and **114 of the 139 images gain nothing**. The images that gain most are s390x and ppc, which have no engine at all. Not built: symbols are now read only where the index says there is nothing to say, which is the narrow case above.

- **A 32-bit flattening engine**, which is 61 of the 128 refusals on its own. The x86-64 engine keeps dispatcher state in the System V red zone and i386 has none, so the dispatcher needs free registers instead: **9,123 of 397,454 i386 bodies have `eax` plus one other register free, 2.30%**, with `eax` in use in 388,269. That rules out register scavenging. Widening the function's own frame has a precedent, since `common/frame_slot.*` does exactly that for PE and qualifies 49.8% of ranges there -- but measured on i386 the same shape is **19,902 of 397,454 bodies, 5.01%**, because **306,171 of them have no `sub esp` in the prologue at all**. x86-64 functions allocate a frame as a matter of course; i386 ones mostly keep a frame pointer, allocate by pushing callee-saved registers, or are leaves. So the engine is buildable and would reach under one body in twenty against the one in five the x86-64 engine reaches, and it would change no library's verdict: every `x86` and `armeabi-v7a` library in the corpus is already obfuscated by junk injection. Written up in `docs/control-flow-flattening.md`; not built.

### Fixed (the flattening engine moved a call without re-encoding it)

- **The preserved prologue was copied verbatim.** The flattening engine keeps the bytes up to the last CFI rule and reorders everything after, so that the rules keep meaning what they meant. It inserted those bytes unchanged, which is right only if none of them names an address -- and a direct call does. The whole function moves to an appended section, so a `call rel32` carried across points as far from its target as the function moved. In `librealm-jni` one prologue ends `call 0x8d7e30`; at its new address those same five bytes mean `call 0xce2550`, three megabytes past the end of the last `PT_LOAD`. The instruction-by-instruction repair the engine already applied to every other block, which fixes both a RIP-relative operand and a direct transfer, now covers the prologue as well. It changes no instruction's length, so the CFI offsets the prologue is preserved for are untouched.

  Whether a call falls inside that prefix is a question about the compiler. gcc emits a CFI rule in the epilogue, which puts the last rule near the end of the function -- past the depth this engine accepts, so those functions are refused outright. clang commonly emits nothing after the prologue, so the last rule lands on the frame setup and the next instruction, often a call, is the last thing preserved. No gcc on a Linux build host produces the clang shape, which is why nothing caught this: `selftest_elf_shared.py` runs the flattened output of ten library builds and all ten passed. **`binary_test/selftest_cff_prologue_call.py`** builds the shape in assembler with the rules placed by hand, then runs it. With the prologue copied as it was, it segfaults before writing a byte.

- **Rebuilt switch tables were not self-delimiting.** They were packed back to back, and nothing in the entries says how many there are -- the count lives in a guard branch the dispatcher moved elsewhere. A reader walking one therefore runs into the next and measures its first entry from the wrong base. In `libopencv_java490` that made entry 8 of a correct eight-entry table resolve 0x20 short of the stub it names, and the structural check reported the function as sending one case of nine somewhere other than the dispatcher. Each table now ends in a zero word, which points at the table itself and so is never inside the function.

### Fixed (an i386 engine that passed every structural check and wrote nothing)

- **Only the gcc idiom was recognised.** The clang one -- `call` to the next instruction, then `pop` -- was invisible, and it is what the Android libraries use exclusively: 5467 of 6369 bodies in libconscrypt_jni, 2618 of 2875 in libsqlcipher. All of them were relocated, and `verify_elf.py` reported every check passing, because no structural check can see it: the call still targets the same place and the add is not a branch. The behavioural rig did not catch it either, because Debian builds `xz` and `liblzma` with gcc. It was found by counting which idiom each body uses. `binary_test/selftest_i386_pic.py` now assembles an i386 program that uses the clang form, runs it, obfuscates it and runs it again; with the repair removed the program writes nothing.

- **`verify_elf.py` decoded i386 images as x86-64.** Both capstone handles were opened with `CS_MODE_64` regardless of the image. That does not fail -- it yields instructions, with operands, at plausible addresses, and every branch target it reports is wrong. It turned a correct libconscrypt_jni into "branch at 0x418804 targets 0x11060c08, which is not mapped", 196 MB past the end of a 32-bit library.

- **The shared-library gate counted a correct refusal as a failure.** It drives both engines over every library, and flattening has no 32-bit engine, so five perfectly correct refusals were reported as five failures. A refusal is now the right answer at 32 bits -- but only a refusal that says so in the file's own terms and names the width and the engine. One with nothing behind it, or one blaming a missing MZ signature, still fails.

- **`selftest_elf_shared.py` read every ELF as 64-bit.** Its own header reader used the ELF64 offsets whatever the image, so an i386 library came back with an entry point of 0x3400000000 and the test declared five perfectly good libraries broken for having one. A shared library has no entry point, which is the thing that check exists to confirm.

- **The refusal breakdown did not add up.** Bodies entered below their first byte were counted in no total, so the reported "left alone" number was smaller than the sum of its parts, inviting the reader to assume the difference had been moved.

### Fixed (the Windows build, and the reason nothing noticed)

- **The ARM32 sources were added to `CMakeLists.txt` and not to `ObfuGuard.vcxproj`.** The two build systems keep separate lists, so the engine built clean on Linux, passed every gate, ran against three dozen shipping libraries, and then failed to link on Windows with `LNK2001: unresolved external symbol ... elf_arm32_inject_junk` -- a definition that was in the repository the whole time, in a file Windows was never told to compile. `binary_test/selftest_build_parity.py` compares the two lists in both directions and runs in CI before anything that needs a compiler.

- **The ARM32 gate ran its verifier with `python3 -I`.** Isolated mode implies `-s`, which drops the per-user site directory, and that is exactly where a CI runner's `pip install capstone` lands on a system Python that marks itself externally managed. The harness that reads downloaded libraries keeps `-I`, because there the isolation is the point; the self-test, which reads a file it wrote itself a moment earlier, does not. The gate also installs what it needs rather than inheriting it from an earlier step.

### Fixed (an engine that passed every structural check and segfaulted)

- **A branch out of a moved body kept its old displacement.** The immediate in a `B` or a `BL` is relative to PC, so the same bytes at a new address name the old target plus the distance moved. The engine checked that the new address could still reach the old target -- a check that establishes the branch *could* be re-encoded -- and then copied the bytes unchanged.

  Nothing structural could see it. `verify_arm32.py` passed, the whole `armeabi-v7a` corpus verified, and an `armhf` build of busybox obfuscated with it printed `hello` and died with signal 11 on `sha256sum`, `sort`, `awk`, `gzip` and everything else. Bisecting with the new cap named one body of twenty-eight: 28 bytes at `0x17f24`, whose `bl #0x9e510` landed about 790 KB from the function it meant to call.

  Branches that leave a body are now assembled again for the new address with keystone, then disassembled and compared against the target they were asked for -- so a disagreement between capstone's text and keystone's parser refuses the body instead of shipping it. A conditional branch inside an `IT` block is refused outright, because its condition comes from the `IT` and not from its own encoding. All seventeen busybox workloads now match the original in stdout, stderr and exit status, and `qemu-arm -d in_asm` shows execution entering the relocated region at ten addresses across four moved bodies, `0x160050` among them -- the body whose branch caused the crash.

  `verify_arm32.py` gained the check that would have caught it: every direct branch in a moved body must point where the same branch pointed before. Reverting one branch to a stale target in a working output is now reported by offset and by how far off it is.

- **`BX LR` was treated as an indirect branch.** It is a return: it goes to an address the caller put in `LR`, which moving the body does not touch. Refusing it is the same mistake as refusing `RET`, and on this machine it is how a leaf function returns, so it refused most of them. `POP {..., PC}` was already allowed through for exactly this reason, which is how the inconsistency was visible in the code before it was visible in a measurement.

- **The rebuilt `.ARM.exidx` was never pointed at.** `ElfWriter::file_offset_of` bounds its answer by the size of the file as it was read, and the rebuilt table lives in the appended region past the end of that -- so the lookup failed for every address in the new region, the retarget loop broke silently, and `PT_ARM_EXIDX` went on naming the original table. The engine reported 39 relocated bodies and wrote an image whose index described none of them. The lookup goes through the section list now, as `retarget_eh_frame_hdr` already did, and the writer fails loudly rather than breaking out of a loop.

- **A Thumb literal load's target was computed with the ARM rule.** PC is the instruction's address plus eight in ARM and plus four in Thumb. Over 3,715 Thumb literal loads in Conscrypt's `armeabi-v7a` build, the correct rule puts the target inside its own function 97% of the time and the wrong one 65%. A target computed four bytes high can place a reference that really sits below the body inside it, which accepts a body that had to be refused.

- **The scan for branch targets stopped at the first byte it could not decode.** A code section holds literal pools, label tables and bytes of the other instruction set; run once over Conscrypt's `.text` it returned 25 instructions out of two hundred kilobytes, which left the interior-entry check with almost nothing to work from. It restarts past each stop now.

- **`capstone[core,x86,arm64]` was missing `arm`.** The 32-bit architecture is a separate vcpkg feature from `arm64`, easy to assume is included in it, and leaving it out builds a binary that reports "this build has no arm support" on every Android 32-bit library. Worse, `vcpkg install` on an already-installed package does not add features: it reports success and leaves the old build in place. Every install line now asks for `capstone[core,x86,arm,arm64]`, and `installation.md` says to remove the package first.

### Fixed (a success the tool did not have)

- **Both ELF CFF paths reported writing a file they had not written.** `ElfWriter::save` sets the report's `error` field and returns false when an image has no `PT_NOTE` to convert into the `PT_LOAD` that maps the new code. `run_elf_cff` and `run_arm64_cff` read that field only inside their `flattened == 0` branch, and the save is the last thing either does, so by the time it fails the count is large and the error is never looked at. On `org/sqlite/native/Linux/x86_64/libsqlitejdbc.so` the tool printed "Flattened 1569 of 1839 eligible function(s)", then "Wrote ..._cff.so", then exited **0**, with nothing on disk. The two junk paths check `error` unconditionally and were right all along, which is why the same libraries refused loudly through junk and silently through CFF.

  Both CFF paths now report the error whatever the count. On top of that `announce_written` stats the file before claiming it, so an engine's report is checked against the filesystem rather than believed: every ELF engine ends there, and all four now return non-zero when the output is missing or empty. After the fix that library gives rc=1 and "Flattened 1569 function(s), then could not write the result: no PT_NOTE to convert". A library that does write still writes.

### Added (real libraries, not generated ones)

- **`binary_test/mobile_corpus.py` — four pinned Maven Central artifacts, 32 shared objects, seven machine types.** The generated corpus answers "does the tool handle the shapes a compiler produces"; it cannot answer "does it handle the shapes the world ships", because the generator only emits what it was taught to emit. The artifacts are `conscrypt-android` 2.10.0, `sqlcipher-android` 4.9.0, `shadowhook` 1.1.1 and `sqlite-jdbc` 3.50.3.0, each pinned by sha256 rather than by version alone, and the last of them is the same sources built for bionic, glibc, musl and FreeBSD, which is what separates an ABI problem from a libc one. Everything downloaded is data: archives are opened with `zipfile`, only `.so` members are extracted, member names are flattened rather than trusted as paths, and nothing extracted is executed.

  It asserts a contract rather than a list of winners: the tool never exits 0 without leaving a non-empty file, a refusal says why, every output produced passes `verify_elf.py`, and nothing crashes. Which libraries succeed is deliberately not pinned, because a stated refusal is a correct answer and pinning it would turn every honest one into a failure; a floor of twelve verified outputs stands in its place so a tool that refused everything could not pass.

  Measured on the pinned set: 64 runs over 32 libraries, **18 produced an output and all 18 passed `verify_elf.py`**, 46 refused with a stated reason. Every real arm64-v8a and x86_64 library in the set went through both engines and verified. The 32-bit images, ppc64 and riscv64 are refused by name. The aarch64 results were also loaded rather than only read: `dlopen` with `RTLD_NOW` under `qemu-aarch64` resolves every relocation eagerly and runs `DT_INIT_ARRAY`, and the original and both obfuscated variants of the glibc aarch64 `libsqlitejdbc.so` all load and resolve an exported symbol.

  Checked against the bug it was written for before being trusted: pointed at the tool built from the commit before the fix, it exits 1 and names four failures, every one `exited 0 and wrote nothing`; pointed at the fixed tool over the same corpus on disk, it exits 0.

  Not wired into CI: it needs the network, and a job that fails when Maven Central is slow would make a red tick mean two things.

### Added (ELF: a second container)

- **`ObfuGuard/elf/` — four engines, one pair per format.** `elf_index` walks `.eh_frame` directly, CIE and FDE, the augmentation string and the `DW_EH_PE` pointer encodings a position-independent image uses for nearly everything, and classifies each entry the way `UnwindIndex` classifies a `RUNTIME_FUNCTION`. No `<elf.h>`: the structures are declared in the repo so the same file compiles on the Windows build. A Linux binary used to be told "Not a valid PE file (Missing MZ signature)", which is true and useless.

  Validated against pyelftools over 200 generated Linux binaries, 128258 FDEs. The numbers are why the port was worth making: **99.8%** of ELF bodies carry no handler against 65.7% on PE, chained unwind does not exist, and **0 of 128258** funclets sit inside a parent's range — the case that broke 64 of 75 PE programs. DWARF CFI is position-independent by construction, so moving a body and re-pointing its FDE keeps the description correct.

- **`elf/elf_jumptable.*` rebuilds a switch table beside the body that reads it.** A table's entries are deltas from the table, the table stays behind in read-only data, and so every case goes on naming bytes the trampoline has just overwritten. Refusing every body with an indirect jump cost **88424 bodies — 42% of everything otherwise eligible** over the 282-binary corpus. The entry count comes from the range check the compiler already wrote down, not from reading entries until one stops looking plausible, and every entry must land inside the body on an instruction boundary or the whole body is disqualified. Measured: **119971 bodies relocated before, 188778 after**, 0 failing.

- **Flattening accepts a function that dispatches through a switch.** Each case becomes a block reached through a stub performing the ordinary transition, because a case arriving directly would bring whatever the switch comparison left behind. Two invariants are checked rather than assumed, since both fail quietly: a stub landing anywhere but where the layout reserved it leaves the table pointing into the middle of an instruction, and a case whose block has no id dispatches on zero, matches no arm and spins forever — on the case nobody tested. Measured: **functions flattened 1927 → 17722**, 0 failing.

- **A shared library is obfuscated, and mapped on a 16 KB page.** Both engines refused every function of every `.so`, and nothing in the reports said so: `in_primary_code` found `.text` by asking which section held `e_entry`, and a library has none — `e_entry` is 0 in every `.so` measured, all four Android NDK ABIs included. The section is resolved by entry point when there is one and by name when there is not. The appended segment's alignment now comes from the image's own program headers, capped at 64 KB, because a device with 16 KB pages will not map a library that is only 4 KB congruent.

### Added (aarch64)

- **Both ELF engines read aarch64.** `elf/elf_arm64*` is the instruction layer; the container work turned out identical on both machines and is shared through `elf/elf_unwind.*` rather than written twice. What differs is that a displacement cannot be widened in place: `b`/`bl` reach 128 MB, `b.cond` and `adr` 1 MB, `tbz` 32 KB, and every instruction is four bytes — so only references that *leave* a body must reach further. `adrp` always changes, and a wrong one yields a pointer into the neighbouring page rather than a fault, so `fix_body` records what each PC-relative instruction named, rewrites, then re-decodes at the new address and requires every one to name that same address again. An immediate in the wrong field decodes as a different target, not as a decode failure, and nothing else would catch it.

  Flattening has no red zone to use — AAPCS64 leaves nothing below SP — but it has `x16` and `x17`, which the ABI reserves for linker veneers: a function using neither lends both, so the state and the saved NZCV need no stack, no store, and SP never moves. Measured: **90.3% of 11212 bodies** leave both free. Real Android arm64 libraries move **72–82%** of their bodies, and a cross-compiled program at four optimisation levels produces output identical to the original over 1500 lines under qemu.

- **An aarch64 body moves through its indirect branch, when its address can be proven.** Refusing every `br` was the same over-caution that once refused every `blr`. `classify_indirect` walks back to whatever defined the register, stopping at any branch and at any instruction something else can jump to — without that it can report a definition from a path never taken, and tightening it took the provable share from 93% to a real 71%. Measured over 8586 bodies in seven libraries: **65%** of indirect branches read a run-time pointer, **6%** take a base from an `adr` inside the same body. Yields: `libclang_rt.asan` 1086 → **1210**, `libomp` 1297 → **1416**, `libc++_shared` 1094 → **1201**.

### Fixed (ELF)

- **Filling a moved body's range erased functions.** An FDE's range is not a promise that it holds one function, and `has_inner_entry` sees only those with an FDE of their own: in a static glibc binary `_dl_tlsdesc_undefweak` sits inside the FDE at `0x4637f9` with none, so the fill replaced it with `int3`; on aarch64 the same shape erased `__wrap_main` out of `_start`. All three engines now write only the trampoline. `verify_elf.py` grew a structural check for it, because behaviour testing cannot find it.
- **A statically linked program was written with an unwind table nothing reads.** It has no `PT_GNU_EH_FRAME`, so `retarget_eh_frame_hdr` quietly did nothing and every engine ignored the result: the output looked described and was not. Refused now, with the reason, before any work is done.
- **`bti c` where `bti j` stood would fault a tail call.** The trampoline keeps the body's own landing pad instead of choosing one.
- **`cfi_last_rule_offset` read `advance_loc` as bytes** — right by accident on x86-64, where the code alignment factor is 1, and wrong by four on aarch64.
- **The verification pass in `fix_body` skipped `Form::None` but not `Form::Indirect`**, so a `br` consumed a `Ref` belonging to another instruction and every later one was compared against the wrong entry, then reported as bytes that are not code.
- **capstone reports `cmp x16, x8` as writing `x16`.** It does not: `cmp` is `subs xzr, x16, x8`, which writes NZCV and nothing else.

### Added (ELF and aarch64 verification)

- `binary_test/verify_elf.py` — the ELF structural verifier, written before the engine it judges. It reads the aarch64 trampoline and the BTI landing pad in front of it as well as the x86 `jmp rel32`; before that it recovered no moved bodies on aarch64 and reported a green it had not earned.
- `binary_test/sweep_elf.py` — the engine over a corpus, each binary re-run and re-read, because ELF has already produced defects only one of those could see.
- `binary_test/selftest_elf_jumptable.py` — switches whose every case *is* exercised, compared on whole output: a table rebuilt at the wrong base still starts, still runs `main`, and breaks on the cases nobody exercised.
- `binary_test/selftest_elf_shared.py` — a `.so` must still `dlopen` and answer the same over every export's whole input range.
- `binary_test/survey_aarch64.py` — what an aarch64 engine faces, counted by reading and writing nothing. `--self-test` needs no cross-toolchain, which is why it runs on every pull request.
- `binary_test/selftest_elf_aarch64.py` — both engines, four optimisation levels, a `dlopen`ed library, and the refusals, including an indirect branch written by hand in assembly because neither gcc nor clang emits that shape.
- `binary_test/sweep_aarch64.py` — sixty generated programs across eight code shapes, because variety is what finds a bad encoder. Turning every `msr nzcv, x17` into a nop changes the answer in **12 of 38** generated programs, and in none of the four optimisation levels of the single program the self-test builds.

### Fixed (ELF outputs the loader would not start)

- **Every ELF this tool wrote came back without its execute bit.** The writer uses `std::ofstream`, which creates with `0666 & ~umask`, so an input marked `rwxr-xr-x` produced an output marked `rw-rw-r--` and `./prog_junk` answered `Permission denied` — on the one platform where that bit decides whether a program can run at all. All four ELF entry points now mirror the input's execute bits onto the output before reporting that they wrote it. Only bits the input already had, and only added: a `.so` that was `0644` does not become executable for having passed through here, and replacing the mode outright would hand back a file the next run could not truncate.

### Added (the benchmark suite reads ELF)

- **`benchmark/benchlib.py`.** All three measurement scripts carried their own copy of `if f.endswith(".exe")`, written when a PE was the only thing the tool could read. Pointed at a directory of ELF binaries they wrote a CSV header, found nothing to put under it, and printed a green tick — an empty result that announces success, which is worse than a crash because it is quotable. Discovery now lives in one place and goes by the file's first four bytes, which is the only way to recognise a Linux executable with no extension. A run that finds no pair exits non-zero.
- **The disassembler comes from `project.arch`.** It was hard-wired to x86-64 in `benchmark.py` and `benchmark_time_pro.py`. Reading aarch64 with it does not fail: capstone decodes the bytes as x86 and returns instructions, so `branches`, `instructions` and `time_disasm` came out plausible and meant nothing.
- **The function-entry scan knows aarch64.** It was two x86-64 prologue byte strings. aarch64 has no byte-identical prologue — `stp x29, x30, [sp, #-N]!` carries a 7-bit immediate that varies with the frame size — so the scan matches the encoding with the immediate masked out.
- **`is_valid_function()` asked an ELF a question it cannot answer.** It read the containing *segment's name*; cle gives a PE's sections to `find_segment_containing()`, so the name was there, while an ELF's program headers have no names at all. It now asks whether the memory is executable, which is what was meant and what both formats can answer.
- **`benchlib.py --self-test`, wired into CI.** A wrong discovery rule does not raise; it measures a smaller corpus, or none, and the CSV still looks like a result. The check writes magic headers into a temporary directory and asserts the pairs that come back, plus the aarch64 mask against encodings from the manual. Verified by mutation: restoring the `.exe` filter, pinning the aarch64 immediate, or letting an empty corpus through each makes it fail.
- **Nothing citable is left behind by a run that measured nothing.** The corpus is discovered before the output file is opened, and a run that ends with no rows deletes the CSVs it created. Refusing the run and then leaving a header-only file on disk to be found later undoes the refusal.
- **A binary this host cannot start is reported once, not thirteen times.** `benchmark_runtime.py` probes each binary before the three warm-up and ten measured runs, so an aarch64 image on an x86-64 host, or an ELF without its execute bit, gives one line naming the reason instead of thirteen identical ones and a fourteenth about there not being enough valid runs.
- `--root` / `--out` on each collector and `--csv` / `--format` on each plotter. The corpus path used to be the string `"../binary_test"` written into `main()`. Rows carry a `Format` column, and a plotter handed a CSV with both containers stops rather than pooling a PE result and an ELF one into one box labelled by technique.

### Fixed (CI said less than its green tick implied)

- **A commit could show two cancelled checks and four skipped ones with nothing wrong in the tree.** The concurrency group was one per ref, so firing the manual full run cancelled the push run for the same commit. The group now includes the event, and `cancel-in-progress` is limited to pull requests: superseding the tip of a PR is useful, cancelling a push to `main` leaves that commit permanently marked unverified.
- **The Windows and Linux build jobs ran only on `workflow_dispatch`**, and five steps inside the Windows job were additionally skipped on a push. A commit's green tick and a hand-triggered green tick therefore looked identical while covering different work — the same failure this suite exists to catch, in the suite itself. Every job and every step now runs on every trigger. The full run is ~11 minutes and minutes are free on a public repository; the five skipped steps cost 272 s of it. Artifact *upload* stays manual, because storage is the part of a public repository that is billed.

### Removed (a job that could not pass)

- **`audit-committed`.** It ran `verify_pe.py --suite` over the `.exe` files committed under `binary_test/`, of which there are none — `.gitignore` excludes them, because the corpus is built from its `.cpp` sources rather than committed. With no pairs found the verifier exits 1 by design, so the job could only ever fail, and only if someone ticked an input box no one ticks. Its `workflow_dispatch` input is gone with it.

### Fixed (binaries that quietly never made it into the CSV)

- **`CS_ERR_SKIPDATA` dropped a whole binary's row.** `analyze_code_complexity()` runs capstone with `skipdata` on, so a byte that does not decode comes back as a pseudo-instruction with id 0, and asking it for its groups raises. The exception left `analyze_binary_full()`, `main()` caught it, and the binary was reported as one `[!] Error analyzing` line and left out. A `.text` holding a jump table, a literal pool or injected junk was therefore not measured — in exactly the binaries this suite exists to measure. Undecodable bytes are now counted as neither instruction nor branch, and reported.
- **`benchmark/requirements.txt` could not produce a working environment**, in two ways that only appear on a fresh install. `angr==9.2.166` requires `capstone==5.0.3` exactly, not as a floor, while the file pinned `capstone==5.0.7`: pip ended in `ResolutionImpossible` on the first command `benchmark/README.md` gives. Fixing that exposed the second: angr 9.2.166 asks only for `pycparser>=2.18`, so pip resolves pycparser 3.12, which made `CLexer.filename` a read-only property — `angr/sim_type.py` assigns to it, so `import angr` raised `AttributeError` even after a successful install. An unbounded floor is not a pin. Moved to `angr==10.0.8` / `capstone==5.0.9`, whose own metadata bounds pycparser (`~=3.11.0`), and which is the stack the ELF work above was measured on. Needs Python ≥ 3.12, which is what angr requires and what CI already runs. Verified by installing the file into an empty virtualenv and running the suite out of it.

### Fixed (no figure could be drawn at all)

- **`plt.boxplot(labels=...)` in all three plot scripts.** matplotlib removed the argument in 3.11, so every figure script raised `TypeError` on a current install — the pinned 3.10.7 only deprecated it. With `manage_ticks=False` it had never done anything in the first place; `plt.xticks()` is what puts "CFF" and "JCI" under the boxes. Dropped rather than renamed, which works on both the pinned version and the current one.

### Removed (measurements that could be read without their warning)

- **The four committed `benchmark_*.csv` files, 510 rows.** Their defects were documented in `benchmark/README.md`, but GitHub renders a CSV as a table: a reader opening the file saw the numbers and never the warning stored beside them. The first data row showed the defect on its face — `branches_diff -18.12%` next to `cyclomatic_complexity_diff -18.11%`, two "independent" findings that were one series. `.gitignore` keeps their replacements out; the suite regenerates them.

### Changed

- `capstone[core,x86]` → `capstone[core,x86,arm64]` in every install line. The vcpkg port declares no default features, so leaving `arm64` out does not fail the build — it produces a working binary that reads PE and x86-64 ELF and refuses every aarch64 image.

### Fixed (build blocker — affects every v4.x tag)

- **`obfuscatecff.cpp` did not compile.** `obfuscatecff::instruction_t::load()` read `instruction_id`, a **non-static** member of the enclosing class. A nested class has no enclosing object, so this is ill-formed (`[class.nest]`); MSVC rejects it with C2597 and the project builds with `/permissive-` + `stdcpp20`. It was declared `static int instruction_id;` when the module was created (`41259c2`, 2025-06-23) and changed to a non-static member in `32d74cf` (2026-08-02) — the **v4.0.0** commit.

  Corroborating evidence: the last build output ever committed, `x64/Release/ObfuGuard.exe`, is from 2025-06-25, before that change; every `binary_test/` artifact predates it as well. **v4.0.0, v4.1.0 and v4.2.0 were tagged from a tree that does not build**, which is why none of the defects below had ever been observed at runtime.

  The declaration is `static` again, defined beside `formatter`/`decoder` and reset per instance in the constructor body.

- **`obfuscatecff.h` used `function_t` and `instruction_t` before declaring them.** `std::vector<function_t> functions;` and every member declaration taking an `instruction_t*` sat above the nested struct definitions. A member function's parameter and return types are not in the class's complete-class context — only bodies, default arguments and member initializers are — so this is ill-formed, and it cascaded into roughly forty follow-on errors across `obfuscatecff.cpp` and `cfflattening.cpp` (`C2511`, `C2671`, `C7732` …). Confirmed pre-existing: CI run 48960636687, from before any of this work, reports the identical `C2065: 'function_t': undeclared identifier` four lines higher. The structs now sit above their first use.

- **The LIEF `Builder` API in `junkcode.cpp` was two major versions stale.** vcpkg installs 0.17.6, where there is no `Builder(Binary&)`, `build_imports()` takes no argument, and `patch_imports()` does not exist at all. Replaced with the 0.17 config struct at both call sites:

  ```cpp
  LIEF::PE::Builder::config_t cfg;
  cfg.imports = false;                 // the only import-related control there is
  LIEF::PE::Builder builder(*binary_ptr, cfg);
  ```

  `imports = false` is both the default and what both sites always wanted: junk mode lays out new sections and never touches the import table.

  Three independent compile blockers so far, each hiding the next. This is what four months without a build looks like.

### Fixed (each mode was unusable in its own way)

- **Junk mode aborted on the first function containing an outbound `call`.** Phase 1 passed a provisional base VA of `0`, so every outbound `rel32` evaluated to roughly `image_base`, exceeded `INT32` range and tripped the fail-closed branch — taking the whole run down. Introduced by two commits on the same day: `9980834` added the phase, `47ce6bf` made out-of-range fatal. Phase 1 now passes the function's own VA, reproducing the original displacements exactly; only the encoded length matters at that stage.
- **CFF skewed the stack by 8 bytes for the whole function** whenever the entry basic block held a single instruction: the synthesized `push rax` carries the entry's `inst_id`, so the block-reconfigure loop matched it and spliced a transition into the dispatcher prologue — three pushes against one `popfq; pop rax` on exit, every `[rsp+X]` argument shifted, and `ret` returning to a saved RAX.
- **`call` between two flattened functions encoded against address 0.** That same `push rax` inherits `is_first_instruction` but `instruction_t::load()` never sets `runtime_address`.
- **The last dispatcher `jne` had no target**, kept `relative{0,0}` and was resolved against function 0 / instruction 0 — an arbitrary branch, or a hard throw when neither existed.
- **Branch distances were computed into `signed int` from `uint64_t` addresses**, wrapping multi-gigabyte differences back into `rel8`/`rel16` range and skipping the widening.
- **`fix_relative_jmps` recursed once per widening with a cap of depth 100.** Flattening forces nearly every original `rel8` `jcc` to widen, so any function with more than 100 conditional branches aborted the run. Driven to a fixed point from `convert_relative_jmps` now.
- **`find_inst_at_dst` indexed `functions` with `func_id`**, which is an allocation counter, not a position — after the first skipped function the lookup read the wrong function or past the end of the vector. (Regression introduced by this project's own partial-decode fix.)
- **Junk mode re-targeted only `0xE8`/`0xE9`.** Every `jcc rel8`, `jcc rel32` and `jmp rel8` leaving the moved body was copied with a stale displacement. All relative forms go through one path now, keyed on capstone's `BRANCH_RELATIVE` group and `encoding.imm_offset`/`imm_size`.
- **Junk mode tolerated a 16-byte shortfall** in the copied body while still reporting the full PDB size back, so the trampoline junk-filled bytes that were never copied and a function could lose its epilogue. Exact match required.
- **One unrelocatable function killed a whole batch.** Per-function failures now skip and report; the run fails only when nothing was injected.

### Added (two gates that did not exist)

- **Junk mode had no jump-table guard at all.** `branch_target_index.h` said indirect branches were "handled by the jump-table guard", but that guard is `obfuscatecff::remove_jumptables()` — CFF-only. The MSVC x64 `switch` sequence (`lea r9,[__ImageBase]` / `mov eax,[r9+rax*4+table]` / `add rax,r9` / `jmp rax`) survives relocation intact, and the `lea` is correctly re-targeted, so `rax` resolves to the **original** block address that `create_trampoline` just filled with junk — a guaranteed crash the first time the switch is taken. `BranchTargetIndex::has_indirect_jump()` now reports it and both engines reject those functions. CFF's own gate was also made positive: it rejects any indirect `JMP` rather than pattern-matching one compiler's table-setup idiom, which missed absolute-address tables, `lea rX,[rip+table]`, tables reached through a register, and tail calls. Indirect `CALL` stays allowed — it returns to the following instruction, so relocation does not invalidate it.
- **No base relocations were emitted for relocated bodies.** A moved body keeps its preferred-base absolute addresses while the loader's `.reloc` entry still points at the original site — which is now junk. Under ASLR, on by default for every modern MSVC link, the junk gets fixed up and the live copy does not. `common/reloc_index.*` parses `IMAGE_DIRECTORY_ENTRY_BASERELOC` and rejects any function whose body contains a relocation site.

  Measured across all 61 corpus binaries before choosing to reject rather than clone: 2314 relocation sites, **1** inside executable code, **0 of 8781 functions rejected (0.00%)** — x64 code addresses data RIP-relatively, so the sites live in `.rdata`/`.data`. The fail-closed gate costs nothing here and closes a real corruption class. Cloning the entries to `new_rva + (site - old_rva)` remains the complete fix, deferred until a rebuilt `.reloc` can be tested on Windows.

### Fixed (gates that were not gating)

- `UnwindIndex::classify()` returned `None` — "true leaf" — for any RVA interior to another function's `RUNTIME_FUNCTION` range, so separated/cold code and ICF-folded tails passed both gates. Added `is_inside_other_entry()`.
- An exception directory that exists but cannot be read left `available_` false, which both gates treat as "nothing to invalidate" — they **failed open**, against the promise in `eligibility.h`. `malformed()` is now distinct from absent and rejects under `Safe`.
- `BranchTargetIndex` set `available_ = true` before scanning, so an index that indexed nothing still advertised itself as an active gate. Derived from the scanned count now, and an inactive gate says so in the report.
- `FunctionDiscovery` continued with a warning when `.text` was missing, making every RVA a raw PDB offset. Throws now.

### Fixed (PDB identity)

- The embedded CodeView path was preferred over the sibling `.pdb`, contradicting the comment that had always said otherwise. Sibling first now.
- `GUID`/`Age` were parsed and never compared. `SymLoadModuleEx` does not validate identity for an explicit path, so a stale PDB from an earlier build loaded silently and every offset came from the wrong binary. Verified via `SymGetModuleInfo64` now; `codeviewInfo_t`, declared for this and never referenced, is finally wired up.
- The `TI_GET_ADDRESSOFFSET` fallback's return value was discarded, so an unresolvable symbol became a function at `.text + 0` — and poisoned `seen_offsets` so every later failure was dropped silently.

### Fixed (PE writer)

- `save_to_disk` read `nt->OptionalHeader.SizeOfImage` **after** the move that freed the buffer `nt` points into, to decide the output length.
- `create_section` returned `get_section(name)`, a first-match lookup: running the tool on its own output returned the **old** header, so the payload overwrote the previous section. Duplicate names rejected; appended header returned by index.
- The new section's placement used the last header's `VirtualSize` alone. The table need not be sorted by `VirtualAddress`, and the loader maps `SizeOfRawData` when `VirtualSize` is 0 — so a last section with `VirtualSize == 0` gave the new section the same `VirtualAddress`.
- `align()` wrapped silently on overflow.
- `pdata_builder` read and wrote `DataDirectory[3]` without checking `NumberOfRvaAndSizes`, converted RVAs past `SizeOfRawData` into the next section's bytes, and left `CheckSum` as LIEF computed it for the pre-`.pdata` image.
- CFF wrote straight to its final path; a short write left a truncated but plausibly executable `.cff.exe`. Staged through `.tmp` + rename now, as junk mode already was.

### Fixed (the gates could not fail)

- **CI obfuscated the wrong binary.** The step named "Obfuscate the freshly built test programs" ran `create_ObfuGuard_obfu.py`, which obfuscates `x64/Release/ObfuGuard.exe` itself and never touches `binary_test/` — so both gates judged the stale committed artifacts. Measured: **120 pairs checked, 120 failing**; the build job would have been red on every push. It runs `auto_test.py --with-source` now, and all three harness scripts take `--with-source` so a gate can only ever judge output of that same build.
- **The vcpkg cache broke every run after the first.** It restored `vcpkg/installed`, which creates `vcpkg/`; the next step tested for the directory, skipped the clone, and called a bootstrap script that was never checked out. Binary archives only now, gated on `vcpkg/vcpkg.exe`.
- `verify_pe.py` counted unwind coverage **per section**, failing only at zero entries — but CFF puts every relocated body in one `.0Cff`, so a single entry marked the whole section covered. It recovers the old→new function mapping from the trampolines and checks per function now.
- `verify_pe.py` skipped `(0,0,0)` slots everywhere as padding. Only *leading* zeros are harmless to `RtlLookupFunctionEntry`; a zero run after a live entry breaks the ascending invariant — which is failure mode #1 in the file's own docstring.
- `verify_pe.py` matched `("jmp","call")` plus `bytes[0] in (0xE8,0xE9)`, discarding every conditional branch — including the `jcc rel32` that `shared_tail.cpp` was written to produce. Also: an unmapped branch target was reported as fine, reads past `SizeOfRawData` returned the next section's bytes, `.pdata` `End` was never bounds-checked, and relocated code was identified by section **name**.
- `verify_pe.py --suite` returned 0 when it discovered no pairs.
- `build_tests.ps1` used `Get-ChildItem -Include` without a wildcard in `-Path`, so `-Clean` and the `.obj`/`.ilk` cleanup matched nothing.
- The three interactive selection loops spun forever on EOF — a hang, not a failure, whenever stdin is a pipe, which is how the harness drives the tool.

### Added

- `binary_test/selftest_verify_pe.py` — eight synthetic PE cases with known verdicts, so the oracle itself is checked. CI previously ran `verify_pe.py --help`. Mutation-tested: reverting the interior-zero-slot check makes it fail.
- `--with-source` on `auto_test.py`, `match_check.py` and `verify_pe.py`.
- `CFF_EXPANSION_FACTOR` in `constants.h`: the `.0Cff` reservation was `size * 4 + 256` against a worst case near 19x, so branch-dense input hit "flattened code exceeds reserved section size".
- `component:common` label and scope option, missing since `common/` was created.

### Fixed (benchmark numbers)

- The branch set omitted every **unsigned** conditional (`JA/JAE/JB/JBE`), which dominates MSVC `/O2` output, and counted `RET` as a branch.
- `cyclomatic_complexity` was literally `branches + 1`, drawn as a second independent figure (`-18.12%` vs `-18.11%` in the shipped data). It is `E - N + 2P` over the recovered CFG now.
- `time_disasm` timed `loader.memory.load()` with no disassembler in it, while the plot was labelled "Disassembly Time Difference (%)" — 0.014 ms against 855 ms for `time_cfg`.
- Each `time_*` was a single unreplicated sample; median of `OBFUGUARD_TIMING_REPEATS` runs now.
- **The committed `benchmark_*.csv` files predate all of this and must be regenerated before any number from them is cited.**

### Fixed (robustness)

- `pe64`'s constructor bounded the header layout against the **file** while every later accessor reads through the `SizeOfImage`-sized VA buffer, so `get_nt()` could return a pointer past the end of the allocation. Both bounds checked now.
- `save_to_disk` narrowed the deliberately-64-bit `max_end` to `uint32_t` **before** sanity-checking it, so a section end past 4 GiB wrapped into a small valid-looking `SizeOfImage` and the tool wrote a few-KiB file for a multi-MiB image and reported success.
- `save_to_disk` never flushed or closed explicitly, so a disk-full error on the final buffer surfaced at destructor time where it could not be reported.
- `pdata_builder` failed outright when the section table needed more room than `SizeOfHeaders`, and `save_pe()` then deleted a fully built binary. It grows `SizeOfHeaders` when the first section's raw data leaves room, and names that offset in the error when it does not. MSVC's default is 0x400 against up to 80 appended section headers, so this was reachable.
- `FunctionInfo` has default member initializers.
- Dropped `PE_HEADER_SIZE`, referenced nowhere.

### Fixed (the regression targets themselves)

- `shared_tail.cpp` accumulated into a signed `int` and did `acc << 3` with `acc` up to `0x7FFFFFFF`, plus `acc += v` on top of that: signed overflow, i.e. undefined behaviour. A regression target whose baseline is undefined cannot be an oracle for anything. The accumulator is `std::uint32_t` now, so original and obfuscated builds are required to agree on a specified answer.
- It also reads its seeds from stdin, with `binary_test/shared_tail/inputs/` supplying five fixtures — the first anywhere in the tree, so `match_check.py`'s per-input path is finally exercised. The fixtures are deliberately kept well inside `int` range, and that is checked rather than assumed.
- All three test programs were compiled and run under `g++ -std=c++20 -O2 -Wall -Wextra -fsanitize=undefined,address`: clean, with each fixture producing a distinct deterministic result.

### Changed (how the project describes itself)

The GitHub About was the thesis title — "Research and Development of Software Protection Tool Based on Control Flow Obfuscation Techniques for PE Binary Files" — which no longer says what the tool does or what distinguishes it. It now reads:

> Post-link obfuscator for Windows x64 PE binaries. Control-flow flattening and junk/trampoline relocation, gated so relocated code stays exception-safe: UNWIND_INFO is classified before anything moves, and .pdata is rebuilt for every body that does.

Topics gained `control-flow-flattening`, `software-protection`, `pe-file`, `x86-64`, `cpp20` and `exception-handling`.

The docs were brought in line with the same three facts:
- **Exception safety is the headline**, not a footnote. README and FAQ now lead with it.
- **A PDB is preferred, not required.** Both files previously stated flatly that one is needed; boundaries now come from the exception directory otherwise.
- **Four gates, not two.** The README table gains the indirect-jump and base-relocation gates, each with why it exists, and notes that none of the four look at a function's name — so they work on the no-PDB path too.

Also: `installation.md` documents the Linux `portable-compile` route and what it does and does not cover; `testing.md` describes all three CI jobs with their runtimes and says why two of them are Linux; `architecture.md` lists all ten `common/` modules; and `api-reference.md` documents `reloc_index.h`, `pdata_functions.h`, `pe_format.h`, the new `BranchTargetIndex::has_indirect_jump` and the widened `EligibilityReport`. Every path and filename quoted across README, docs/ and SECURITY.md was checked to exist.

### Fixed (documentation that contradicted the code)

Thirteen factual errors, each verified against the source: the junk-mode regeneration command, x86 support claims in three files, the entry-point flag (`false`, not `true`), the trampoline layout (JMP first since 4.2.0), the minimum function size (5, not 6, in both paths), the `max_injectable` formula, the `x64/Release/` tracking note, `heap_dbf`, the label count, the `common/` module list and pipeline diagram, the four undocumented public headers in `api-reference.md`, `SECURITY.md`'s section and entry-point claims, and a bug template still asking for "v3.0".

### Fixed (correctness)
- **Junk: intra-function `rel32` branches were redirected into destroyed code.** `get_and_relocate_original_function_code` recomputed every `E8`/`E9` displacement to the *old* absolute target, including branches whose target is inside the function being moved. Since `create_trampoline` fills the whole original body with junk, every long local jump landed in junk. The body is copied with instruction lengths preserved, so these displacements are now left untouched (source and target move by the same delta). Verified on the committed `ObfuGuard.junk.exe`: 2 of 73 direct branches in relocated code pointed at overwritten bytes (`0xf5f9`, `0x42664`).
- **CFF: partial decode no longer silently truncates a function.** `create_functions` stopped at the first undecodable byte but `compile()` still overwrote the whole PDB-reported body, destroying the tail. The function is now skipped and its stale `runtime_addr_track` entries are removed.
- **CFF: `rel8`/`rel16` displacements are range-checked.** They were narrowed with `static_cast`, silently redirecting control flow when flattening pushed a short jump out of range.

### Added (safety gates)
- `common/unwind_index.*` — parses `IMAGE_DIRECTORY_ENTRY_EXCEPTION` and classifies each function's `UNWIND_INFO` (trivial / prolog-only / handler / chained / malformed).
- `common/branch_target_index.*` — records every direct branch target in known code, so functions that are branched into at a **non-entry** address can be rejected instead of corrupted (MSVC `/OPT:ICF` tail folding produces these).
- `common/eligibility.*` — composes both gates per engine and reports what was skipped and why.
- Both modes now run the gates before touching the image. Measured impact on `ObfuGuard.exe` (1357 unwind entries): only **1%** of functions are trivially safe, while **58%** are prolog-only. CFF therefore rejects prolog-only functions (flattening cannot carry prolog codes); junk mode accepts them because the body is copied verbatim.
- `OBFUGUARD_UNWIND_POLICY=permissive` restores the previous unchecked behaviour for research use, with a warning.

### Added (verification)
- `binary_test/verify_pe.py` — structural verifier for produced binaries: `.pdata` ordering/bounds, unwind coverage of relocated code, and direct branches that land on overwritten bytes. This is the regression gate for the two defects a stdout comparison cannot see.
- `binary_test/build_tests.ps1` — rebuilds the test corpus from source with the PDBs ObfuGuard needs. The corpus previously shipped as `.exe` only.
- Test programs with sources: `exception_throw`, `exception_nested` (unwinding and catch funclets) and `shared_tail` (ICF-folded tails, long local jumps).
- `match_check.py` now compares **stderr** as well as stdout and exit code and names Windows crash codes. It will run every file in a program's `inputs/` directory when one exists — **no such directory exists yet**, so every program is currently tested with the single shared `input.txt`.
- `.github/workflows/ci.yml` — Windows build + corpus build + behavioural and structural checks; a fast Linux job byte-compiles the harness.

### Added (unwind coverage for relocated code)
- `common/pdata_builder.*` — after junk mode writes the output, the exception directory is rebuilt so every relocated body gets its own `RUNTIME_FUNCTION {new_rva, new_rva + length, original UnwindInfoAddress}`. This is sound because the body is copied byte-for-byte: `UNWIND_INFO` prolog codes are offsets *within* the function, not absolute addresses. Functions with `UNW_FLAG_EHANDLER` / `UNW_FLAG_UHANDLER` / `UNW_FLAG_CHAININFO` are skipped — their scope tables store RVAs of the original body.
- The combined table is sorted by `Begin` and checked for duplicate `Begin` RVAs, because `RtlLookupFunctionEntry` binary-searches it and a duplicate makes the result depend on probe order.
- Works on the finished file rather than through LIEF, so it does not depend on a particular LIEF version's data-directory API. Writes atomically via a temporary file; on any failure the output is **deleted**, since a binary with relocated code and no unwind data is worse than no output at all.
- One section slot (`PE_RESERVED_PDATA_SECTIONS`) is now reserved in the injection budget for the rebuilt directory.
- The algorithm was prototyped in Python and validated against a real `loop.junk.exe` before being written in C++: that run is what surfaced the duplicate-`Begin` hazard now guarded against.

### Known gaps
- **CFF still cannot carry unwind data.** Flattening rewrites the instruction stream, so prolog unwind codes describe code that no longer exists and no rewrite is possible. CFF therefore only accepts functions that need no unwind data (~1% of a typical binary). This is inherent to the technique, not a bug.
- ~~The `.exe`/`.pdb` files committed under `binary_test/` cannot be rebuilt.~~ **Fixed.** All 63 corpus programs now ship a `.cpp`; the 240 committed binaries (81 MB) are gone, and `build_tests.ps1` + `auto_test.py` reproduce the whole corpus. (`create_ObfuGuard_obfu.py` is the self-obfuscation smoke test and never touches `binary_test/`.)

### Repository hygiene
- Untracked MSBuild intermediates (`ObfuGuard/x64/**`: `.tlog`, `.obj`, `vc143.pdb`, 62 files), `ObfuGuard.vcxproj.user` and `binary_test/app.log`.
- Removed `binary_exeption/heap_dbf`, a stray Linux ELF binary.
- Rewrote `.gitignore`; it previously only listed an already-tracked path. `x64/` and `ObfuGuard/x64/` are now ignored: the shipped tool and its vcpkg DLLs ship as release assets (`.github/workflows/release.yml`), not as commits.
- Added SPDX/copyright headers to all 19 C++ sources (UTF-8 BOMs preserved).
- Pinned `benchmark/requirements.txt` (was the single unversioned token `angr`).
- Corrected stale `pushf`/`popf` references in `README.md`, `docs/overview.md` and `docs/control-flow-flattening.md`; the engine has used `PUSHFQ`/`POPFQ` since 4.2.0.

## [4.2.0] - 2026-08-10

### Fixed (multi-agent review follow-up)
- **CFF graph**: transition rewrite iterates all blocks (not shuffle `end()-1`); unconditional JMPs get dispatcher targets
- **CFF x64 flags**: use `PUSHFQ`/`POPFQ` instead of 16-bit `pushf`/`popf`
- **CFF memory safety**: bounds-check relocate/writes; fail if expanded code exceeds section; PDB offset/size bounds; `uint64` size estimate with hard fail on overflow/cap
- **CFF jump expand**: shift only following instructions; fail closed on unmapped short conditionals
- **CFF messaging**: save before success; report actually flattened count; entry-point metadata disabled until stub is wired
- **PE**: fail on unmappable sections; checked section arithmetic; recompute `SizeOfImage` on save without underflow
- **PDB**: hardened debug-directory walk, NUL-bounded CodeView path, sibling fallback, reject UNC; unload module on destroy
- **Junk**: fail closed on out-of-range rel32/RIP-rel; refuse partial PDB-sized copies; JMP-first trampoline; volatile-only junk pool; section-limit user note; min size unified to `MIN_FUNCTION_SIZE`
- **Product**: junk mode rejects 32-bit PE with clear error (docs aligned)
- **Tests**: `match_check` compares exit codes + stdout; skip missing variants; nondeterministic allowlist

### Performance / quality
- Filter computes large-binary flag once per run
- Blacklist search includes directory of running EXE (Windows)

## [4.1.0] - 2026-08-10

### Fixed
- **Junk relocation truncation**: prefer PDB function size instead of stopping at the first `RET` (early-return functions no longer lose body code)
- **CFF padding RNG**: replace leftover unseeded `rand()` in `obfuscatecff::compile` with `std::mt19937`
- **PE validation**: require `IMAGE_NT_SIGNATURE` and 64-bit optional header magic in `pe64` constructor
- **PE section creation**: enforce `PE_MAX_SECTIONS`, empty-section-table guard, header space checks, SizeOfImage cap
- **Blacklist file**: load `blacklist_default.txt` at runtime (with built-in fallback); remove duplicate JunkCodeManager blacklist tables
- **obfuscate_entry_point**: honor the flag when encoding entry point into the CFF section
- **Test scripts**: resolve paths relative to repo root; support `OBFUGUARD_EXE` env override
- **CFF inst_id_index stale after flattening**: rebuild map after dispatcher inserts (correct jump fixups)
- **CFF flattened CRT/runtime**: filter blacklisted/tiny functions before CFF (same rules as junk mode)
- **Blacklist false positive**: no longer ban mid-name underscores (`sum_to_n` etc. stay injectable)

### Changed
- Thread PDB sizes through trampoline inject APIs
- Use `constants.h` for remaining magic numbers (junk scan/iteration limits, alignments, PDB load base, format buffer)
- Unify `FuncToRVA::FunctionInfo` as alias of `ObfuGuard::FunctionInfo`
- Update `docs/testing.md` inventory to match real `binary_test/` programs

### Performance
- **Junk multi-inject**: one LIEF layout build for all functions (was rebuild-per-function)
- Reuse Capstone/Keystone engines across relocate/trampoline calls
- CFF section size estimated from filtered functions (cap at 10MB) instead of always reserving 10MB
- PDB symbol dedup uses `unordered_set` (was O(n) scan per symbol)
- Faster maps: `inst_id_index` / runtime address track use `unordered_map`
- PE load avoids full-file double-buffer copy; section grow uses move semantics
- Quiet default junk logging (summary line per function instead of full hex dumps)

## [4.0.0] - 2026-08-02

### Added
- **Symmetric architecture**: shared `common/` module for function discovery
  - `FunctionDiscovery` class — single PE+PDB load for both modes
  - `FunctionFilter` utilities — shared blacklist filtering, size filtering, interactive selection
  - `FunctionInfo` struct — canonical function descriptor used by both CFF and Junk modes
- Named x86 opcode constants (`x86_opcodes::PUSH_RAX`, etc.) in CFF dispatcher
- `constants.h` with named constants for all magic numbers
- `blacklist_default.txt` — documented default function blacklist
- `[[nodiscard]]` attributes on 12 error-returning functions
- GitHub Issue Templates (bug report, feature request, refactor — YAML forms)
- Pull Request template with testing checklist
- 26 color-coded GitHub labels (priority, type, component, risk, status)
- Comprehensive `docs/` documentation (11 files)

### Changed
- **Both modes now follow the same pipeline**: validate → discover → engine → save
- Junk mode PE loading reduced from 2-4 redundant loads to 1 discovery + 1 LIEF
- `JunkCodeManager::run_auto/manual_injection_mode` accept pre-discovered function list
- `obfuscatecff` refactored: removed `using namespace asmjit`, static counters → instance members
- `TrampolineInjector` refactored: removed redundant raw pointer, unused `force_64_bit` param
- Replaced `srand`/`rand` with `std::mt19937` + `std::uniform_int_distribution`
- Replaced `clock()` with `std::chrono::steady_clock`
- Replaced all C-style casts with `static_cast`/`reinterpret_cast` in CFF engine
- `pe64::align()` and `pe64::get_path()` marked `const`
- `find_instruction_by_id` uses `inst_id_index` map (O(log n) vs O(n))
- `fix_relative_jmps` has recursion depth limit (max 100)
- Junk instruction pool is `static const` (was rebuilt every call)
- Extracted `patch_junk_region()` helper from duplicated trampoline code
- Extracted `display_function_table()` from duplicated func2rva code
- Renamed `ctfflattening` → `cff_flattening` (typo fix)
- Renamed `DetectPEArchitecture` → `detect_pe_architecture` (naming consistency)
- `cfflattening.cpp` includes its own header
- `#define NOMINMAX` moved to vcxproj preprocessor definitions
- `__declspec(safebuffers)` wrapped in `#ifdef _MSC_VER`

### Fixed
- **Corrupting junk instructions**: `shl`/`shr` pairs lose bits, `mov r8,r9` swap clobbers registers — replaced with safe `rol`/`ror` and `push`/`pop` patterns
- **func_id mismatch**: instructions were assigned wrong function ID due to post-increment bug
- **Deterministic shuffle**: CFF block shuffle was unseeded, producing same permutation every run
- **Undefined behavior**: writing through `const` pointer (`jmp_shell`), reading uninitialized `is_64_bit`
- **Silent blacklist bug**: missing comma caused `"fegetenv""srand"` string concatenation
- **Build config**: exception handling disabled in Release|x64 (making try/catch dead code)
- **RootNamespace**: was "Alcatraz" (leftover from fork)
- **PE parser safety**: buffer overflow risks from unchecked header fields, broken `align()`, unsafe `_stricmp` on section names
- **PDB parser**: resource leaks (`SymCleanup` not called on error paths), logic bug in fallback path, unbounded debug directory loop, static ID counter leak
- **CFF**: `is_first_instruction` never set to `true` after flattening, unchecked `find_if` results
- **Overflow check**: always-false `signed int` comparison replaced with `int64_t`
- Dead `std::cout << ""` output removed
- Duplicate entries in blacklist sets removed
- Duplicate junk instruction pattern removed

### Security
- Enabled Control Flow Guard (`/guard:cf`) in all build configurations
- Added CET Shadow Stack (`/CETCOMPAT`) for Release|x64
- Added High Entropy ASLR (`HighEntropyVA`) for Release|x64
- Raised warning level from `/W3` to `/W4` across all configurations
- Added `SizeOfImage` upper bound validation (512 MB max)
- Added bounds checks on PE section `memcpy` operations
- Replaced `IMAGE_DOS_SIGNATURE` check (was multi-char constant `'ZM'`)
- Used `_strnicmp` with `IMAGE_SIZEOF_SHORT_NAME` (was unbounded `_stricmp`)

### Architecture
- New `common/` module: `function_info.h`, `function_discovery.h/.cpp`, `function_filter.h/.cpp`
- Source files properly organized in Visual Studio filters (`.cpp` → Source Files, `.h` → Header Files)

## [3.0.0] - 2025-06-25

### Added
- Binary size-aware function blacklisting for binaries > 350 KB
- Auto-limit for junk code injection mode (PE section count awareness)
- Exception handling test binaries (`binary_exeption/`)
- Detailed PDB information logging
- MSVC GitHub tools reference list
- Security policy (`SECURITY.md`)

### Changed
- Translated all Vietnamese comments and documentation to English
- Updated CFF and junk code results for all test binaries
- Increased `MAX_JUNK_ITERATIONS` from 100 to 500

### Fixed
- Junk code iteration limit causing incomplete obfuscation on larger binaries

## [2.0.0] - 2025-06-24

### Added
- Manual junk code injection mode with interactive function selection
- Function size filtering in manual junk code mode
- Bounds checking for junk code injection
- Auto-test runner (`auto_test.py`) for batch obfuscation testing
- Output mismatch checker (`match_check.py`) for behavioral validation
- Installation tutorial (`ObfuGuard_tutorial.md`)

### Changed
- Removed 5-byte function size limit in manual junk injection mode
- Refactored junk code injection logic from `main.cpp` to dedicated `junkcode.cpp` module
- Improved output formatting for junk code mode

### Fixed
- Bounds checking issues in junk code injection

## [1.0.0] - 2025-06-22

### Added
- Control Flow Flattening (CFF) obfuscation for 64-bit PE files
  - Basic block detection from conditional jumps
  - Block shuffling with random reordering
  - Dispatcher construction using `rax` state variable
  - `pushf`/`popf` CPU flag preservation
  - Jump table detection and automatic exclusion
  - Code relocation to new `.0Cff` PE section
  - Entry point obfuscation with XOR/rotation encoding
- Junk Code Injection with Trampoline technique
  - Function relocation to new PE sections
  - ~50 junk instruction patterns for 64-bit, ~20 for 32-bit
  - Multi-byte NOP padding
  - CALL/JMP rel32 and RIP-relative address fixup
  - CRT and system function blacklisting
  - Auto-inject mode for all eligible functions
- PE64 parser module with section creation and virtual address mapping
- PDB parser using Windows DbgHelp API for function discovery
- Function-to-RVA resolver combining PE and PDB parsing
- Automatic PE architecture detection (32-bit / 64-bit)
- Interactive CLI menu
- Benchmark framework
  - Static analysis benchmark with angr
  - Runtime performance benchmark
  - Reverse engineering time benchmark
  - Box plot visualization scripts
- 60 test program binaries with original, CFF, and junk variants
- Self-obfuscation capability

### Architecture
- Modular design: `pe/`, `pdbparser/`, `obfuscatecff/`, `cfflattening/`, `junkcode/`, `func2rva/`
- C++20 with MSVC v143 toolset
- Dependencies managed via vcpkg: Capstone, Keystone, LIEF, AsmJit, Zydis
