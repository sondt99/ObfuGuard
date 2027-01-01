// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#include <iostream>
#include <string>
#include <filesystem>
#include <vector>
#include <utility>
#include <chrono>
#include <stdexcept>
#include <fstream>
#include <cstdint>
#include <cstdlib>
#include <system_error>

// Only DWORD is needed here, and that is a PE/COFF type, not an API.
#include "common/pe_format.h"

#include "pe/pe.h"
#include "pdbparser/pdbparser.h"
#include "obfuscatecff/obfuscatecff.h"
#include "elf/elf_arm64_cff.h"
#include "elf/elf_arm32_cff.h"
#include "elf/elf_arm32_junk.h"
#include "elf/elf_arm64_junk.h"
#include "elf/elf_index.h"
#include "elf/elf_junk.h"
#include "elf/elf_mips_junk.h"
#include "elf/elf_mips_cff.h"
#include "elf/elf_i386_cff.h"
#include "elf/elf_cff.h"
#include "common/pdata_builder.h"
#include "junkcode/junkcode.h"
#include "func2rva/func2rva.h"
#include "constants.h"
#include "common/function_discovery.h"
#include "common/function_filter.h"
#include "common/function_info.h"
#include "common/eligibility.h"

void print_banner() {
    std::cout << "========================================\n";
    std::cout << "         ObfuGuard Tool - sondt         \n";
    std::cout << "========================================\n\n";
}

// One way in, because the two transforms are not alternatives: an image that has been through both is what this tool is for, and asking a person to pick one was asking them a question the measurements already answer.
//
// The engines are still reachable one at a time, through --cff and --junk, which is what the test suite uses and what anyone wanting a single transform can use. They are in --help rather than here because a menu is for the choice somebody actually has.
void print_menu() {
    std::cout << "Select obfuscation mode:\n  1. Obfuscate (flatten, then inject junk)\n  0. Exit\n";
    std::cout << "Enter your choice (0-1): ";
}

void print_usage() {
    std::cout <<
        "Usage: ObfuGuard [option] <file>\n"
        "\n"
        "  (no argument)         ask for a path, then flatten it and inject junk\n"
        "  --obfuscate <file>    flatten, then inject junk     -> <file>_obf\n"
        "  --cff <file>          flatten only                  -> <file>_cff\n"
        "  --junk <file>         inject junk only              -> <file>_junk\n"
        "                        on PE this still asks which functions to take\n"
        "  --help                print this\n"
        "\n"
        "The suffixes above are how an ELF is named. A PE takes the same words with a dot,\n"
        "as its engines always have: t.obf.exe, t.cff.exe, t.junk.exe.\n"
        "\n"
        "Only on binaries you own or are authorised to modify. See SECURITY.md.\n";
}

[[nodiscard]] bool get_file_input(const std::string& prompt, std::string& file_path) {
    std::cout << prompt;
    if (!std::getline(std::cin, file_path)) {
        std::cerr << "Error: Failed to read input.\n";
        return false;
    }

    if (!file_path.empty() && file_path.front() == '"' && file_path.back() == '"') {
        file_path = file_path.substr(1, file_path.length() - 2);
    }
    // The throwing overloads of exists()/is_regular_file() are the wrong tool for a path a user just typed. They raise filesystem_error for anything the OS refuses to stat -- a symlink loop (ELOOP), a name past PATH_MAX (ENAMETOOLONG), a directory component without search permission -- and nothing between here and main() catches it, so the process died on std::terminate instead of printing a message and asking again. Both cases are reachable by typing at the prompt.
    //
    // status(p, ec) answers the same two questions in one syscall and reports the refusal as a value, which also lets the message say WHICH of the three it was instead of claiming a path that is plainly there does not exist.
    std::error_code ec;
    const auto st = std::filesystem::status(file_path, ec);
    if (ec) {
        std::cerr << "Error: Path '" << file_path << "' cannot be examined: "
            << ec.message() << "\n";
        return false;
    }
    if (!std::filesystem::exists(st)) {
        std::cerr << "Error: File '" << file_path << "' does not exist!\n";
        return false;
    }
    if (!std::filesystem::is_regular_file(st)) {
        std::cerr << "Error: Path '" << file_path << "' is not a regular file!\n";
        return false;
    }
    return true;
}

[[nodiscard]] bool detect_pe_architecture(const std::string& file_path, bool& is_64_bit) {
    std::ifstream pe_file(file_path, std::ios::binary);
    if (!pe_file.is_open()) {
        std::cerr << "Error [DetectPE]: Could not open file: " << file_path << std::endl;
        return false;
    }

    IMAGE_DOS_HEADER dos_header;
    if (!pe_file.read(reinterpret_cast<char*>(&dos_header), sizeof(IMAGE_DOS_HEADER))) {
        std::cerr << "Error [DetectPE]: Could not read DOS header from: " << file_path << std::endl;
        return false;
    }

    if (dos_header.e_magic != IMAGE_DOS_SIGNATURE) {
        std::cerr << "Error [DetectPE]: Not a valid PE file (Missing MZ signature): " << file_path << std::endl;
        return false;
    }

    if (dos_header.e_lfanew == 0 || static_cast<long>(dos_header.e_lfanew) < 0) {
        std::cerr << "Error [DetectPE]: Invalid PE header offset (e_lfanew is " << dos_header.e_lfanew << ") in: " << file_path << std::endl;
        return false;
    }

    pe_file.seekg(dos_header.e_lfanew, std::ios::beg);
    if (pe_file.fail()) {
        std::cerr << "Error [DetectPE]: Failed to seek to PE header in: " << file_path << std::endl;
        return false;
    }

    DWORD signature;
    if (!pe_file.read(reinterpret_cast<char*>(&signature), sizeof(DWORD))) {
        std::cerr << "Error [DetectPE]: Could not read PE signature from: " << file_path << std::endl;
        return false;
    }

    if (signature != IMAGE_NT_SIGNATURE) {
        std::cerr << "Error [DetectPE]: Not a valid PE file (Missing PE signature 'PE00'): " << file_path << std::endl;
        return false;
    }

    IMAGE_FILE_HEADER file_header;
    if (!pe_file.read(reinterpret_cast<char*>(&file_header), sizeof(IMAGE_FILE_HEADER))) {
        std::cerr << "Error [DetectPE]: Could not read File header from: " << file_path << std::endl;
        return false;
    }

    WORD magic;
    if (!pe_file.read(reinterpret_cast<char*>(&magic), sizeof(WORD))) {
        std::cerr << "Error [DetectPE]: Could not read Magic number from OptionalHeader in: " << file_path << std::endl;
        return false;
    }

    if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        is_64_bit = false;
        return true;
    }
    else if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        is_64_bit = true;
        return true;
    }
    else {
        std::cerr << "Error [DetectPE]: Unknown PE Magic number (0x" << std::hex << magic << std::dec << ") in: " << file_path << std::endl;
        return false;
    }
}

std::string build_output_path(const std::string& input_path, const std::string& suffix) {
    std::filesystem::path p(input_path);
    std::string stem = p.stem().string();
    std::string extension = p.extension().string();
    return (p.has_parent_path() ?
        (p.parent_path() / (stem + suffix + extension)) :
        std::filesystem::path(stem + suffix + extension)).lexically_normal().string();
}


// An ELF the loader refuses to start is not an obfuscated program, it is a file. std::ofstream creates with 0666 & ~umask, so every ELF this tool wrote came out rw-rw-r-- no matter how the input was marked, and ./prog_junk answered "Permission denied" -- on the one platform where that bit is what decides whether a program can run at all. On Windows there is no such bit and nothing here does anything.
//
// Only the execute bits are copied, and only ones the input already had: a library that was 0644 has no business becoming executable because it passed through here, and replacing the mode outright would hand back a read-only file that the next run could not truncate.
void mirror_execute_bits(const std::string& in_path, const std::string& out_path) {
    namespace fs = std::filesystem;
    std::error_code ec;
    const fs::perms in_mode = fs::status(in_path, ec).permissions();
    if (ec) return;

    constexpr fs::perms kExec = fs::perms::owner_exec | fs::perms::group_exec |
                                fs::perms::others_exec;
    const fs::perms wanted = in_mode & kExec;
    if (wanted == fs::perms::none) return;

    fs::permissions(out_path, wanted, fs::perm_options::add, ec);
    if (ec) {
        std::cerr << "Warning: wrote " << out_path << " but could not mark it executable ("
                  << ec.message() << "). Run chmod +x on it before trying to start it.\n";
    }
}

// All four ELF engines close with the same line, so all four reported having written a program that would not start. One place to say it is one place to fix it.
//
// It checks the claim before making it. An engine reports a write failure in its report, and a caller that reads that report on only one branch misses it: both CFF paths read `error` only when nothing was flattened, so a run that flattened 1569 functions and then could not save printed "Wrote" and exited 0, with no file on disk. The branch is fixed below; this is the second line of defence, and it is the one that cannot be forgotten by the next engine added, because every engine ends here.
[[nodiscard]] bool announce_written(const std::string& in_path, const std::string& out_path) {
    namespace fs = std::filesystem;
    std::error_code ec;
    const std::uintmax_t size = fs::file_size(out_path, ec);
    if (ec || size == 0) {
        std::cerr << "The engine reported success, but " << out_path
                  << " is not there"
                  << (ec ? " (" + ec.message() + ")" : " (it is empty)")
                  << ". Nothing was written; treat this run as failed.\n";
        return false;
    }
    mirror_execute_bits(in_path, out_path);
    std::cout << "Wrote " << out_path << "\n";
    return true;
}

// Runs the ELF engine on a Linux target. The PE path below needs a PE; this one is reached before any of it, because a different executable format is not a malformed PE. True when the file is a 32-bit ELF that the engine being asked for cannot take: junk injection reads ARM and i386 and never arrives here, flattening reads neither and always does. Said in the file's own terms: without this the PE path reports a missing MZ signature, which sends the reader hunting for a problem that is not there. An Android armeabi-v7a library lands here, and that is still a shipping ABI.
[[nodiscard]] bool refuse_elf32(const std::string& path) {
    if (ObfuGuard::sniff_elf(path) != ObfuGuard::ElfKind::Elf32) return false;
    const ObfuGuard::Elf32Ident id = ObfuGuard::elf32_identify(path);
    std::cerr << "This is a 32-bit " << ObfuGuard::machine_name(id.machine)
              << " ELF image, not a PE.\n";
    // Endianness is its own reason and deserves to be said: the machine may well be one an engine reads, and a reader told only the machine would reasonably expect it to work.
    if (!id.little_endian)
        std::cerr << "  It is also big-endian, and every engine here reads "
                     "little-endian images only.\n";
    std::cerr << "  Both transforms read 32-bit ARM, i386 and MIPS, so armeabi-v7a, "
                 "x86 and mips all go through them, and this image is none of the "
                 "three.\n";
    return true;
}

[[nodiscard]] int run_i386_cff(const std::string& path) {
    const std::string out = build_output_path(path, "_cff");
    const ObfuGuard::ElfI386CffReport r = ObfuGuard::elf_i386_flatten(path, out, {});
    const auto why = [&](std::ostream& o) {
        o << "  left alone: " << r.rejected_handler << " with an exception handler, "
          << r.rejected_state_register << " with no register dead wherever a block begins, "
          << r.rejected_flags << " carrying a condition from one block into the next, "
          << r.rejected_indirect << " reached through an indirect jump, "
          << r.rejected_cfi_depth << " whose unwind rules reach too far in, "
          << r.rejected_cfi_shape << " whose blocks do not agree about the frame, "
          << r.rejected_prologue_branch << " branching out of the prologue, "
          << r.rejected_got_setup << " whose global offset table setup is not in one piece, "
          << r.rejected_rel8 << " with a short branch that would have to be widened, "
          << r.rejected_blocks << " with too few blocks, "
          << r.rejected_interior_entry << " entered below the top, "
          << r.rejected_tail_branch << " ending in a conditional branch that leaves the body, "
          << r.rejected_size << " too small to be worth it, "
          << r.rejected_encoding << " that did not decode whole, "
          << r.rejected_interior_call << " calling a byte of itself that moves, "
          << r.rejected_reach << " with a reference that would not reach, "
          << r.rejected_shape << " of a shape this does not emit.\n";
    };
    if (r.flattened == 0) {
        std::cerr << "No function could be flattened"
                  << (r.error.empty() ? "" : ": " + r.error) << "\n";
        why(std::cerr);
        return 1;
    }
    std::cout << "Flattened " << r.flattened << " of " << r.eligible << " eligible function(s).\n";
    if (r.regenerated)
        std::cout << "  " << r.regenerated
                  << " of them only because their unwind rules were written again for the new layout.\n";
    why(std::cout);
    if (!r.error.empty()) {
        std::cerr << "Flattened " << r.flattened
                  << " function(s), then could not write the result: " << r.error << "\n";
        return 1;
    }
    return announce_written(path, out) ? 0 : 1;
}

[[nodiscard]] int run_mips_cff(const std::string& path) {
    const std::string out = build_output_path(path, "_cff");
    const ObfuGuard::ElfMipsCffReport r = ObfuGuard::elf_mips_flatten(path, out, {});
    const auto why = [&](std::ostream& o) {
        o << "  left alone: " << r.rejected_handler << " with an exception handler, "
          << r.rejected_scratch_live << " keeping a value in $at across an edge, "
          << r.rejected_indirect << " reached through an indirect jump, "
          << r.rejected_cfi_depth << " whose unwind rules reach too far in, "
          << r.rejected_cfi_shape << " whose blocks do not agree about the frame, "
          << r.rejected_prologue_branch << " branching out of the prologue, "
          << r.rejected_delay_slot << " with a delay slot this does not move, "
          << r.rejected_pc_relative << " reading the program counter, "
          << r.rejected_blocks << " with too few blocks, "
          << r.rejected_interior_entry << " entered below the top, "
          << r.rejected_reach << " with a branch that would not reach, "
          << r.rejected_unreachable << " at an address the jump left behind cannot carry, "
          << r.rejected_encoding + r.rejected_size + r.rejected_shape
          << " of a shape this does not emit.\n";
    };
    if (r.flattened == 0) {
        std::cerr << "No function could be flattened"
                  << (r.error.empty() ? "" : ": " + r.error) << "\n";
        why(std::cerr);
        return 1;
    }
    std::cout << "Flattened " << r.flattened << " of " << r.eligible << " eligible function(s).\n";
    if (r.regenerated)
        std::cout << "  " << r.regenerated
                  << " of them only because their unwind rules were written again for the new layout.\n";
    why(std::cout);
    if (!r.error.empty()) {
        std::cerr << "Flattened " << r.flattened
                  << " function(s), then could not write the result: " << r.error << "\n";
        return 1;
    }
    return announce_written(path, out) ? 0 : 1;
}

[[nodiscard]] int run_elf_cff(const std::string& path) {
    const std::string out = build_output_path(path, "_cff");
    ObfuGuard::ElfCffOptions opts;
    // Whether each edge works its next state out instead of naming it. Off unless asked for, because it costs seventeen bytes and a multiply on every transition and buys one bit an edge: see docs/control-flow-flattening.md, where attacking the plain form recovers every edge and attacking this one is what the number quoted there measures.
    if (const char* on = std::getenv("OBFUGUARD_OPAQUE_STATE"))
        opts.opaque_state = on[0] && std::string(on) != "0";
    const ObfuGuard::ElfCffReport r = ObfuGuard::elf_flatten(path, out, opts);
    const auto why = [&](std::ostream& o) {
        o << "  left alone: " << r.rejected_handler << " with an exception handler, "
          << r.rejected_indirect << " reached through an indirect jump, "
          << r.rejected_cfi_depth << " whose unwind rules reach too far in, "
          << r.rejected_cfi_shape << " whose blocks do not agree about the frame, "
          << r.rejected_prologue_branch << " branching out of the prologue, "
          << r.rejected_blocks << " with too few blocks, "
          << r.rejected_interior_entry << " entered below the top, "
          << r.rejected_red_zone << " with nowhere below rsp shown to be free for the state, "
          << r.rejected_shape + r.rejected_rel8 << " of a shape this does not emit.\n";
    };
    if (r.flattened == 0) {
        std::cerr << "No function could be flattened"
                  << (r.error.empty() ? "" : ": " + r.error) << "\n";
        why(std::cerr);
        return 1;
    }
    std::cout << "Flattened " << r.flattened << " of " << r.eligible << " eligible function(s).\n";
    if (r.regenerated)
        std::cout << "  " << r.regenerated
                  << " of them only because their unwind rules were written again for the new layout.\n";
    why(std::cout);
    if (r.tables_rebuilt)
        std::cout << "Rebuilt " << r.tables_rebuilt << " switch table(s), "
                  << r.table_entries << " case(s), each case entering the dispatcher.\n";
    // Reached with work done and `error` set when the save failed: an image with no PT_NOTE has no spare program header to map the new code through, and that is only discovered after every body is flattened.
    if (!r.error.empty()) {
        std::cerr << "Flattened " << r.flattened
                  << " function(s), then could not write the result: " << r.error << "\n";
        return 1;
    }
    return announce_written(path, out) ? 0 : 1;
}

[[nodiscard]] int run_arm64_cff(const std::string& path) {
    const std::string out = build_output_path(path, "_cff");
    const ObfuGuard::ElfArm64CffReport r = ObfuGuard::elf_arm64_flatten(path, out, {});
    // Written once and used for both outcomes: a run that flattened most of a library is exactly when someone wants to know what happened to the rest, and printing it only on total failure hides it precisely then.
    const auto why = [&](std::ostream& o) {
        o << "  left alone: " << r.rejected_handler << " with an exception handler, "
          << r.rejected_scratch << " using x16 or x17 themselves, "
          << r.rejected_indirect << " reached through an indirect jump, "
          << r.rejected_cfi_depth << " whose unwind rules reach too far in, "
          << r.rejected_cfi_shape << " whose blocks do not agree about the frame, "
          << r.rejected_prologue_branch << " branching out of the prologue, "
          << r.rejected_blocks << " with too few blocks, "
          << r.rejected_interior_entry << " entered below the top, "
          << r.rejected_inner_reference << " naming their own bytes, "
          << r.rejected_literal_pool << " holding data among the instructions, "
          << r.rejected_reach << " with a reference that could not reach, "
          << r.rejected_emit << " that would not assemble as laid out, "
          << r.rejected_shape << " of a shape this does not emit.\n";
    };
    if (r.flattened == 0) {
        std::cerr << "No function could be flattened"
                  << (r.error.empty() ? "" : ": " + r.error) << "\n";
        why(std::cerr);
        return 1;
    }
    std::cout << "Flattened " << r.flattened << " of " << r.eligible << " eligible function(s).\n";
    if (r.regenerated)
        std::cout << "  " << r.regenerated
                  << " of them only because their unwind rules were written again for the new layout.\n";
    if (r.eligible > r.flattened || r.rejected_scratch || r.rejected_handler) why(std::cout);
    if (!r.error.empty()) {
        std::cerr << "Flattened " << r.flattened
                  << " function(s), then could not write the result: " << r.error << "\n";
        return 1;
    }
    return announce_written(path, out) ? 0 : 1;
}

[[nodiscard]] int run_arm32_cff(const std::string& path) {
    const std::string out = build_output_path(path, "_cff");
    const ObfuGuard::ElfArm32CffReport r = ObfuGuard::elf_arm32_flatten(path, out, {});
    const auto why = [&](std::ostream& o) {
        o << "  left alone: " << r.rejected_personality << " with a personality routine, "
          << r.rejected_state_register
          << " with nowhere to keep the state without moving sp, "
          << r.rejected_pc_relative << " reading the pc, "
          << r.rejected_indirect << " with an indirect branch, "
          << r.rejected_it_block << " holding an it block, "
          << r.rejected_flags << " carrying a condition from one block into the next, "
          << r.rejected_decode << " that did not decode whole, "
          << r.rejected_mode << " whose instruction set could not be established, "
          << r.rejected_blocks << " with too few blocks, "
          << r.rejected_interior_entry << " entered below the top, "
          << r.rejected_reach << " that would not assemble as laid out, "
          << r.rejected_shape << " of a shape this does not emit, "
          << r.rejected_small << " too small or misaligned.\n";
    };
    if (r.flattened == 0) {
        std::cerr << "No function could be flattened"
                  << (r.error.empty() ? "" : ": " + r.error) << "\n";
        why(std::cerr);
        return 1;
    }
    std::cout << "Flattened " << r.flattened << " of " << r.eligible
              << " eligible function(s).\n";
    if (r.eligible > r.flattened || r.rejected_state_register) why(std::cout);
    if (!r.error.empty()) {
        std::cerr << "Flattened " << r.flattened
                  << " function(s), then could not write the result: " << r.error << "\n";
        return 1;
    }
    return announce_written(path, out) ? 0 : 1;
}

[[nodiscard]] int run_arm64_junk(const std::string& path) {
    const std::string out = build_output_path(path, "_junk");
    const ObfuGuard::ElfArm64JunkReport r =
        ObfuGuard::elf_arm64_inject_junk(path, out, ObfuGuard::ElfArm64JunkOptions{});
    if (!r.error.empty()) {
        std::cerr << "aarch64 junk injection failed: " << r.error << "\n";
        return 1;
    }
    std::cout << "Relocated " << r.moved << " of " << r.eligible << " eligible body/bodies.\n";
    const std::size_t refused = r.rejected_handler + r.rejected_encoding + r.rejected_size +
                                r.rejected_not_code + r.rejected_interior_entry +
                                r.rejected_literal_pool + r.rejected_indirect +
                                r.rejected_reach;
    if (refused) {
        std::cout << "Left alone (" << refused << "): "
                  << r.rejected_handler << " with a personality routine, "
                  << r.rejected_indirect << " with an indirect branch, "
                  << r.rejected_reach << " with a reference that could not reach, "
                  << r.rejected_literal_pool << " holding data among the instructions, "
                  << r.rejected_not_code << " outside the program's own code section, "
                  << r.rejected_interior_entry << " entered below the top, "
                  << r.rejected_encoding << " described in a form this cannot re-point, "
                  << r.rejected_size << " too small or overlapping.\n";
    }
    return announce_written(path, out) ? 0 : 1;
}

[[nodiscard]] int run_arm32_junk(const std::string& path) {
    const std::string out = build_output_path(path, "_junk");
    ObfuGuard::ElfArm32JunkOptions opts;
    // A cap on how many bodies may move, so an image that misbehaves can be bisected down to the one body that breaks it. OBFUGUARD_SEED pins which bodies are chosen; this pins how many, and the two together make a failing run reducible instead of only reproducible.
    if (const char* cap = std::getenv("OBFUGUARD_ARM32_MAX_MOVES")) {
        char* stop = nullptr;
        const unsigned long n = std::strtoul(cap, &stop, 10);
        if (stop && *stop == '\0') opts.max_functions = static_cast<std::size_t>(n);
    }
    const ObfuGuard::ElfArm32JunkReport r =
        ObfuGuard::elf_arm32_inject_junk(path, out, opts);

    const std::size_t refused = r.rejected_personality + r.rejected_mode + r.rejected_size +
                                r.rejected_not_code + r.rejected_inner +
                                r.rejected_interior_entry + r.rejected_undecodable +
                                r.rejected_indirect + r.rejected_pcrel +
                                r.rejected_pc_unresolved + r.rejected_branch_out +
                                r.rejected_alignment;
    // The breakdown comes first, before the error is handled, because the run that most needs it is the one that failed. "No body was eligible" on its own says nothing a person can act on; the same run saying every body was refused for one reason says what the image is.
    if (refused) {
        std::cout << "Left alone (" << refused << "): "
                  << r.rejected_personality << " with a personality routine, "
                  << r.rejected_mode << " whose instruction set could not be established, "
                  << r.rejected_pcrel << " naming bytes outside their own body, "
                  << r.rejected_pc_unresolved << " reading the pc as a plain register, "
                  << r.rejected_indirect << " with an indirect branch or a label table, "
                  << r.rejected_undecodable << " whose decode did not hold up, "
                  << r.rejected_branch_out << " that branch outside their own body, "
                  << r.rejected_not_code << " outside the program's own code section, "
                  << r.rejected_interior_entry << " entered below the top, "
                  << r.rejected_inner << " holding another described range, "
                  << r.rejected_alignment << " not four-byte aligned, "
                  << r.rejected_size << " too small.\n";
    }
    if (!r.error.empty()) {
        std::cerr << "armeabi-v7a junk injection failed: " << r.error << "\n";
        return 1;
    }
    std::cout << "Relocated " << r.moved << " of " << r.eligible << " eligible body/bodies ("
              << r.thumb_moved << " Thumb, " << r.arm_moved << " ARM).\n";
    if (!announce_written(path, out)) return 1;
    return r.moved ? 0 : 1;
}

[[nodiscard]] int run_elf_junk(const std::string& path) {
    const std::string out = build_output_path(path, "_junk");
    ObfuGuard::ElfJunkOptions opts;
    const ObfuGuard::ElfJunkReport r = ObfuGuard::elf_inject_junk(path, out, opts);
    if (!r.error.empty()) {
        std::cerr << "ELF junk injection failed: " << r.error << "\n";
        return 1;
    }
    std::cout << "Relocated " << r.moved << " of " << r.eligible << " eligible body/bodies.\n";
    if (r.tables_rebuilt)
        std::cout << "Rebuilt " << r.tables_rebuilt << " switch table(s), "
                  << r.table_entries << " case(s), beside the bodies that read them.\n";
    // Every counter, so the breakdown adds up to the number in front of it. Two were missing: bodies something enters below their first byte, and on i386 the ones that set up the GOT. A total that does not account for its parts invites the reader to assume the rest were moved.
    const std::size_t refused = r.rejected_handler + r.rejected_encoding +
                                r.rejected_short_branch + r.rejected_displacement +
                                r.rejected_size + r.rejected_not_code +
                                r.rejected_indirect + r.rejected_not_pure_code +
                                r.rejected_interior_entry + r.rejected_got_thunk;
    if (refused) {
        std::cout << "Left alone (" << refused << "): "
                  << r.rejected_handler << " with a personality routine, "
                  << r.rejected_indirect << " with an indirect jump, "
                  << r.rejected_not_code << " outside the program's own code section, "
                  << r.rejected_not_pure_code << " whose decode did not hold up, "
                  << r.rejected_short_branch << " with a short branch leaving the body, "
                  << r.rejected_displacement << " with a displacement that no longer fits, "
                  << r.rejected_interior_entry << " entered below the first byte, "
                  << r.rejected_got_thunk << " setting up the GOT, "
                  << r.rejected_size << " too small or overlapping.\n";
    }
    if (!announce_written(path, out)) return 1;
    return r.moved ? 0 : 1;
}

[[nodiscard]] int run_mips_junk(const std::string& path) {
    const std::string out = build_output_path(path, "_junk");
    const ObfuGuard::ElfJunkReport r = ObfuGuard::elf_mips_inject_junk(path, out, {});
    const std::size_t refused = r.rejected_handler + r.rejected_encoding +
                                r.rejected_short_branch + r.rejected_displacement +
                                r.rejected_size + r.rejected_not_code +
                                r.rejected_indirect + r.rejected_interior_entry +
                                r.rejected_unreachable;
    // Before the error, for the same reason the ARM32 path does it: the run that most needs the breakdown is the one that produced nothing.
    if (refused) {
        std::cout << "Left alone (" << refused << "): "
                  << r.rejected_handler << " with a personality routine, "
                  << r.rejected_indirect << " with an indirect jump or a label table, "
                  << r.rejected_not_code << " outside the program's own code section, "
                  << r.rejected_encoding << " whose decode or encoding was not understood, "
                  << r.rejected_short_branch << " with a branch that no longer reaches, "
                  << r.rejected_displacement << " that would cross a 256 MB region, "
                  << r.rejected_unreachable << " at an address the jump left behind cannot carry, "
                  << r.rejected_interior_entry << " entered below the first byte, "
                  << r.rejected_size << " too small or overlapping.\n";
    }
    if (!r.error.empty()) {
        std::cerr << "MIPS junk injection failed: " << r.error << "\n";
        return 1;
    }
    std::cout << "Relocated " << r.moved << " of " << r.eligible << " eligible body/bodies.\n";
    if (!announce_written(path, out)) return 1;
    return r.moved ? 0 : 1;
}

void print_elapsed_time(std::chrono::steady_clock::time_point start_time, const std::string& mode_name) {
    auto elapsed = std::chrono::duration<float>(std::chrono::steady_clock::now() - start_time).count();
    std::cout << mode_name << " completed in " << elapsed << " seconds." << std::endl;
}

// Flattening, once the path is in hand.
//
// Asking for the path used to be the first thing this did, which left the engine reachable only from a terminal. The combined mode has to hand it a path and then hand what comes back to the junk engine, and --cff has to hand it one off the command line; neither can answer a prompt.
int cff_on(const std::string& probe) {
    std::cout << "\n=== Control Flow Flattening Mode ===\n";
    std::string binary_path;
    bool is_64_bit = false;

    {
        if (ObfuGuard::looks_like_elf64(probe)) {
            ObfuGuard::ElfIndex probe_idx(probe);
            if (probe_idx.ok() && probe_idx.machine() == ObfuGuard::EM_AARCH64)
                return run_arm64_cff(probe);
            if (probe_idx.ok() && probe_idx.machine() == ObfuGuard::EM_MIPS)
                return run_mips_cff(probe);
            return run_elf_cff(probe);
        }
        // The three 32-bit flatteners, which have to be asked for before the blanket refusal below.
        if (ObfuGuard::elf32_machine(probe) == ObfuGuard::EM_ARM)
            return run_arm32_cff(probe);
        if (ObfuGuard::elf32_machine(probe) == ObfuGuard::EM_MIPS)
            return run_mips_cff(probe);
        if (ObfuGuard::elf32_machine(probe) == ObfuGuard::EM_386)
            return run_i386_cff(probe);
        if (refuse_elf32(probe)) return 1;
        binary_path = probe;
        if (!detect_pe_architecture(binary_path, is_64_bit)) {
            std::cerr << "Failed to determine PE architecture for " << binary_path << ".\n";
            return 1;
        }
    }
    if (!is_64_bit) {
        std::cerr << "Error: Control Flow Flattening only supports 64-bit PE files.\n";
        return 1;
    }

    std::cout << "Control Flow Flattening Mode: Detected 64-bit PE" << std::endl;

    auto start_time = std::chrono::steady_clock::now();

    try {
        // 2. Discover + filter functions (same safety rules as junk mode)
        std::vector<pdbparser::sym_func> sym_functions;
        uint64_t estimated_section_bytes = ObfuGuard::PE_SECTION_ALIGNMENT;
        {
            ObfuGuard::FunctionDiscovery discovery(binary_path);
            const auto& functions = discovery.get_functions();
            if (functions.empty()) {
                std::cout << "Warning: no functions could be discovered.\n";
            } else {
                std::cout << "Successfully analyzed " << functions.size() << " function(s) from "
                          << (discovery.names_are_real() ? "the PDB" : "the exception directory")
                          << ".\n";
                if (!discovery.names_are_real()) {
                    std::cout << "  Names are synthetic (sub_<rva>), so the name blacklist "
                                 "matches nothing.\n"
                                 "  The structural gates below do not use names and still apply.\n";
                }
            }

            auto eligible = ObfuGuard::filter_functions(functions, binary_path, ObfuGuard::MIN_FUNCTION_SIZE);
            std::cout << "Eligible for CFF after filtering: " << eligible.size() << " function(s).\n";

            // Structural safety gates: x64 unwind data and inbound non-entry branches. CFF rewrites the instruction stream, so prolog unwind codes cannot be carried over -- only frames that need no unwind data may be flattened.
            {
                auto gated = ObfuGuard::apply_safety_gates(
                    eligible, functions, binary_path, ObfuGuard::EngineMode::ControlFlowFlattening,
                    ObfuGuard::unwind_policy_from_env());
                ObfuGuard::print_eligibility_report(gated, ObfuGuard::EngineMode::ControlFlowFlattening);
                eligible = std::move(gated.eligible);
            }

            for (const auto& f : eligible) {
                pdbparser::sym_func sf;
                sf.offset = f.pdb_offset;
                sf.name = f.name;
                sf.size = f.size;
                sf.obfuscate = true;
                sf.cff_flattening = true;
                sf.frame_slot = f.frame_slot;
                sym_functions.push_back(sf);
                // Checked accumulation (avoid uint32 wrap).
                //
                // Flattening adds a 14-byte dispatcher entry per basic block plus a 12-byte transition per outgoing edge, and widens each rel8 jcc by
                // 4. A function built from 2-byte conditional branches yields about
                // size/2 blocks with up to two edges each, i.e. roughly 19x the original -- so the old 4x + 256 reservation tripped "flattened code exceeds reserved .0Cff section size" on realistic branch-dense input. The real block and edge counts are not known until analyze_functions() has run, which is after the section has to exist, so reserve for the worst case: unused reservation costs only file size, while under-reserving aborts the whole run.
                const uint64_t add = static_cast<uint64_t>(f.size) *
                    ObfuGuard::CFF_EXPANSION_FACTOR + 256ull;
                if (estimated_section_bytes > UINT64_MAX - add)
                    throw std::runtime_error("CFF section size estimate overflow");
                estimated_section_bytes += add;
            }
        }

        if (sym_functions.empty()) {
            std::cerr << "Error: No eligible functions remain for Control Flow Flattening.\n";
            return 1;
        }

        if (estimated_section_bytes < ObfuGuard::DEFAULT_SECTION_SIZE)
            estimated_section_bytes = ObfuGuard::DEFAULT_SECTION_SIZE;
        // The cap is a guard against reserving an absurd section, not a property of any format, and the message used to end "raise the cap" while giving nobody a way to raise it. fd.exe from its own release page estimates 13,222,884 bytes against the built-in ten million and is refused for a reason that is a constant in a header. So the constant is a default and this is how it is moved, in the same shape as OBFUGUARD_ARM32_MAX_MOVES and OBFUGUARD_SEED.
        uint64_t section_cap = ObfuGuard::CFF_SECTION_SIZE;
        if (const char* raw = std::getenv("OBFUGUARD_CFF_SECTION_MAX")) {
            char* stop = nullptr;
            const unsigned long long n = std::strtoull(raw, &stop, 10);
            if (stop && *stop == '\0' && n > 0) section_cap = static_cast<uint64_t>(n);
            else std::cerr << "Warning: OBFUGUARD_CFF_SECTION_MAX is not a positive number, "
                              "so the built-in cap stands.\n";
        }
        if (estimated_section_bytes > section_cap) {
            std::cerr << "Error: Estimated flattened code (" << estimated_section_bytes
                << " bytes) exceeds the maximum CFF section size (" << section_cap
                << "). Flatten fewer functions, or set OBFUGUARD_CFF_SECTION_MAX to at least "
                << estimated_section_bytes << ".\n";
            return 1;
        }

        const uint32_t section_reserve = static_cast<uint32_t>(estimated_section_bytes);

        pe64 pe(binary_path);
        auto new_section = pe.create_section(ObfuGuard::CFF_SECTION_NAME, section_reserve,
            IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_CODE);

        obfuscatecff obf(&pe);
        obf.create_functions(sym_functions);
        std::cout << "Running Control Flow Flattening Mode (" << section_reserve
            << " byte section reservation)\n";
        // Entry-point stub is not fully wired; do not write EP metadata into the code section
        obf.run(new_section, false);

        // Functions the gates let through and the engine then could not move. Each has had its own line on stderr; this is the count.
        for (const auto& [reason, count] : obf.get_left_out())
            std::cout << "  - " << count << " left as they were: " << reason << "\n";

        if (obf.get_flattened_function_count() == 0) {
            std::cerr << "Error: No functions were flattened (all skipped or empty).\n";
            return 1;
        }

        // Write to a temporary first. save_to_disk() opens the final path directly and throws from a short write, which left a truncated but plausibly executable .cff.exe behind; and a failure earlier in the run left any .cff.exe from a previous run in place, one `return 1` away from being executed as if it were current. Junk mode is already atomic.
        std::string output = build_output_path(binary_path, ".cff");
        const std::string staging = output + ".tmp";
        std::error_code rm_ec;
        std::filesystem::remove(staging, rm_ec);
        try {
            pe.save_to_disk(staging, new_section, obf.get_added_size());
            std::filesystem::rename(staging, output);
        }
        catch (...) {
            std::filesystem::remove(staging, rm_ec);
            throw;
        }
        // Same rebuild junk mode does, for the same reason: a relocated body with no RUNTIME_FUNCTION is a leaf frame to the unwinder, and every exception or stack walk crossing it pops a return address that was never pushed. CFF got away without this only because it exclusively moved functions that had no entry to preserve.
        ObfuGuard::PdataRebuildStats cff_stats;
        std::string cff_pdata_error;
        if (!ObfuGuard::rebuild_exception_directory(output, obf.get_moved(),
                                                    cff_stats, cff_pdata_error)) {
            std::cerr << "Error: could not rebuild the exception directory: "
                      << cff_pdata_error
                      << "\nThe output would have relocated code with no unwind data, "
                         "so it is being discarded.\n";
            std::error_code ec;
            std::filesystem::remove(output, ec);
            return 1;
        }
        if (cff_stats.emitted > 0) {
            std::cout << "Exception directory: +" << cff_stats.emitted
                      << " entries for relocated code\n";
        }

        std::cout << "\nSuccessfully control-flow-flattened "
            << obf.get_flattened_function_count() << " function(s)"
            << " (of " << sym_functions.size() << " eligible).\n";
        std::cout << "Output saved to: " << output << std::endl;
    }
    catch (const std::runtime_error& e) {
        std::cerr << "Runtime error during CFF obfuscation: " << e.what() << std::endl;
        return 1;
    }
    catch (const std::exception& e) {
        std::cerr << "An unexpected error occurred during CFF obfuscation: " << e.what() << std::endl;
        return 1;
    }

    print_elapsed_time(start_time, "Control Flow Flattening mode");
    return 0;
}

// The junk engine, once the path is in hand, for the same reason as cff_on above.
//
// `ask` is what separates a person at a terminal from everything else. The PE path offers a choice between injecting into every eligible function and picking them by hand, and there is nobody to answer it when the caller is the combined mode or --junk; those take the automatic one, which is what the hand-picking path falls back to anyway once nothing is picked.
int junk_on(const std::string& probe, bool ask) {
    std::cout << "\n=== Junk Code Injection with Trampoline Mode ===\n";
    std::string input_pe_path;
    bool is_64_bit = false;

    {
        // An ELF input is handled by its own engine rather than refused: the tool now writes for both formats, and only the target has to be one or the other.
        if (ObfuGuard::looks_like_elf64(probe)) {
            ObfuGuard::ElfIndex probe_idx(probe);
            if (probe_idx.ok() && probe_idx.machine() == ObfuGuard::EM_AARCH64)
                return run_arm64_junk(probe);
            // mips64 as well as mips: same index, same instruction encodings for everything this engine reasons about, different register width and a different relocation format.
            if (probe_idx.ok() && probe_idx.machine() == ObfuGuard::EM_MIPS)
                return run_mips_junk(probe);
            return run_elf_junk(probe);
        }
        if (ObfuGuard::sniff_elf(probe) == ObfuGuard::ElfKind::Elf32) {
            if (ObfuGuard::elf32_machine(probe) == ObfuGuard::EM_ARM)
                return run_arm32_junk(probe);
            // i386 goes through the same engine as x86-64: .eh_frame says the same thing at either width, and the trampoline is the same five bytes.
            if (ObfuGuard::elf32_machine(probe) == ObfuGuard::EM_386)
                return run_elf_junk(probe);
            // 32-bit MIPS also finds its functions in .eh_frame, but almost nothing else about it is the same, so it has an engine of its own.
            if (ObfuGuard::elf32_machine(probe) == ObfuGuard::EM_MIPS)
                return run_mips_junk(probe);
            if (refuse_elf32(probe)) return 1;
        }
        input_pe_path = probe;
        if (!detect_pe_architecture(input_pe_path, is_64_bit)) {
            std::cerr << "Failed to determine PE architecture for " << input_pe_path << ".\n";
            return 1;
        }
    }

    std::cout << "Junk Code Injection Mode: Detected: " << (is_64_bit ? "64-bit" : "32-bit") << " PE file\n";

    // Discovery/pe64 currently require PE32+; do not advertise 32-bit support until PE32 loader exists
    if (!is_64_bit) {
        std::cerr << "Error: Junk code injection currently requires 64-bit PE files "
            << "(function discovery uses pe64). 32-bit support is not available in this build.\n";
        return 1;
    }

    std::string output_pe_path = build_output_path(input_pe_path, ".junk");

    auto start_time = std::chrono::steady_clock::now();

    try {
        // 2. Discover functions (shared step -- same as CFF)
        std::vector<ObfuGuard::FunctionInfo> all_functions;
        bool names_are_real = false;
        {
            ObfuGuard::FunctionDiscovery discovery(input_pe_path);
            all_functions = discovery.get_functions(); // copy, since discovery will be destroyed
            names_are_real = discovery.names_are_real();
        }

        if (all_functions.empty()) {
            std::cerr << "Error: no functions could be discovered.\n";
            return 1;
        }

        // Say which source was used. "from PDB" was printed unconditionally, and is simply false on the exception-directory path -- which is the only path off Windows, and the path for any binary that ships no PDB.
        std::cout << "Discovered " << all_functions.size() << " function(s) from "
                  << (names_are_real ? "the PDB" : "the exception directory") << ".\n";
        if (!names_are_real) {
            std::cout << "  Names are synthetic (sub_<rva>), so the name blacklist "
                         "matches nothing.\n"
                         "  The structural gates below do not use names and still apply.\n";
        }

        // Structural safety gates. Junk mode copies the body verbatim, so functions whose unwind info is prolog-only can still move; handler/chained data and inbound non-entry branches cannot be relocated and are rejected here.
        {
            auto gated = ObfuGuard::apply_safety_gates(
                all_functions, all_functions, input_pe_path, ObfuGuard::EngineMode::JunkTrampoline,
                ObfuGuard::unwind_policy_from_env());
            ObfuGuard::print_eligibility_report(gated, ObfuGuard::EngineMode::JunkTrampoline);
            all_functions = std::move(gated.eligible);
        }

        if (all_functions.empty()) {
            std::cerr << "Error: no functions remain after safety gates.\n";
            return 1;
        }

        // 3. Choose mode, when there is somebody to choose. A caller that cannot answer gets the automatic one rather than a prompt nothing will read: asking anyway would consume whatever the next line of input happens to be, which for a script driving this is the path of the next file.
        std::string mode_choice = "1";
        if (ask) {
            std::cout << "\nSelect injection mode:\n  1. Auto-inject functions\n  2. Manually choose multiple functions\nEnter your choice (1 or 2): ";
            if (!std::getline(std::cin, mode_choice)) {
                std::cerr << "Error: Failed to read input.\n";
                return 1;
            }
        }

        // 4. Run engine
        int result;
        if (mode_choice == "1") {
            result = JunkCodeManager::run_auto_injection_mode(input_pe_path, output_pe_path, is_64_bit, all_functions);
        }
        else if (mode_choice == "2") {
            result = JunkCodeManager::run_manual_injection_mode(input_pe_path, output_pe_path, is_64_bit, all_functions);
        }
        else {
            std::cerr << "Invalid mode selected.\n";
            return 1;
        }

        if (result == 0) {
            std::cout << "Output saved to: " << output_pe_path << std::endl;
            print_elapsed_time(start_time, "Junk Code Injection mode");
        }

        return result;
    }
    catch (const std::runtime_error& e) {
        std::cerr << "Runtime error during Junk Code injection: " << e.what() << std::endl;
        return 1;
    }
    catch (const std::exception& e) {
        std::cerr << "An unexpected error occurred during Junk Code injection: " << e.what() << std::endl;
        return 1;
    }
}

// Both engines over one image, in the only order that works.
//
// Which order was measured before this was written, because the two are not symmetric. Over forty x86-64 programs, copied, rewritten and then run and compared byte for byte against the original, flattening and then injecting left 38 behaving exactly as they had and refused the other two outright; the reverse order was refused by the flattener on all forty. The reason is visible in the counts on an arm64 library: the junk engine leaves a trampoline at a body's old address, so the prologue now ends in a branch, which is the one shape the flattener will not take -- going junk first turns 789 flattened bodies into 242, while going flattener first costs the junk engine 68 of its 3704.
//
// Either engine refusing is not a failure of the run, because a refusal with a stated reason is a correct answer and the other engine may still have something to say. Only both refusing is.
int obfuscate_both(const std::string& path, bool ask) {
    namespace fs = std::filesystem;
    std::error_code ec;

    // The two formats are named differently by the engines that write them -- t_cff.so against t.cff.exe -- and each engine picks its own because each knows which format it is for. The combined mode is the one caller that does not, so it has to ask. Getting this wrong does not fail loudly: it looks for a file under the other format's name, does not find it, and reports that the flattener produced nothing.
    const std::string mark = ObfuGuard::sniff_elf(path) == ObfuGuard::ElfKind::NotElf ? "." : "_";

    // An output left by an earlier run would otherwise be mistaken for this one's.
    const std::string cff_out = build_output_path(path, mark + "cff");
    fs::remove(cff_out, ec);
    const bool flattened = cff_on(path) == 0 && fs::exists(cff_out, ec);
    if (!flattened)
        std::cout << "\nThe flattener produced nothing, so the junk engine is given the original image.\n";

    const std::string into = flattened ? cff_out : path;
    const std::string junk_out = build_output_path(into, mark + "junk");
    fs::remove(junk_out, ec);
    const bool injected = junk_on(into, ask) == 0 && fs::exists(junk_out, ec);

    std::string result;
    if (injected) {
        result = junk_out;
    } else if (flattened) {
        std::cout << "\nThe junk engine produced nothing, so the result is the flattened image alone.\n";
        result = cff_out;
    } else {
        std::cerr << "\nNeither engine could take this image. The reasons are above.\n";
        return 1;
    }

    const std::string out = build_output_path(path, mark + "obf");
    fs::remove(out, ec);
    fs::rename(result, out, ec);
    if (ec) {
        std::cerr << "Error: wrote " << result << " but could not name it " << out
                  << " (" << ec.message() << ").\n";
        return 1;
    }
    // One file was asked for, so one file is left: two would leave the question of which to ship.
    if (injected && flattened) fs::remove(cff_out, ec);
    mirror_execute_bits(path, out);
    std::cout << "\nWrote " << out << "\n";
    return 0;
}

int mode_obfuscate() {
    std::string probe;
    if (!get_file_input("Enter PE or ELF file path: ", probe)) return 1;
    return obfuscate_both(probe, true);
}

int main(int argc, char** argv) {
    // Both mode functions open a try block, but only AFTER they have taken a path from the user and stat'ed it, and main() itself had none at all -- so every throw outside those two blocks reached std::terminate and aborted the process. For a tool whose whole input is attacker-shaped that is the wrong last resort: an abort loses the diagnostic, returns a signal instead of an exit code, and on a crash-reporting host looks like memory corruption. Report it and exit.
    try {
        const std::vector<std::string> args(argv + 1, argv + argc);
        if (!args.empty()) {
            if (args[0] == "--help" || args[0] == "-h") { print_usage(); return 0; }
            if (args.size() != 2) {
                std::cerr << "Error: expected one option and one file.\n";
                print_usage();
                return 1;
            }
            // The option is settled before the file, so that a typo in the option is reported as a typo in the option rather than as whatever happens to be wrong with the file beside it.
            if (args[0] != "--cff" && args[0] != "--junk" && args[0] != "--obfuscate") {
                std::cerr << "Error: unknown option " << args[0] << ".\n";
                print_usage();
                return 1;
            }
            // The engines read the file themselves and say so when they cannot, but they say it in the words of whichever format they guessed at. A path that is simply not there deserves to be told that and nothing else.
            std::error_code ec;
            if (!std::filesystem::is_regular_file(args[1], ec)) {
                std::cerr << "Error: " << args[1] << " is not a file that can be read.\n";
                return 1;
            }
            if (args[0] == "--cff") return cff_on(args[1]);
            // --junk still asks, because on PE there is a second question -- inject into everything, or pick by hand -- and hand-picking exists only for somebody who can answer it. An ELF never reaches that question, so an ELF caller needs no input at all.
            if (args[0] == "--junk") return junk_on(args[1], true);
            return obfuscate_both(args[1], false);
        }

        print_banner();
        print_menu();

        std::string choice_str;
        if (!std::getline(std::cin, choice_str)) {
            std::cerr << "Error: Failed to read input.\n";
            return 1;
        }
        int choice = (choice_str.size() == 1 && std::isdigit(static_cast<unsigned char>(choice_str[0]))) ? choice_str[0] - '0' : -1;

        switch (choice) {
        case 1:
            return mode_obfuscate();
        case 0:
            std::cout << "Exiting ObfuGuard by sondt. Goodbye!\n";
            return 0;
        default:
            std::cerr << "Error: Invalid choice. Please enter a number from the menu.\n";
            return 1;
        }
    }
    catch (const std::exception& e) {
        std::cerr << "Error: unhandled exception: " << e.what() << "\n";
        return 1;
    }
    catch (...) {
        std::cerr << "Error: unhandled non-standard exception.\n";
        return 1;
    }
}
