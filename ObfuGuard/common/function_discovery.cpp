// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#include "function_discovery.h"
#include "pdata_functions.h"
#include <stdexcept>
#include <iostream>

namespace ObfuGuard {

FunctionDiscovery::FunctionDiscovery(const std::string& pe_path) {
    pe_ = std::make_unique<pe64>(pe_path);

    PIMAGE_NT_HEADERS nt = pe_->get_nt();
    if (!nt) {
        throw std::runtime_error("Failed to get NT headers from: " + pe_path);
    }
    image_base_ = nt->OptionalHeader.ImageBase;

    PIMAGE_SECTION_HEADER text_section = pe_->get_section(".text");
    if (!text_section) {
        // Continuing left text_section_rva_ at 0, so every FunctionInfo.rva became
        // the raw PDB offset -- values that land in the PE headers or .rdata, which
        // filter_functions does not screen (it only looks at size and name) and
        // which the engines then write trampolines into. Reachable for binaries
        // linked with /MERGE:.text=.code or already packed.
        throw std::runtime_error(
            ".text section not found in " + pe_path +
            "; function RVAs cannot be reconstructed from PDB offsets");
    }
    text_section_rva_ = text_section->VirtualAddress;

#if defined(_WIN32)
    try {
        pdb_ = std::make_unique<pdbparser>(pe_.get());
        auto sym_functions = pdb_->parse_functions();

        functions_.reserve(sym_functions.size());
        for (const auto& sf : sym_functions) {
            FunctionInfo info;
            info.name = sf.name;
            info.pdb_offset = sf.offset;
            info.size = sf.size;
            info.rva = text_section_rva_ + sf.offset;
            functions_.push_back(info);
        }
        used_pdb_ = true;
        return;
    }
    catch (const std::exception& e) {
        // Fall through to the exception directory rather than giving up: the
        // boundaries the engines need are in the file either way. Say so loudly,
        // because the blacklist matches on names and those are about to be fake.
        std::cerr << "Warning: could not use the PDB for " << pe_path << " ("
                  << e.what() << ").\n"
                     "         Falling back to the exception directory. Function "
                     "names will be synthetic, so the\n"
                     "         name blacklist matches nothing. The structural gates -- unwind "
                     "class, inbound\n"
                     "         branches, indirect jumps, base relocations -- are "
                     "name-independent and still apply.\n";
        pdb_.reset();
    }
#endif

    functions_ = functions_from_pdata(*pe_);
    used_pdb_ = false;
    if (functions_.empty()) {
        throw std::runtime_error(
            "no functions could be discovered in " + pe_path +
            ": no usable PDB and no exception directory");
    }
}

const std::vector<FunctionInfo>& FunctionDiscovery::get_functions() const {
    return functions_;
}

uint32_t FunctionDiscovery::get_text_section_rva() const {
    return text_section_rva_;
}

uint64_t FunctionDiscovery::get_image_base() const {
    return image_base_;
}

} // namespace ObfuGuard
