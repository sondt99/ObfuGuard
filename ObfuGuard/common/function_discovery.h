// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include "function_info.h"
#include "../pe/pe.h"
#if defined(_WIN32)
// pdbparser is DbgHelp, which exists only on Windows. Off Windows the exception
// directory is the function source; see common/pdata_functions.h.
#include "../pdbparser/pdbparser.h"
#endif
#include <vector>
#include <string>
#include <memory>

namespace ObfuGuard {

class FunctionDiscovery {
public:
    explicit FunctionDiscovery(const std::string& pe_path);

    [[nodiscard]] const std::vector<FunctionInfo>& get_functions() const;
    [[nodiscard]] uint32_t get_text_section_rva() const;
    [[nodiscard]] uint64_t get_image_base() const;

    // False when function names are synthetic because they came from the
    // exception directory rather than a PDB. Callers that depend on name-based
    // filtering must tell the user that it is inactive.
    [[nodiscard]] bool names_are_real() const noexcept { return used_pdb_; }

private:
    std::unique_ptr<pe64> pe_;
#if defined(_WIN32)
    std::unique_ptr<pdbparser> pdb_;
#endif
    bool used_pdb_ = false;
    std::vector<FunctionInfo> functions_;
    uint32_t text_section_rva_ = 0;
    uint64_t image_base_ = 0;
};

} // namespace ObfuGuard
