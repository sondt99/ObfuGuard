// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include <string>
#include <vector>
#include <cstdint>
#include <memory>
#include "../pe/pe.h"
#if defined(_WIN32)
// DbgHelp, hence Windows-only. Off Windows the exception directory supplies the
// same bounds; see common/pdata_functions.h.
#include "../pdbparser/pdbparser.h"
#endif
#include "../common/function_info.h"

namespace FuncToRVA {

    // Canonical function descriptor (shared with ObfuGuard discovery/filter)
    using FunctionInfo = ObfuGuard::FunctionInfo;

    // Class to resolve function RVA from PE file and PDB
    class RVAResolver {
    public:
        // Constructor, takes path to PE file
        RVAResolver(const std::string& pe_path);
        // Destructor
        ~RVAResolver();

        // Initialize: load PE file and parse PDB. Returns true on success, false on failure.
        [[nodiscard]] bool initialize();

        // Returns list of resolved functions (name, RVA, PDB offset, size). Only call after successful initialize().
        const std::vector<FunctionInfo>& get_functions_info() const;

        // Display list of functions and allow user to select one function.
        [[nodiscard]] bool select_function_rva_interactive(uint32_t& out_rva);

        // Display list of functions and allow user to select multiple functions.
        [[nodiscard]] bool select_multiple_functions_rva_interactive(std::vector<uint32_t>& out_rvas, std::vector<std::string>& out_names);

    private:
        std::string pe_path_str_;                       
        std::unique_ptr<pe64> pe_file_handle_;          
#if defined(_WIN32)
        std::unique_ptr<pdbparser> pdb_parser_handle_;
#endif
        std::vector<FunctionInfo> resolved_functions_list_; // List of resolved functions
        bool is_initialized_ = false;                   // Initialization state
        uint64_t image_base_ = 0;                       // PE ImageBase
        uint32_t text_section_rva_ = 0;                 // RVA of .text section
        bool has_text_section_for_reference_ = false;   // Flag indicating if .text section exists

        bool load_pe_and_parse_pdb();
        void display_function_table() const;
    };

    // Display function list from PE file and allow user to select one function, returns RVA of that function.
    bool get_rva_by_interactive_selection(const std::string& pe_file_path, uint32_t& selected_rva);

    // Display function list from PE file and allow user to select multiple functions, returns list of RVAs and names.
    bool get_multiple_rvas_by_interactive_selection(const std::string& pe_file_path, std::vector<uint32_t>& selected_rvas, std::vector<std::string>& selected_names);
} // namespace FuncToRVA