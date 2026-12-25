// SPDX-License-Identifier: MIT Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once

#include "../common/rng.h"

#ifndef JUNKCODE_H
#define JUNKCODE_H

#include <vector>
#include <string>
#include <memory>
#include <cstdint>

#include <capstone/capstone.h>

#include "../common/function_info.h"
#include "../common/pdata_builder.h"
#include "../constants.h"

// Forward declaration
namespace LIEF {
    namespace PE {
        class Binary;
        class Section;
    }
}

class TrampolineInjector {
private:
    std::unique_ptr<LIEF::PE::Binary> binary_ptr;
    uint64_t image_base;
    bool is_64_bit;
    ObfuGuard::Rng rng_;
    csh cs_handle_ = 0;
    bool cs_ready_ = false;
    // RVA of everything the loader rewrites when the image does not get its preferred base, sorted.
    std::vector<uint32_t> loader_writes_;
    // old -> new RVA for every body this injector relocated; consumed by save_pe() to give the copies their own RUNTIME_FUNCTION entries.
    std::vector<ObfuGuard::MovedFunction> moved_;

    bool ensure_disassembler();
    void close_disassembler();

    bool get_and_relocate_original_function_code(
        uint64_t original_func_va,
        uint64_t new_func_base_va,
        std::vector<uint8_t>& relocated_code_buffer,
        size_t function_size
    );

    LIEF::PE::Section* add_code_section(const std::vector<uint8_t>& content);
    bool create_trampoline(uint64_t original_func_va, uint64_t new_func_va, size_t original_size);

    [[nodiscard]] bool loader_writes_over_jump(uint32_t rva) const;
    [[nodiscard]] bool room_for_a_section() const;
    [[nodiscard]] bool room_for_another_header() const;
    [[nodiscard]] std::string unused_section_name() const;
    void compute_section_sizes(size_t content_size, uint32_t& out_raw, uint32_t& out_virtual) const;

public:
    TrampolineInjector();
    ~TrampolineInjector();

    [[nodiscard]] bool load_pe(const std::string& pe_path);
    [[nodiscard]] bool save_pe(const std::string& output_path);

    // function_sizes[i] is the full size of the body at function_rvas[i]. A body whose size is not known is not moved.
    bool inject_multiple_function_trampolines(const std::vector<uint32_t>& function_rvas,
        const std::vector<std::string>& function_names,
        const std::vector<uint32_t>& function_sizes,
        uint32_t& actual_injected_count);

    [[nodiscard]] bool in_primary_code_section(uint32_t rva) const;
    [[nodiscard]] bool already_a_trampoline(uint32_t rva) const;
    uint32_t get_current_section_count() const;

    // Static methods
    [[nodiscard]] static bool inject_trampoline_to_multiple_functions_smart(
        const std::string& input_pe_path,
        const std::string& output_pe_path,
        const std::vector<uint32_t>& function_rvas,
        const std::vector<std::string>& function_names,
        uint32_t& actual_injected_count,
        const std::vector<uint32_t>& function_sizes
    );
};

// High-level junk-code injection modes (uses ObfuGuard::function_filter for blacklists)
class JunkCodeManager {
public:
    static int run_auto_injection_mode(const std::string& input_pe_path,
        const std::string& output_pe_path,
        bool is_64_bit,
        const std::vector<ObfuGuard::FunctionInfo>& discovered_functions);

    static int run_manual_injection_mode(const std::string& input_pe_path,
        const std::string& output_pe_path,
        bool is_64_bit,
        const std::vector<ObfuGuard::FunctionInfo>& discovered_functions);
};

#endif // JUNKCODE_H