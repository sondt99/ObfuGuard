// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once

#include "../common/rng.h"

#ifndef JUNKCODE_H
#define JUNKCODE_H

#include <vector>
#include <string>
#include <memory>
#include <cstdint>
#include <random>

#include <keystone/keystone.h>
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
    ks_engine* ks_engine_ = nullptr;
    bool verbose_ = false;
    // old -> new RVA for every body this injector relocated; consumed by
    // save_pe() to give the copies their own RUNTIME_FUNCTION entries.
    std::vector<ObfuGuard::MovedFunction> moved_;

    void print_bytes(const std::string& prefix, const std::vector<uint8_t>& bytes);
    bool ensure_disasm_engines();
    void close_disasm_engines();

    bool get_and_relocate_original_function_code(
        uint64_t original_func_va,
        uint64_t new_func_base_va,
        std::vector<uint8_t>& relocated_code_buffer,
        size_t& determined_original_function_size,
        size_t known_function_size = 0
    );

    bool create_new_section(const std::string& section_name, uint32_t initial_size = ObfuGuard::DEFAULT_SECTION_SIZE);
    bool create_trampoline(uint64_t original_func_va, uint64_t new_func_va, size_t original_size);

    std::string get_random_junk_instruction();
    void fill_remaining_space_with_nops(uint64_t address, size_t size);
    size_t patch_junk_region(ks_engine* ks, uint64_t start_address, size_t region_size, const LIEF::PE::Section& section);
    std::string generate_unique_section_name(const std::string& function_name, int index);
    void compute_section_sizes(size_t content_size, uint32_t& out_raw, uint32_t& out_virtual) const;

public:
    TrampolineInjector();
    ~TrampolineInjector();

    [[nodiscard]] bool load_pe(const std::string& pe_path);
    [[nodiscard]] bool inject_function_trampoline(uint32_t function_rva, uint32_t function_size = 0);
    [[nodiscard]] bool save_pe(const std::string& output_path);

    // section_budget: how many new sections this may create (0 = no limit).
    // A budget, not a pre-truncated candidate list: a function the injector
    // cannot move must not spend a slot a later one could have used.
    bool inject_multiple_function_trampolines(const std::vector<uint32_t>& function_rvas,
        const std::vector<std::string>& function_names,
        const std::vector<uint32_t>& function_sizes = {},
        uint32_t section_budget = 0);

    [[nodiscard]] bool has_section(const std::string& section_name) const;
    [[nodiscard]] bool in_primary_code_section(uint32_t rva) const;
    [[nodiscard]] bool already_a_trampoline(uint32_t rva) const;
    uint32_t get_current_section_count() const;
    uint32_t calculate_max_injectable_functions() const;
    bool check_section_limit_before_injection(uint32_t planned_injections) const;

    bool inject_multiple_function_trampolines_with_limit(
        const std::vector<uint32_t>& function_rvas,
        const std::vector<std::string>& function_names,
        uint32_t& actual_injected_count,
        const std::vector<uint32_t>& function_sizes = {}
    );

    bool get_is_64_bit() const { return is_64_bit; }
    uint64_t get_image_base() const { return image_base; }

    // Static methods
    [[nodiscard]] static bool inject_trampoline_to_function(
        const std::string& input_pe_path,
        const std::string& output_pe_path,
        uint32_t function_rva,
        uint32_t function_size = 0
    );

    [[nodiscard]] static bool inject_trampoline_to_multiple_functions(
        const std::string& input_pe_path,
        const std::string& output_pe_path,
        const std::vector<uint32_t>& function_rvas,
        const std::vector<std::string>& function_names,
        const std::vector<uint32_t>& function_sizes = {}
    );

    [[nodiscard]] static bool inject_trampoline_to_multiple_functions_smart(
        const std::string& input_pe_path,
        const std::string& output_pe_path,
        const std::vector<uint32_t>& function_rvas,
        const std::vector<std::string>& function_names,
        uint32_t& actual_injected_count,
        const std::vector<uint32_t>& function_sizes = {}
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