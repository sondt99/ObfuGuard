// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include "../pe/pe.h"
#include "Zydis/Zydis.h"
#include "../pdbparser/pdbparser.h"

#include <string>
#include <unordered_map>
#include <cstddef>
#include <asmjit/asmjit.h>
#include "../common/pdata_builder.h"
class obfuscatecff {
private:
    pe64* pe;
    static ZydisFormatter formatter;
    static ZydisDecoder decoder;
    struct func_id_instr_id {
        int func_id;
        int inst_index;
    };
    // runtime address -> instruction (unordered for O(1) average lookup)
    std::unordered_map<uint64_t, func_id_instr_id> runtime_addr_track;

    // Static: instruction_t is a nested class, so its member functions have no
    // enclosing obfuscatecff object. Reading a non-static member of the enclosing
    // class from instruction_t::load() is ill-formed ([class.nest]) -- MSVC C2597.
    // Reset per instance in the constructor body.
    static int instruction_id;
    int function_iterator = 0;
    std::vector<ObfuGuard::MovedFunction> moved_;

    static std::unordered_map<ZydisRegister_, asmjit::x86::Gp> lookupmap;

    // generate code using asmjit
    asmjit::JitRuntime rt;
    asmjit::CodeHolder code;
    asmjit::x86::Assembler assm;

    // Declared before first use. A member function's parameter and return
    // types are NOT in the class's complete-class context -- only function
    // bodies, default arguments and member initializers are -- so
    // `std::vector<function_t> functions;` and every declaration taking an
    // instruction_t* below required these to be visible already. With them
    // further down the class, MSVC reported
    //   obfuscatecff.h(39,17): error C2065: 'function_t': undeclared identifier
    // and then cascaded through both obfuscatecff.cpp and cfflattening.cpp.
    // Kept public: cfflattening.cpp and obfuscatecff.cpp name them as
    // obfuscatecff::instruction_t / obfuscatecff::function_t.
public:
    struct instruction_t {
        int inst_id;
        int func_id;
        bool is_first_instruction;
        std::vector<uint8_t> raw_bytes;
        uint64_t runtime_address;
        uint64_t relocated_address;
        ZydisDisassembledInstruction zyinstr;
        bool has_relative;
        bool isjmpcall;

        struct {
            int target_inst_id;
            int target_func_id;
            uint32_t offset;
            uint32_t size;
        } relative;

        uint64_t location_of_data;

        // Initialiser order follows DECLARATION order. It did not, and g++
        // warned (-Wreorder) where MSVC said nothing: members are always
        // initialised in declaration order regardless of how the list is
        // written, so a list in a different order documents something the
        // compiler is not doing.
        instruction_t()
            : inst_id(0),
            func_id(0),
            is_first_instruction(false),
            runtime_address(0),
            relocated_address(0),
            zyinstr{},
            has_relative(false),
            isjmpcall(false),
            relative{ 0, 0, 0, 0 },
            location_of_data(0) {
        }

        void load_relative_info(); // Get relative jump information from Zydis instruction
        void load(int funcid, const std::vector<uint8_t>& raw_data); // Load from raw bytes
        void load(int funcid, ZydisDisassembledInstruction zyinstruction, uint64_t address);
        void reload();
        void print();
    };

    struct function_t {
        int func_id;
        std::string name;
        std::vector<instruction_t> instructions;
        std::unordered_map<int, size_t> inst_id_index; // inst_id -> index (rebuild after inserts)
        uint32_t offset;
        uint32_t size;

        function_t(int id, const std::string& fn_name, uint32_t fn_offset, uint32_t fn_size)
            : func_id(id), name(fn_name), offset(fn_offset), size(fn_size) {
        };

        bool cff_flattening = true;   // requested
        bool has_jumptables = false;
        bool was_flattened = false;   // actually achieved, set by apply_control_flow_flattening

        // Non-zero when this function was admitted because it can carry the
        // dispatcher's state inside its own frame. The flattener then keeps
        // the prologue byte-identical, widens the allocation by 16, and uses
        // [rsp+frame_slot_alloc] instead of push/pushfq -- so RSP is never
        // disturbed and the prolog unwind codes keep describing the frame.
        uint32_t frame_slot_alloc = 0;
        uint32_t frame_slot_prolog = 0;
    };

private:

    std::vector<function_t> functions;

    uint32_t total_size_used;

    bool find_inst_at_dst(uint64_t dst, instruction_t** instptr, function_t** funcptr);

    void remove_jumptables();

    bool analyze_functions();

    void relocate(PIMAGE_SECTION_HEADER new_section);

    bool find_instruction_by_id(int funcid, int instid, instruction_t* inst) const;

    static void rebuild_inst_id_index(function_t& func);

    // Single widening pass. Returns false on a hard error; sets *out_widened when
    // it rewrote a branch, in which case the caller must run it again.
    bool fix_relative_jmps(function_t* func, bool* out_widened);

    bool convert_relative_jmps();

    bool apply_relocations(PIMAGE_SECTION_HEADER new_section);

    bool write_relocated_bytes(const instruction_t& instruction) const;

    void compile(PIMAGE_SECTION_HEADER new_section);

    // Reverse translate generated machine code to instruction_t for further processing
    std::vector<instruction_t> instructions_from_jit(uint8_t* jit_code, uint32_t jit_size);

    // Apply control flow flattening technique to a function
    bool apply_control_flow_flattening(std::vector<obfuscatecff::function_t>::iterator& func_iter);

    // Entry-point stub for the (unwired) custom-entry research path. It reads
    // the PEB through GS and uses MSVC intrinsics, because it is meant to run
    // INSIDE a patched Windows x64 process rather than as part of ObfuGuard.
    // MSVC-only by nature; it has no callers today.
#if defined(_MSC_VER)
    __declspec(safebuffers)
    int custom_main(int argc, char* argv[]);
#endif

public:
    obfuscatecff(pe64* pe_image);

    void create_functions(const std::vector<pdbparser::sym_func>& syms);

    void run(PIMAGE_SECTION_HEADER new_section, bool obfuscate_entry_point);

    uint32_t get_added_size() const;

    // Every body this run relocated, for the exception-directory rebuild.
    const std::vector<ObfuGuard::MovedFunction>& get_moved() const { return moved_; }

    // Functions that were not skipped (no jumptable) after analysis
    uint32_t get_flattened_function_count() const;

};