// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once
#include "../pe/pe.h"
#include "Zydis/Zydis.h"
#include "../pdbparser/pdbparser.h"

#include <map>
#include <optional>
#include <string>
#include <unordered_map>
#include <cstddef>
#include <asmjit/asmjit.h>
#include "../common/frame_slot.h"
#include "../common/pdata_builder.h"
class obfuscatecff {
private:
    pe64* pe;
    struct func_id_instr_id {
        int func_id;
        int inst_index;
    };
    // runtime address -> instruction (unordered for O(1) average lookup)
    std::unordered_map<uint64_t, func_id_instr_id> runtime_addr_track;

    // Static: instruction_t is a nested class, so its member functions have no enclosing obfuscatecff object. Reading a non-static member of the enclosing class from instruction_t::load() is ill-formed ([class.nest]) -- MSVC C2597. Reset per instance in the constructor body.
    static int instruction_id;
    int function_iterator = 0;
    std::vector<ObfuGuard::MovedFunction> moved_;

    static std::unordered_map<ZydisRegister_, asmjit::x86::Gp> lookupmap;

    // generate code using asmjit
    asmjit::JitRuntime rt;
    asmjit::CodeHolder code;
    asmjit::x86::Assembler assm;

    // Declared before first use. A member function's parameter and return types are NOT in the class's complete-class context -- only function bodies, default arguments and member initializers are -- so `std::vector<function_t> functions;` and every declaration taking an instruction_t* below required these to be visible already. With them further down the class, MSVC reported
    //   obfuscatecff.h(39,17): error C2065: 'function_t': undeclared identifier
    // and then cascaded through both obfuscatecff.cpp and cfflattening.cpp. Kept public: cfflattening.cpp and obfuscatecff.cpp name them as obfuscatecff::instruction_t / obfuscatecff::function_t.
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

        // Where a relative operand pointed in the image as it came in: the target of a branch, or the data a RIP-relative operand names. It is set for every instruction that was read from the image, whether or not the destination turns out to be moving too, so there is somewhere to go back to if it does not.
        uint64_t original_destination;

        // Initialiser order follows DECLARATION order. It did not, and g++ warned (-Wreorder) where MSVC said nothing: members are always initialised in declaration order regardless of how the list is written, so a list in a different order documents something the compiler is not doing.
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
            original_destination(0) {
        }

        void load_relative_info(); // Get relative jump information from Zydis instruction
        void load(int funcid, const std::vector<uint8_t>& raw_data); // Load from raw bytes
        void load(int funcid, ZydisDisassembledInstruction zyinstruction, uint64_t address);
        void reload();
        bool widen(); // Give a short branch its long form, if it has one
        int64_t displacement_to(uint64_t destination) const; // From where relocate() put this instruction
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
        bool staying = false;         // refused, and about to be taken out of the list
        bool was_flattened = false;   // actually achieved, set by apply_control_flow_flattening

        // Set by the gate for a function admitted because it can carry the dispatcher's state inside its own frame. The flattener then keeps the prologue's shape, makes the edits in `frame`, and uses [rsp+alloc_size] instead of push/pushfq -- so RSP is never disturbed and the prolog unwind codes keep describing the frame.
        bool needs_frame_slot = false;
        std::optional<ObfuGuard::FrameSlotPlan> frame;
    };

private:

    std::vector<function_t> functions;

    uint32_t total_size_used;

    // func_id -> position in `functions`. An id is an allocation counter and not a position: create_functions() uses one up and then drops the function when it cannot be fully decoded, and others are left out later.
    std::unordered_map<int, std::size_t> func_index_;

    // How many functions the engine itself left where they were, by reason.
    std::map<std::string, std::size_t> left_out_;

    const char* why_it_must_stay(const function_t& func) const;

    void count_left_out(const std::string& name, const std::string& reason);

    void leave_out(function_t& func, const std::string& reason);

    bool drop_left_out();

    void analyze_functions();

    void relocate(PIMAGE_SECTION_HEADER new_section);

    static void rebuild_inst_id_index(function_t& func);

    std::optional<uint64_t> destination_of(const instruction_t& inst) const;

    void settle_layout(PIMAGE_SECTION_HEADER new_section);

    void write_bodies();

    bool write_relocated_bytes(const instruction_t& instruction) const;

    void compile(PIMAGE_SECTION_HEADER new_section);

    // Apply control flow flattening technique to a function
    bool apply_control_flow_flattening(std::vector<obfuscatecff::function_t>::iterator& func_iter);

    // Entry-point stub for the (unwired) custom-entry research path. It reads the PEB through GS and uses MSVC intrinsics, because it is meant to run INSIDE a patched Windows x64 process rather than as part of ObfuGuard. MSVC-only by nature; it has no callers today.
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

    uint32_t get_flattened_function_count() const;

    // Functions that passed every gate and that the engine then found it could not move, by reason. Each one is still where it was, byte for byte.
    const std::map<std::string, std::size_t>& get_left_out() const { return left_out_; }

};