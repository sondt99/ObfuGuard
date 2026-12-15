// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#include "obfuscatecff.h"
#include "../common/frame_slot.h"
#include "../common/rng.h"
#include "../common/byte_access.h"
#include "../constants.h"
#include <iostream>
#include <bit>
#include <cstdint>
#include <climits>
#include <unordered_set>
#include <unordered_map>
#include <random>
#include <algorithm>
#include <stdexcept>

#include <cstring>
#include <vector>
#define REG_PAIR(zreg, areg) { ZYDIS_REGISTER_##zreg, asmjit::x86::areg }

ZydisFormatter obfuscatecff::formatter;
ZydisDecoder obfuscatecff::decoder;
int obfuscatecff::instruction_id = 0;

// `inline`, not `__forceinline`: the latter is an MSVC keyword and this
// function is ordinary C++ with no reason to be host-specific.
inline int _strcmp(const char* s1, const char* s2)
{
	while (*s1 && (*s1 == *s2))
	{
		s1++;
		s2++;
	}
	return *reinterpret_cast<const unsigned char*>(s1) - *reinterpret_cast<const unsigned char*>(s2);
}

namespace {
	// Narrowing a branch displacement that does not fit the encoded field would
	// silently redirect control flow to a wrong address. Flattening inserts
	// dispatcher transitions between blocks, so originally-short jumps routinely
	// outgrow rel8 -- these must fail, not truncate.
	[[nodiscard]] inline bool fits_int8(int64_t v) noexcept { return v >= INT8_MIN && v <= INT8_MAX; }
	[[nodiscard]] inline bool fits_int16(int64_t v) noexcept { return v >= INT16_MIN && v <= INT16_MAX; }
}

// Initialize obfuscatecff with pe64 object
obfuscatecff::obfuscatecff(pe64* pe_image)
    : function_iterator(0), total_size_used(0) // initialize members to 0
{
	// instruction_id is static (see obfuscatecff.h); reset it so ids restart at 0
	// for every run rather than accumulating across instances.
	instruction_id = 0;
	this->pe = pe_image;
	if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64)))
		throw std::runtime_error("failed to init decoder");
	if (!ZYAN_SUCCESS(ZydisFormatterInit(&formatter, ZYDIS_FORMATTER_STYLE_INTEL)))
		throw std::runtime_error("failed to init formatter");
}

void obfuscatecff::create_functions(const std::vector<pdbparser::sym_func>& syms) {

	auto text_section = this->pe->get_section(".text");

	if (!text_section)
		throw std::runtime_error("couldn't find .text section");

	const auto* image_base = this->pe->get_buffer()->data();
	const size_t image_size = this->pe->get_buffer()->size();
	const uint64_t text_start = text_section->VirtualAddress;
	const uint64_t text_end = text_start + std::max(text_section->Misc.VirtualSize, text_section->SizeOfRawData);

	std::unordered_set<uint32_t> visited_rvas;

	for (const auto& function : syms) {
		if (!function.obfuscate)
			continue;
		if (visited_rvas.count(function.offset))
			continue;
		if (function.size < ObfuGuard::MIN_FUNCTION_SIZE)
			continue;

		// Fail closed: PDB offset/size must stay inside the mapped image / .text span
		const uint64_t func_rva = static_cast<uint64_t>(text_section->VirtualAddress) + function.offset;
		const uint64_t func_end = func_rva + function.size;
		if (func_end < func_rva ||
			func_rva < text_start ||
			func_end > text_end ||
			func_end > image_size) {
			std::cerr << "Warning: skipping function '" << function.name
				<< "' — offset/size out of .text/image bounds.\n";
			continue;
		}

		ZydisDisassembledInstruction zyinstruction{};

		// calculate the address of the function in memory
		auto address_to_analyze = image_base + text_section->VirtualAddress + function.offset;
		uint32_t offset = 0;

		int current_func_id = function_iterator++;
		function_t new_function(current_func_id, function.name, function.offset, function.size);

		new_function.cff_flattening = function.cff_flattening;
		new_function.frame_slot_alloc = function.frame_slot_alloc;
		new_function.frame_slot_prolog = function.frame_slot_prolog;

		std::vector <uint64_t> runtime_addresses;

		while (ZYAN_SUCCESS(ZydisDisassembleIntel(ZYDIS_MACHINE_MODE_LONG_64, reinterpret_cast<ZyanU64>(address_to_analyze + offset), reinterpret_cast<const void*>(address_to_analyze + offset), function.size - offset, &zyinstruction))) {

			instruction_t new_instruction{};
			new_instruction.runtime_address = reinterpret_cast<uint64_t>(address_to_analyze + offset);
			new_instruction.load(current_func_id, zyinstruction, new_instruction.runtime_address);
			if (offset == 0)
				new_instruction.is_first_instruction = true;
			new_function.instructions.push_back(new_instruction);
			offset += new_instruction.zyinstr.info.length;

			// Bounded by the decoded body: every instruction is at least one
			// byte, so the count cannot outrun what an int indexes. int is
			// deliberate -- the read path guards on inst_index < 0.
			const uint64_t inst_index = new_function.instructions.size() - 1;
			this->runtime_addr_track[new_instruction.runtime_address].inst_index =
				static_cast<int>(inst_index);
			runtime_addresses.push_back(new_instruction.runtime_address);

			new_function.inst_id_index[new_instruction.inst_id] = inst_index;
		}

		// Fail closed on partial decode. Zydis stops at the first undecodable
		// byte (data in code, inline jump table, padding). Accepting a partial
		// instruction list would flatten only the prefix while compile() still
		// overwrites the *whole* PDB-reported body with padding, destroying the
		// tail of the function.
		if (offset != function.size) {
			std::cerr << "Warning: skipping function '" << function.name
				<< "' — decoded only " << offset << " of " << function.size
				<< " bytes (undecodable byte at offset " << offset << ").\n";
			// Drop the partial tracking entries: they carry this function's
			// inst_index values but no func_id, so leaving them behind would
			// let another function's branch resolve to a bogus target.
			for (uint64_t addr : runtime_addresses)
				this->runtime_addr_track.erase(addr);
			// func_id is intentionally not reused; ids only have to be unique.
			continue;
		}

		visited_rvas.insert(function.offset);
		this->functions.push_back(new_function); // add new function to the function list

		for (auto runtime_address = runtime_addresses.begin(); runtime_address != runtime_addresses.end(); ++runtime_address) {
			this->runtime_addr_track[*runtime_address].func_id = new_function.func_id;
		}
	}

}

// Use safebuffers to ensure buffer safety when jumping to the patched entrypoint.
// Guarded whole: __readgsqword and _rotr are MSVC intrinsics and the body reads
// the PEB of the running process, so this only makes sense when built as part of
// a Windows x64 target.
#if defined(_MSC_VER)
__declspec(safebuffers)
int obfuscatecff::custom_main(int argc, char* argv[]) {
	// Get PEB address through GS register
	uint64_t peb_address = __readgsqword(0x60);

	// Get base address of the process from PEB
	uint64_t module_base = *reinterpret_cast<uint64_t*>(peb_address + 0x10);

	// Get pointer to NT Headers
	auto dos_header = reinterpret_cast<PIMAGE_DOS_HEADER>(module_base);
	auto nt_headers = reinterpret_cast<PIMAGE_NT_HEADERS>(module_base + dos_header->e_lfanew);

	// Find section with name ".0Dev"
	PIMAGE_SECTION_HEADER target_section = nullptr;
	auto section_headers = IMAGE_FIRST_SECTION(nt_headers);

	const char* target_name = ObfuGuard::CFF_DEV_SECTION_NAME;

	for (int i = 0; i < nt_headers->FileHeader.NumberOfSections; ++i) {
		if (strncmp(reinterpret_cast<char*>(section_headers[i].Name), target_name, 8) == 0) {
			target_section = &section_headers[i];
			break;
		}
	}

	if (!target_section) {
		return -1; // Section not found
	}

	// Get encoded entrypoint from section ".0Dev"
	uint32_t encoded_entry = *reinterpret_cast<uint32_t*>(module_base + target_section->VirtualAddress);

	// Decode entrypoint
	encoded_entry ^= nt_headers->OptionalHeader.SizeOfStackCommit;
	encoded_entry = std::rotr(encoded_entry,
		static_cast<int>(nt_headers->FileHeader.TimeDateStamp % 32u));

	// Call the actual main function at the decoded address
	using MainFunc = int(*)(int, char**);
	MainFunc real_main = reinterpret_cast<MainFunc>(module_base + encoded_entry);
	return real_main(argc, argv);
}
#endif // _MSC_VER


// Find instruction at specific runtime address
bool obfuscatecff::find_inst_at_dst(uint64_t target_addr, instruction_t** out_instruction, function_t** out_function) {
	// Check if address is in runtime records
	auto it = runtime_addr_track.find(target_addr);
	if (it == runtime_addr_track.end()) {
		return false;
	}

	const auto& track_info = it->second;

	// func_id is an allocation counter, NOT a position: create_functions() consumes
	// an id and then drops the function when it cannot be fully decoded, so ids are
	// unique but no longer dense. Indexing `functions` with one reads the wrong
	// function -- or past the end of the vector.
	auto func_it = std::find_if(functions.begin(), functions.end(),
		[&](const function_t& f) { return f.func_id == track_info.func_id; });
	if (func_it == functions.end())
		return false;
	*out_function = &(*func_it);

	// If function uses jump tables then skip
	if ((*out_function)->has_jumptables) {
		return false;
	}

	if (track_info.inst_index < 0 ||
		static_cast<std::size_t>(track_info.inst_index) >= (*out_function)->instructions.size())
		return false;

	// Return pointer to corresponding instruction
	*out_instruction = &(*out_function)->instructions[static_cast<std::size_t>(track_info.inst_index)];
	return true;
}

// Mark functions whose control flow cannot survive relocation, so later passes skip them.
//
// Two gates, in order of reliability:
//
//  1. Indirect JMP (`jmp rax`, `jmp qword ptr [r9+rax*8]`). This is a *positive*
//     test: the destination is computed at runtime from the original layout, and
//     nothing in this pipeline can rewrite it. Recognising the table-setup idiom
//     instead (gate 2) only catches MSVC's `lea rX,[__ImageBase]` lowering and
//     misses absolute-address tables, `lea rX,[rip+table]`, tables reached through
//     a register, and tail calls -- all of which would be flattened and destroyed.
//     Indirect CALL is deliberately NOT rejected: it returns to the following
//     instruction, so relocation does not invalidate it.
//
//  2. The original __ImageBase idiom, kept as a cheap extra signal for functions
//     whose table setup is visible but whose indirect branch is not in this body.
void obfuscatecff::remove_jumptables() {
	for (auto& func : functions) {
		for (auto& instr : func.instructions) {
			// Gate 1: any JMP whose operand is not an immediate is indirect.
			if (instr.zyinstr.info.mnemonic == ZYDIS_MNEMONIC_JMP &&
				instr.zyinstr.info.operand_count > 0 &&
				instr.zyinstr.operands[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) {
				func.has_jumptables = true;
				break;
			}

			// Gate 2: 32-bit relative reference that is not a jump/call
			if (instr.has_relative && !instr.isjmpcall && instr.relative.size == 32) {

				// Calculate the actual address that this instruction references
				int32_t rel_offset = ObfuGuard::load_le<int32_t>(&instr.raw_bytes[instr.relative.offset]);
				uint64_t resolved_address = instr.runtime_address + ObfuGuard::as_offset(rel_offset) + instr.zyinstr.info.length;

				// If address points to beginning of file buffer, mark this function as having jumptable
				if (resolved_address == reinterpret_cast<uint64_t>(this->pe->get_buffer()->data())) {
					func.has_jumptables = true;
					break; // No need to check more instructions in this function
				}
			}
		}
	}
}

// analyze suitable functions for obfuscation and analyze instructions related to relative addresses of the function
bool obfuscatecff::analyze_functions() {

	this->remove_jumptables();

	for (auto func = functions.begin(); func != functions.end(); func++) {
		if (!func->has_jumptables) {
			for (auto instruction = func->instructions.begin(); instruction != func->instructions.end(); instruction++) {

				if (instruction->has_relative) {

					if (instruction->isjmpcall) {

						uint64_t absolute_address = 0;

						if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&instruction->zyinstr.info, &instruction->zyinstr.operands[0], instruction->runtime_address, reinterpret_cast<ZyanU64*>(&absolute_address))))
							return false;

						obfuscatecff::instruction_t* instptr;
						obfuscatecff::function_t* funcptr;

						if (!this->find_inst_at_dst(absolute_address, &instptr, &funcptr)) {
							instruction->relative.target_inst_id = -1;
							continue;
						}

						instruction->relative.target_inst_id = instptr->inst_id;
						instruction->relative.target_func_id = funcptr->func_id;
					}
					else {

						uint64_t original_data = instruction->runtime_address + instruction->zyinstr.info.length;

						switch (instruction->relative.size) {
						case 8:
							original_data += ObfuGuard::as_offset(ObfuGuard::load_le<int8_t>(&instruction->raw_bytes.data()[instruction->relative.offset]));
							break;
						case 16:
							original_data += ObfuGuard::as_offset(ObfuGuard::load_le<int16_t>(&instruction->raw_bytes.data()[instruction->relative.offset]));
							break;
						case 32:
							original_data += ObfuGuard::as_offset(ObfuGuard::load_le<int32_t>(&instruction->raw_bytes.data()[instruction->relative.offset]));
							break;
						}
						instruction->location_of_data = original_data;
					}
				}
			}
		}
	}

	return true;
}

// relocate code segment in section
void obfuscatecff::relocate(PIMAGE_SECTION_HEADER new_section) {
	auto* image = pe->get_buffer()->data();
	const size_t image_size = pe->get_buffer()->size();
	// Payload starts after a reserved header region inside the new section
	const uint32_t payload_rva_base = new_section->VirtualAddress + ObfuGuard::PE_SECTION_ALIGNMENT;
	uint32_t used_memory = 0;

	for (auto func = functions.begin(); func != functions.end(); ++func) {
		if (func->has_jumptables)
			continue;
		uint32_t instr_ctr = 0;
		for (auto instruction = func->instructions.begin(); instruction != func->instructions.end(); ++instruction) {
			const uint64_t abs_rva = static_cast<uint64_t>(payload_rva_base) + used_memory + instr_ctr;
			if (abs_rva + instruction->zyinstr.info.length > image_size) {
				throw std::runtime_error(
					"CFF relocate: instruction would write past end of PE image buffer");
			}
			// Payload lives after PE_SECTION_ALIGNMENT reserved bytes inside the section
			if (ObfuGuard::PE_SECTION_ALIGNMENT + used_memory + instr_ctr +
				instruction->zyinstr.info.length > new_section->Misc.VirtualSize) {
				throw std::runtime_error(
					"CFF relocate: flattened code exceeds reserved .0Cff section size");
			}
			instruction->relocated_address = reinterpret_cast<uint64_t>(image) + abs_rva;
			instr_ctr += instruction->zyinstr.info.length;
		}
		used_memory += instr_ctr;
	}
	this->total_size_used = used_memory + ObfuGuard::PE_SECTION_ALIGNMENT;
}

void obfuscatecff::rebuild_inst_id_index(function_t& func) {
	func.inst_id_index.clear();
	func.inst_id_index.reserve(func.instructions.size());
	for (size_t i = 0; i < func.instructions.size(); ++i) {
		func.inst_id_index[func.instructions[i].inst_id] = i;
	}
}

// find instruction based on instruction id and function id
bool obfuscatecff::find_instruction_by_id(int funcid, int instid, instruction_t* inst) const {

	auto func = std::find_if(this->functions.begin(), this->functions.end(), [&](const obfuscatecff::function_t& candidate) {
		return candidate.func_id == funcid;
		});
	if (func == this->functions.end())
		return false;
	auto idx_it = func->inst_id_index.find(instid);
	if (idx_it != func->inst_id_index.end() && idx_it->second < func->instructions.size()) {
		*inst = func->instructions[idx_it->second];
		return true;
	}
	// Fallback linear scan (keeps correctness if index was not rebuilt after inserts)
	for (const auto& instruction : func->instructions) {
		if (instruction.inst_id == instid) {
			*inst = instruction;
			return true;
		}
	}
	return false;
}

//convert jump instructions to 16-bit form
uint16_t rel8_to16(ZydisMnemonic mnemonic) {
	static const std::unordered_map<ZydisMnemonic, uint16_t> jump_map = {
		{ZYDIS_MNEMONIC_JNBE, 0x870F},
		{ZYDIS_MNEMONIC_JB,   0x820F},
		{ZYDIS_MNEMONIC_JBE,  0x860F},
		{ZYDIS_MNEMONIC_JL,   0x8C0F},
		{ZYDIS_MNEMONIC_JLE,  0x8E0F},
		{ZYDIS_MNEMONIC_JNB,  0x830F},
		{ZYDIS_MNEMONIC_JNL,  0x8D0F},
		{ZYDIS_MNEMONIC_JNLE, 0x8F0F},
		{ZYDIS_MNEMONIC_JNO,  0x810F},
		{ZYDIS_MNEMONIC_JNP,  0x8B0F},
		{ZYDIS_MNEMONIC_JNS,  0x890F},
		{ZYDIS_MNEMONIC_JNZ,  0x850F},
		{ZYDIS_MNEMONIC_JO,   0x800F},
		{ZYDIS_MNEMONIC_JP,   0x8A0F},
		{ZYDIS_MNEMONIC_JS,   0x880F},
		{ZYDIS_MNEMONIC_JZ,   0x840F},
		{ZYDIS_MNEMONIC_JMP,  0xE990}
	};
	auto it = jump_map.find(mnemonic);
	return (it != jump_map.end()) ? it->second : 0;
}

// fix jump instructions by relative address
bool obfuscatecff::fix_relative_jmps(function_t* func, bool* out_widened) {

	*out_widened = false;

	for (auto instruction_iter = func->instructions.begin(); instruction_iter != func->instructions.end(); instruction_iter++) {

		if (instruction_iter->isjmpcall && instruction_iter->relative.target_inst_id != -1) {

			instruction_t inst{};

			if (!this->find_instruction_by_id(instruction_iter->relative.target_func_id, instruction_iter->relative.target_inst_id, &inst)) {
				return false;
			}


			switch (instruction_iter->relative.size) {
			case 8: {
				// 64-bit: the operands are uint64_t addresses, so narrowing to int here
				// wrapped a multi-gigabyte difference back into rel8/rel16 range and
				// skipped the widening that keeps the branch correct.
				const int64_t distance = static_cast<int64_t>(inst.relocated_address)
					- static_cast<int64_t>(instruction_iter->relocated_address)
					- static_cast<int64_t>(instruction_iter->zyinstr.info.length);
				if (distance > 127 || distance < -128) {

					if (instruction_iter->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_JMP) {


						instruction_iter->raw_bytes.resize(5);
						ObfuGuard::store_le<uint8_t>(instruction_iter->raw_bytes.data(), 0xE9);
						ObfuGuard::store_le<int32_t>(&instruction_iter->raw_bytes.data()[1], static_cast<int32_t>(inst.relocated_address - instruction_iter->relocated_address - instruction_iter->zyinstr.info.length));

						instruction_iter->reload();

						// Only shift *following* instructions (not the expanded one)
						for (auto instruction_iter2 = instruction_iter + 1;
							instruction_iter2 != func->instructions.end(); ++instruction_iter2) {
							instruction_iter2->relocated_address += 3;
						}

						// Layout changed: every later instruction moved, so the scan
						// must restart. The caller re-runs this pass.
						*out_widened = true;
						return true;

					}
					else {

						uint16_t new_opcode = rel8_to16(instruction_iter->zyinstr.info.mnemonic);
						if (new_opcode == 0) {
							// No known 32-bit encoding for this short conditional — fail closed
							return false;
						}
						instruction_iter->raw_bytes.resize(6);
						ObfuGuard::store_le<uint16_t>(instruction_iter->raw_bytes.data(), new_opcode);
						ObfuGuard::store_le<int32_t>(&instruction_iter->raw_bytes.data()[2], static_cast<int32_t>(inst.relocated_address - instruction_iter->relocated_address - instruction_iter->zyinstr.info.length));

						instruction_iter->reload();

						for (auto instruction2 = instruction_iter + 1;
							instruction2 != func->instructions.end(); ++instruction2) {
							instruction2->relocated_address += 4;
						}

						// Layout changed: every later instruction moved, so the scan
						// must restart. The caller re-runs this pass.
						*out_widened = true;
						return true;
					}

				}
				break;
			}

			case 16: {
				// 64-bit: the operands are uint64_t addresses, so narrowing to int here
				// wrapped a multi-gigabyte difference back into rel8/rel16 range and
				// skipped the widening that keeps the branch correct.
				const int64_t distance = static_cast<int64_t>(inst.relocated_address)
					- static_cast<int64_t>(instruction_iter->relocated_address)
					- static_cast<int64_t>(instruction_iter->zyinstr.info.length);
				if (distance > 32767 || distance < -32768)
				{

					return false;
				}
				break;
			}
			case 32: {
				int64_t distance = static_cast<int64_t>(inst.relocated_address) - static_cast<int64_t>(instruction_iter->relocated_address) - static_cast<int64_t>(instruction_iter->zyinstr.info.length);
				if (distance > INT32_MAX || distance < INT32_MIN)
				{

					return false;
				}
				break;
			}
			default:
			{
				return false;
			}
			}
		}
	}
	return true;
}

// apply relative jmp fix for all functions without jumptables
bool obfuscatecff::convert_relative_jmps() {
	for (auto func = functions.begin(); func != functions.end(); ++func) {

		if (func->has_jumptables)
			continue;

		// Drive the widening to a fixed point. This used to be recursion inside
		// fix_relative_jmps with a hard cap of depth 100, which aborted the whole
		// run for any function with more than 100 conditional branches -- routine
		// after flattening, since the 12-byte transition inserted between every
		// pair of blocks pushes nearly every original rel8 jcc out of range.
		// An instruction widens at most once (rel8 -> rel32), so the number of
		// passes is bounded by the instruction count.
		const std::size_t max_passes = func->instructions.size() + 1;
		bool widened = true;
		std::size_t pass = 0;

		while (widened) {
			if (pass++ >= max_passes)
				return false; // not converging; fail closed rather than emit a guess
			if (!this->fix_relative_jmps(&(*func), &widened))
				return false;
		}
	}
	return true;
}

// Perform relocation, update relative operands 
bool obfuscatecff::apply_relocations(PIMAGE_SECTION_HEADER new_section) {

	this->relocate(new_section);

	for (auto func = functions.begin(); func != functions.end(); ++func) {

		if (func->has_jumptables)
			continue;

		for (auto instruction_ptr = func->instructions.begin(); instruction_ptr != func->instructions.end(); ++instruction_ptr) {

			if (instruction_ptr->has_relative) {

				if (instruction_ptr->isjmpcall) {

					if (instruction_ptr->relative.target_inst_id == -1) {

						switch (instruction_ptr->relative.size) {
						case 8: {
							uint64_t dst = instruction_ptr->runtime_address + ObfuGuard::as_offset(ObfuGuard::load_le<int8_t>(&instruction_ptr->raw_bytes.data()[instruction_ptr->relative.offset])) + instruction_ptr->zyinstr.info.length;
							const int64_t delta = static_cast<int64_t>(dst) - static_cast<int64_t>(instruction_ptr->relocated_address) - instruction_ptr->zyinstr.info.length;
							if (!fits_int8(delta)) {
								std::cerr << "Error [CFF]: rel8 branch displacement " << delta
									<< " does not fit after relocation.\n";
								return false;
							}
							ObfuGuard::store_le<int8_t>(&instruction_ptr->raw_bytes.data()[instruction_ptr->relative.offset], static_cast<int8_t>(delta));
							break;
						}
						case 16: {
							uint64_t dst = instruction_ptr->runtime_address + ObfuGuard::as_offset(ObfuGuard::load_le<int16_t>(&instruction_ptr->raw_bytes.data()[instruction_ptr->relative.offset])) + instruction_ptr->zyinstr.info.length;
							ObfuGuard::store_le<int16_t>(&instruction_ptr->raw_bytes.data()[instruction_ptr->relative.offset], static_cast<int16_t>(dst - instruction_ptr->relocated_address - instruction_ptr->zyinstr.info.length));
							break;
						}
						case 32: {
							uint64_t dst = instruction_ptr->runtime_address + ObfuGuard::as_offset(ObfuGuard::load_le<int32_t>(&instruction_ptr->raw_bytes.data()[instruction_ptr->relative.offset])) + instruction_ptr->zyinstr.info.length;
							ObfuGuard::store_le<int32_t>(&instruction_ptr->raw_bytes.data()[instruction_ptr->relative.offset], static_cast<int32_t>(dst - instruction_ptr->relocated_address - instruction_ptr->zyinstr.info.length));
							break;
						}
						default:
							return false;
						}

						if (!write_relocated_bytes(*instruction_ptr))
							return false;
					}
					else {

						instruction_t inst;
						if (!this->find_instruction_by_id(instruction_ptr->relative.target_func_id, instruction_ptr->relative.target_inst_id, &inst)) {
							return false;
						}

						switch (instruction_ptr->relative.size) {
						case 8: {
							const int64_t delta = static_cast<int64_t>(inst.relocated_address) - static_cast<int64_t>(instruction_ptr->relocated_address) - instruction_ptr->zyinstr.info.length;
							if (!fits_int8(delta)) {
								std::cerr << "Error [CFF]: rel8 branch to instruction " << instruction_ptr->relative.target_inst_id
									<< " needs displacement " << delta << "; short form cannot encode it.\n";
								return false;
							}
							ObfuGuard::store_le<int8_t>(&instruction_ptr->raw_bytes.data()[instruction_ptr->relative.offset], static_cast<int8_t>(delta));
							break;
						}
						case 16: {
							const int64_t delta = static_cast<int64_t>(inst.relocated_address) - static_cast<int64_t>(instruction_ptr->relocated_address) - instruction_ptr->zyinstr.info.length;
							if (!fits_int16(delta)) {
								std::cerr << "Error [CFF]: rel16 branch displacement " << delta << " does not fit.\n";
								return false;
							}
							ObfuGuard::store_le<int16_t>(&instruction_ptr->raw_bytes.data()[instruction_ptr->relative.offset], static_cast<int16_t>(delta));
							break;
						}
						case 32: {
							if (inst.is_first_instruction)
								ObfuGuard::store_le<int32_t>(&instruction_ptr->raw_bytes.data()[instruction_ptr->relative.offset], static_cast<int32_t>(inst.runtime_address - instruction_ptr->relocated_address - instruction_ptr->zyinstr.info.length));
							else
								ObfuGuard::store_le<int32_t>(&instruction_ptr->raw_bytes.data()[instruction_ptr->relative.offset], static_cast<int32_t>(inst.relocated_address - instruction_ptr->relocated_address - instruction_ptr->zyinstr.info.length));
							break;
						}
						default:
							return false;
						}

						if (!write_relocated_bytes(*instruction_ptr))
							return false;
					}

				}
				else {

					uint64_t dst = instruction_ptr->location_of_data;
					switch (instruction_ptr->relative.size) {
					case 8: {
						ObfuGuard::store_le<int8_t>(&instruction_ptr->raw_bytes.data()[instruction_ptr->relative.offset], static_cast<int8_t>(dst - instruction_ptr->relocated_address - instruction_ptr->zyinstr.info.length));
						break;
					}
					case 16: {
						ObfuGuard::store_le<int16_t>(&instruction_ptr->raw_bytes.data()[instruction_ptr->relative.offset], static_cast<int16_t>(dst - instruction_ptr->relocated_address - instruction_ptr->zyinstr.info.length));
						break;
					}
					case 32: {
						ObfuGuard::store_le<int32_t>(&instruction_ptr->raw_bytes.data()[instruction_ptr->relative.offset], static_cast<int32_t>(dst - instruction_ptr->relocated_address - instruction_ptr->zyinstr.info.length));
						break;
					}
					default:
						return false;
					}

					if (!write_relocated_bytes(*instruction_ptr))
						return false;
				}

			}
			else {
				if (!write_relocated_bytes(*instruction_ptr))
					return false;
			}

		}
	}

	return true;
}

// Bounds-checked write of one instruction into the VA-mapped PE image
bool obfuscatecff::write_relocated_bytes(const instruction_t& instruction) const {
	const auto* image = pe->get_buffer()->data();
	const size_t image_size = pe->get_buffer()->size();
	const auto addr = instruction.relocated_address;
	const size_t len = instruction.zyinstr.info.length;

	if (addr < reinterpret_cast<uint64_t>(image) ||
		addr + len > reinterpret_cast<uint64_t>(image) + image_size ||
		len > instruction.raw_bytes.size()) {
		return false;
	}
	memcpy(reinterpret_cast<void*>(addr), instruction.raw_bytes.data(), len);
	return true;
}

// recompile the binary file
void obfuscatecff::compile(PIMAGE_SECTION_HEADER new_section) {
	(void)new_section;

	const PIMAGE_SECTION_HEADER current_image_section = IMAGE_FIRST_SECTION(this->pe->get_nt());
	for (auto i = 0; i < this->pe->get_nt()->FileHeader.NumberOfSections; ++i) {
		current_image_section[i].PointerToRawData = current_image_section[i].VirtualAddress;
	}

	auto text_section = this->pe->get_section(".text");
	if (!text_section)
		throw std::runtime_error("compile: .text section missing");

	auto* base = this->pe->get_buffer()->data();
	const size_t image_size = this->pe->get_buffer()->size();

	static ObfuGuard::Rng pad_rng(ObfuGuard::RNG_SITE_CFF_PAD);

	// Built once: the exception directory still describes the ORIGINAL bodies
	// at this point, which is exactly what a replacement block is derived from.
	ObfuGuard::UnwindIndex unwind_for_pdata(*this->pe);

	for (auto func = functions.begin(); func != functions.end(); ++func) {

		if (func->has_jumptables)
			continue;
		if (func->instructions.empty())
			continue;

		auto first_instruction = func->instructions.begin();

		uint8_t jmp_shell[] = { 0xE9, 0x00, 0x00, 0x00, 0x00 };

		if (func->offset != static_cast<uint32_t>(-1) && func->size >= 5) {
			uint32_t src = text_section->VirtualAddress + func->offset;
			uint32_t dst = static_cast<uint32_t>(
				first_instruction->relocated_address - reinterpret_cast<uint64_t>(base));

			if (static_cast<size_t>(src) + func->size > image_size)
				throw std::runtime_error("compile: trampoline pad out of image bounds");

			ObfuGuard::store_le<int32_t>(&jmp_shell[1], static_cast<int32_t>(static_cast<int64_t>(dst) - static_cast<int64_t>(src) - sizeof(jmp_shell)));

			for (uint32_t i = 5; i < func->size; ++i) {
				base[src + i] = static_cast<uint8_t>(pad_rng.uniform(1, 255));
			}

			memcpy(base + src, jmp_shell, sizeof(jmp_shell));

			// Record the move. The relocated body's LENGTH is the sum of what
			// was emitted, not func->size: flattening grows a function, and an
			// entry sized from the original would describe a range that stops
			// in the middle of the copy.
			std::size_t emitted = 0;
			for (const auto& inst : func->instructions)
				emitted += inst.raw_bytes.size();

			ObfuGuard::MovedFunction record;
			record.old_rva = src;
			record.new_rva = dst;
			record.size = static_cast<uint32_t>(emitted);
			record.name = func->name;

			// A widened frame needs a widened description. Without this the
			// copy points at the ORIGINAL UNWIND_INFO, which still says the
			// prologue allocated 16 bytes less than it now does -- and the
			// unwinder rebuilds every frame in the function 16 bytes off.
			// Verified clean by every structural check there was; found by one
			// program out of 74 hanging on Windows.
			if (func->frame_slot_alloc != 0 && func->was_flattened) {
				const ObfuGuard::UnwindIndex::Entry* e = unwind_for_pdata.find(src);
				record.unwind_override = e
					? ObfuGuard::widen_unwind_alloc(*this->pe, e->unwind_rva, 16u)
					: std::vector<uint8_t>{};
				if (record.unwind_override.empty())
					throw std::runtime_error("compile: could not widen the unwind info for "
						+ func->name + "; refusing to emit a frame the unwinder cannot describe");
			}

			moved_.push_back(std::move(record));
		}
	}

}

uint32_t obfuscatecff::get_flattened_function_count() const {
	// Counts functions that were actually flattened. The old version counted
	// everything that was merely relocated (!has_jumptables && !instructions.empty()),
	// so main.cpp's "no functions were flattened" guard passed, and the success
	// line reported a number, for a run in which nothing was flattened at all.
	uint32_t n = 0;
	for (const auto& f : functions) {
		if (f.was_flattened)
			++n;
	}
	return n;
}

void obfuscatecff::run(PIMAGE_SECTION_HEADER new_section, bool obfuscate_entry_point) { // processing flow for code obfuscation on Control Flow Flattening (CFF)

	if (!this->analyze_functions())
		throw std::runtime_error("Error when analyzing function");

	// Optionally encode original AddressOfEntryPoint into the new section for custom_main decoding
	if (obfuscate_entry_point) {
		// std::rotl from <bit>, not MSVC's _rotl: this line is compiled on every
		// host (custom_main, which decodes it, is MSVC-only by nature, but the
		// encoding side is not). C++20 gives the rotate as a standard function
		// with the same semantics for a 32-bit unsigned value.
		const uint32_t entry = pe->get_nt()->OptionalHeader.AddressOfEntryPoint;
		const int rot = static_cast<int>(pe->get_nt()->FileHeader.TimeDateStamp % 32u);
		ObfuGuard::store_le<uint32_t>(pe->get_buffer()->data() + new_section->VirtualAddress, std::rotl(entry, rot)
			^ static_cast<uint32_t>(pe->get_nt()->OptionalHeader.SizeOfStackCommit));
	}

	code.init(rt.environment());
	code.attach(&this->assm);

	for (auto func = functions.begin(); func != functions.end(); func++) {
		if (func->has_jumptables)
			continue;

		if (func->cff_flattening) {
			// The return value used to be discarded. apply_control_flow_flattening
			// returns false for an empty instruction list and for an empty block
			// list, so a function could silently fall through to verbatim
			// relocation while still being counted as flattened.
			func->was_flattened = this->apply_control_flow_flattening(func);
			if (!func->was_flattened && func->frame_slot_alloc == 0) {
				// Not warned for frame-slot functions: declining those is the
				// current design, not a failure, and 161 identical warnings
				// would bury the ones that mean something.
				std::cerr << "Warning: could not flatten '" << func->name
					<< "'; it was relocated unchanged.\n";
			}
			// Inserts shift instruction indices — rebuild map before jump fixups
			rebuild_inst_id_index(*func);
		}
	}

	this->relocate(new_section);

	if (!this->convert_relative_jmps())
		throw std::runtime_error("couldn't convert relative jmps");

	if (!this->apply_relocations(new_section))
		throw std::runtime_error("couldn't apply relocs");

	this->compile(new_section);

}

uint32_t obfuscatecff::get_added_size() const {
	return this->total_size_used;
}

std::vector<obfuscatecff::instruction_t>obfuscatecff::instructions_from_jit(uint8_t* jit_code, uint32_t jit_size) { // translate assembly instructions from just-in-time (jit) compilation

	std::vector<instruction_t>instr;

	uint32_t offset = 0;
	ZydisDisassembledInstruction zyinstruction{};
	while (ZYAN_SUCCESS(ZydisDisassembleIntel(ZYDIS_MACHINE_MODE_LONG_64, reinterpret_cast<ZyanU64>(jit_code + offset), reinterpret_cast<const void*>(jit_code + offset), jit_size - offset, &zyinstruction))) {

		instruction_t new_instruction{};
		new_instruction.load(-1, zyinstruction, reinterpret_cast<uint64_t>(jit_code + offset));
		instr.push_back(new_instruction);
		offset += new_instruction.zyinstr.info.length;
	}

	return instr;
}

bool is_jmpcall(const ZydisDecodedInstruction& instr) { // check if instruction is a jump/call instruction
	static const std::unordered_set<ZydisMnemonic> jmpcall_mnemonics = {
		ZYDIS_MNEMONIC_JNBE, ZYDIS_MNEMONIC_JB,    ZYDIS_MNEMONIC_JBE,
		ZYDIS_MNEMONIC_JCXZ, ZYDIS_MNEMONIC_JECXZ, ZYDIS_MNEMONIC_JKNZD,
		ZYDIS_MNEMONIC_JKZD, ZYDIS_MNEMONIC_JL,    ZYDIS_MNEMONIC_JLE,
		ZYDIS_MNEMONIC_JNB,  ZYDIS_MNEMONIC_JNL,   ZYDIS_MNEMONIC_JNLE,
		ZYDIS_MNEMONIC_JNO,  ZYDIS_MNEMONIC_JNP,   ZYDIS_MNEMONIC_JNS,
		ZYDIS_MNEMONIC_JNZ,  ZYDIS_MNEMONIC_JO,    ZYDIS_MNEMONIC_JP,
		ZYDIS_MNEMONIC_JRCXZ,ZYDIS_MNEMONIC_JS,    ZYDIS_MNEMONIC_JZ,
		ZYDIS_MNEMONIC_JMP,  ZYDIS_MNEMONIC_CALL,
		// LOOP/LOOPE/LOOPNE are rel8 branches. Omitting them sent their displacement
		// down the non-branch "data reference" path, which re-encodes a section-sized
		// delta into one signed byte -- a jump to a random instruction within +-127.
		ZYDIS_MNEMONIC_LOOP, ZYDIS_MNEMONIC_LOOPE, ZYDIS_MNEMONIC_LOOPNE
	};

	return jmpcall_mnemonics.contains(instr.mnemonic);
}

void obfuscatecff::instruction_t::load_relative_info() { // get information about relative reference values

	if (!(this->zyinstr.info.attributes & ZYDIS_ATTRIB_IS_RELATIVE))
	{
		this->relative.offset = 0; this->relative.size = 0; this->has_relative = false;
		return;
	}

	this->has_relative = true;
	this->isjmpcall = is_jmpcall(this->zyinstr.info);

	ZydisInstructionSegments segs;
	ZydisGetInstructionSegments(&this->zyinstr.info, &segs);
	for (uint8_t idx = 0; idx < this->zyinstr.info.operand_count; ++idx)
	{
		auto& op = this->zyinstr.operands[idx];


		if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
		{
			if (op.imm.is_relative)
			{
				for (uint8_t segIdx = 0; segIdx < segs.count; ++segIdx)
				{
					auto seg = segs.segments[segIdx];

					if (seg.type == ZYDIS_INSTR_SEGMENT_IMMEDIATE)
					{
						this->relative.offset = this->zyinstr.info.raw.imm->offset;
						this->relative.size = this->zyinstr.info.raw.imm->size;
						break;
					}
				}
			}
		}
		if (op.type == ZYDIS_OPERAND_TYPE_MEMORY)
		{
			if (op.mem.base == ZYDIS_REGISTER_RIP)
			{
				for (uint8_t segIdx = 0; segIdx < segs.count; ++segIdx)
				{
					auto seg = segs.segments[segIdx];

					if (seg.type == ZYDIS_INSTR_SEGMENT_DISPLACEMENT)
					{
						this->relative.offset = this->zyinstr.info.raw.disp.offset;
						this->relative.size = this->zyinstr.info.raw.disp.size;
						break;
					}
				}
			}
		}
	}
}


void obfuscatecff::instruction_t::load(int funcid, const std::vector<uint8_t>& raw_data) { // load instruction from raw_data and funcid
	this->inst_id = instruction_id++;
	ZydisDisassembleIntel(ZYDIS_MACHINE_MODE_LONG_64, reinterpret_cast<ZyanU64>(raw_data.data()), reinterpret_cast<const void*>(raw_data.data()), raw_data.size(), &this->zyinstr);
	this->func_id = funcid;
	this->raw_bytes = raw_data;
	this->load_relative_info();
}

void obfuscatecff::instruction_t::load(int funcid, ZydisDisassembledInstruction zyinstruction, uint64_t address) { // load instruction from zydis disassembled instruction and runtime address
	this->inst_id = instruction_id++;
	this->zyinstr = zyinstruction;
	this->func_id = funcid;
	this->raw_bytes.resize(this->zyinstr.info.length); memcpy(this->raw_bytes.data(), reinterpret_cast<void*>(address), this->zyinstr.info.length);
	this->load_relative_info();
}

void obfuscatecff::instruction_t::reload() { // reload instruction from raw_bytes, used when modifying raw_bytes
	ZydisDisassembleIntel(ZYDIS_MACHINE_MODE_LONG_64, reinterpret_cast<ZyanU64>(this->raw_bytes.data()), reinterpret_cast<const void*>(this->raw_bytes.data()), this->raw_bytes.size(), &this->zyinstr);
	this->load_relative_info();
}

void obfuscatecff::instruction_t::print() { // print information of the instruction
	char buffer[ObfuGuard::INSTRUCTION_FORMAT_BUFFER_SIZE];
	ZydisFormatterFormatInstruction(&formatter, &this->zyinstr.info, this->zyinstr.operands, this->zyinstr.info.operand_count,
		buffer, sizeof(buffer), runtime_address, ZYAN_NULL);
	puts(buffer);
}

std::unordered_map<ZydisRegister_, asmjit::x86::Gp> obfuscatecff::lookupmap = {
	// 8-bit
	REG_PAIR(AL, al), REG_PAIR(CL, cl), REG_PAIR(DL, dl), REG_PAIR(BL, bl),
	REG_PAIR(AH, ah), REG_PAIR(CH, ch), REG_PAIR(DH, dh), REG_PAIR(BH, bh),
	REG_PAIR(SPL, spl), REG_PAIR(BPL, bpl), REG_PAIR(SIL, sil), REG_PAIR(DIL, dil),
	REG_PAIR(R8B, r8b), REG_PAIR(R9B, r9b), REG_PAIR(R10B, r10b), REG_PAIR(R11B, r11b),
	REG_PAIR(R12B, r12b), REG_PAIR(R13B, r13b), REG_PAIR(R14B, r14b), REG_PAIR(R15B, r15b),

	// 16-bit
	REG_PAIR(AX, ax), REG_PAIR(CX, cx), REG_PAIR(DX, dx), REG_PAIR(BX, bx),
	REG_PAIR(SP, sp), REG_PAIR(BP, bp), REG_PAIR(SI, si), REG_PAIR(DI, di),
	REG_PAIR(R8W, r8w), REG_PAIR(R9W, r9w), REG_PAIR(R10W, r10w), REG_PAIR(R11W, r11w),
	REG_PAIR(R12W, r12w), REG_PAIR(R13W, r13w), REG_PAIR(R14W, r14w), REG_PAIR(R15W, r15w),

	// 32-bit
	REG_PAIR(EAX, eax), REG_PAIR(ECX, ecx), REG_PAIR(EDX, edx), REG_PAIR(EBX, ebx),
	REG_PAIR(ESP, esp), REG_PAIR(EBP, ebp), REG_PAIR(ESI, esi), REG_PAIR(EDI, edi),
	REG_PAIR(R8D, r8d), REG_PAIR(R9D, r9d), REG_PAIR(R10D, r10d), REG_PAIR(R11D, r11d),
	REG_PAIR(R12D, r12d), REG_PAIR(R13D, r13d), REG_PAIR(R14D, r14d), REG_PAIR(R15D, r15d),

	// 64-bit
	REG_PAIR(RAX, rax), REG_PAIR(RCX, rcx), REG_PAIR(RDX, rdx), REG_PAIR(RBX, rbx),
	REG_PAIR(RSP, rsp), REG_PAIR(RBP, rbp), REG_PAIR(RSI, rsi), REG_PAIR(RDI, rdi),
	REG_PAIR(R8, r8), REG_PAIR(R9, r9), REG_PAIR(R10, r10), REG_PAIR(R11, r11),
	REG_PAIR(R12, r12), REG_PAIR(R13, r13), REG_PAIR(R14, r14), REG_PAIR(R15, r15)
};

#undef REG_PAIR