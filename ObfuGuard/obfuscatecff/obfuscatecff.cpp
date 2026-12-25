// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#include "obfuscatecff.h"
#include "../common/rng.h"
#include "../common/byte_access.h"
#include "../constants.h"
#include <iostream>
#include <optional>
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

int obfuscatecff::instruction_id = 0;

namespace {
	// Narrowing a displacement that does not fit the encoded field would silently redirect control flow to a wrong address, so every one is checked before it is written.
	[[nodiscard]] bool fits_field(int64_t v, uint32_t bits) noexcept {
		if (bits == 8) return v >= INT8_MIN && v <= INT8_MAX;
		return bits == 32 && v >= INT32_MIN && v <= INT32_MAX;
	}

	[[nodiscard]] bool is_immediate(const ZydisDecodedOperand& operand) noexcept {
		return operand.type == ZYDIS_OPERAND_TYPE_IMMEDIATE;
	}
}

// Initialize obfuscatecff with pe64 object
obfuscatecff::obfuscatecff(pe64* pe_image)
    : function_iterator(0), total_size_used(0) // initialize members to 0
{
	// instruction_id is static (see obfuscatecff.h); reset it so ids restart at 0 for every run rather than accumulating across instances.
	instruction_id = 0;
	this->pe = pe_image;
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
			this->count_left_out(function.name, "it is not wholly inside .text");
			continue;
		}

		ZydisDisassembledInstruction zyinstruction{};

		// calculate the address of the function in memory
		auto address_to_analyze = image_base + text_section->VirtualAddress + function.offset;
		uint32_t offset = 0;

		int current_func_id = function_iterator++;
		function_t new_function(current_func_id, function.name, function.offset, function.size);

		new_function.cff_flattening = function.cff_flattening;
		new_function.needs_frame_slot = function.frame_slot;

		std::vector <uint64_t> runtime_addresses;

		while (ZYAN_SUCCESS(ZydisDisassembleIntel(ZYDIS_MACHINE_MODE_LONG_64, reinterpret_cast<ZyanU64>(address_to_analyze + offset), reinterpret_cast<const void*>(address_to_analyze + offset), function.size - offset, &zyinstruction))) {

			instruction_t new_instruction{};
			new_instruction.runtime_address = reinterpret_cast<uint64_t>(address_to_analyze + offset);
			new_instruction.load(current_func_id, zyinstruction, new_instruction.runtime_address);
			if (offset == 0)
				new_instruction.is_first_instruction = true;
			new_function.instructions.push_back(new_instruction);
			offset += new_instruction.zyinstr.info.length;

			// Bounded by the decoded body: every instruction is at least one byte, so the count cannot outrun what an int indexes. int is deliberate -- the read path guards on inst_index < 0.
			const uint64_t inst_index = new_function.instructions.size() - 1;
			this->runtime_addr_track[new_instruction.runtime_address].inst_index =
				static_cast<int>(inst_index);
			runtime_addresses.push_back(new_instruction.runtime_address);

			new_function.inst_id_index[new_instruction.inst_id] = inst_index;
		}

		// Fail closed on partial decode. Zydis stops at the first undecodable byte (data in code, inline jump table, padding). Accepting a partial instruction list would flatten only the prefix while compile() still overwrites the *whole* PDB-reported body with padding, destroying the tail of the function.
		if (offset != function.size) {
			this->count_left_out(function.name, "part of it is not code that can be read");
			// Drop the partial tracking entries: they carry this function's inst_index values but no func_id, so leaving them behind would let another function's branch resolve to a bogus target.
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

// Use safebuffers to ensure buffer safety when jumping to the patched entrypoint. Guarded whole: __readgsqword and _rotr are MSVC intrinsics and the body reads the PEB of the running process, so this only makes sense when built as part of a Windows x64 target.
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


// Why this function has to stay where it is, or null. Nothing here depends on where anything ends up, so it is asked once, before any function is changed.
//
// An indirect JMP (`jmp rax`, `jmp qword ptr [r9+rax*8]`) is the reliable sign of a jump table: its destination is computed at runtime from the original layout, and nothing in this pipeline can rewrite it. Recognising the table-setup idiom instead only catches MSVC's `lea rX,[__ImageBase]` lowering and misses absolute-address tables, `lea rX,[rip+table]`, tables reached through a register, and tail calls -- all of which would be flattened and destroyed. The idiom is kept as a second signal, for a function whose table setup is visible and whose indirect branch is not in this body. An indirect CALL is deliberately not refused: it returns to the following instruction, so moving it changes nothing.
const char* obfuscatecff::why_it_must_stay(const function_t& func) const {
	const uint64_t image_base = reinterpret_cast<uint64_t>(this->pe->get_buffer()->data());
	const uint64_t start = func.instructions.front().runtime_address;

	for (const auto& inst : func.instructions) {
		const ZydisDecodedInstruction& info = inst.zyinstr.info;
		if (info.mnemonic == ZYDIS_MNEMONIC_JMP && info.operand_count > 0 && !is_immediate(inst.zyinstr.operands[0]))
			return "it ends in an indirect jmp, whose destination cannot be rewritten";
		if (!inst.has_relative)
			continue;

		// The forms the relocation knows: a branch with one or four bytes of displacement, and a RIP-relative operand with four. What is left is `xbegin`, whose operand is a place to go when a transaction fails, and an address-size override that makes the operand EIP-relative.
		const bool known = inst.isjmpcall ? inst.relative.size == 8 || inst.relative.size == 32
			: inst.relative.size == 32 && inst.zyinstr.info.raw.disp.size == 32;
		if (!known)
			return "it holds a relative operand in a form that cannot be relocated";

		if (!inst.isjmpcall && inst.original_destination == image_base)
			return "it takes the address of the image, which is how a jump table is reached";

		// A branch to an address inside this body where none of its instructions starts: two readings of the same bytes, only one of which is in the list. The copy will hold that one, and the branch would go on to the original, where by then there is something else.
		if (inst.isjmpcall && inst.original_destination > start && inst.original_destination < start + func.size &&
			is_immediate(inst.zyinstr.operands[0]) && !this->runtime_addr_track.contains(inst.original_destination))
			return "it branches into the middle of one of its own instructions";
	}
	return nullptr;
}

void obfuscatecff::count_left_out(const std::string& name, const std::string& reason) {
	std::cerr << "Warning: leaving '" << name << "' as it is: " << reason << ".\n";
	++this->left_out_[reason];
}

void obfuscatecff::leave_out(function_t& func, const std::string& reason) {
	this->count_left_out(func.name, reason);
	func.staying = true;
}

// Take out the functions that are staying. Any branch to one goes to its original address, where it still is.
bool obfuscatecff::drop_left_out() {
	const auto dropped = std::erase_if(this->functions, [](const function_t& func) { return func.staying; });
	this->func_index_.clear();
	for (std::size_t i = 0; i < this->functions.size(); ++i)
		this->func_index_[this->functions[i].func_id] = i;
	return dropped != 0;
}

// Decide which functions can move at all, and find the instruction each branch between them goes to.
void obfuscatecff::analyze_functions() {
	for (auto& func : this->functions) {
		if (const char* reason = this->why_it_must_stay(func))
			this->leave_out(func, reason);
	}
	this->drop_left_out();

	for (auto& func : this->functions) {
		for (auto& inst : func.instructions) {
			if (!inst.isjmpcall)
				continue;
			// A branch with no target here keeps going to its original address. That is what an unresolved one means, and also a `call [rip+x]`, whose operand is data.
			inst.relative.target_inst_id = -1;
			if (!is_immediate(inst.zyinstr.operands[0]))
				continue;
			const auto found = this->runtime_addr_track.find(inst.original_destination);
			if (found == this->runtime_addr_track.end())
				continue;
			const auto owner = this->func_index_.find(found->second.func_id);
			if (owner == this->func_index_.end())
				continue;
			const function_t& target = this->functions[owner->second];
			inst.relative.target_func_id = target.func_id;
			inst.relative.target_inst_id =
				target.instructions[static_cast<std::size_t>(found->second.inst_index)].inst_id;
		}
	}
}

// Give every instruction its address in the new section, in the order the functions come. One that does not fit in what is left of the section stays behind, and the next one is tried in the same place.
void obfuscatecff::relocate(PIMAGE_SECTION_HEADER new_section) {
	auto* image = pe->get_buffer()->data();
	const uint64_t section_end = std::min<uint64_t>(
		static_cast<uint64_t>(new_section->VirtualAddress) + new_section->Misc.VirtualSize,
		pe->get_buffer()->size());
	// Payload starts after a reserved header region inside the new section
	const uint64_t payload_rva_base = static_cast<uint64_t>(new_section->VirtualAddress) + ObfuGuard::PE_SECTION_ALIGNMENT;
	uint64_t next = payload_rva_base;

	for (auto& func : this->functions) {
		uint64_t at = next;
		for (auto& inst : func.instructions) {
			inst.relocated_address = reinterpret_cast<uint64_t>(image) + at;
			at += inst.zyinstr.info.length;
		}
		if (at > section_end)
			this->leave_out(func, "its flattened body does not fit in what is left of the new section");
		else
			next = at;
	}
	this->total_size_used = static_cast<uint32_t>(next - payload_rva_base) + ObfuGuard::PE_SECTION_ALIGNMENT;
}

void obfuscatecff::rebuild_inst_id_index(function_t& func) {
	func.inst_id_index.clear();
	func.inst_id_index.reserve(func.instructions.size());
	for (size_t i = 0; i < func.instructions.size(); ++i) {
		func.inst_id_index[func.instructions[i].inst_id] = i;
	}
}

// Where a relative operand has to point from the new section, or nothing if it names an instruction its own function no longer has.
std::optional<uint64_t> obfuscatecff::destination_of(const instruction_t& inst) const {
	if (!inst.isjmpcall || inst.relative.target_inst_id == -1)
		return inst.original_destination;
	const auto owner = this->func_index_.find(inst.relative.target_func_id);
	if (owner == this->func_index_.end())
		return inst.original_destination;   // that function was left where it was
	const function_t& func = this->functions[owner->second];
	const auto index = func.inst_id_index.find(inst.relative.target_inst_id);
	if (index == func.inst_id_index.end())
		return std::nullopt;
	const instruction_t& target = func.instructions[index->second];
	// The entry of a moved function is also reachable at its old address, through the jump left there, and the long form uses that.
	if (target.is_first_instruction && inst.relative.size == 32)
		return target.runtime_address;
	return target.relocated_address;
}

// Rewrite a two-byte branch in its long form. False for one that has none: loop, loope, loopne, jrcxz and jecxz only come with one byte of displacement.
bool obfuscatecff::instruction_t::widen() {
	if (!this->isjmpcall || this->relative.size != 8 || this->relative.offset == 0)
		return false;
	// The displacement is the last byte and the opcode the one before it. Anything ahead of that is a prefix, a branch hint or an MPX `bnd`, and no processor has acted on either in years.
	const uint8_t opcode = this->raw_bytes[this->relative.offset - 1];
	if (opcode == 0xEB)
		this->raw_bytes = { 0xE9, 0, 0, 0, 0 };
	else if ((opcode & 0xF0) == 0x70)
		this->raw_bytes = { 0x0F, static_cast<uint8_t>(opcode + 0x10), 0, 0, 0, 0 };
	else
		return false;
	this->reload();
	return true;
}

// Lay the functions out, and go on until every displacement fits the field it goes in.
//
// A branch that does not reach gets its long form, whether it goes to an instruction that moved or to an address that did not. The second kind used to be passed over here, and they are the ones that need it most: the body goes megabytes away and the target stays. A function holding something that cannot be made to reach is left where it was. It is that function's problem and not the run's -- one `jrcxz` used to cost the whole file.
//
// It ends because every pass but the last either lengthens a branch, which can happen to each one once, or leaves a function out.
void obfuscatecff::settle_layout(PIMAGE_SECTION_HEADER new_section) {
	for (bool settled = false; !settled;) {
		settled = true;
		this->relocate(new_section);
		for (auto& func : this->functions) {
			for (auto& inst : func.instructions) {
				if (func.staying)
					break;
				if (!inst.has_relative)
					continue;
				const std::optional<uint64_t> destination = this->destination_of(inst);
				if (!destination) {
					this->leave_out(func, "flattening lost an instruction it branches to");
				}
				else if (!fits_field(inst.displacement_to(*destination), inst.relative.size)) {
					if (inst.widen())
						settled = false;
					else
						this->leave_out(func, inst.relative.size == 8
							? "it holds a loop or jrcxz to an address outside it, and those have no long form"
							: "it is more than 2 GB from something it refers to");
				}
			}
		}
		if (this->drop_left_out())
			settled = false;
	}
}

int64_t obfuscatecff::instruction_t::displacement_to(uint64_t destination) const {
	return static_cast<int64_t>(destination) - static_cast<int64_t>(this->relocated_address)
		- static_cast<int64_t>(this->zyinstr.info.length);
}

// Encode every relative operand for the settled layout and write the bodies into the new section.
void obfuscatecff::write_bodies() {
	for (auto& func : this->functions) {
		for (auto& inst : func.instructions) {
			if (inst.has_relative) {
				const std::optional<uint64_t> destination = this->destination_of(inst);
				const int64_t delta = destination ? inst.displacement_to(*destination) : INT64_MAX;
				if (!fits_field(delta, inst.relative.size))
					throw std::logic_error("CFF: a displacement in '" + func.name + "' changed after the layout was settled");
				uint8_t* field = inst.raw_bytes.data() + inst.relative.offset;
				if (inst.relative.size == 8)
					ObfuGuard::store_le<int8_t>(field, static_cast<int8_t>(delta));
				else
					ObfuGuard::store_le<int32_t>(field, static_cast<int32_t>(delta));
			}
			if (!this->write_relocated_bytes(inst))
				throw std::logic_error("CFF: '" + func.name + "' was laid out past the end of the image");
		}
	}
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

	for (auto func = functions.begin(); func != functions.end(); ++func) {

		auto first_instruction = func->instructions.begin();

		uint8_t jmp_shell[] = { 0xE9, 0x00, 0x00, 0x00, 0x00 };

		uint32_t src = text_section->VirtualAddress + func->offset;
		uint32_t dst = static_cast<uint32_t>(
			first_instruction->relocated_address - reinterpret_cast<uint64_t>(base));

		if (static_cast<size_t>(src) + sizeof(jmp_shell) > image_size)
			throw std::runtime_error("compile: trampoline out of image bounds");

		ObfuGuard::store_le<int32_t>(&jmp_shell[1], static_cast<int32_t>(static_cast<int64_t>(dst) - static_cast<int64_t>(src) - sizeof(jmp_shell)));

		// Only the jump. What follows it in the old body is left exactly as it was.
		//
		// This used to fill the rest of the range with random bytes, which is the same defect as #56 in the junk engine and was fixed there and not here. A RUNTIME_FUNCTION's extent is no promise that it holds one function and nothing else: MSVC puts switch tables inside .text, a chained entry can cover a neighbour, and an image names addresses in its own code through base relocations and its data directories. Filling the range destroys all of it, and nothing about the output looks wrong afterwards.
		//
		// check_named_code_survives found four such addresses in append_text.exe alone, and that check only sees the places an image names outright. The bytes under the jump are worth nothing to an obfuscator anyway: they are unreachable, because the only way in is the jump that now sits on top of them.
		memcpy(base + src, jmp_shell, sizeof(jmp_shell));

		// Record the move. The relocated body's LENGTH is the sum of what was emitted, not func->size: flattening grows a function, and an entry sized from the original would describe a range that stops in the middle of the copy.
		std::size_t emitted = 0;
		for (const auto& inst : func->instructions)
			emitted += inst.raw_bytes.size();

		ObfuGuard::MovedFunction record;
		record.old_rva = src;
		record.new_rva = dst;
		record.size = static_cast<uint32_t>(emitted);
		record.name = func->name;

		// A widened frame needs a widened description. Without this the copy points at the ORIGINAL UNWIND_INFO, which still says the prologue allocated 16 bytes less than it now does -- and the unwinder rebuilds every frame in the function 16 bytes off. Verified clean by every structural check there was; found by one program out of 74 hanging on Windows.
		if (func->frame)
			record.unwind_override = func->frame->unwind_info;

		moved_.push_back(std::move(record));
	}
}

uint32_t obfuscatecff::get_flattened_function_count() const {
	// Counts functions that were actually flattened, not everything that was merely relocated: main.cpp's "no functions were flattened" guard and its success line are both about the first.
	uint32_t n = 0;
	for (const auto& f : functions) {
		if (f.was_flattened)
			++n;
	}
	return n;
}

void obfuscatecff::run(PIMAGE_SECTION_HEADER new_section, bool obfuscate_entry_point) { // processing flow for code obfuscation on Control Flow Flattening (CFF)

	this->analyze_functions();

	// Optionally encode original AddressOfEntryPoint into the new section for custom_main decoding
	if (obfuscate_entry_point) {
		// std::rotl from <bit>, not MSVC's _rotl: this line is compiled on every host (custom_main, which decodes it, is MSVC-only by nature, but the encoding side is not). C++20 gives the rotate as a standard function with the same semantics for a 32-bit unsigned value.
		const uint32_t entry = pe->get_nt()->OptionalHeader.AddressOfEntryPoint;
		const int rot = static_cast<int>(pe->get_nt()->FileHeader.TimeDateStamp % 32u);
		ObfuGuard::store_le<uint32_t>(pe->get_buffer()->data() + new_section->VirtualAddress, std::rotl(entry, rot)
			^ static_cast<uint32_t>(pe->get_nt()->OptionalHeader.SizeOfStackCommit));
	}

	code.init(rt.environment());
	code.attach(&this->assm);

	const ObfuGuard::UnwindIndex unwind(*this->pe);
	for (auto func = functions.begin(); func != functions.end(); func++) {
		if (!func->cff_flattening)
			continue;
		// The gate drew up a plan to decide whether to admit this function. This is the same plan, drawn up from the image that is about to be written, and it is the one that is carried out.
		if (func->needs_frame_slot) {
			const uint32_t rva = static_cast<uint32_t>(
				func->instructions.front().runtime_address - reinterpret_cast<uint64_t>(this->pe->get_buffer()->data()));
			ObfuGuard::FrameSlotPlan plan = ObfuGuard::plan_frame_slot(*this->pe, unwind, rva, func->size);
			if (!plan.usable) {
				this->leave_out(*func, "no room can be made in its frame: " + plan.reason);
				continue;
			}
			func->frame = std::move(plan);
		}
		func->was_flattened = this->apply_control_flow_flattening(func);
		if (!func->was_flattened) {
			// Nothing that did not come through whole is moved. Relocating it "unchanged" was a promise nobody could keep: by then some of its instructions may have been rewritten, and it is still where it was.
			this->leave_out(*func, "it could not be flattened");
			continue;
		}
		// Inserts shift instruction indices — rebuild map before jump fixups
		rebuild_inst_id_index(*func);
	}
	this->drop_left_out();

	this->settle_layout(new_section);
	this->write_bodies();
	this->compile(new_section);

}

uint32_t obfuscatecff::get_added_size() const {
	return this->total_size_used;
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
		// LOOP/LOOPE/LOOPNE are rel8 branches. Omitting them sent their displacement down the non-branch "data reference" path, which re-encodes a section-sized delta into one signed byte -- a jump to a random instruction within +-127.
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

	if (this->has_relative && this->relative.offset != 0) {
		const uint8_t* field = this->raw_bytes.data() + this->relative.offset;
		const int64_t displacement = this->relative.size == 8 ? ObfuGuard::load_le<int8_t>(field)
			: this->relative.size == 32 ? ObfuGuard::load_le<int32_t>(field) : 0;
		this->original_destination = address + this->zyinstr.info.length + ObfuGuard::as_offset(displacement);
	}
}

void obfuscatecff::instruction_t::reload() { // reload instruction from raw_bytes, used when modifying raw_bytes
	ZydisDisassembleIntel(ZYDIS_MACHINE_MODE_LONG_64, reinterpret_cast<ZyanU64>(this->raw_bytes.data()), reinterpret_cast<const void*>(this->raw_bytes.data()), this->raw_bytes.size(), &this->zyinstr);
	this->load_relative_info();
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