// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#include "cfflattening.h"
#include "../common/rng.h"
#include "../common/byte_access.h"
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <random>
#include <vector>

namespace x86_opcodes {
    const std::vector<uint8_t> PUSH_RAX = { 0x50 };
    const std::vector<uint8_t> POP_RAX = { 0x58 };
    // Full RFLAGS push/pop for long mode (not 16-bit operand-size forms)
    const std::vector<uint8_t> PUSHF = { 0x9C };
    const std::vector<uint8_t> POPF = { 0x9D };
    const std::vector<uint8_t> MOV_EAX_IMM32 = { 0xB8, 0x00, 0x00, 0x00, 0x00 };
    const std::vector<uint8_t> CMP_EAX_IMM32 = { 0x3D, 0x00, 0x00, 0x00, 0x00 };
    const std::vector<uint8_t> JNE_REL8 = { 0x75, 0x08 };
    const std::vector<uint8_t> JMP_REL32 = { 0xE9, 0x00, 0x00, 0x00, 0x00 };

    // The RSP-neutral forms. The state and the flags go into 16 bytes the
    // function's own prologue allocates, so RSP is exactly where the prolog
    // unwind codes say it is at every instruction boundary.
    //
    // lahf carries SF ZF AF PF CF but NOT OF, which is why seto/add-al are
    // here: `seto al` captures OF into bit 0 of AL, and `add al, 0x7F` sets OF
    // again from it on the way back. Dropping OF would quietly break any block
    // reached across a `jo`/`jno`.
    const std::vector<uint8_t> MOV_SLOT_RAX = { 0x48, 0x89, 0x44, 0x24, 0x00 };  // mov [rsp+d8], rax
    const std::vector<uint8_t> MOV_RAX_SLOT = { 0x48, 0x8B, 0x44, 0x24, 0x00 };  // mov rax, [rsp+d8]
    const std::vector<uint8_t> LAHF = { 0x9F };
    const std::vector<uint8_t> SAHF = { 0x9E };
    const std::vector<uint8_t> SETO_AL = { 0x0F, 0x90, 0xC0 };
    const std::vector<uint8_t> ADD_AL_7F = { 0x04, 0x7F };
}

namespace {
// How many bytes the dispatcher borrows from the frame, and where in it.
constexpr uint32_t kFrameSlotBytes = 16;
}

//detect conditional jump instructions
bool is_jmp_conditional(const ZydisDecodedInstruction& instr) {
	return instr.meta.category == ZYDIS_CATEGORY_COND_BR;
}

static bool is_unconditional_jmp(const ZydisDecodedInstruction& instr) {
	return instr.mnemonic == ZYDIS_MNEMONIC_JMP;
}

// apply control flow flattening algorithm
bool obfuscatecff::apply_control_flow_flattening(std::vector<obfuscatecff::function_t>::iterator& func) {

	if (func->instructions.empty())
		return false;

	// A function with a frame keeps its prologue, and the dispatcher keeps its
	// state inside the frame that prologue allocates rather than on the stack
	// top. See common/frame_slot.h for why: `push rax; pushfq` moves RSP, and
	// a stack walk arriving between two blocks would then rebuild a frame 16
	// bytes off while the prolog unwind codes insist nothing moved.
	const bool frame_slot = func->frame_slot_alloc != 0;
	const uint32_t slot = func->frame_slot_alloc;          // [rsp+slot], [rsp+slot+8]
	std::vector<instruction_t> kept_prologue;

	if (frame_slot) {
		// Split the prologue off. The algorithm below rewrites everything it is
		// given, and the prologue is the one part that must survive byte for
		// byte -- every unwind code is an offset into it.
		uint32_t bytes = 0;
		std::size_t count = 0;
		for (const auto& inst : func->instructions) {
			if (bytes >= func->frame_slot_prolog)
				break;
			bytes += static_cast<uint32_t>(inst.raw_bytes.size());
			++count;
		}
		if (bytes != func->frame_slot_prolog || count == 0 || count >= func->instructions.size())
			return false;

		// Widen the allocation by 16 so the dispatcher has somewhere to live.
		// `sub rsp, imm8` is 48 83 EC NN and `add rsp, imm8` is 48 83 C4 NN;
		// plan_frame_slot() has already established that NN+16 still fits in
		// imm8, so neither instruction changes length and no unwind-code offset
		// moves.
		bool widened_sub = false;
		std::size_t sub_index = 0;
		for (std::size_t ix = 0; ix < func->instructions.size(); ++ix) {
			auto& inst = func->instructions[ix];
			auto& b = inst.raw_bytes;
			if (b.size() != 4 || b[0] != 0x48 || b[1] != 0x83 || b[3] != slot)
				continue;
			if (b[2] == 0xEC) {
				b[3] = static_cast<uint8_t>(slot + kFrameSlotBytes); inst.reload();
				widened_sub = true; sub_index = ix;
			}
			else if (b[2] == 0xC4) { b[3] = static_cast<uint8_t>(slot + kFrameSlotBytes); inst.reload(); }
		}
		if (!widened_sub)
			return false;

		// Displacements that reach ABOVE the old frame move with it.
		//
		// Everything the function addresses inside its own frame keeps the
		// displacement it had: the 16 new bytes went on at the TOP, at
		// [rsp+N], which was below RSP before and belonged to nobody. What is
		// above the frame -- stack arguments past the fourth, the return
		// address -- is now 16 bytes further away, and each of those operands
		// has to say so.
		//
		// plan_frame_slot() has already established that every one of them
		// still fits its current encoding, so no instruction changes length
		// and no unwind-code offset moves.
		// Only AFTER the `sub rsp`. Before it, rsp still points where the
		// caller left it, and MSVC spills its register parameters into the
		// caller's home space there -- `mov [rsp+8], rcx` and friends, whose
		// displacements are 8, 16, 24, 32 and therefore above a small frame's
		// N. Those addresses do not move, because the entry rsp does not move;
		// adding 16 to them sends every spilled parameter 16 bytes wide, and
		// rewrites bytes inside the prologue, which must stay identical.
		//
		// append_text hung for exactly this reason, on a Windows run where
		// every structural check passed: 76 of 77 matched and one looped
		// forever on a parameter it had written to the wrong slot.
		for (std::size_t ix = sub_index + 1; ix < func->instructions.size(); ++ix) {
			auto& inst = func->instructions[ix];
			const ZydisDecodedInstruction& info = inst.zyinstr.info;
			for (uint8_t oi = 0; oi < info.operand_count_visible; ++oi) {
				const ZydisDecodedOperand& op = inst.zyinstr.operands[oi];
				if (op.type != ZYDIS_OPERAND_TYPE_MEMORY) continue;
				if (op.mem.base != ZYDIS_REGISTER_RSP) continue;
				if (!op.mem.disp.has_displacement) continue;
				if (op.mem.disp.value < static_cast<int64_t>(slot)) continue;

				const uint8_t at = info.raw.disp.offset;
				const uint8_t bits = info.raw.disp.size;
				if (bits == 0 || at == 0) return false;
				if (bits == 8) {
					if (static_cast<std::size_t>(at) >= inst.raw_bytes.size()) return false;
					const int32_t v = static_cast<int8_t>(inst.raw_bytes[at]) +
					                  static_cast<int32_t>(kFrameSlotBytes);
					if (v < -128 || v > 127) return false;
					inst.raw_bytes[at] = static_cast<uint8_t>(static_cast<int8_t>(v));
				}
				else if (bits == 32) {
					if (static_cast<std::size_t>(at) + 4 > inst.raw_bytes.size()) return false;
					int32_t v = 0;
					std::memcpy(&v, inst.raw_bytes.data() + at, sizeof(v));
					v += static_cast<int32_t>(kFrameSlotBytes);
					std::memcpy(inst.raw_bytes.data() + at, &v, sizeof(v));
				}
				else {
					return false;   // 16-bit displacement: not a shape we emit
				}
				inst.reload();
				break;              // one rsp-relative memory operand per instruction
			}
		}

		kept_prologue.assign(func->instructions.begin(),
		                     func->instructions.begin() + static_cast<std::ptrdiff_t>(count));
		func->instructions.erase(func->instructions.begin(),
		                         func->instructions.begin() + static_cast<std::ptrdiff_t>(count));
	}

	struct basic_block {
		int block_id;
		std::vector<obfuscatecff::instruction_t> instructions;
		int next_block;
		int dst_block;

		basic_block()
			: block_id(-1)
			, next_block(-1)
			, dst_block(-1)
		{
		}
	};

	std::vector<basic_block> blocks;
	std::vector<int> block_starts;
	basic_block block;
	int block_iterator = 0;

	// Collect basic block start points: any intra-function branch target
	for (const auto& inst : func->instructions)
	{
		if (inst.relative.target_func_id != func->func_id)
			continue;
		if (!inst.isjmpcall)
			continue;
		if (inst.zyinstr.info.mnemonic == ZYDIS_MNEMONIC_CALL)
			continue;

		// Conditional or unconditional JMP with a resolved target
		if (inst.relative.target_inst_id != -1)
			block_starts.emplace_back(inst.relative.target_inst_id);
	}

	// detect blocks within the function
	for (auto instruction = func->instructions.begin(); instruction != func->instructions.end(); instruction++) {

		block.instructions.push_back(*instruction);
		auto next_instruction = instruction + 1;

		if (next_instruction != func->instructions.end()) {

			if (std::find(block_starts.begin(), block_starts.end(), next_instruction->inst_id) != block_starts.end()) {
				block.block_id = block_iterator++;
				blocks.push_back(block);
				block.instructions.clear();
				continue;
			}
		}
		else {
			block.block_id = block_iterator++;
			blocks.push_back(block);
			block.instructions.clear();
			continue;
		}

		if (instruction->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_RET ||
			(instruction->isjmpcall && instruction->zyinstr.info.mnemonic != ZYDIS_MNEMONIC_CALL))
		{
			block.block_id = block_iterator++;
			blocks.push_back(block);
			block.instructions.clear();
		}
	}

	if (blocks.empty())
		return false;

	// Build connections between blocks
	const int max_block_id = block_iterator - 1;
	for (auto& blk : blocks) {
		// Default fall-through to next sequential block id (if any)
		blk.next_block = (blk.block_id < max_block_id) ? (blk.block_id + 1) : -1;

		if (blk.instructions.empty())
			continue;

		auto& last_inst = blk.instructions.back();

		// Conditional or unconditional JMP with resolved target → dst_block
		if (last_inst.isjmpcall &&
			last_inst.zyinstr.info.mnemonic != ZYDIS_MNEMONIC_CALL &&
			last_inst.relative.target_inst_id != -1) {

			auto target_block = std::find_if(blocks.begin(), blocks.end(),
				[&](const auto& b) {
					return !b.instructions.empty() &&
						b.instructions.front().inst_id == last_inst.relative.target_inst_id;
				});

			if (target_block != blocks.end()) {
				blk.dst_block = target_block->block_id;
			}

			// Unconditional JMP has no fall-through
			if (is_unconditional_jmp(last_inst.zyinstr.info)) {
				blk.next_block = -1;
			}
		}

		// RET has no fall-through / dispatcher successor
		if (last_inst.zyinstr.info.mnemonic == ZYDIS_MNEMONIC_RET) {
			blk.next_block = -1;
			blk.dst_block = -1;
		}
	}

	int first_inst_id = func->instructions.begin()->inst_id;
	int new_id = this->instruction_id++;
	func->instructions.begin()->inst_id = new_id;
	func->instructions.begin()->is_first_instruction = false;

	// Shuffle only the dispatcher compare order — not which blocks get transitions
	//
	// static, so the stream advances from one function to the next. A generator
	// constructed here would be re-seeded on every call, which costs a
	// random_device read per function and, once OBFUGUARD_SEED pins the seed,
	// would deal every function the same permutation.
	static ObfuGuard::Rng rng(ObfuGuard::RNG_SITE_CFF_SHUFFLE);
	rng.shuffle(blocks.begin(), blocks.end());

	// Save and restore, in whichever form this function can afford.
	//   stack form : push rax ; pushfq                 <-> popfq ; pop rax
	//   frame form : mov [rsp+slot], rax ; lahf ;      <-> mov rax,[rsp+slot+8]
	//                seto al ; mov [rsp+slot+8], rax       add al,0x7F ; sahf ;
	//                                                      mov rax,[rsp+slot]
	auto slot_insn = [&](const std::vector<uint8_t>& form, uint32_t disp) {
		instruction_t i{}; i.load(func->func_id, form);
		i.raw_bytes[4] = static_cast<uint8_t>(disp);
		i.reload();
		return i;
	};
	auto emit_save = [&]() {
		std::vector<instruction_t> out;
		if (!frame_slot) {
			instruction_t a{}; a.load(func->func_id, x86_opcodes::PUSH_RAX);
			instruction_t b{}; b.load(func->func_id, x86_opcodes::PUSHF);
			out = { a, b };
		} else {
			instruction_t lahf{}; lahf.load(func->func_id, x86_opcodes::LAHF);
			instruction_t seto{}; seto.load(func->func_id, x86_opcodes::SETO_AL);
			out = { slot_insn(x86_opcodes::MOV_SLOT_RAX, slot), lahf, seto,
			        slot_insn(x86_opcodes::MOV_SLOT_RAX, slot + 8) };
		}
		return out;
	};
	auto emit_restore = [&]() {
		std::vector<instruction_t> out;
		if (!frame_slot) {
			instruction_t a{}; a.load(func->func_id, x86_opcodes::POPF);
			instruction_t b{}; b.load(func->func_id, x86_opcodes::POP_RAX);
			out = { a, b };
		} else {
			instruction_t add{}; add.load(func->func_id, x86_opcodes::ADD_AL_7F);
			instruction_t sahf{}; sahf.load(func->func_id, x86_opcodes::SAHF);
			out = { slot_insn(x86_opcodes::MOV_RAX_SLOT, slot + 8), add, sahf,
			        slot_insn(x86_opcodes::MOV_RAX_SLOT, slot) };
		}
		return out;
	};
	const std::size_t save_len = frame_slot ? 4u : 2u;
	const std::size_t restore_len = save_len;
	// save + `mov eax, imm32`
	const std::size_t dispatcher_head_len = save_len + 1;
	// cmp + jne + restore + jmp
	const std::size_t arm_len = 2 + restore_len + 1;

	// Dispatcher prologue
	instruction_t push_rax{}; push_rax.load(func->func_id, x86_opcodes::PUSH_RAX);
	push_rax.inst_id = first_inst_id;
	push_rax.is_first_instruction = true;
	// instruction_t::load() does not set runtime_address, and this instruction takes
	// over the entry's inst_id -- so every `call`/`jmp` another function resolved to
	// this function's entry now encodes against it. Left at 0 the displacement is
	// computed as (0 - relocated_address - length), i.e. a wild branch. Inherit the
	// entry's address so entry-targeted branches land on the compile() trampoline.
	push_rax.runtime_address = func->instructions.begin()->runtime_address;

	std::vector<instruction_t> head = emit_save();
	head.front().inst_id = push_rax.inst_id;
	head.front().is_first_instruction = push_rax.is_first_instruction;
	head.front().runtime_address = push_rax.runtime_address;
	instruction_t mov_eax_0{}; mov_eax_0.load(func->func_id, x86_opcodes::MOV_EAX_IMM32);
	head.push_back(mov_eax_0);

	auto it = func->instructions.insert(func->instructions.begin(), head.begin(), head.end());
	it = it + static_cast<std::ptrdiff_t>(head.size()) - 1;

	for (auto current_block = blocks.begin(); current_block != blocks.end(); current_block++) {

		instruction_t cmp_eax{}; cmp_eax.load(func->func_id, x86_opcodes::CMP_EAX_IMM32);
		ObfuGuard::store_le<uint32_t>(&cmp_eax.raw_bytes.data()[1], static_cast<uint32_t>(current_block->block_id));

		instruction_t jne{}; jne.load(func->func_id, x86_opcodes::JNE_REL8);

		instruction_t jmp{}; jmp.load(func->func_id, x86_opcodes::JMP_REL32);
		jmp.relative.target_inst_id = current_block->block_id == 0
			? new_id
			: current_block->instructions.begin()->inst_id;
		jmp.relative.target_func_id = func->func_id;

		std::vector<instruction_t> arm = { cmp_eax, jne };
		for (auto& r : emit_restore())
			arm.push_back(r);
		arm.push_back(jmp);

		it = func->instructions.insert(it + 1, arm.begin(), arm.end());
		it = it + static_cast<std::ptrdiff_t>(arm.size()) - 1;
	}

	auto configure_dispatcher_jumps = [&](auto dispatcher_end_iterator) {
		const int DISPATCHER_BLOCK_SIZE = static_cast<int>(arm_len) - 1;

		// The first dispatcher comparison; every jne in the chain targets the next
		// one, and the last one has no successor.
		const int dispatcher_head_id =
			(func->instructions.begin() + static_cast<std::ptrdiff_t>(dispatcher_head_len))->inst_id;

		for (auto inst_iter = func->instructions.begin(); inst_iter <= dispatcher_end_iterator; ++inst_iter) {
			if (inst_iter->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_JNZ) {
				inst_iter->relative.target_func_id = func->func_id;
				auto jump_target_iter = inst_iter + DISPATCHER_BLOCK_SIZE;
				if (jump_target_iter <= dispatcher_end_iterator) {
					inst_iter->relative.target_inst_id = jump_target_iter->inst_id;
				}
				else {
					// Last comparison in the chain: by elimination eax must already
					// equal this block's id, so this branch is unreachable in correct
					// operation. Leaving the zero-initialised relative{0,0} here made
					// fix_relative_jmps resolve it against function 0 / instruction 0
					// -- an arbitrary branch, or a hard throw when neither exists.
					// Point it back at the dispatcher head: a corrupted state spins
					// instead of transferring control somewhere unintended.
					inst_iter->relative.target_inst_id = dispatcher_head_id;
				}
			}
		}
	};

	configure_dispatcher_jumps(it);

	auto create_dispatcher_transition = [&](int target_block_id) -> std::vector<instruction_t> {
		std::vector<instruction_t> transition_sequence;

		std::vector<instruction_t> preserve = emit_save();

		instruction_t load_state{};
		load_state.load(func->func_id, x86_opcodes::MOV_EAX_IMM32);
		ObfuGuard::store_le<uint32_t>(&load_state.raw_bytes.data()[1], static_cast<uint32_t>(target_block_id));

		instruction_t return_to_dispatcher{};
		return_to_dispatcher.load(func->func_id, x86_opcodes::JMP_REL32);
		return_to_dispatcher.relative.target_func_id = func->func_id;
		return_to_dispatcher.relative.target_inst_id =
			(func->instructions.begin() + static_cast<std::ptrdiff_t>(dispatcher_head_len))->inst_id;

		transition_sequence = preserve;
		transition_sequence.push_back(load_state);
		transition_sequence.push_back(return_to_dispatcher);
		return transition_sequence;
	};

	// The dispatcher occupies a fixed prefix: 3 prologue instructions plus 5 per
	// block (cmp/jne/popf/pop/jmp). Inserts below only ever grow the region after it,
	// so this index stays valid for the whole loop.
	const std::size_t dispatcher_size = dispatcher_head_len + arm_len * blocks.size();

	// Reconfigure EVERY block that needs a dispatcher successor (not "all but last shuffled")
	for (auto block_iter = blocks.begin(); block_iter != blocks.end(); ++block_iter) {

		if (block_iter->instructions.empty())
			continue;

		// RET terminal: leave as-is
		const auto& last_orig = block_iter->instructions.back();
		if (last_orig.zyinstr.info.mnemonic == ZYDIS_MNEMONIC_RET)
			continue;

		// No successors → nothing to rewrite
		if (block_iter->next_block < 0 && block_iter->dst_block < 0)
			continue;

		// Search the ORIGINAL body only, never the dispatcher. The synthesized
		// `push rax` carries the entry instruction's old inst_id, so a search from
		// begin() matches it whenever the entry block is a single instruction --
		// splicing a transition into the middle of the dispatcher prologue and
		// leaving RSP permanently 8 bytes low for the rest of the function.
		if (func->instructions.size() <= dispatcher_size)
			continue;
		auto last_inst = std::find_if(func->instructions.begin() + static_cast<std::ptrdiff_t>(dispatcher_size),
			func->instructions.end(),
			[&](const obfuscatecff::instruction_t& inst) {
				return inst.inst_id == last_orig.inst_id;
			});

		if (last_inst == func->instructions.end())
			continue;

		// Conditional: two targets (fall-through + taken)
		if (is_jmp_conditional(last_inst->zyinstr.info) && block_iter->dst_block != -1) {

			auto next_block_iter = std::find_if(blocks.begin(), blocks.end(),
				[&](const basic_block& blk) { return blk.block_id == block_iter->next_block; });
			auto dst_block_iter = std::find_if(blocks.begin(), blocks.end(),
				[&](const basic_block& blk) { return blk.block_id == block_iter->dst_block; });

			if (dst_block_iter == blocks.end())
				continue;

			// Fall-through path (if next_block exists)
			if (next_block_iter != blocks.end() && block_iter->next_block >= 0) {
				auto fallthrough_transition = create_dispatcher_transition(next_block_iter->block_id);
				last_inst = func->instructions.insert(last_inst + 1,
					fallthrough_transition.begin(), fallthrough_transition.end());
				last_inst += static_cast<std::ptrdiff_t>(fallthrough_transition.size()) - 1;

				auto branch_transition = create_dispatcher_transition(dst_block_iter->block_id);
				last_inst = func->instructions.insert(last_inst + 1,
					branch_transition.begin(), branch_transition.end());
				last_inst += static_cast<std::ptrdiff_t>(branch_transition.size()) - 1;

				auto conditional_inst = last_inst - static_cast<std::ptrdiff_t>(fallthrough_transition.size() + branch_transition.size());
				conditional_inst->relative.target_inst_id =
					(last_inst - static_cast<std::ptrdiff_t>(branch_transition.size()) + 1)->inst_id;
			}
			else {
				// No fall-through: only branch transition; rewrite jcc to always go via dispatcher
				auto branch_transition = create_dispatcher_transition(dst_block_iter->block_id);
				last_inst = func->instructions.insert(last_inst + 1,
					branch_transition.begin(), branch_transition.end());
				last_inst += static_cast<std::ptrdiff_t>(branch_transition.size()) - 1;
				auto conditional_inst = last_inst - static_cast<std::ptrdiff_t>(branch_transition.size());
				conditional_inst->relative.target_inst_id =
					(last_inst - static_cast<std::ptrdiff_t>(branch_transition.size()) + 1)->inst_id;
			}
		}
		// Unconditional JMP: single target via dispatcher
		else if (is_unconditional_jmp(last_inst->zyinstr.info) && block_iter->dst_block != -1) {
			auto dst_block_iter = std::find_if(blocks.begin(), blocks.end(),
				[&](const basic_block& blk) { return blk.block_id == block_iter->dst_block; });
			if (dst_block_iter == blocks.end())
				continue;

			auto transition_sequence = create_dispatcher_transition(dst_block_iter->block_id);
			// Replace JMP with transition: insert after, then we leave original JMP pointing to transition start
			last_inst = func->instructions.insert(last_inst + 1,
				transition_sequence.begin(), transition_sequence.end());
			// Re-find the original JMP: the insert above invalidated `last_inst`.
			// Search the body only, never the dispatcher -- the synthesized
			// `push rax` carries the entry instruction's inst_id, so a search
			// from begin() can match it instead. Same hazard as the terminator
			// lookup higher up in this function.
			auto orig_jmp = std::find_if(
				func->instructions.begin() + static_cast<std::ptrdiff_t>(dispatcher_size),
				func->instructions.end(),
				[&](const obfuscatecff::instruction_t& inst) {
					return inst.inst_id == last_orig.inst_id;
				});
			if (orig_jmp != func->instructions.end()) {
				auto first_trans = orig_jmp + 1;
				if (first_trans != func->instructions.end()) {
					orig_jmp->relative.target_inst_id = first_trans->inst_id;
					orig_jmp->relative.target_func_id = func->func_id;
				}
			}
		}
		// Fall-through only
		else if (block_iter->next_block >= 0) {
			auto next_block_iter = std::find_if(blocks.begin(), blocks.end(),
				[&](const basic_block& blk) { return blk.block_id == block_iter->next_block; });
			if (next_block_iter == blocks.end())
				continue;

			auto transition_sequence = create_dispatcher_transition(next_block_iter->block_id);
			func->instructions.insert(last_inst + 1,
				transition_sequence.begin(), transition_sequence.end());
		}
	}

	if (frame_slot) {
		// Put the prologue back at the front, untouched apart from the widened
		// allocation. It is the function's entry again: the dispatcher head
		// inherited `is_first_instruction` while the prologue was detached, and
		// leaving it there would make compile() aim the entry trampoline at the
		// dispatcher -- skipping the prologue, so every unwind code would
		// describe register saves that never happened.
		for (auto& inst : func->instructions)
			inst.is_first_instruction = false;
		kept_prologue.front().is_first_instruction = true;
		func->instructions.insert(func->instructions.begin(),
		                          kept_prologue.begin(), kept_prologue.end());
	}

	return true;
}
