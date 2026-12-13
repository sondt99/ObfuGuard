// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#include "pe.h"
#include "../constants.h"

#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <cstring>
#include <algorithm>
#include <utility>


pe64::pe64(std::string binary_path) {

	this->path = binary_path;

	if (!std::filesystem::exists(binary_path))
		throw std::runtime_error("binary path doesn't exist!");

	std::ifstream file_stream(binary_path, std::ios::binary);
	if(!file_stream)
		throw std::runtime_error("couldn't open input binary!");

	// Read file once into raw buffer (file layout), then map into VA image
	std::vector<uint8_t> temp_buffer(
		(std::istreambuf_iterator<char>(file_stream)),
		std::istreambuf_iterator<char>());

	if (temp_buffer.size() < sizeof(IMAGE_DOS_HEADER))
		throw std::runtime_error("file too small to contain a valid PE header!");

	PIMAGE_DOS_HEADER dos =
		reinterpret_cast<PIMAGE_DOS_HEADER>(temp_buffer.data());

	if(dos->e_magic != IMAGE_DOS_SIGNATURE)
		throw std::runtime_error("input binary isn't a valid pe file!");

	if (dos->e_lfanew < 0 || static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS) > temp_buffer.size())
		throw std::runtime_error("invalid PE header offset (e_lfanew out of bounds)!");

	PIMAGE_NT_HEADERS nt =
		reinterpret_cast<PIMAGE_NT_HEADERS>(temp_buffer.data() + dos->e_lfanew);

	if (nt->Signature != IMAGE_NT_SIGNATURE)
		throw std::runtime_error("input binary isn't a valid pe file (missing PE signature)!");

	if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
		throw std::runtime_error("ObfuGuard requires a 64-bit PE optional header!");

	if(nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64)
		throw std::runtime_error("ObfuGuard doesn't support 32bit binaries!");

	if (nt->OptionalHeader.SizeOfImage == 0 || nt->OptionalHeader.SizeOfImage > ObfuGuard::MAX_PE_IMAGE_SIZE)
		throw std::runtime_error("PE SizeOfImage is invalid or exceeds maximum allowed size!");

	if (nt->FileHeader.NumberOfSections > ObfuGuard::PE_MAX_SECTIONS)
		throw std::runtime_error("PE has too many sections!");

	// Every later accessor (get_nt, create_section, save_to_disk) reads through
	// `this->buffer`, which is sized by SizeOfImage -- but the checks above bound
	// the headers against the FILE. An image whose SizeOfImage is smaller than its
	// own header layout therefore passed, and get_nt() returned a pointer past the
	// end of the allocation.
	{
		const uint64_t header_end =
			static_cast<uint64_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) +
			static_cast<uint64_t>(nt->FileHeader.NumberOfSections) * sizeof(IMAGE_SECTION_HEADER);
		if (header_end > nt->OptionalHeader.SizeOfImage)
			throw std::runtime_error("PE header layout does not fit within SizeOfImage!");
		if (nt->OptionalHeader.SizeOfHeaders != 0 && header_end > nt->OptionalHeader.SizeOfHeaders)
			throw std::runtime_error("PE section table runs past SizeOfHeaders!");
	}

	// Value-initialized (zeroed) VA-mapped image buffer — no separate memset
	this->buffer.assign(nt->OptionalHeader.SizeOfImage, 0);

	auto first_section = IMAGE_FIRST_SECTION(nt);

	// Bounds-check section header table fits in the file buffer
	const auto section_table_end = reinterpret_cast<const uint8_t*>(first_section)
		+ static_cast<size_t>(nt->FileHeader.NumberOfSections) * sizeof(IMAGE_SECTION_HEADER);
	if (section_table_end > temp_buffer.data() + temp_buffer.size())
		throw std::runtime_error("PE section table is out of bounds!");

	// Both arguments must be the SAME type: uint32_t is `unsigned int` on MSVC
	// while SizeOfHeaders is DWORD (`unsigned long`), so template deduction for
	// std::min fails outright (C2672). Every other min/max call in the codebase
	// already compares like with like.
	uint32_t headers_size = (std::min)(static_cast<uint32_t>(temp_buffer.size()),
		static_cast<uint32_t>(nt->OptionalHeader.SizeOfHeaders));
	if (headers_size > this->buffer.size())
		headers_size = static_cast<uint32_t>(this->buffer.size());
	memcpy(this->buffer.data(), temp_buffer.data(), headers_size);

	for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {

		auto curr_section = &first_section[i];

		if (curr_section->SizeOfRawData == 0)
			continue;
		if (static_cast<size_t>(curr_section->PointerToRawData) + curr_section->SizeOfRawData > temp_buffer.size() ||
			static_cast<size_t>(curr_section->VirtualAddress) + curr_section->SizeOfRawData > this->buffer.size()) {
			throw std::runtime_error("PE section raw data is out of bounds — refusing to load incomplete image");
		}
		// A section may not start inside the headers. Nothing above rejected it:
		// the bounds checks only ask whether the copy fits in the buffer, and a
		// VirtualAddress of 1 fits perfectly -- it just lands in the middle of
		// the DOS header. The memcpy below then overwrites e_lfanew, and the
		// very next get_nt() walks to wherever the section's own bytes happen to
		// point. Found by fuzzing: flipping the first section's VirtualAddress
		// from 0x1000 to 0x0001 segfaults the tool in both engines.
		if (curr_section->VirtualAddress < nt->OptionalHeader.SizeOfHeaders) {
			throw std::runtime_error(
				"PE section starts inside the headers — refusing to load an image "
				"whose sections would overwrite its own PE header");
		}

		memcpy(this->buffer.data() + curr_section->VirtualAddress, temp_buffer.data() + curr_section->PointerToRawData, curr_section->SizeOfRawData);

	}
	this->buffer_not_relocated = std::move(temp_buffer);
}

std::vector<uint8_t>* pe64::get_buffer() {
	return &this->buffer;
}

std::vector<uint8_t>* pe64::get_buffer_not_relocated() {
	return &this->buffer_not_relocated;
}

PIMAGE_NT_HEADERS pe64::get_nt() {
	// Callers all the way up to main.cpp test this for null, and until now it
	// could not return one: it followed e_lfanew wherever it pointed and handed
	// back the result. Every `if (!nt)` in the codebase was dead code guarding
	// a pointer that was already wild.
	if (this->buffer.size() < sizeof(IMAGE_DOS_HEADER))
		return nullptr;
	const LONG e_lfanew = reinterpret_cast<PIMAGE_DOS_HEADER>(this->buffer.data())->e_lfanew;
	if (e_lfanew < 0)
		return nullptr;
	if (static_cast<uint64_t>(e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > this->buffer.size())
		return nullptr;
	return reinterpret_cast<PIMAGE_NT_HEADERS>(this->buffer.data() + e_lfanew);
}

PIMAGE_SECTION_HEADER pe64::get_section(std::string sectionname) {

	auto first_section = IMAGE_FIRST_SECTION(this->get_nt());

	for (int i = 0; i < this->get_nt()->FileHeader.NumberOfSections; i++) {

		auto curr_section = &first_section[i];
		if (!_strnicmp(reinterpret_cast<const char*>(curr_section->Name), sectionname.c_str(), IMAGE_SIZEOF_SHORT_NAME))
			return curr_section;
	}

	return nullptr;
}

uint32_t pe64::align(uint32_t address, uint32_t alignment) const {
	if (alignment == 0)
		return address;
	uint32_t remainder = address % alignment;
	if (remainder == 0)
		return address;
	// alignment comes from SectionAlignment/FileAlignment, i.e. from the file.
	// Wrapping here would hand the caller a VirtualAddress of 0, overlapping the
	// PE headers, instead of reporting a malformed image.
	const uint32_t pad = alignment - remainder;
	if (address > UINT32_MAX - pad)
		throw std::runtime_error("align: alignment would overflow 32 bits");
	return address + pad;
}

PIMAGE_SECTION_HEADER pe64::create_section(std::string name, uint32_t size, uint32_t characteristic) {

	if (name.length() > IMAGE_SIZEOF_SHORT_NAME)
		throw std::runtime_error("section name can't be longer than 8 characters!");

	PIMAGE_NT_HEADERS nt = this->get_nt();
	PIMAGE_FILE_HEADER file_header = &nt->FileHeader;
	PIMAGE_OPTIONAL_HEADER optional_header = &nt->OptionalHeader;

	if (file_header->NumberOfSections == 0)
		throw std::runtime_error("PE has no sections; cannot append a new section!");

	if (file_header->NumberOfSections >= ObfuGuard::PE_MAX_SECTIONS)
		throw std::runtime_error("PE section count would exceed PE_MAX_SECTIONS limit!");

	// get_section() returns the FIRST name match, so appending a second section with
	// an existing name would hand the caller the OLD header: the payload would be
	// written over the previous section while the freshly appended one stayed empty.
	// This is reachable by running the tool on its own output.
	if (this->get_section(name) != nullptr)
		throw std::runtime_error("a section named '" + name + "' already exists; "
			"the input appears to be already obfuscated");

	PIMAGE_SECTION_HEADER section_header = IMAGE_FIRST_SECTION(nt);
	PIMAGE_SECTION_HEADER last_section = &section_header[file_header->NumberOfSections - 1];
	PIMAGE_SECTION_HEADER new_section_header =
		reinterpret_cast<PIMAGE_SECTION_HEADER>(reinterpret_cast<PUCHAR>(&last_section->Characteristics) + 4);

	// Ensure the new section header does not collide with the first section's raw data.
	const uint32_t file_alignment = optional_header->FileAlignment
		? optional_header->FileAlignment
		: ObfuGuard::PE_FILE_ALIGNMENT;
	const auto header_start = reinterpret_cast<uintptr_t>(this->buffer.data());
	const auto new_header_end = reinterpret_cast<uintptr_t>(new_section_header) + sizeof(IMAGE_SECTION_HEADER);
	const uint32_t needed_headers = this->align(
		static_cast<uint32_t>(new_header_end - header_start), file_alignment);
	if (section_header[0].PointerToRawData != 0 && needed_headers > section_header[0].PointerToRawData)
		throw std::runtime_error("insufficient PE header space for a new section header!");

	memset(new_section_header->Name, 0, IMAGE_SIZEOF_SHORT_NAME);
	memcpy(new_section_header->Name, name.c_str(), name.length());
	// Place the new section after the highest end of ANY section, not after the last
	// header in the table: the table is not required to be sorted by VirtualAddress.
	// Use max(VirtualSize, SizeOfRawData) because the loader maps SizeOfRawData bytes
	// when VirtualSize is 0 (legal, and produced by some linkers) -- deriving the VA
	// from VirtualSize alone handed the new section the same VirtualAddress as the
	// previous one. save_to_disk() and pdata_builder already use the max form.
	uint64_t vs = 0;
	uint64_t raw_end = static_cast<uint64_t>(optional_header->SizeOfHeaders);
	for (int i = 0; i < file_header->NumberOfSections; ++i) {
		const IMAGE_SECTION_HEADER& s = section_header[i];
		const uint32_t v_span = (std::max)(s.Misc.VirtualSize, s.SizeOfRawData);
		vs = (std::max)(vs, static_cast<uint64_t>(s.VirtualAddress) + v_span);
		if (s.SizeOfRawData != 0)
			raw_end = (std::max)(raw_end,
				static_cast<uint64_t>(s.PointerToRawData) + s.SizeOfRawData);
	}
	if (vs > UINT32_MAX || raw_end > UINT32_MAX)
		throw std::runtime_error("section layout arithmetic would overflow");

	new_section_header->Misc.VirtualSize = align(size + sizeof(uint32_t) + 1, optional_header->SectionAlignment);
	new_section_header->VirtualAddress = align(static_cast<uint32_t>(vs), optional_header->SectionAlignment);
	new_section_header->SizeOfRawData = align(size + sizeof(uint32_t) + 1, optional_header->FileAlignment);
	new_section_header->PointerToRawData = align(static_cast<uint32_t>(raw_end), optional_header->FileAlignment);
	new_section_header->Characteristics = characteristic;
	new_section_header->PointerToRelocations = 0x0;
	new_section_header->PointerToLinenumbers = 0x0;
	new_section_header->NumberOfRelocations = 0x0;
	new_section_header->NumberOfLinenumbers = 0x0;

	const int file_header_index = file_header->NumberOfSections;
	file_header->NumberOfSections += 1;
	uint32_t old_size = optional_header->SizeOfImage;
	const uint64_t new_soi = static_cast<uint64_t>(optional_header->SizeOfImage) + size +
		sizeof(uint32_t) + 1 + sizeof(IMAGE_SECTION_HEADER);
	if (new_soi > ObfuGuard::MAX_PE_IMAGE_SIZE)
		throw std::runtime_error("PE SizeOfImage would exceed maximum allowed size after adding section!");
	optional_header->SizeOfImage = align(static_cast<uint32_t>(new_soi), optional_header->SectionAlignment);
	// Grow headers only if the new section table entry needs more room
	if (needed_headers > optional_header->SizeOfHeaders)
		optional_header->SizeOfHeaders = needed_headers;

	// Grow VA image once; value-init zeros new tail, then copy old image
	std::vector<uint8_t> new_buffer(optional_header->SizeOfImage, 0);
	const size_t copy_n = (std::min)(static_cast<size_t>(old_size), new_buffer.size());
	memcpy(new_buffer.data(), this->buffer.data(), copy_n);
	this->buffer = std::move(new_buffer);

	// Return the header just appended. A name lookup would re-scan from the start
	// and could resolve to a different section with the same name.
	return &IMAGE_FIRST_SECTION(this->get_nt())[file_header_index];
}

void pe64::save_to_disk(std::string output_path, PIMAGE_SECTION_HEADER new_section, uint32_t total_size) {

	PIMAGE_NT_HEADERS nt = this->get_nt();
	const uint32_t section_align = nt->OptionalHeader.SectionAlignment
		? nt->OptionalHeader.SectionAlignment
		: ObfuGuard::PE_SECTION_ALIGNMENT;

	uint32_t size = this->align(total_size, section_align);
	new_section->SizeOfRawData = size;
	new_section->Misc.VirtualSize = size;

	// Recompute SizeOfImage from last section end (never underflow via subtraction)
	PIMAGE_SECTION_HEADER first = IMAGE_FIRST_SECTION(nt);
	uint64_t max_end = 0;
	for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
		const uint64_t end = static_cast<uint64_t>(first[i].VirtualAddress) +
			std::max(first[i].Misc.VirtualSize, first[i].SizeOfRawData);
		if (end > max_end)
			max_end = end;
	}
	// Check BEFORE narrowing. max_end is widened to 64 bits on purpose, but
	// casting it to uint32_t first threw that away: a section end past 4 GiB
	// wrapped into a small, valid-looking SizeOfImage, and the tool then wrote a
	// few-KiB file for a multi-MiB image and reported success.
	if (max_end == 0 || max_end > ObfuGuard::MAX_PE_IMAGE_SIZE)
		throw std::runtime_error("save_to_disk: invalid recomputed SizeOfImage");

	uint32_t new_image_size = this->align(static_cast<uint32_t>(max_end), section_align);
	if (new_image_size == 0 || new_image_size > ObfuGuard::MAX_PE_IMAGE_SIZE)
		throw std::runtime_error("save_to_disk: invalid recomputed SizeOfImage");
	nt->OptionalHeader.SizeOfImage = new_image_size;

	if (static_cast<size_t>(new_image_size) > this->buffer.size()) {
		// Grow buffer if last-section math needs more than current VA map
		std::vector<uint8_t> grown(new_image_size, 0);
		memcpy(grown.data(), this->buffer.data(), this->buffer.size());
		this->buffer = std::move(grown);
	}

	// `nt` points into this->buffer and the move above freed the old allocation, so
	// reading nt->OptionalHeader.SizeOfImage here was a use-after-free deciding the
	// output file length. new_image_size holds the same value.
	uint32_t write_size = (std::min)(static_cast<uint32_t>(this->buffer.size()), new_image_size);

	// output_path, NOT the `path` member: that member holds the INPUT file this
	// pe64 was loaded from. The parameter used to be called `path` and shadowed
	// it (C4458), so this line happened to resolve to the parameter; renaming the
	// parameter without fixing it here would have made the tool overwrite the
	// user's original binary in place.
	std::ofstream file_stream(output_path.c_str(), std::ios_base::out | std::ios_base::binary);
	if (!file_stream)
		throw std::runtime_error("couldn't open output binary!");

	if (!file_stream.write(reinterpret_cast<const char*>(this->buffer.data()), write_size)) {
		throw std::runtime_error("couldn't write output binary!");
	}

	// Flush and close explicitly. A disk-full or quota error on the final buffer
	// otherwise surfaces when the stream destructs, where it cannot be reported --
	// leaving a truncated file behind while the caller prints success.
	file_stream.flush();
	if (!file_stream)
		throw std::runtime_error("couldn't flush output binary!");
	file_stream.close();
	if (file_stream.fail())
		throw std::runtime_error("couldn't close output binary!");
}

std::string pe64::get_path() const {
	return this->path;
}
