// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)

#pragma once

// PE32+ on-disk structures, for building ObfuGuard's PE machinery off Windows.
//
// These are file-format definitions, not Win32 API: the layouts are fixed by the
// PE/COFF specification, so they are the same bytes whatever host parses them.
// On Windows the real <Windows.h> declarations are used instead -- this header
// exists so that pe/, common/ and the engines can be compiled and tested with a
// toolchain that is not MSVC. The one genuinely Windows-only dependency is
// DbgHelp in pdbparser; nothing here tries to replace it.
//
// Every layout is checked with static_assert below. A silent one-byte drift in
// any of these would mis-parse every binary the tool touches, so the sizes are
// asserted rather than assumed.

#if defined(_WIN32)
#include <Windows.h>
#else

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <strings.h>

// Small CRT shims. Not PE layout, but the same purpose: let this tree build with
// a toolchain that is not MSVC. Kept here rather than in a second header because
// the set is this short.
inline int _strnicmp(const char* a, const char* b, std::size_t n) {
    return ::strncasecmp(a, b, n);
}

using BYTE = std::uint8_t;
using WORD = std::uint16_t;
using DWORD = std::uint32_t;
using LONG = std::int32_t;
using ULONGLONG = std::uint64_t;
using PUCHAR = std::uint8_t*;
// ULONG is 32-bit on Windows; `unsigned long` would be 64-bit here, so spell it.
using ULONG = std::uint32_t;

constexpr std::size_t ANYSIZE_ARRAY = 1;

struct GUID {
    DWORD Data1;
    WORD  Data2;
    WORD  Data3;
    BYTE  Data4[8];
};

constexpr WORD IMAGE_DOS_SIGNATURE = 0x5A4D;            // "MZ"
constexpr DWORD IMAGE_NT_SIGNATURE = 0x00004550;        // "PE\0\0"
constexpr WORD IMAGE_NT_OPTIONAL_HDR32_MAGIC = 0x010B;
constexpr WORD IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x020B;
constexpr WORD IMAGE_FILE_MACHINE_AMD64 = 0x8664;

constexpr std::size_t IMAGE_SIZEOF_SHORT_NAME = 8;
constexpr std::size_t IMAGE_NUMBEROF_DIRECTORY_ENTRIES = 16;

constexpr std::size_t IMAGE_DIRECTORY_ENTRY_EXPORT = 0;
constexpr std::size_t IMAGE_DIRECTORY_ENTRY_DEBUG = 6;
constexpr std::size_t IMAGE_DIRECTORY_ENTRY_EXCEPTION = 3;
constexpr std::size_t IMAGE_DIRECTORY_ENTRY_BASERELOC = 5;

constexpr WORD IMAGE_REL_BASED_ABSOLUTE = 0;
constexpr WORD IMAGE_REL_BASED_DIR64 = 10;

constexpr DWORD IMAGE_SCN_CNT_CODE = 0x00000020;
constexpr DWORD IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040;
constexpr DWORD IMAGE_SCN_MEM_EXECUTE = 0x20000000;
constexpr DWORD IMAGE_SCN_MEM_READ = 0x40000000;
constexpr DWORD IMAGE_SCN_MEM_WRITE = 0x80000000;

constexpr DWORD IMAGE_DEBUG_TYPE_CODEVIEW = 2;

#pragma pack(push, 1)

struct IMAGE_DOS_HEADER {
    WORD  e_magic;    WORD e_cblp;     WORD e_cp;       WORD e_crlc;
    WORD  e_cparhdr;  WORD e_minalloc; WORD e_maxalloc; WORD e_ss;
    WORD  e_sp;       WORD e_csum;     WORD e_ip;       WORD e_cs;
    WORD  e_lfarlc;   WORD e_ovno;     WORD e_res[4];   WORD e_oemid;
    WORD  e_oeminfo;  WORD e_res2[10];
    LONG  e_lfanew;
};

struct IMAGE_FILE_HEADER {
    WORD  Machine;
    WORD  NumberOfSections;
    DWORD TimeDateStamp;
    DWORD PointerToSymbolTable;
    DWORD NumberOfSymbols;
    WORD  SizeOfOptionalHeader;
    WORD  Characteristics;
};

struct IMAGE_DATA_DIRECTORY {
    DWORD VirtualAddress;
    DWORD Size;
};

struct IMAGE_OPTIONAL_HEADER64 {
    WORD      Magic;
    BYTE      MajorLinkerVersion;
    BYTE      MinorLinkerVersion;
    DWORD     SizeOfCode;
    DWORD     SizeOfInitializedData;
    DWORD     SizeOfUninitializedData;
    DWORD     AddressOfEntryPoint;
    DWORD     BaseOfCode;
    ULONGLONG ImageBase;
    DWORD     SectionAlignment;
    DWORD     FileAlignment;
    WORD      MajorOperatingSystemVersion;
    WORD      MinorOperatingSystemVersion;
    WORD      MajorImageVersion;
    WORD      MinorImageVersion;
    WORD      MajorSubsystemVersion;
    WORD      MinorSubsystemVersion;
    DWORD     Win32VersionValue;
    DWORD     SizeOfImage;
    DWORD     SizeOfHeaders;
    DWORD     CheckSum;
    WORD      Subsystem;
    WORD      DllCharacteristics;
    ULONGLONG SizeOfStackReserve;
    ULONGLONG SizeOfStackCommit;
    ULONGLONG SizeOfHeapReserve;
    ULONGLONG SizeOfHeapCommit;
    DWORD     LoaderFlags;
    DWORD     NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY DataDirectory[IMAGE_NUMBEROF_DIRECTORY_ENTRIES];
};

struct IMAGE_NT_HEADERS64 {
    DWORD Signature;
    IMAGE_FILE_HEADER FileHeader;
    IMAGE_OPTIONAL_HEADER64 OptionalHeader;
};

struct IMAGE_SECTION_HEADER {
    BYTE  Name[IMAGE_SIZEOF_SHORT_NAME];
    union { DWORD PhysicalAddress; DWORD VirtualSize; } Misc;
    DWORD VirtualAddress;
    DWORD SizeOfRawData;
    DWORD PointerToRawData;
    DWORD PointerToRelocations;
    DWORD PointerToLinenumbers;
    WORD  NumberOfRelocations;
    WORD  NumberOfLinenumbers;
    DWORD Characteristics;
};

struct IMAGE_BASE_RELOCATION {
    DWORD VirtualAddress;
    DWORD SizeOfBlock;
};

struct IMAGE_DEBUG_DIRECTORY {
    DWORD Characteristics;
    DWORD TimeDateStamp;
    WORD  MajorVersion;
    WORD  MinorVersion;
    DWORD Type;
    DWORD SizeOfData;
    DWORD AddressOfRawData;
    DWORD PointerToRawData;
};

#pragma pack(pop)

using IMAGE_OPTIONAL_HEADER = IMAGE_OPTIONAL_HEADER64;
using IMAGE_NT_HEADERS = IMAGE_NT_HEADERS64;

using PIMAGE_DOS_HEADER = IMAGE_DOS_HEADER*;
using PIMAGE_FILE_HEADER = IMAGE_FILE_HEADER*;
using PIMAGE_OPTIONAL_HEADER = IMAGE_OPTIONAL_HEADER64*;
using PIMAGE_NT_HEADERS = IMAGE_NT_HEADERS64*;
using PIMAGE_NT_HEADERS64 = IMAGE_NT_HEADERS64*;
using PIMAGE_SECTION_HEADER = IMAGE_SECTION_HEADER*;
using PIMAGE_BASE_RELOCATION = IMAGE_BASE_RELOCATION*;
using PIMAGE_DEBUG_DIRECTORY = IMAGE_DEBUG_DIRECTORY*;

// Matches the winnt.h macro: the section table starts immediately after the
// optional header, whose declared size -- not sizeof() -- is authoritative.
#define IMAGE_FIRST_SECTION(nt)                                               \
    (reinterpret_cast<PIMAGE_SECTION_HEADER>(                                 \
        reinterpret_cast<std::uintptr_t>(nt) +                                \
        offsetof(IMAGE_NT_HEADERS, OptionalHeader) +                          \
        (nt)->FileHeader.SizeOfOptionalHeader))

// The PE/COFF spec fixes every one of these. If a compiler ever disagrees the
// tool would mis-parse silently, so disagree loudly at build time instead.
static_assert(sizeof(GUID) == 16, "GUID must be 16 bytes");
static_assert(sizeof(IMAGE_DOS_HEADER) == 64, "IMAGE_DOS_HEADER must be 64 bytes");
static_assert(sizeof(IMAGE_FILE_HEADER) == 20, "IMAGE_FILE_HEADER must be 20 bytes");
static_assert(sizeof(IMAGE_DATA_DIRECTORY) == 8, "IMAGE_DATA_DIRECTORY must be 8 bytes");
static_assert(sizeof(IMAGE_OPTIONAL_HEADER64) == 240, "IMAGE_OPTIONAL_HEADER64 must be 240 bytes");
static_assert(sizeof(IMAGE_NT_HEADERS64) == 264, "IMAGE_NT_HEADERS64 must be 264 bytes");
static_assert(sizeof(IMAGE_SECTION_HEADER) == 40, "IMAGE_SECTION_HEADER must be 40 bytes");
static_assert(sizeof(IMAGE_BASE_RELOCATION) == 8, "IMAGE_BASE_RELOCATION must be 8 bytes");
static_assert(sizeof(IMAGE_DEBUG_DIRECTORY) == 28, "IMAGE_DEBUG_DIRECTORY must be 28 bytes");
static_assert(offsetof(IMAGE_DOS_HEADER, e_lfanew) == 0x3C, "e_lfanew must sit at 0x3C");
static_assert(offsetof(IMAGE_NT_HEADERS64, OptionalHeader) == 24, "optional header at +24");
static_assert(offsetof(IMAGE_OPTIONAL_HEADER64, ImageBase) == 24, "ImageBase at +24");
static_assert(offsetof(IMAGE_OPTIONAL_HEADER64, SizeOfImage) == 56, "SizeOfImage at +56");
static_assert(offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory) == 112, "directories at +112");

#endif // !_WIN32
