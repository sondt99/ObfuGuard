# SPDX-License-Identifier: MIT
# Copyright (c) 2025 Thai Son Dinh (sondt)
#
# One build description for both hosts.
#
# ObfuGuard targets Windows PE binaries, but almost nothing about parsing and
# rewriting them is Windows-specific: PE layouts are a file format (see
# common/pe_format.h), and Zydis, Capstone, Keystone, LIEF and asmjit are all
# cross-platform. The single genuinely Windows-only dependency is DbgHelp, used
# by pdbparser to read PDBs -- so that one translation unit is excluded off
# Windows and function discovery falls back to the exception directory
# (common/pdata_functions.h), which carries the bounds the engines need.
#
#   cmake -B build -DCMAKE_BUILD_TYPE=Release \
#         -DCMAKE_TOOLCHAIN_FILE=<vcpkg>/scripts/buildsystems/vcpkg.cmake
#   cmake --build build -j
#
# This is the only build system and the only list of sources. There was a Visual Studio project
# beside it with a list of its own, and a gate to keep the two in step; both are gone.

cmake_minimum_required(VERSION 3.21)
project(ObfuGuard VERSION 4.2.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

set(OBFUGUARD_SOURCES
    ObfuGuard/main.cpp
    ObfuGuard/pe/pe.cpp
    ObfuGuard/func2rva/func2rva.cpp
    ObfuGuard/obfuscatecff/obfuscatecff.cpp
    ObfuGuard/cfflattening/cfflattening.cpp
    ObfuGuard/junkcode/junkcode.cpp
    ObfuGuard/common/function_discovery.cpp
    ObfuGuard/common/function_filter.cpp
    ObfuGuard/common/pdata_functions.cpp
    ObfuGuard/common/unwind_index.cpp
    ObfuGuard/common/branch_target_index.cpp
    ObfuGuard/common/reloc_index.cpp
    ObfuGuard/common/eligibility.cpp
    ObfuGuard/common/pdata_builder.cpp
    ObfuGuard/common/rng.cpp
    ObfuGuard/common/frame_slot.cpp
    ObfuGuard/elf/elf_index.cpp
    ObfuGuard/elf/elf_writer.cpp
    ObfuGuard/elf/elf_jumptable.cpp
    ObfuGuard/elf/elf_unwind.cpp
    ObfuGuard/elf/elf_arm_exidx.cpp
    ObfuGuard/elf/elf_arm32.cpp
    ObfuGuard/elf/elf_arm32_cff.cpp
    ObfuGuard/elf/elf_arm32_emit.cpp
    ObfuGuard/elf/elf_arm32_flow.cpp
    ObfuGuard/elf/elf_arm32_functions.cpp
    ObfuGuard/elf/elf_arm32_junk.cpp
    ObfuGuard/elf/elf_mips.cpp
    ObfuGuard/elf/elf_mips_junk.cpp
    ObfuGuard/elf/elf_mips_cff.cpp
    ObfuGuard/elf/elf_arm64.cpp
    ObfuGuard/elf/elf_arm64_junk.cpp
    ObfuGuard/elf/elf_arm64_cff.cpp
    ObfuGuard/elf/elf_i386.cpp
    ObfuGuard/elf/elf_junk.cpp
    ObfuGuard/elf/elf_cff.cpp
    ObfuGuard/elf/elf_i386_cff.cpp
)

if(WIN32)
    # DbgHelp only. Elsewhere FunctionDiscovery uses functions_from_pdata().
    list(APPEND OBFUGUARD_SOURCES ObfuGuard/pdbparser/pdbparser.cpp)
endif()

add_executable(ObfuGuard ${OBFUGUARD_SOURCES})
target_include_directories(ObfuGuard PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

find_package(Zydis CONFIG REQUIRED)
find_package(LIEF CONFIG REQUIRED)
find_package(asmjit CONFIG REQUIRED)
target_link_libraries(ObfuGuard PRIVATE Zydis::Zydis LIEF::LIEF asmjit::asmjit)

# Capstone and Keystone ship inconsistent CMake packages across distributions
# and vcpkg versions, so look for a config package first and fall back to a
# plain search rather than failing on a naming difference.
find_package(capstone CONFIG QUIET)
if(capstone_FOUND)
    target_link_libraries(ObfuGuard PRIVATE capstone::capstone)
else()
    find_path(CAPSTONE_INCLUDE_DIR capstone/capstone.h REQUIRED)
    find_library(CAPSTONE_LIBRARY NAMES capstone REQUIRED)
    target_include_directories(ObfuGuard PRIVATE ${CAPSTONE_INCLUDE_DIR})
    target_link_libraries(ObfuGuard PRIVATE ${CAPSTONE_LIBRARY})
endif()

find_package(keystone CONFIG QUIET)
if(keystone_FOUND)
    target_link_libraries(ObfuGuard PRIVATE keystone::keystone)
else()
    find_path(KEYSTONE_INCLUDE_DIR keystone/keystone.h REQUIRED)
    find_library(KEYSTONE_LIBRARY NAMES keystone REQUIRED)
    target_include_directories(ObfuGuard PRIVATE ${KEYSTONE_INCLUDE_DIR})
    target_link_libraries(ObfuGuard PRIVATE ${KEYSTONE_LIBRARY})
endif()

if(MSVC)
    target_compile_definitions(ObfuGuard PRIVATE NOMINMAX _CONSOLE)
    target_compile_options(ObfuGuard PRIVATE /W4 /permissive- /guard:cf)
    target_link_options(ObfuGuard PRIVATE /guard:cf /CETCOMPAT /HIGHENTROPYVA)
    target_link_libraries(ObfuGuard PRIVATE dbghelp)
else()
    target_compile_options(ObfuGuard PRIVATE -Wall -Wextra)
endif()

install(TARGETS ObfuGuard RUNTIME DESTINATION bin)
install(FILES ObfuGuard/blacklist_default.txt DESTINATION bin)
