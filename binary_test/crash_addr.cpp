// SPDX-License-Identifier: MIT
// Copyright (c) 2025 Thai Son Dinh (sondt)
//
// Reports WHERE a process faulted, which an exit code cannot.
//
// match_check.py can tell that an obfuscated binary died with 0xC0000005, and
// that is enough to fail a build, but not enough to fix anything. Every
// structural invariant in this repository can pass on a binary that still
// crashes -- relocated bodies byte-identical to their originals, every
// RIP-relative operand resolving to the same address, every branch target
// intact, every moved function carrying its RUNTIME_FUNCTION -- and at that
// point the only thing left to ask the binary is where it died.
//
// Runs the target as a debuggee and prints the first unhandled exception's
// code and address, both absolute and as an RVA against the module base, so the
// faulting RVA can be looked up directly in the .pdata or section tables.
//
//   crash_addr.exe <target.exe> [args...]      stdin is forwarded
//
// Exit codes: 0 the target exited normally (its own code is printed),
//             1 usage/spawn failure, 2 the target faulted (details on stdout).

#include <windows.h>

#include <cstdio>
#include <string>

namespace {

const char* exception_name(DWORD code) {
    switch (code) {
    case EXCEPTION_ACCESS_VIOLATION:      return "ACCESS_VIOLATION";
    case EXCEPTION_STACK_OVERFLOW:        return "STACK_OVERFLOW";
    case EXCEPTION_ILLEGAL_INSTRUCTION:   return "ILLEGAL_INSTRUCTION";
    case EXCEPTION_PRIV_INSTRUCTION:      return "PRIV_INSTRUCTION";
    case EXCEPTION_INT_DIVIDE_BY_ZERO:    return "INT_DIVIDE_BY_ZERO";
    case EXCEPTION_IN_PAGE_ERROR:         return "IN_PAGE_ERROR";
    case EXCEPTION_BREAKPOINT:            return "BREAKPOINT";
    case 0xE06D7363:                      return "C++ exception (msvc)";
    default:                              return "unknown";
    }
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <target.exe> [args...]\n", argv[0]);
        return 1;
    }

    std::string cmdline;
    for (int i = 1; i < argc; ++i) {
        if (i > 1) cmdline += ' ';
        cmdline += '"';
        cmdline += argv[i];
        cmdline += '"';
    }

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};

    if (!CreateProcessA(nullptr, cmdline.data(), nullptr, nullptr, TRUE,
                        DEBUG_ONLY_THIS_PROCESS, nullptr, nullptr, &si, &pi)) {
        std::fprintf(stderr, "CreateProcess failed: %lu\n", GetLastError());
        return 1;
    }

    ULONG_PTR image_base = 0;
    int result = 0;

    for (;;) {
        DEBUG_EVENT ev{};
        if (!WaitForDebugEvent(&ev, 60000)) {
            std::printf("TIMEOUT waiting for debug event\n");
            TerminateProcess(pi.hProcess, 1);
            result = 2;
            break;
        }

        DWORD action = DBG_CONTINUE;

        if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
            image_base = reinterpret_cast<ULONG_PTR>(ev.u.CreateProcessInfo.lpBaseOfImage);
            if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
        }
        else if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
            const auto& er = ev.u.Exception.ExceptionRecord;
            // The loader raises an initial breakpoint; it is not the crash.
            if (er.ExceptionCode == EXCEPTION_BREAKPOINT && ev.u.Exception.dwFirstChance) {
                action = DBG_CONTINUE;
            }
            else if (!ev.u.Exception.dwFirstChance ||
                     er.ExceptionCode == EXCEPTION_ACCESS_VIOLATION ||
                     er.ExceptionCode == EXCEPTION_ILLEGAL_INSTRUCTION ||
                     er.ExceptionCode == EXCEPTION_PRIV_INSTRUCTION ||
                     er.ExceptionCode == EXCEPTION_STACK_OVERFLOW) {
                const auto addr = reinterpret_cast<ULONG_PTR>(er.ExceptionAddress);
                std::printf("FAULT code=0x%08lX (%s) addr=0x%llX",
                            er.ExceptionCode, exception_name(er.ExceptionCode),
                            static_cast<unsigned long long>(addr));
                if (image_base && addr >= image_base)
                    std::printf(" rva=0x%llX",
                                static_cast<unsigned long long>(addr - image_base));
                std::printf(" base=0x%llX first_chance=%lu\n",
                            static_cast<unsigned long long>(image_base),
                            ev.u.Exception.dwFirstChance);
                if (er.ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
                    er.NumberParameters >= 2) {
                    static const char* op[] = {"read", "write", "", "", "", "", "", "", "execute"};
                    const ULONG_PTR kind = er.ExceptionInformation[0];
                    std::printf("      tried to %s address 0x%llX\n",
                                kind < 9 ? op[kind] : "access",
                                static_cast<unsigned long long>(er.ExceptionInformation[1]));
                }
                std::fflush(stdout);
                TerminateProcess(pi.hProcess, 1);
                result = 2;
                action = DBG_EXCEPTION_NOT_HANDLED;
            }
            else {
                action = DBG_EXCEPTION_NOT_HANDLED;  // let the target's own handler run
            }
        }
        else if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            if (result == 0)
                std::printf("EXIT code=%lu\n", ev.u.ExitProcess.dwExitCode);
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            break;
        }

        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, action);
        if (result == 2) break;
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return result;
}
