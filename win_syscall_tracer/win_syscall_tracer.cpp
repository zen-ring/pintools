#include "pin.H"
#include <iostream>
#include <fstream>
#include <algorithm>
#include <unordered_map>
#include <unordered_set>
#include <sstream>

#include "misc.h"
#include "nt_arg_resolvers.h"

std::ostream *out = &std::cerr;
std::unordered_map<UINT32, std::string> syscall_lookup;
std::unordered_set<std::string> syscall_filter;

KNOB<std::string> KnobOutputFile(KNOB_MODE_WRITEONCE, "pintool", "o", "", "specify file name for tracer output");
KNOB<std::string> KnobSyscallFilter(KNOB_MODE_WRITEONCE, "pintool", "f", "", "specify comma-separated list of syscall names to filter (if none specified then all syscall are traced)");
KNOB<BOOL> KnobResolveSyscallArgs(KNOB_MODE_WRITEONCE, "pintool", "v", "0", "enable syscalls argument resolving");

INT32 usage()
{
    std::cerr << "This tool traces window syscalls and try to resolve their args" << std::endl;
    std::cerr << KNOB_BASE::StringKnobSummary() << std::endl;

    return -1;
}

VOID OnImageLoad(IMG img, VOID *v)
{
    auto name = IMG_Name(img);
    std::for_each(name.begin(), name.end(), [](char &c)
                  { c = std::tolower(c); });

    if (ends_with(name, "ntdll.dll") && syscall_lookup.empty())
    {
        for (SYM sym = IMG_RegsymHead(img); SYM_Valid(sym); sym = SYM_Next(sym))
        {
            if (SYM_GeneratedByPin(sym))
            {
                continue;
            }

            auto sym_name = SYM_Name(sym);
            auto sym_addr = (unsigned char *)SYM_Address(sym);
            if (strncmp(sym_name.c_str(), "Nt", 2) != 0)
            {
                continue;
            }

            UINT32 syscall_id = 0;
            if (extract_syscall_id(sym_addr, syscall_id))
            {
                syscall_lookup[syscall_id] = sym_name;
            }
        }
    }
}

VOID OnSyscallEntry(THREADID tid, CONTEXT *ctxt, SYSCALL_STANDARD std, VOID *v)
{
    tid = tid + 1;

    if (std == SYSCALL_STANDARD::SYSCALL_STANDARD_INVALID || std == SYSCALL_STANDARD::SYSCALL_STANDARD_WINDOWS_INT)
    {
        return;
    }

    auto syscall_id = PIN_GetSyscallNumber(ctxt, std);
    std::string syscall_name = "UNKNOWN";
    if (syscall_lookup.count(syscall_id))
    {
        syscall_name = syscall_lookup[syscall_id];
    }

    if (!syscall_filter.empty() && !syscall_filter.count(syscall_name))
    {
        return;
    }

    std::string syscall_args;
    if (KnobResolveSyscallArgs.Value() && arg_resolver_lookup.count(syscall_name))
    {
        syscall_args = arg_resolver_lookup.at(syscall_name)(ctxt, std);
    }

    std::stringstream ss;
    ss << tid << "|" << syscall_id << "|" << syscall_name << "|" << syscall_args << std::endl;
    *out << ss.str();
}

int main(int argc, char *argv[])
{
    PIN_InitSymbols();
    if (PIN_Init(argc, argv))
    {
        return usage();
    }

    std::string fileName = KnobOutputFile.Value();
    std::string filterList = KnobSyscallFilter.Value();

    if (!fileName.empty())
    {
        out = new std::ofstream(fileName.c_str());
    }

    if (!filterList.empty())
    {
        const auto entries = split(filterList, ',');

        for (const auto &entry : entries)
        {
            syscall_filter.insert(entry);
        }
    }

    IMG_AddInstrumentFunction(OnImageLoad, 0);
    PIN_AddSyscallEntryFunction(OnSyscallEntry, 0);

    if (!KnobOutputFile.Value().empty())
    {
        std::cerr << "See file " << KnobOutputFile.Value() << " for analysis results" << std::endl;
    }

    PIN_StartProgram();

    return 0;
}