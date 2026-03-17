#include "nt_arg_resolvers.h"

#include <sstream>
#include <codecvt>
#include <iomanip>

#define NtCurrentProcess (-1)
#define ENTRY(routine) {#routine, routine}

std::string resolve_process(ADDRINT ProcessHandle)
{
    std::stringstream ss;

    if (ProcessHandle == NtCurrentProcess)
    {
        ss << "CURRENT_PROCESS";
    }
    else
    {
        // TODO: maybe resolve process pid and name
        ss << std::hex << "0x" << ProcessHandle << std::dec;
    }

    return ss.str();
}

std::string resolve_protection(ADDRINT Protect)
{
    std::stringstream ss;

    if (!Protect)
    {
        ss << "NONE";
    }
    else
    {
        if (Protect & nt::PageProtectionFlags::PAGE_NOACCESS)
        {
            ss << "PAGE_NOACCESS ";
        }
        if (Protect & nt::PageProtectionFlags::PAGE_READONLY)
        {
            ss << "PAGE_READONLY ";
        }
        if (Protect & nt::PageProtectionFlags::PAGE_READWRITE)
        {
            ss << "PAGE_READWRITE ";
        }
        if (Protect & nt::PageProtectionFlags::PAGE_WRITECOPY)
        {
            ss << "PAGE_WRITECOPY ";
        }
        if (Protect & nt::PageProtectionFlags::PAGE_EXECUTE)
        {
            ss << "PAGE_EXECUTE ";
        }
        if (Protect & nt::PageProtectionFlags::PAGE_EXECUTE_READ)
        {
            ss << "PAGE_EXECUTE_READ ";
        }
        if (Protect & nt::PageProtectionFlags::PAGE_EXECUTE_READWRITE)
        {
            ss << "PAGE_EXECUTE_READWRITE ";
        }
        if (Protect & nt::PageProtectionFlags::PAGE_EXECUTE_WRITECOPY)
        {
            ss << "PAGE_EXECUTE_WRITECOPY ";
        }
        if (Protect & nt::PageProtectionFlags::PAGE_GUARD)
        {
            ss << "PAGE_GUARD ";
        }
        if (Protect & nt::PageProtectionFlags::PAGE_NOCACHE)
        {
            ss << "PAGE_NOCACHE ";
        }
        if (Protect & nt::PageProtectionFlags::PAGE_WRITECOMBINE)
        {
            ss << "PAGE_WRITECOMBINE ";
        }
    }

    return ss.str();
}

enum class AccessMaskType
{
    FILE,
    REGISTRY,
    THREAD,
};

std::string resolve_access_mask(ADDRINT access_mask, AccessMaskType type)
{
    std::stringstream ss;

    if (access_mask & nt::AccessMaskFlags::ACCESS_GENERIC_ALL)
    {
        ss << "ACCESS_GENERIC_ALL ";
    }
    if (access_mask & nt::AccessMaskFlags::ACCESS_GENERIC_EXECUTE)
    {
        ss << "ACCESS_GENERIC_EXECUTE ";
    }
    if (access_mask & nt::AccessMaskFlags::ACCESS_GENERIC_WRITE)
    {
        ss << "ACCESS_GENERIC_WRITE ";
    }
    if (access_mask & nt::AccessMaskFlags::ACCESS_GENERIC_READ)
    {
        ss << "ACCESS_GENERIC_READ ";
    }

    if (type == AccessMaskType::FILE)
    {
        if (access_mask & nt::AccessMaskFlags::ACCESS_FILE_READ_DATA)
        {
            ss << "ACCESS_FILE_READ_DATA ";
        }
        if (access_mask & nt::AccessMaskFlags::ACCESS_FILE_WRITE_DATA)
        {
            ss << "ACCESS_FILE_WRITE_DATA ";
        }
        if (access_mask & nt::AccessMaskFlags::ACCESS_FILE_APPEND_DATA)
        {
            ss << "ACCESS_FILE_APPEND_DATA ";
        }
        if (access_mask & nt::AccessMaskFlags::ACCESS_FILE_READ_EA)
        {
            ss << "ACCESS_FILE_READ_EA ";
        }
        if (access_mask & nt::AccessMaskFlags::ACCESS_FILE_WRITE_EA)
        {
            ss << "ACCESS_FILE_WRITE_EA ";
        }
        if (access_mask & nt::AccessMaskFlags::ACCESS_FILE_DELETE_CHILD)
        {
            ss << "ACCESS_FILE_DELETE_CHILD ";
        }
        if (access_mask & nt::AccessMaskFlags::ACCESS_FILE_READ_ATTRIBUTES)
        {
            ss << "ACCESS_FILE_READ_ATTRIBUTES ";
        }
        if (access_mask & nt::AccessMaskFlags::ACCESS_FILE_WRITE_ATTRIBUTES)
        {
            ss << "ACCESS_FILE_WRITE_ATTRIBUTES ";
        }
    }

    if (type == AccessMaskType::REGISTRY)
    {
        if (access_mask & nt::AccessMaskFlags::ACCESS_KEY_QUERY_VALUE)
        {
            ss << "ACCESS_KEY_QUERY_VALUE ";
        }
        if (access_mask & nt::AccessMaskFlags::ACCESS_KEY_SET_VALUE)
        {
            ss << "ACCESS_KEY_SET_VALUE ";
        }
        if (access_mask & nt::AccessMaskFlags::ACCESS_KEY_CREATE_SUB_KEY)
        {
            ss << "ACCESS_KEY_CREATE_SUB_KEY ";
        }
        if (access_mask & nt::AccessMaskFlags::ACCESS_KEY_ENUMERATE_SUB_KEYS)
        {
            ss << "ACCESS_KEY_ENUMERATE_SUB_KEYS ";
        }
        if (access_mask & nt::AccessMaskFlags::ACCESS_KEY_NOTIFY)
        {
            ss << "ACCESS_KEY_NOTIFY ";
        }
        if (access_mask & nt::AccessMaskFlags::ACCESS_KEY_CREATE_LINK)
        {
            ss << "ACCESS_KEY_CREATE_LINK ";
        }
        if (access_mask & nt::AccessMaskFlags::ACCESS_KEY_WOW64_32KEY)
        {
            ss << "ACCESS_KEY_WOW64_32KEY ";
        }
        if (access_mask & nt::AccessMaskFlags::ACCESS_KEY_WOW64_64KEY)
        {
            ss << "ACCESS_KEY_WOW64_64KEY ";
        }
    }

    if (type == AccessMaskType::THREAD)
    {
        if (access_mask & nt::AccessMaskFlags::ACCESS_THREAD_TERMINATE)
        {
            ss << "ACCESS_THREAD_TERMINATE ";
        }
        if (access_mask & nt::AccessMaskFlags::ACCESS_THREAD_SUSPEND_RESUME)
        {
            ss << "ACCESS_THREAD_SUSPEND_RESUME ";
        }
        if (access_mask & nt::AccessMaskFlags::ACCESS_THREAD_ALERT)
        {
            ss << "ACCESS_THREAD_ALERT ";
        }
        if (access_mask & nt::AccessMaskFlags::ACCESS_THREAD_GET_CONTEXT)
        {
            ss << "ACCESS_THREAD_GET_CONTEXT ";
        }
        if (access_mask & nt::AccessMaskFlags::ACCESS_THREAD_SET_CONTEXT)
        {
            ss << "ACCESS_THREAD_SET_CONTEXT ";
        }
        if (access_mask & nt::AccessMaskFlags::ACCESS_THREAD_SET_INFORMATION)
        {
            ss << "ACCESS_THREAD_SET_INFORMATION ";
        }
        if (access_mask & nt::AccessMaskFlags::ACCESS_THREAD_QUERY_INFORMATION)
        {
            ss << "ACCESS_THREAD_QUERY_INFORMATION ";
        }
        if (access_mask & nt::AccessMaskFlags::ACCESS_THREAD_SET_THREAD_TOKEN)
        {
            ss << "ACCESS_THREAD_SET_THREAD_TOKEN ";
        }
        if (access_mask & nt::AccessMaskFlags::ACCESS_THREAD_IMPERSONATE)
        {
            ss << "ACCESS_THREAD_IMPERSONATE ";
        }
        if (access_mask & nt::AccessMaskFlags::ACCESS_THREAD_DIRECT_IMPERSONATION)
        {
            ss << "ACCESS_THREAD_DIRECT_IMPERSONATION ";
        }
        if (access_mask & nt::AccessMaskFlags::ACCESS_THREAD_SET_LIMITED_INFORMATION)
        {
            ss << "ACCESS_THREAD_SET_LIMITED_INFORMATION ";
        }
        if (access_mask & nt::AccessMaskFlags::ACCESS_THREAD_QUERY_LIMITED_INFORMATION)
        {
            ss << "ACCESS_THREAD_QUERY_LIMITED_INFORMATION ";
        }
    }

    return ss.str();
}

std::string resolve_buffer_unsafe(ADDRINT buffer, size_t size)
{
    const size_t LIMIT = 32;
    const size_t read_size = std::min(size, LIMIT);

    std::stringstream ss;
    auto data = reinterpret_cast<const unsigned char *>(Addrint2VoidStar(buffer));

    bool is_all_printable = true;
    for (size_t i = 0; i < read_size; ++i)
    {
        if (!std::isprint(data[i]))
        {
            is_all_printable = false;
            break;
        }
    }

    if (is_all_printable)
    {
        ss << '`';
        ss.write(reinterpret_cast<const char *>(data), read_size);
        ss << '`';
    }
    else
    {
        // Hex format: [0x20, 0x40, ...]
        ss << "[";
        for (size_t i = 0; i < read_size; ++i)
        {
            if (i > 0)
            {
                ss << ", ";
            }

            ss << "0x"
               << std::hex << std::setw(2) << std::setfill('0')
               << static_cast<unsigned int>(data[i]);
        }
        ss << "]";
    }

    if (size > LIMIT)
    {
        ss << "...";
    }

    return ss.str();
}

std::string NtAllocateVirtualMemory(CONTEXT *ctx, SYSCALL_STANDARD std)
{
    std::stringstream ss;

    auto ProcessHandle = PIN_GetSyscallArgument(ctx, std, 0);
    auto BaseAddress = PIN_GetSyscallArgument(ctx, std, 1);
    auto RegionSize = PIN_GetSyscallArgument(ctx, std, 3);
    auto AllocationType = PIN_GetSyscallArgument(ctx, std, 4);
    auto Protect = PIN_GetSyscallArgument(ctx, std, 5);

    ss << "ProcessHandle=" << resolve_process(ProcessHandle);

    ss << ", ";

    {
        // UNSAFE
        auto value = *reinterpret_cast<void **>(Addrint2VoidStar(BaseAddress));
        ss << "BaseAddress=" << std::hex << value << std::dec;
    }

    ss << ", ";

    {
        // UNSAFE
        auto value = *reinterpret_cast<void **>(Addrint2VoidStar(RegionSize));
        ss << "RegionSize=" << std::hex << value << std::dec;
    }

    ss << ", ";

    {
        ss << "AllocationType=";
        if (!AllocationType)
        {
            ss << "NONE";
        }
        else
        {
            if (AllocationType & nt::MemoryAllocationFlags::MEM_COMMIT)
            {
                ss << "MEM_COMMIT ";
            }
            if (AllocationType & nt::MemoryAllocationFlags::MEM_RESERVE)
            {
                ss << "MEM_RESERVE ";
            }
            if (AllocationType & nt::MemoryAllocationFlags::MEM_RESET)
            {
                ss << "MEM_RESET ";
            }
            if (AllocationType & nt::MemoryAllocationFlags::MEM_RESET_UNDO)
            {
                ss << "MEM_RESET_UNDO ";
            }
            if (AllocationType & nt::MemoryAllocationFlags::MEM_LARGE_PAGES)
            {
                ss << "MEM_LARGE_PAGES ";
            }
            if (AllocationType & nt::MemoryAllocationFlags::MEM_PHYSICAL)
            {
                ss << "MEM_PHYSICAL ";
            }
            if (AllocationType & nt::MemoryAllocationFlags::MEM_TOP_DOWN)
            {
                ss << "MEM_TOP_DOWN ";
            }
            if (AllocationType & nt::MemoryAllocationFlags::MEM_WRITE_WATCH)
            {
                ss << "MEM_WRITE_WATCH ";
            }
        }
    }

    ss << ", ";

    ss << "Protect=" << resolve_protection(Protect);

    return ss.str();
}

std::string NtProtectVirtualMemory(CONTEXT *ctx, SYSCALL_STANDARD std)
{
    std::stringstream ss;

    auto ProcessHandle = PIN_GetSyscallArgument(ctx, std, 0);
    auto BaseAddress = PIN_GetSyscallArgument(ctx, std, 1);
    auto RegionSize = PIN_GetSyscallArgument(ctx, std, 2);
    auto NewProtection = PIN_GetSyscallArgument(ctx, std, 3);
    // auto OldProtection = PIN_GetSyscallArgument(ctx, std, 4);

    ss << "ProcessHandle=" << resolve_process(ProcessHandle);

    ss << ", ";

    {
        // UNSAFE
        auto value = *reinterpret_cast<void **>(Addrint2VoidStar(BaseAddress));
        ss << "BaseAddress=" << std::hex << value << std::dec;
    }

    ss << ", ";

    {
        // UNSAFE
        auto value = *reinterpret_cast<void **>(Addrint2VoidStar(RegionSize));
        ss << "RegionSize=" << std::hex << value << std::dec;
    }

    ss << ", ";

    ss << "NewProtection=" << resolve_protection(NewProtection);

    return ss.str();
}

std::string NtOpenKey(CONTEXT *ctx, SYSCALL_STANDARD std)
{
    std::stringstream ss;

    auto DesiredAccess = PIN_GetSyscallArgument(ctx, std, 1);
    auto ObjectAttributes = PIN_GetSyscallArgument(ctx, std, 2);

    ss << "DesiredAccess=" << resolve_access_mask(DesiredAccess, AccessMaskType::REGISTRY);

    ss << ", ";

    {
        ss << "ObjectPath=";
        static std::wstring_convert<std::codecvt_utf8<wchar_t>> converter;
        // UNSAFE
        auto obj_attr = reinterpret_cast<nt::POBJECT_ATTRIBUTES>(Addrint2VoidStar(ObjectAttributes));
        std::wstring obj_name(obj_attr->ObjectName->Buffer, obj_attr->ObjectName->Length / 2);
        ss << '`' << converter.to_bytes(obj_name) << '`';
    }

    return ss.str();
}

std::string NtQueryValueKey(CONTEXT *ctx, SYSCALL_STANDARD std)
{
    std::stringstream ss;

    auto ValueName = PIN_GetSyscallArgument(ctx, std, 1);
    auto KeyValueInformationClass = PIN_GetSyscallArgument(ctx, std, 2);

    {
        ss << "ValueName=";
        static std::wstring_convert<std::codecvt_utf8<wchar_t>> converter;
        // UNSAFE
        auto string = reinterpret_cast<nt::PUNICODE_STRING>(Addrint2VoidStar(ValueName));
        std::wstring name(string->Buffer, string->Length / 2);
        ss << '`' << converter.to_bytes(name) << '`';
    }

    ss << ", ";

    {
        ss << "KeyValueInformationClass=";
        switch (KeyValueInformationClass)
        {
        case nt::KEY_VALUE_INFORMATION_CLASS::KeyValueBasicInformation:
            ss << "KEY_VALUE_BASIC_INFORMATION ";
            break;
        case nt::KEY_VALUE_INFORMATION_CLASS::KeyValueFullInformation:
            ss << "KEY_VALUE_FULL_INFORMATION ";
            break;
        case nt::KEY_VALUE_INFORMATION_CLASS::KeyValuePartialInformation:
            ss << "KEY_VALUE_PARTIAL_INFORMATION ";
            break;
        case nt::KEY_VALUE_INFORMATION_CLASS::KeyValueFullInformationAlign64:
            ss << "KEY_VALUE_FULL_INFORMATION_ALIGN64 ";
            break;
        case nt::KEY_VALUE_INFORMATION_CLASS::KeyValuePartialInformationAlign64:
            ss << "KEY_VALUE_PARTIAL_INFORMATION_ALIGN64 ";
            break;
        case nt::KEY_VALUE_INFORMATION_CLASS::KeyValueLayerInformation:
            ss << "KEY_VALUE_LAYER_INFORMATION ";
            break;
        default:
            ss << "UNKNOWN(" << std::hex << "0x" << KeyValueInformationClass << ")" << std::dec;
        }
    }

    return ss.str();
}

std::string NtOpenFile(CONTEXT *ctx, SYSCALL_STANDARD std)
{
    std::stringstream ss;

    auto DesiredAccess = PIN_GetSyscallArgument(ctx, std, 1);
    auto ObjectAttributes = PIN_GetSyscallArgument(ctx, std, 2);

    ss << "DesiredAccess=" << resolve_access_mask(DesiredAccess, AccessMaskType::FILE);

    ss << ", ";

    {
        ss << "ObjectPath=";
        static std::wstring_convert<std::codecvt_utf8<wchar_t>> converter;
        // UNSAFE
        auto obj_attr = reinterpret_cast<nt::POBJECT_ATTRIBUTES>(Addrint2VoidStar(ObjectAttributes));
        std::wstring obj_name(obj_attr->ObjectName->Buffer, obj_attr->ObjectName->Length / 2);
        ss << '`' << converter.to_bytes(obj_name) << '`';
    }

    return ss.str();
}

std::string NtWriteVirtualMemory(CONTEXT *ctx, SYSCALL_STANDARD std)
{
    std::stringstream ss;

    auto ProcessHandle = PIN_GetSyscallArgument(ctx, std, 0);
    auto BaseAddress = PIN_GetSyscallArgument(ctx, std, 1);
    auto Buffer = PIN_GetSyscallArgument(ctx, std, 2);
    auto NumberOfBytesToWrite = PIN_GetSyscallArgument(ctx, std, 3);

    ss << "ProcessHandle=" << resolve_process(ProcessHandle);

    ss << ", ";

    {
        ss << "BaseAddress=";
        ss << std::hex << "0x" << BaseAddress << std::dec;
    }

    ss << ", ";

    {
        ss << "Buffer=";
        ss << std::hex << "0x" << Buffer << std::dec;
    }

    ss << ", ";

    {
        ss << "NumberOfBytesToWrite=";
        ss << std::hex << "0x" << NumberOfBytesToWrite << std::dec;
    }

    ss << ", ";

    {
        // UNSAFE
        ss << "BufferData=" << resolve_buffer_unsafe(Buffer, NumberOfBytesToWrite);
    }

    return ss.str();
}

std::string NtCreateThreadEx(CONTEXT *ctx, SYSCALL_STANDARD std)
{
    std::stringstream ss;

    auto ProcessHandle = PIN_GetSyscallArgument(ctx, std, 3);
    auto StartRoutine = PIN_GetSyscallArgument(ctx, std, 4);

    ss << "ProcessHandle=" << resolve_process(ProcessHandle);

    ss << ", ";

    ss << "StartRoutine=" << std::hex << "0x" << StartRoutine << std::dec;

    return ss.str();
}

std::string NtDeviceIoControlFile(CONTEXT *ctx, SYSCALL_STANDARD std)
{
    std::stringstream ss;

    auto FileHandle = PIN_GetSyscallArgument(ctx, std, 0);
    auto IoControlCode = PIN_GetSyscallArgument(ctx, std, 5);
    auto InputBuffer = PIN_GetSyscallArgument(ctx, std, 6);
    auto InputBufferLength = PIN_GetSyscallArgument(ctx, std, 7);

    ss << "FileHandle=" << std::hex << "0x" << FileHandle << std::dec;

    ss << ", ";

    ss << "IoControlCode=" << std::hex << "0x" << IoControlCode << std::dec;

    ss << ", ";

    ss << "InputBuffer=" << std::hex << "0x" << InputBuffer << std::dec;

    ss << ", ";

    ss << "InputBufferLength=" << std::hex << "0x" << InputBufferLength << std::dec;

    ss << ", ";

    // UNSAFE
    ss << "BufferData=" << resolve_buffer_unsafe(InputBuffer, InputBufferLength);

    return ss.str();
}

std::string NtWriteFile(CONTEXT *ctx, SYSCALL_STANDARD std)
{
    std::stringstream ss;

    auto FileHandle = PIN_GetSyscallArgument(ctx, std, 0);
    auto Buffer = PIN_GetSyscallArgument(ctx, std, 5);
    auto Length = PIN_GetSyscallArgument(ctx, std, 6);

    ss << "FileHandle=" << std::hex << "0x" << FileHandle << std::dec;

    ss << ", ";

    ss << "Buffer=" << std::hex << "0x" << Buffer << std::dec;

    ss << ", ";

    ss << "Length=" << std::hex << "0x" << Length << std::dec;

    ss << ", ";

    // UNSAFE
    ss << "BufferData=" << resolve_buffer_unsafe(Buffer, Length);

    return ss.str();
}

// 1|8|NtWriteFile|

const std::unordered_map<std::string, resolver_fn> arg_resolver_lookup{
    ENTRY(NtAllocateVirtualMemory),
    ENTRY(NtProtectVirtualMemory),
    ENTRY(NtOpenKey),
    ENTRY(NtQueryValueKey),
    ENTRY(NtOpenFile),
    ENTRY(NtWriteVirtualMemory),
    ENTRY(NtCreateThreadEx),
    ENTRY(NtDeviceIoControlFile),
    ENTRY(NtWriteFile),
};

#undef ENTRY
#undef NtCurrentProcess