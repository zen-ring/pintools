#include "pin.H"
#include <string>
#include <unordered_map>

using resolver_fn = std::string (*)(CONTEXT *, SYSCALL_STANDARD);
extern const std::unordered_map<std::string, resolver_fn> arg_resolver_lookup;

namespace nt
{
    enum MemoryAllocationFlags
    {
        MEM_RESET = 0x00080000,
        MEM_COMMIT = 0x00001000,
        MEM_RESERVE = 0x00002000,
        MEM_TOP_DOWN = 0x00100000,
        MEM_PHYSICAL = 0x00400000,
        MEM_RESET_UNDO = 0x1000000,
        MEM_LARGE_PAGES = 0x20000000,
        MEM_WRITE_WATCH = 0x00200000,
    };

    enum PageProtectionFlags
    {
        PAGE_NOACCESS = 0x1,
        PAGE_READONLY = 0x2,
        PAGE_READWRITE = 0x4,
        PAGE_WRITECOPY = 0x8,
        PAGE_EXECUTE = 0x10,
        PAGE_EXECUTE_READ = 0x20,
        PAGE_EXECUTE_READWRITE = 0x40,
        PAGE_EXECUTE_WRITECOPY = 0x80,
        PAGE_GUARD = 0x100,
        PAGE_NOCACHE = 0x200,
        PAGE_WRITECOMBINE = 0x400
    };

    enum AccessMaskFlags
    {
        // ------------------------------------------------
        // Specific Rights (0–15)
        // ------------------------------------------------

        // File / Directory
        ACCESS_FILE_READ_DATA = 0x00000001,
        ACCESS_FILE_LIST_DIRECTORY = 0x00000001,
        ACCESS_FILE_WRITE_DATA = 0x00000002,
        ACCESS_FILE_ADD_FILE = 0x00000002,
        ACCESS_FILE_APPEND_DATA = 0x00000004,
        ACCESS_FILE_ADD_SUBDIRECTORY = 0x00000004,
        ACCESS_FILE_CREATE_PIPE_INSTANCE = 0x00000004,
        ACCESS_FILE_READ_EA = 0x00000008,
        ACCESS_FILE_WRITE_EA = 0x00000010,
        ACCESS_FILE_EXECUTE = 0x00000020,
        ACCESS_FILE_TRAVERSE = 0x00000020,
        ACCESS_FILE_DELETE_CHILD = 0x00000040,
        ACCESS_FILE_READ_ATTRIBUTES = 0x00000080,
        ACCESS_FILE_WRITE_ATTRIBUTES = 0x00000100,

        // Registry Key
        ACCESS_KEY_QUERY_VALUE = 0x00000001,
        ACCESS_KEY_SET_VALUE = 0x00000002,
        ACCESS_KEY_CREATE_SUB_KEY = 0x00000004,
        ACCESS_KEY_ENUMERATE_SUB_KEYS = 0x00000008,
        ACCESS_KEY_NOTIFY = 0x00000010,
        ACCESS_KEY_CREATE_LINK = 0x00000020,
        ACCESS_KEY_WOW64_32KEY = 0x00000200,
        ACCESS_KEY_WOW64_64KEY = 0x00000100,

        // Process
        ACCESS_PROCESS_TERMINATE = 0x00000001,
        ACCESS_PROCESS_CREATE_THREAD = 0x00000002,
        ACCESS_PROCESS_SET_SESSIONID = 0x00000004,
        ACCESS_PROCESS_VM_OPERATION = 0x00000008,
        ACCESS_PROCESS_VM_READ = 0x00000010,
        ACCESS_PROCESS_VM_WRITE = 0x00000020,
        ACCESS_PROCESS_DUP_HANDLE = 0x00000040,
        ACCESS_PROCESS_CREATE_PROCESS = 0x00000080,
        ACCESS_PROCESS_SET_QUOTA = 0x00000100,
        ACCESS_PROCESS_SET_INFORMATION = 0x00000200,
        ACCESS_PROCESS_QUERY_INFORMATION = 0x00000400,
        ACCESS_PROCESS_SUSPEND_RESUME = 0x00000800,
        ACCESS_PROCESS_QUERY_LIMITED_INFORMATION = 0x00001000,
        ACCESS_PROCESS_SET_LIMITED_INFORMATION = 0x00002000,

        // Thread
        ACCESS_THREAD_TERMINATE = 0x00000001,
        ACCESS_THREAD_SUSPEND_RESUME = 0x00000002,
        ACCESS_THREAD_ALERT = 0x00000004,
        ACCESS_THREAD_GET_CONTEXT = 0x00000008,
        ACCESS_THREAD_SET_CONTEXT = 0x00000010,
        ACCESS_THREAD_SET_INFORMATION = 0x00000020,
        ACCESS_THREAD_QUERY_INFORMATION = 0x00000040,
        ACCESS_THREAD_SET_THREAD_TOKEN = 0x00000080,
        ACCESS_THREAD_IMPERSONATE = 0x00000100,
        ACCESS_THREAD_DIRECT_IMPERSONATION = 0x00000200,
        ACCESS_THREAD_SET_LIMITED_INFORMATION = 0x00000400,
        ACCESS_THREAD_QUERY_LIMITED_INFORMATION = 0x00000800,

        // Token
        ACCESS_TOKEN_ASSIGN_PRIMARY = 0x00000001,
        ACCESS_TOKEN_DUPLICATE = 0x00000002,
        ACCESS_TOKEN_IMPERSONATE = 0x00000004,
        ACCESS_TOKEN_QUERY = 0x00000008,
        ACCESS_TOKEN_QUERY_SOURCE = 0x00000010,
        ACCESS_TOKEN_ADJUST_PRIVILEGES = 0x00000020,
        ACCESS_TOKEN_ADJUST_GROUPS = 0x00000040,
        ACCESS_TOKEN_ADJUST_DEFAULT = 0x00000080,
        ACCESS_TOKEN_ADJUST_SESSIONID = 0x00000100,

        // ------------------------------------------------
        // Standard Rights (16–23)
        // ------------------------------------------------

        ACCESS_DELETE = 0x00010000,
        ACCESS_READ_CONTROL = 0x00020000,
        ACCESS_WRITE_DAC = 0x00040000,
        ACCESS_WRITE_OWNER = 0x00080000,
        ACCESS_SYNCHRONIZE = 0x00100000,

        ACCESS_STANDARD_RIGHTS_REQUIRED = 0x000F0000,
        ACCESS_STANDARD_RIGHTS_READ = 0x00020000,
        ACCESS_STANDARD_RIGHTS_WRITE = 0x00020000,
        ACCESS_STANDARD_RIGHTS_EXECUTE = 0x00020000,
        ACCESS_STANDARD_RIGHTS_ALL = 0x001F0000,

        // ------------------------------------------------
        // System Rights (24–27)
        // ------------------------------------------------

        ACCESS_SYSTEM_SECURITY = 0x01000000,
        ACCESS_MAXIMUM_ALLOWED = 0x02000000,

        // ------------------------------------------------
        // Generic Rights (28–31)
        // ------------------------------------------------

        ACCESS_GENERIC_ALL = 0x10000000,
        ACCESS_GENERIC_EXECUTE = 0x20000000,
        ACCESS_GENERIC_WRITE = 0x40000000,
        ACCESS_GENERIC_READ = 0x80000000

    };

    typedef wchar_t WCHAR;
    typedef unsigned char UCHAR;
    typedef unsigned short USHORT;
    typedef unsigned long ULONG;
    typedef WCHAR *PWCH;   

    typedef struct _UNICODE_STRING
    {
        USHORT Length;
        USHORT MaximumLength;
        PWCH Buffer;
    } UNICODE_STRING, *PUNICODE_STRING;
    typedef const UNICODE_STRING *PCUNICODE_STRING;

    typedef struct _OBJECT_ATTRIBUTES
    {
        ULONG Length;
        void* RootDirectoryHandle;
        PCUNICODE_STRING ObjectName;
        ULONG Attributes;
        void* /*PSECURITY_DESCRIPTOR*/ SecurityDescriptor;
        void* /*PSECURITY_QUALITY_OF_SERVICE*/ SecurityQualityOfService;
    } OBJECT_ATTRIBUTES, *POBJECT_ATTRIBUTES;

    enum KEY_VALUE_INFORMATION_CLASS
    {
        KeyValueBasicInformation, // KEY_VALUE_BASIC_INFORMATION
        KeyValueFullInformation, // KEY_VALUE_FULL_INFORMATION
        KeyValuePartialInformation, // KEY_VALUE_PARTIAL_INFORMATION
        KeyValueFullInformationAlign64, // KEY_VALUE_FULL_INFORMATION_ALIGN64
        KeyValuePartialInformationAlign64,  // KEY_VALUE_PARTIAL_INFORMATION_ALIGN64
        KeyValueLayerInformation, // KEY_VALUE_LAYER_INFORMATION
        MaxKeyValueInfoClass
    };

    typedef struct _KEY_VALUE_BASIC_INFORMATION
    {
        ULONG TitleIndex;
        ULONG Type;
        ULONG NameLength;
        WCHAR Name[1];
    } KEY_VALUE_BASIC_INFORMATION, *PKEY_VALUE_BASIC_INFORMATION;
}