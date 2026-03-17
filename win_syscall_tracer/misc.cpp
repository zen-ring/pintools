#include "misc.h"
#include <sstream>

bool ends_with(const std::string &str, const std::string &suffix)
{
    return str.size() >= suffix.size() && str.substr(str.size() - suffix.size()) == suffix;
}

bool extract_syscall_id(uint8_t *func_base, uint32_t &syscall_id)
{
    const int MAX_SCAN = 32;

    for (int i = 0; i < MAX_SCAN - 5; i++)
    {
        // look for mov eax, imm32
        if (func_base[i] == 0xB8)
        {
            uint32_t id = *(uint32_t *)(func_base + i + 1);

            // search for syscall/sysenter nearby
            bool is_stub_valid = false;

            for (int j = i + 5; j < MAX_SCAN - 1; j++)
            {
                // syscall (x64)
                if (func_base[j] == 0x0F && func_base[j + 1] == 0x05)
                {
                    is_stub_valid = true;
                }

                // sysenter (x86)
                if (func_base[j] == 0x0F && func_base[j + 1] == 0x34)
                {
                    is_stub_valid = true;
                }
            }

            if (is_stub_valid)
            {
                syscall_id = id;
                return true;
            }
        }
    }

    return false;
}

std::vector<std::string> split(const std::string &input, char delimiter)
{
    std::vector<std::string> result;
    std::stringstream ss(input);
    std::string item;

    while (std::getline(ss, item, delimiter))
    {
        if (!item.empty()) {
            result.push_back(item);
        }
    }

    return result;
}