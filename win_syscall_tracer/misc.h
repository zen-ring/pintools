#pragma once

#include <string>
#include <vector>
#include <cstdint>

std::vector<std::string> split(const std::string& input, char delimiter);
bool ends_with(const std::string &str, const std::string &suffix);
bool extract_syscall_id(uint8_t *func_base, uint32_t &syscall_id);
