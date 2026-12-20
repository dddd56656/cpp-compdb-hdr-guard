#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "types.hpp"

namespace chg {

HeaderScanResult scan_cpp_source(std::string_view content, std::string_view path, bool is_header);

struct CommandTokenizeResult {
  std::vector<std::string> args;
  std::vector<ShellHazard> hazards;
  bool ok = true;
  std::string error;
};

CommandTokenizeResult tokenize_command(std::string_view command, bool windows_style);
bool looks_like_windows_command(std::string_view command) noexcept;

}  // namespace chg
