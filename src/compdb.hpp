#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "types.hpp"

namespace chg {

struct CompdbLoadResult {
  bool ok = false;
  std::vector<CompileEntry> entries;
  std::string error;
};

CompdbLoadResult parse_compdb_json(std::string_view json_text, std::string_view base_dir);
CompdbLoadResult load_compdb_file(const std::string& path, std::string_view root_override = {});

// Cross-platform UTF-8 & path normalization helpers
std::string path_to_utf8(const std::string& path);
std::string normalize_slashes(std::string_view path);
std::string to_lower_ascii(std::string_view s);
bool is_absolute_any(std::string_view path) noexcept;
std::string lexical_normalize(std::string_view path);
std::string join_and_normalize(std::string_view base, std::string_view rel);
std::string make_relative_display(std::string_view path, std::string_view root);
bool path_escapes_root(std::string_view resolved_path, std::string_view root);
bool is_header_extension(std::string_view path) noexcept;
bool is_untrusted_include_path(std::string_view raw_path, const Policy& policy);
bool is_unsafe_rpath(std::string_view raw_value);

}  // namespace chg
