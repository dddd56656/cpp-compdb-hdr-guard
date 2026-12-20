#include "compdb.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>

#include "json.hpp"
#include "lexer.hpp"

namespace chg {
namespace {

std::filesystem::path utf8_to_fs_path(std::string_view p) {
  std::u8string u8;
  u8.reserve(p.size());
  for (char c : p) {
    u8.push_back(static_cast<char8_t>(static_cast<unsigned char>(c)));
  }
  return std::filesystem::path(u8);
}

std::string fs_path_to_utf8(const std::filesystem::path& p) {
  const std::u8string u8 = p.u8string();
  std::string out;
  out.reserve(u8.size());
  for (char8_t c : u8) {
    out.push_back(static_cast<char>(c));
  }
  return out;
}

bool starts_with(std::string_view s, std::string_view prefix) noexcept {
  return s.size() >= prefix.size() && s.substr(0u, prefix.size()) == prefix;
}

bool ends_with(std::string_view s, std::string_view suffix) noexcept {
  return s.size() >= suffix.size() && s.substr(s.size() - suffix.size()) == suffix;
}

bool starts_with_icase(std::string_view s, std::string_view prefix) noexcept {
  if (s.size() < prefix.size()) {
    return false;
  }
  for (std::size_t i = 0u; i < prefix.size(); ++i) {
    unsigned char a = static_cast<unsigned char>(s[i]);
    unsigned char b = static_cast<unsigned char>(prefix[i]);
    if (std::tolower(a) != std::tolower(b)) {
      return false;
    }
  }
  return true;
}

std::string basename_lower(std::string_view p) {
  std::string norm = normalize_slashes(p);
  std::size_t pos = norm.rfind('/');
  std::string_view base = (pos == std::string::npos) ? std::string_view(norm)
                                                     : std::string_view(norm).substr(pos + 1u);
  return to_lower_ascii(base);
}

bool is_msvc_style_warning_disable(std::string_view arg) noexcept {
  if (!starts_with(arg, "/wd") || arg.size() <= 3u) {
    return false;
  }
  for (std::size_t i = 3u; i < arg.size(); ++i) {
    if (arg[i] < '0' || arg[i] > '9') {
      return false;
    }
  }
  return true;
}

bool parse_fortify_define(std::string_view def, bool& enabled, bool& disabled) {
  if (def == "_FORTIFY_SOURCE") {
    enabled = true;
    return true;
  }
  if (!starts_with(def, "_FORTIFY_SOURCE=")) {
    return false;
  }
  std::string_view val = def.substr(16u);
  if (val == "0") {
    disabled = true;
  } else if (!val.empty()) {
    enabled = true;
  }
  return true;
}

void parse_define_value(std::string_view def, CompileEntry& entry) {
  if (def == "NDEBUG" || starts_with(def, "NDEBUG=")) {
    entry.has_ndebug = true;
    return;
  }
  if (parse_fortify_define(def, entry.has_fortify_source, entry.has_fortify_disabled)) {
    return;
  }
  if (starts_with(def, "_ITERATOR_DEBUG_LEVEL=")) {
    entry.iterator_debug_level = std::string(def.substr(22u));
    return;
  }
  if (starts_with(def, "_GLIBCXX_USE_CXX11_ABI=")) {
    entry.glibcxx_cxx11_abi = std::string(def.substr(23u));
    return;
  }
}

void extract_rpath_from_wl(std::string_view payload, CompileEntry& entry) {
  // Split comma-separated tokens after "-Wl,"
  std::vector<std::string_view> parts;
  std::size_t start = 0u;
  while (start <= payload.size()) {
    std::size_t comma = payload.find(',', start);
    if (comma == std::string_view::npos) {
      parts.push_back(payload.substr(start));
      break;
    }
    parts.push_back(payload.substr(start, comma - start));
    start = comma + 1u;
  }
  for (std::size_t i = 0u; i < parts.size(); ++i) {
    if (parts[i] == "-rpath" || parts[i] == "-rpath-link") {
      if (i + 1u < parts.size()) {
        entry.rpath_args.push_back(RpathArg{std::string(parts[i + 1u]), std::string(parts[i])});
        ++i;
      } else {
        entry.rpath_args.push_back(RpathArg{"", std::string(parts[i])});
      }
    } else if (starts_with(parts[i], "-rpath=")) {
      entry.rpath_args.push_back(RpathArg{std::string(parts[i].substr(7u)), "-rpath="});
    } else if (starts_with(parts[i], "-rpath-link=")) {
      entry.rpath_args.push_back(RpathArg{std::string(parts[i].substr(12u)), "-rpath-link="});
    }
  }
}

void analyze_flags(CompileEntry& entry) {
  if (!entry.args.empty()) {
    std::string exe = basename_lower(entry.args[0]);
    if (exe == "cl" || exe == "cl.exe" || exe == "clang-cl" || exe == "clang-cl.exe") {
      entry.toolchain = ToolchainFlavor::Msvc;
    } else if (exe.find("gcc") != std::string::npos || exe.find("g++") != std::string::npos ||
               exe.find("clang") != std::string::npos || exe == "cc" || exe == "c++") {
      entry.toolchain = ToolchainFlavor::GccClang;
    }
  }

  for (std::size_t i = 1u; i < entry.args.size(); ++i) {
    const std::string& arg = entry.args[i];
    if (arg == ";" || arg == "|" || arg == "||" || arg == "&" || arg == "&&" || arg == ">" ||
        arg == "<") {
      break;
    }

    // Include search paths
    if (arg == "-I" || arg == "-isystem" || arg == "-iquote" || arg == "/I" || arg == "/imsvc") {
      if (i + 1u < entry.args.size()) {
        const std::string& next = entry.args[++i];
        entry.include_paths.push_back(IncludePathArg{next, arg, next.empty()});
      } else {
        entry.include_paths.push_back(IncludePathArg{"", arg, true});
      }
      continue;
    }
    if (arg == "-I-" || arg == "/I-") {
      continue;
    }
    if (starts_with(arg, "-I")) {
      std::string val = arg.substr(2u);
      entry.include_paths.push_back(IncludePathArg{val, "-I", val.empty()});
      continue;
    }
    if (starts_with(arg, "-isystem")) {
      std::string val = arg.substr(8u);
      entry.include_paths.push_back(IncludePathArg{val, "-isystem", val.empty()});
      continue;
    }
    if (starts_with(arg, "-iquote")) {
      std::string val = arg.substr(7u);
      entry.include_paths.push_back(IncludePathArg{val, "-iquote", val.empty()});
      continue;
    }
    if (starts_with(arg, "/I")) {
      std::string val = arg.substr(2u);
      entry.include_paths.push_back(IncludePathArg{val, "/I", val.empty()});
      if (entry.toolchain == ToolchainFlavor::Unknown) {
        entry.toolchain = ToolchainFlavor::Msvc;
      }
      continue;
    }
    if (starts_with(arg, "/imsvc")) {
      std::string val = arg.substr(6u);
      entry.include_paths.push_back(IncludePathArg{val, "/imsvc", val.empty()});
      if (entry.toolchain == ToolchainFlavor::Unknown) {
        entry.toolchain = ToolchainFlavor::Msvc;
      }
      continue;
    }

    // Standard
    if (starts_with(arg, "-std=")) {
      entry.cpp_std = to_lower_ascii(arg.substr(5u));
      if (entry.toolchain == ToolchainFlavor::Unknown) {
        entry.toolchain = ToolchainFlavor::GccClang;
      }
      continue;
    }
    if (starts_with_icase(arg, "/std:")) {
      entry.cpp_std = to_lower_ascii(arg.substr(5u));
      entry.toolchain = ToolchainFlavor::Msvc;
      continue;
    }

    // MSVC runtime
    if (arg == "/MT" || arg == "/MTd" || arg == "/MD" || arg == "/MDd") {
      entry.msvc_runtime = arg;
      entry.toolchain = ToolchainFlavor::Msvc;
      continue;
    }

    // Defines
    if (arg == "-D" || arg == "/D") {
      if (i + 1u < entry.args.size()) {
        parse_define_value(entry.args[++i], entry);
      }
      continue;
    }
    if (starts_with(arg, "-D")) {
      parse_define_value(std::string_view(arg).substr(2u), entry);
      continue;
    }
    if (starts_with(arg, "/D")) {
      parse_define_value(std::string_view(arg).substr(2u), entry);
      continue;
    }

    // RTTI
    if (arg == "-fno-rtti") {
      entry.rtti_mode = "disabled";
      continue;
    }
    if (arg == "-frtti") {
      entry.rtti_mode = "enabled";
      continue;
    }
    if (arg == "/GR-") {
      entry.rtti_mode = "disabled";
      continue;
    }
    if (arg == "/GR") {
      entry.rtti_mode = "enabled";
      continue;
    }

    // Exceptions
    if (arg == "-fno-exceptions") {
      entry.exceptions_mode = "disabled";
      continue;
    }
    if (arg == "-fexceptions") {
      entry.exceptions_mode = "enabled";
      continue;
    }
    if (arg == "/EHs-" || arg == "/EHs-c-") {
      entry.exceptions_mode = "disabled";
      continue;
    }
    if (starts_with(arg, "/EHsc") || starts_with(arg, "/EHa") || arg == "/EHs") {
      entry.exceptions_mode = "enabled";
      continue;
    }

    // Optimization
    if (arg == "-O0" || arg == "/Od") {
      entry.has_opt_none = true;
      continue;
    }

    // Hardening (GCC/Clang)
    if (arg == "-fstack-protector-strong" || arg == "-fstack-protector-all") {
      entry.has_stack_protector_strong = true;
      continue;
    }
    if (arg == "-fno-stack-protector") {
      entry.has_stack_protector_disabled = true;
      continue;
    }
    if (arg == "-fPIE" || arg == "-fpie" || arg == "-pie") {
      entry.has_pie = true;
      continue;
    }

    // Hardening (MSVC)
    if (arg == "/GS") {
      entry.has_msvc_gs = true;
      continue;
    }
    if (arg == "/GS-") {
      entry.has_msvc_gs_disabled = true;
      continue;
    }
    if (starts_with_icase(arg, "/guard:cf") && !ends_with(to_lower_ascii(arg), "-")) {
      entry.has_msvc_guard_cf = true;
      continue;
    }
    if (starts_with_icase(arg, "/DYNAMICBASE")) {
      if (ends_with(to_lower_ascii(arg), ":no")) {
        entry.has_msvc_dynamicbase_disabled = true;
      } else {
        entry.has_msvc_dynamicbase = true;
      }
      continue;
    }
    if (starts_with_icase(arg, "/NXCOMPAT")) {
      if (ends_with(to_lower_ascii(arg), ":no")) {
        entry.has_msvc_nxcompat_disabled = true;
      } else {
        entry.has_msvc_nxcompat = true;
      }
      continue;
    }
    if (starts_with_icase(arg, "/sdl") && !ends_with(arg, "-")) {
      entry.has_msvc_sdl = true;
      continue;
    }

    // Warning silencing flags
    if (arg == "-w" || arg == "-Wno-all" || arg == "-Wno-error" ||
        starts_with(arg, "-Wno-error=") || arg == "-Wno-format-security" ||
        arg == "-Wno-overflow" || arg == "-Wno-array-bounds" ||
        arg == "-Wno-use-after-free" || arg == "/w" || arg == "/W0" ||
        is_msvc_style_warning_disable(arg)) {
      entry.warning_silencing_flags.push_back(arg);
      continue;
    }

    // RPATH flags
    if (starts_with(arg, "-Wl,")) {
      extract_rpath_from_wl(std::string_view(arg).substr(4u), entry);
      continue;
    }
    if (arg == "-rpath" || arg == "-rpath-link") {
      if (i + 1u < entry.args.size()) {
        entry.rpath_args.push_back(RpathArg{entry.args[++i], arg});
      } else {
        entry.rpath_args.push_back(RpathArg{"", arg});
      }
      continue;
    }
    if (starts_with(arg, "-R")) {
      entry.rpath_args.push_back(RpathArg{arg.substr(2u), "-R"});
      continue;
    }

    // Fallback output extraction if entry.output omitted
    if (entry.output.empty()) {
      if (arg == "-o" && i + 1u < entry.args.size()) {
        entry.output = entry.args[++i];
      } else if (starts_with(arg, "/Fo") && arg.size() > 3u) {
        entry.output = arg.substr(3u);
      }
    }
  }

  if (entry.toolchain == ToolchainFlavor::Unknown) {
    entry.toolchain = ToolchainFlavor::GccClang;
  }
}

std::string resolve_path_relative_to(std::string_view base, std::string_view target) {
  if (is_absolute_any(target)) {
    return lexical_normalize(target);
  }
  return join_and_normalize(base, target);
}

bool is_drive_abs(std::string_view p) noexcept {
  return p.size() >= 3u &&
         ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) &&
         p[1] == ':' && (p[2] == '/' || p[2] == '\\');
}

bool is_drive_rel(std::string_view p) noexcept {
  return p.size() >= 2u &&
         ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) &&
         p[1] == ':' && (p.size() == 2u || (p[2] != '/' && p[2] != '\\'));
}

}  // namespace

std::string path_to_utf8(const std::string& path) { return path; }

std::string normalize_slashes(std::string_view path) {
  std::string out(path);
  std::replace(out.begin(), out.end(), '\\', '/');
  return out;
}

std::string to_lower_ascii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (char c : s) {
    out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  }
  return out;
}

bool is_absolute_any(std::string_view path) noexcept {
  if (path.empty()) {
    return false;
  }
  if (path[0] == '/' || path[0] == '\\') {
    return true;  // POSIX absolute or UNC/root-relative
  }
  return is_drive_abs(path) || is_drive_rel(path);
}

std::string lexical_normalize(std::string_view path) {
  std::string s = normalize_slashes(path);
  std::string prefix;
  std::size_t pos = 0u;

  if (starts_with(s, "//")) {
    prefix = "//";
    pos = 2u;
  } else if (is_drive_abs(s)) {
    prefix = s.substr(0u, 3u);
    prefix[0] = static_cast<char>(std::tolower(static_cast<unsigned char>(prefix[0])));
    pos = 3u;
  } else if (!s.empty() && s[0] == '/') {
    prefix = "/";
    pos = 1u;
  }

  std::vector<std::string> parts;
  while (pos <= s.size()) {
    std::size_t slash = s.find('/', pos);
    std::string_view seg = (slash == std::string::npos) ? std::string_view(s).substr(pos)
                                                        : std::string_view(s).substr(pos, slash - pos);
    if (!seg.empty() && seg != ".") {
      if (seg == "..") {
        if (!parts.empty() && parts.back() != "..") {
          parts.pop_back();
        } else if (prefix.empty()) {
          parts.emplace_back("..");
        }
      } else {
        parts.emplace_back(seg);
      }
    }
    if (slash == std::string::npos) {
      break;
    }
    pos = slash + 1u;
  }

  std::string out = prefix;
  for (std::size_t i = 0u; i < parts.size(); ++i) {
    if (i > 0u) {
      out.push_back('/');
    }
    out += parts[i];
  }
  if (out.empty()) {
    return ".";
  }
  return out;
}

std::string join_and_normalize(std::string_view base, std::string_view rel) {
  if (rel.empty()) {
    return lexical_normalize(base);
  }
  if (is_absolute_any(rel)) {
    return lexical_normalize(rel);
  }
  if (base.empty() || base == ".") {
    return lexical_normalize(rel);
  }
  std::string joined(base);
  if (joined.back() != '/' && joined.back() != '\\') {
    joined.push_back('/');
  }
  joined.append(rel);
  return lexical_normalize(joined);
}

std::string make_relative_display(std::string_view path, std::string_view root) {
  std::string norm_path = lexical_normalize(path);
  std::string norm_root = lexical_normalize(root);
  if (norm_root.empty() || norm_root == ".") {
    return norm_path;
  }
  std::string cmp_path = norm_path;
  std::string cmp_root = norm_root;
  if (is_drive_abs(norm_path) || is_drive_abs(norm_root)) {
    cmp_path = to_lower_ascii(norm_path);
    cmp_root = to_lower_ascii(norm_root);
  }
  if (cmp_root.back() == '/') {
    cmp_root.pop_back();
  }
  if (cmp_path == cmp_root) {
    return ".";
  }
  if (starts_with(cmp_path, cmp_root) && cmp_path.size() > cmp_root.size() &&
      cmp_path[cmp_root.size()] == '/') {
    return norm_path.substr(cmp_root.size() + 1u);
  }
  return norm_path;
}

bool path_escapes_root(std::string_view resolved_path, std::string_view root) {
  std::string norm_path = lexical_normalize(resolved_path);
  std::string norm_root = lexical_normalize(root);
  if (norm_root == "." || norm_root.empty()) {
    return norm_path == ".." || starts_with(norm_path, "../");
  }
  std::string cmp_path = norm_path;
  std::string cmp_root = norm_root;
  if (is_drive_abs(norm_path) || is_drive_abs(norm_root)) {
    cmp_path = to_lower_ascii(norm_path);
    cmp_root = to_lower_ascii(norm_root);
  }
  while (cmp_root.size() > 1u && cmp_root.back() == '/') {
    cmp_root.pop_back();
  }
  if (cmp_path == cmp_root) {
    return false;
  }
  if (cmp_root == "/") {
    return !starts_with(cmp_path, "/");
  }
  return !(starts_with(cmp_path, cmp_root) && cmp_path.size() > cmp_root.size() &&
           cmp_path[cmp_root.size()] == '/');
}

bool is_header_extension(std::string_view path) noexcept {
  std::string lower = to_lower_ascii(path);
  return ends_with(lower, ".h") || ends_with(lower, ".hpp") || ends_with(lower, ".hh") ||
         ends_with(lower, ".hxx") || ends_with(lower, ".h++");
}

bool is_untrusted_include_path(std::string_view raw_path, const Policy& policy) {
  if (raw_path.empty()) {
    return true;
  }
  std::string norm = normalize_slashes(raw_path);
  while (norm.size() > 1u && norm.back() == '/') {
    norm.pop_back();
  }
  if (norm == "." || norm == ".." || starts_with(norm, "./") || starts_with(norm, "../")) {
    return true;
  }
  std::string lower = to_lower_ascii(norm);
  static const char* const kTempPrefixes[] = {
      "/tmp",
      "/var/tmp",
      "/dev/shm",
      "/temp",
      "c:/temp",
      "c:/windows/temp",
      "%temp%",
      "%tmp%",
      "$tmp",
      "$tmpdir",
  };
  for (const char* prefix : kTempPrefixes) {
    std::string_view pv(prefix);
    if (lower == pv || (starts_with(lower, pv) && lower.size() > pv.size() &&
                        lower[pv.size()] == '/')) {
      return true;
    }
  }
  for (const auto& extra : policy.extra_untrusted_paths) {
    std::string el = to_lower_ascii(normalize_slashes(extra));
    while (el.size() > 1u && el.back() == '/') {
      el.pop_back();
    }
    if (!el.empty() &&
        (lower == el || (starts_with(lower, el) && lower.size() > el.size() &&
                         lower[el.size()] == '/'))) {
      return true;
    }
  }
  return false;
}

bool is_unsafe_rpath(std::string_view raw_value) {
  if (raw_value.empty()) {
    return true;
  }
  std::string norm = normalize_slashes(raw_value);
  std::string lower = to_lower_ascii(norm);
  if (norm == "." || norm == ".." || starts_with(norm, "./") || starts_with(norm, "../") ||
      norm.find("/../") != std::string::npos || ends_with(norm, "/..")) {
    return true;
  }
  if (starts_with(lower, "$origin/..") || starts_with(lower, "${origin}/..") ||
      lower == "$origin/.." || lower == "${origin}/..") {
    return true;
  }
  if (lower == "/tmp" || starts_with(lower, "/tmp/") || lower == "/var/tmp" ||
      starts_with(lower, "/var/tmp/") || lower == "/dev/shm" ||
      starts_with(lower, "/dev/shm/") || lower == "c:/temp" ||
      starts_with(lower, "c:/temp/")) {
    return true;
  }
  // Any non-absolute non-$ORIGIN rpath is relative
  if (!is_absolute_any(norm) && !starts_with(lower, "$origin") &&
      !starts_with(lower, "${origin")) {
    return true;
  }
  return false;
}

CompdbLoadResult parse_compdb_json(std::string_view json_text, std::string_view base_dir) {
  CompdbLoadResult res;
  auto parsed = parse_json(json_text);
  if (!parsed.ok) {
    res.error = "Malformed compile_commands JSON at line " + std::to_string(parsed.line) +
                ", col " + std::to_string(parsed.column) + ": " + parsed.error;
    return res;
  }
  if (!parsed.value.is_array()) {
    res.error = "compile_commands.json root must be a JSON array";
    return res;
  }

  const auto& arr = parsed.value.as_array();
  res.entries.reserve(arr.size());

  for (std::size_t idx = 0u; idx < arr.size(); ++idx) {
    const auto& item = arr[idx];
    if (!item.is_object()) {
      res.error = "compile_commands entry #" + std::to_string(idx) + " must be a JSON object";
      return res;
    }
    const auto* dir_v = item.find("directory");
    const auto* file_v = item.find("file");
    const auto* args_v = item.find("arguments");
    const auto* cmd_v = item.find("command");
    const auto* out_v = item.find("output");

    if (!dir_v || !dir_v->is_string() || dir_v->as_string().empty()) {
      res.error = "compile_commands entry #" + std::to_string(idx) +
                  " missing required non-empty string field 'directory'";
      return res;
    }
    if (!file_v || !file_v->is_string() || file_v->as_string().empty()) {
      res.error = "compile_commands entry #" + std::to_string(idx) +
                  " missing required non-empty string field 'file'";
      return res;
    }
    if (!args_v && !cmd_v) {
      res.error = "compile_commands entry #" + std::to_string(idx) +
                  " must provide 'arguments' or 'command'";
      return res;
    }

    CompileEntry entry;
    entry.index = idx;
    entry.directory = dir_v->as_string();
    entry.file = file_v->as_string();
    entry.resolved_directory = resolve_path_relative_to(base_dir, entry.directory);
    entry.resolved_file = resolve_path_relative_to(entry.resolved_directory, entry.file);

    if (out_v != nullptr) {
      if (!out_v->is_string()) {
        res.error = "compile_commands entry #" + std::to_string(idx) +
                    " field 'output' must be a string";
        return res;
      }
      entry.output = out_v->as_string();
    }

    if (cmd_v != nullptr) {
      if (!cmd_v->is_string()) {
        res.error = "compile_commands entry #" + std::to_string(idx) +
                    " field 'command' must be a string";
        return res;
      }
      entry.has_command = true;
      entry.raw_command = cmd_v->as_string();
      bool win_style = looks_like_windows_command(entry.raw_command);
      auto tok = tokenize_command(entry.raw_command, win_style);
      entry.shell_hazards = std::move(tok.hazards);
      if (!args_v) {
        if (!tok.ok) {
          res.error = "compile_commands entry #" + std::to_string(idx) + ": " + tok.error;
          return res;
        }
        entry.args = std::move(tok.args);
      }
    }

    if (args_v != nullptr) {
      if (!args_v->is_array()) {
        res.error = "compile_commands entry #" + std::to_string(idx) +
                    " field 'arguments' must be an array of strings";
        return res;
      }
      entry.has_arguments = true;
      entry.args.clear();
      entry.args.reserve(args_v->as_array().size());
      for (const auto& a : args_v->as_array()) {
        if (!a.is_string()) {
          res.error = "compile_commands entry #" + std::to_string(idx) +
                      " 'arguments' elements must be strings";
          return res;
        }
        entry.args.push_back(a.as_string());
      }
    }

    analyze_flags(entry);
    if (!entry.output.empty()) {
      entry.resolved_output = resolve_path_relative_to(entry.resolved_directory, entry.output);
    }
    res.entries.push_back(std::move(entry));
  }

  res.ok = true;
  return res;
}

CompdbLoadResult load_compdb_file(const std::string& path, std::string_view root_override) {
  CompdbLoadResult res;
  std::error_code ec;
  const std::filesystem::path fs_path = utf8_to_fs_path(path);
  auto parsed = parse_json_file(path);
  if (!parsed.ok) {
    res.error = parsed.error;
    return res;
  }
  std::string base_dir;
  if (!root_override.empty()) {
    std::filesystem::path abs_root = std::filesystem::absolute(utf8_to_fs_path(root_override), ec);
    base_dir = ec ? lexical_normalize(root_override) : lexical_normalize(fs_path_to_utf8(abs_root));
  } else {
    std::filesystem::path abs_file = std::filesystem::absolute(fs_path, ec);
    if (ec) {
      base_dir = lexical_normalize(fs_path_to_utf8(fs_path.parent_path()));
    } else {
      base_dir = lexical_normalize(fs_path_to_utf8(abs_file.parent_path()));
    }
  }
  return parse_compdb_json(json_stringify(parsed.value, false), base_dir);
}

}  // namespace chg
