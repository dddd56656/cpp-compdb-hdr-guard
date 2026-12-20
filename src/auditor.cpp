#include "auditor.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <map>
#include <queue>
#include <set>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

#include "compdb.hpp"
#include "graph.hpp"
#include "json.hpp"
#include "lexer.hpp"

namespace chg {
namespace {

std::filesystem::path to_fs_path(std::string_view p) {
  std::u8string u8;
  u8.reserve(p.size());
  for (char c : p) {
    u8.push_back(static_cast<char8_t>(static_cast<unsigned char>(c)));
  }
  return std::filesystem::path(u8);
}

std::string from_fs_path(const std::filesystem::path& p) {
  const std::u8string u8 = p.u8string();
  std::string out;
  out.reserve(u8.size());
  for (char8_t c : u8) {
    out.push_back(static_cast<char>(c));
  }
  return out;
}

bool read_text_file(const std::string& path, std::string& out, std::size_t max_bytes = 16u * 1024u * 1024u) {
  std::error_code ec;
  const std::filesystem::path fs = to_fs_path(path);
  if (!std::filesystem::is_regular_file(fs, ec) || ec) {
    return false;
  }
  const auto sz = std::filesystem::file_size(fs, ec);
  if (ec || sz > max_bytes) {
    return false;
  }
  std::ifstream in(fs, std::ios::binary);
  if (!in) {
    return false;
  }
  out.resize(static_cast<std::size_t>(sz));
  if (sz > 0u) {
    in.read(out.data(), static_cast<std::streamsize>(sz));
    if (!in && !in.eof()) {
      return false;
    }
    out.resize(static_cast<std::size_t>(in.gcount()));
  }
  return true;
}

bool is_cpp_source_ext(std::string_view p) noexcept {
  std::string lower = to_lower_ascii(p);
  auto ends = [&](std::string_view sfx) {
    return lower.size() >= sfx.size() && lower.substr(lower.size() - sfx.size()) == sfx;
  };
  return ends(".c") || ends(".cc") || ends(".cpp") || ends(".cxx") || ends(".c++") ||
         is_header_extension(lower);
}

bool is_win_drive_path(std::string_view p) noexcept {
  return p.size() >= 3u && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) &&
         p[1] == ':' && (p[2] == '/' || p[2] == '\\');
}

std::string canonical_key(std::string_view norm_abs_path) {
  if (is_win_drive_path(norm_abs_path)) {
    return to_lower_ascii(norm_abs_path);
  }
  return std::string(norm_abs_path);
}

std::string normalize_prefix(std::string_view p) {
  std::string s = normalize_slashes(p);
  while (s.size() >= 2u && s[0] == '.' && s[1] == '/') {
    s.erase(0u, 2u);
  }
  return s;
}

bool starts_with(std::string_view s, std::string_view prefix) noexcept {
  return s.size() >= prefix.size() && s.substr(0u, prefix.size()) == prefix;
}

std::string parent_dir_of(std::string_view norm_path) {
  std::size_t pos = norm_path.rfind('/');
  if (pos == std::string_view::npos) {
    return ".";
  }
  if (pos == 0u) {
    return "/";
  }
  if (pos == 2u && is_win_drive_path(norm_path)) {
    return std::string(norm_path.substr(0u, 3u));
  }
  return std::string(norm_path.substr(0u, pos));
}

bool raw_include_escapes_root(std::string_view raw_include, std::string_view base_dir,
                              std::string_view root_dir) {
  if (is_absolute_any(raw_include)) {
    return true;
  }
  std::string rel_base = make_relative_display(base_dir, root_dir);
  int depth = 0;
  if (rel_base != "." && !is_absolute_any(rel_base)) {
    std::string norm_rel = normalize_slashes(rel_base);
    std::size_t pos = 0u;
    while (pos <= norm_rel.size()) {
      std::size_t slash = norm_rel.find('/', pos);
      std::string_view seg = (slash == std::string::npos)
                                 ? std::string_view(norm_rel).substr(pos)
                                 : std::string_view(norm_rel).substr(pos, slash - pos);
      if (seg == "..") {
        --depth;
      } else if (!seg.empty() && seg != ".") {
        ++depth;
      }
      if (slash == std::string::npos) {
        break;
      }
      pos = slash + 1u;
    }
  } else if (rel_base != "." && path_escapes_root(base_dir, root_dir)) {
    depth = -1;
  }

  std::string norm_inc = normalize_slashes(raw_include);
  std::size_t pos = 0u;
  while (pos <= norm_inc.size()) {
    std::size_t slash = norm_inc.find('/', pos);
    std::string_view seg = (slash == std::string::npos)
                               ? std::string_view(norm_inc).substr(pos)
                               : std::string_view(norm_inc).substr(pos, slash - pos);
    if (seg == "..") {
      --depth;
      if (depth < 0) {
        return true;
      }
    } else if (!seg.empty() && seg != ".") {
      ++depth;
    }
    if (slash == std::string::npos) {
      break;
    }
    pos = slash + 1u;
  }
  std::string joined = join_and_normalize(base_dir, raw_include);
  return path_escapes_root(joined, root_dir);
}

struct DirLookupResult {
  bool found = false;
  std::string resolved_path;
  bool case_mismatch = false;
  std::string expected_rel;
  std::string actual_rel;
};

class DirCache {
 public:
  DirLookupResult resolve(std::string_view base_dir, std::string_view raw_include) {
    DirLookupResult out;
    std::string norm_inc = normalize_slashes(raw_include);
    std::string cur = lexical_normalize(base_dir);
    std::vector<std::string> expected_parts;
    std::vector<std::string> actual_parts;

    std::size_t pos = 0u;
    while (pos <= norm_inc.size()) {
      std::size_t slash = norm_inc.find('/', pos);
      std::string_view seg = (slash == std::string::npos)
                                 ? std::string_view(norm_inc).substr(pos)
                                 : std::string_view(norm_inc).substr(pos, slash - pos);
      if (!seg.empty() && seg != ".") {
        if (seg == "..") {
          cur = parent_dir_of(cur);
          expected_parts.emplace_back("..");
          actual_parts.emplace_back("..");
        } else {
          const auto& entries = get_entries(cur);
          std::string exact;
          std::string icase;
          std::string seg_lower = to_lower_ascii(seg);
          for (const auto& name : entries) {
            if (name == seg) {
              exact = name;
              break;
            }
            if (icase.empty() && to_lower_ascii(name) == seg_lower) {
              icase = name;
            }
          }
          if (!exact.empty()) {
            cur = join_and_normalize(cur, exact);
            expected_parts.emplace_back(seg);
            actual_parts.push_back(exact);
          } else if (!icase.empty()) {
            out.case_mismatch = true;
            cur = join_and_normalize(cur, icase);
            expected_parts.emplace_back(seg);
            actual_parts.push_back(icase);
          } else {
            return out;
          }
        }
      }
      if (slash == std::string::npos) {
        break;
      }
      pos = slash + 1u;
    }

    std::error_code ec;
    if (!std::filesystem::is_regular_file(to_fs_path(cur), ec) || ec) {
      return DirLookupResult{};
    }
    out.found = true;
    out.resolved_path = cur;
    if (out.case_mismatch) {
      auto join_parts = [](const std::vector<std::string>& ps) {
        std::string s;
        for (std::size_t i = 0u; i < ps.size(); ++i) {
          if (i > 0u) {
            s.push_back('/');
          }
          s += ps[i];
        }
        return s;
      };
      out.expected_rel = join_parts(expected_parts);
      out.actual_rel = join_parts(actual_parts);
    }
    return out;
  }

 private:
  const std::vector<std::string>& get_entries(const std::string& dir) {
    std::string key = canonical_key(dir);
    auto it = cache_.find(key);
    if (it != cache_.end()) {
      return it->second;
    }
    std::vector<std::string> names;
    std::error_code ec;
    const auto fs = to_fs_path(dir);
    if (std::filesystem::is_directory(fs, ec) && !ec) {
      for (const auto& entry : std::filesystem::directory_iterator(
               fs, std::filesystem::directory_options::skip_permission_denied, ec)) {
        if (ec) {
          break;
        }
        names.push_back(from_fs_path(entry.path().filename()));
      }
    }
    auto [inserted, _] = cache_.emplace(std::move(key), std::move(names));
    return inserted->second;
  }

  std::unordered_map<std::string, std::vector<std::string>> cache_;
};

void emit_finding(AuditReport& report, const Policy& policy, std::string rule_id, Severity sev,
                  std::string message, std::string file, std::size_t line, std::size_t col,
                  std::string detail = {}) {
  if (policy.disabled_rules.contains(rule_id)) {
    ++report.suppressed_count;
    return;
  }
  report.findings.push_back(
      Finding{std::move(rule_id), sev, std::move(message), std::move(file), line, col,
              std::move(detail)});
}

void sort_findings(AuditReport& report) {
  std::sort(report.findings.begin(), report.findings.end(),
            [](const Finding& a, const Finding& b) {
              if (a.file != b.file) return a.file < b.file;
              if (a.line != b.line) return a.line < b.line;
              if (a.column != b.column) return a.column < b.column;
              if (a.rule_id != b.rule_id) return a.rule_id < b.rule_id;
              return a.message < b.message;
            });
}

std::string resolve_abs_dir(std::string_view p) {
  std::error_code ec;
  auto abs = std::filesystem::absolute(to_fs_path(p), ec);
  if (ec) {
    return lexical_normalize(p);
  }
  return lexical_normalize(from_fs_path(abs));
}

struct FileContext {
  std::string abs_path;
  std::string display_path;
  bool is_header = false;
  std::vector<std::string> search_dirs;
};

struct GraphBuildState {
  std::vector<std::string> node_display;
  std::vector<std::string> node_abs;
  std::unordered_map<std::string, std::size_t> key_to_node;
  std::vector<GraphEdge> edges;
  std::unordered_set<std::string> scanned_keys;
  std::unordered_set<std::string> guard_checked_keys;
  std::size_t headers_scanned = 0u;
  std::size_t files_scanned = 0u;

  std::size_t ensure_node(const std::string& abs_path, const std::string& root) {
    std::string k = canonical_key(abs_path);
    auto it = key_to_node.find(k);
    if (it != key_to_node.end()) {
      return it->second;
    }
    std::size_t idx = node_display.size();
    node_abs.push_back(abs_path);
    node_display.push_back(make_relative_display(abs_path, root));
    key_to_node.emplace(std::move(k), idx);
    return idx;
  }
};

void scan_file_graph(const std::vector<FileContext>& seed_files, const std::string& root,
                     const Policy& policy, AuditReport& report, GraphBuildState& state,
                     bool emit_header_rules, bool emit_portability_rules) {
  DirCache dir_cache;
  std::queue<FileContext> work;
  for (const auto& fc : seed_files) {
    work.push(fc);
  }

  while (!work.empty()) {
    FileContext cur = std::move(work.front());
    work.pop();

    std::string key = canonical_key(cur.abs_path);
    if (!state.scanned_keys.insert(key).second) {
      continue;
    }

    std::string content;
    if (!read_text_file(cur.abs_path, content)) {
      continue;
    }
    ++state.files_scanned;
    if (cur.is_header) {
      ++state.headers_scanned;
    }

    const std::size_t from_idx = state.ensure_node(cur.abs_path, root);
    const std::string disp = state.node_display[from_idx];
    const HeaderScanResult scan = scan_cpp_source(content, disp, cur.is_header);

    if (emit_header_rules && cur.is_header && state.guard_checked_keys.insert(key).second) {
      if (!scan.has_pragma_once && !scan.has_ifndef_guard) {
        emit_finding(report, policy, "CHG005", Severity::Warning,
                     "Header lacks #pragma once or balanced #ifndef/#define include guard",
                     disp, 1u, 1u);
      }
    }

    const std::string cur_dir = parent_dir_of(cur.abs_path);

    for (const auto& inc : scan.includes) {
      if (emit_portability_rules && inc.has_backslash) {
        emit_finding(report, policy, "CHG012", Severity::Note,
                     "Non-portable backslash separator in #include \"" + inc.raw_path + "\"",
                     disp, inc.line, inc.column, "Use '/' instead of '\\'");
      }

      if (emit_header_rules && is_absolute_any(inc.raw_path)) {
        emit_finding(report, policy, "CHG001", Severity::Error,
                     "Absolute path in #include directive: " + inc.raw_path, disp, inc.line,
                     inc.column, "CWE-22");
        continue;
      }

      // Check local escape for quoted includes or any include containing ".."
      bool has_dotdot = (normalize_slashes(inc.raw_path).find("..") != std::string::npos);
      if (!inc.is_system && has_dotdot && raw_include_escapes_root(inc.raw_path, cur_dir, root)) {
        if (emit_header_rules) {
          emit_finding(report, policy, "CHG001", Severity::Error,
                       "Root-escaping path traversal in #include: " + inc.raw_path, disp,
                       inc.line, inc.column, "CWE-22");
        }
        continue;
      }

      // Resolve include on disk: current directory first for quoted includes, then search dirs.
      DirLookupResult found;
      if (!inc.is_system) {
        found = dir_cache.resolve(cur_dir, inc.raw_path);
      }
      if (!found.found) {
        for (const auto& sd : cur.search_dirs) {
          if (has_dotdot && raw_include_escapes_root(inc.raw_path, sd, root)) {
            continue;
          }
          DirLookupResult candidate = dir_cache.resolve(sd, inc.raw_path);
          if (candidate.found) {
            found = std::move(candidate);
            break;
          }
        }
      }

      if (!found.found) {
        if (inc.is_system && has_dotdot && raw_include_escapes_root(inc.raw_path, cur_dir, root)) {
          if (emit_header_rules) {
            emit_finding(report, policy, "CHG001", Severity::Error,
                         "Root-escaping path traversal in #include: " + inc.raw_path, disp,
                         inc.line, inc.column, "CWE-22");
          }
        }
        continue;
      }

      if (path_escapes_root(found.resolved_path, root)) {
        if (emit_header_rules) {
          emit_finding(report, policy, "CHG001", Severity::Error,
                       "Resolved #include escapes project root: " + inc.raw_path, disp,
                       inc.line, inc.column, found.resolved_path);
        }
        continue;
      }

      if (emit_portability_rules && found.case_mismatch) {
        emit_finding(report, policy, "CHG012", Severity::Note,
                     "Filename case mismatch in #include \"" + inc.raw_path +
                         "\" (on disk: \"" + found.actual_rel + "\")",
                     disp, inc.line, inc.column,
                     "May fail on case-sensitive filesystems such as Linux");
      }

      const std::size_t to_idx = state.ensure_node(found.resolved_path, root);
      state.edges.push_back(GraphEdge{from_idx, to_idx, inc.line, inc.raw_path});

      FileContext next;
      next.abs_path = found.resolved_path;
      next.display_path = state.node_display[to_idx];
      next.is_header = is_header_extension(found.resolved_path);
      next.search_dirs = cur.search_dirs;
      work.push(std::move(next));
    }
  }
}

void evaluate_graph_rules(const GraphMetrics& g, const Policy& policy, AuditReport& report) {
  // CHG003: Circular include dependency cycles (Tarjan SCC).
  for (const auto& scc : g.cycle_sccs) {
    if (scc.empty()) {
      continue;
    }
    std::string chain;
    for (std::size_t i = 0u; i < scc.size(); ++i) {
      if (i > 0u) {
        chain += " <-> ";
      }
      chain += g.nodes[scc[i]];
    }
    if (scc.size() == 1u) {
      chain += " -> " + g.nodes[scc[0]];
    }
    const std::size_t rep = scc[0];
    std::size_t err_line = 1u;
    for (const auto& e : g.edges) {
      if (e.from == rep && std::find(scc.begin(), scc.end(), e.to) != scc.end()) {
        err_line = e.line;
        break;
      }
    }
    emit_finding(report, policy, "CHG003", Severity::Error,
                 "Circular #include dependency cycle (" + std::to_string(scc.size()) +
                     " node(s)): " + chain,
                 g.nodes[rep], err_line, 1u, "Tarjan SCC");
  }

  // CHG006: Transitive include amplification.
  for (std::size_t i = 0u; i < g.nodes.size(); ++i) {
    const bool over_count = g.transitive_counts[i] > policy.max_transitive_includes;
    const bool over_depth = g.max_depth_by_node[i] > policy.max_include_depth;
    if (over_count || over_depth) {
      std::ostringstream msg;
      msg << "Include amplification exceeds policy threshold (transitive="
          << g.transitive_counts[i] << "/" << policy.max_transitive_includes
          << ", depth=" << g.max_depth_by_node[i] << "/" << policy.max_include_depth << ")";
      emit_finding(report, policy, "CHG006", Severity::Warning, msg.str(), g.nodes[i], 1u, 1u);
    }
  }

  // CHG007: Forbidden cross-layer include boundary violation.
  for (const auto& e : g.edges) {
    const std::string& from_p = g.nodes[e.from];
    const std::string& to_p = g.nodes[e.to];
    for (const auto& rule : policy.forbidden_edges) {
      const std::string fp = normalize_prefix(rule.from_prefix);
      const std::string tp = normalize_prefix(rule.to_prefix);
      if (!fp.empty() && !tp.empty() && starts_with(from_p, fp) && starts_with(to_p, tp)) {
        std::string msg = "Forbidden cross-layer #include from '" + from_p + "' to '" + to_p + "'";
        if (!rule.reason.empty()) {
          msg += ": " + rule.reason;
        }
        emit_finding(report, policy, "CHG007", Severity::Error, std::move(msg), from_p, e.line, 1u,
                     fp + " -> " + tp);
      }
    }
  }
}

void evaluate_compdb_rules(const std::vector<CompileEntry>& entries, const std::string& root,
                           const std::string& compdb_display, const Policy& policy,
                           AuditReport& report) {
  std::unordered_map<std::string, std::size_t> seen_tus;
  std::unordered_map<std::string, std::string> seen_outputs;

  std::map<std::string, std::vector<std::string>> std_map;
  std::map<std::string, std::vector<std::string>> rt_map;
  std::map<std::string, std::vector<std::string>> idl_map;
  std::map<std::string, std::vector<std::string>> abi_map;
  std::map<std::string, std::vector<std::string>> rtti_map;
  std::map<std::string, std::vector<std::string>> exc_map;

  for (const auto& e : entries) {
    const std::string tu_disp = make_relative_display(e.resolved_file, root);
    const std::string tu_key = canonical_key(e.resolved_file);

    // CHG010: duplicate TU, missing source, conflicting output
    auto it_tu = seen_tus.find(tu_key);
    if (it_tu != seen_tus.end()) {
      emit_finding(report, policy, "CHG010", Severity::Warning,
                   "Duplicate translation unit entry in compile_commands.json (first seen at index " +
                       std::to_string(it_tu->second) + "): " + tu_disp,
                   compdb_display, 1u, 1u, "entry #" + std::to_string(e.index));
    } else {
      seen_tus.emplace(tu_key, e.index);
    }

    if (!policy.allow_missing_sources) {
      std::error_code ec;
      if (!std::filesystem::is_regular_file(to_fs_path(e.resolved_file), ec) || ec) {
        emit_finding(report, policy, "CHG010", Severity::Warning,
                     "Translation unit source file does not exist on disk: " + tu_disp,
                     compdb_display, 1u, 1u, "entry #" + std::to_string(e.index));
      }
    }

    if (!e.resolved_output.empty()) {
      std::string out_key = canonical_key(e.resolved_output);
      std::string out_disp = make_relative_display(e.resolved_output, root);
      auto it_out = seen_outputs.find(out_key);
      if (it_out != seen_outputs.end()) {
        emit_finding(report, policy, "CHG010", Severity::Warning,
                     "Conflicting output object path '" + out_disp + "' shared by '" +
                         it_out->second + "' and '" + tu_disp + "'",
                     compdb_display, 1u, 1u, "entry #" + std::to_string(e.index));
      } else {
        seen_outputs.emplace(std::move(out_key), tu_disp);
      }
    }

    // CHG002: Untrusted/relative/writable include search paths
    for (const auto& inc_arg : e.include_paths) {
      if (inc_arg.is_empty || is_untrusted_include_path(inc_arg.raw_value, policy)) {
        std::string shown = inc_arg.is_empty ? "<empty>" : inc_arg.raw_value;
        emit_finding(report, policy, "CHG002", Severity::Error,
                     "Untrusted or unsafe include search path '" + inc_arg.flag +
                         (inc_arg.is_empty ? "" : " " + shown) + "' for TU " + tu_disp,
                     compdb_display, 1u, 1u, "CWE-426");
      }
    }

    // Track ABI/standard maps for CHG004
    if (!e.cpp_std.empty()) std_map[e.cpp_std].push_back(tu_disp);
    if (!e.msvc_runtime.empty()) rt_map[e.msvc_runtime].push_back(tu_disp);
    if (!e.iterator_debug_level.empty()) idl_map[e.iterator_debug_level].push_back(tu_disp);
    if (!e.glibcxx_cxx11_abi.empty()) abi_map[e.glibcxx_cxx11_abi].push_back(tu_disp);
    if (!e.rtti_mode.empty()) rtti_map[e.rtti_mode].push_back(tu_disp);
    if (!e.exceptions_mode.empty()) exc_map[e.exceptions_mode].push_back(tu_disp);

    // CHG008: Missing hardening flags
    if (policy.require_hardening) {
      std::vector<std::string> missing;
      if (e.toolchain == ToolchainFlavor::Msvc) {
        if (e.has_msvc_gs_disabled || !e.has_msvc_gs) missing.emplace_back("/GS");
        if (!e.has_msvc_guard_cf) missing.emplace_back("/guard:cf");
        if (e.has_msvc_dynamicbase_disabled || !e.has_msvc_dynamicbase)
          missing.emplace_back("/DYNAMICBASE");
        if (e.has_msvc_nxcompat_disabled || !e.has_msvc_nxcompat)
          missing.emplace_back("/NXCOMPAT");
        if (!e.has_msvc_sdl) missing.emplace_back("/sdl");
      } else {
        if (e.has_stack_protector_disabled || !e.has_stack_protector_strong)
          missing.emplace_back("-fstack-protector-strong");
        if (e.has_fortify_disabled || !e.has_fortify_source)
          missing.emplace_back("-D_FORTIFY_SOURCE=2");
        if (!e.has_pie) missing.emplace_back("-fPIE");
      }
      if (!missing.empty()) {
        std::string list;
        for (std::size_t i = 0u; i < missing.size(); ++i) {
          if (i > 0u) list += ", ";
          list += missing[i];
        }
        emit_finding(report, policy, "CHG008", Severity::Warning,
                     "Missing compiler hardening flags for " + tu_disp + ": " + list,
                     compdb_display, 1u, 1u, "entry #" + std::to_string(e.index));
      }
    }

    // CHG009: Warning silencing or -O0/-Od + -DNDEBUG
    if (!e.warning_silencing_flags.empty()) {
      std::string list;
      for (std::size_t i = 0u; i < e.warning_silencing_flags.size(); ++i) {
        if (i > 0u) list += ", ";
        list += e.warning_silencing_flags[i];
      }
      emit_finding(report, policy, "CHG009", Severity::Warning,
                   "Warning-silencing diagnostic flags enabled for " + tu_disp + ": " + list,
                   compdb_display, 1u, 1u, "entry #" + std::to_string(e.index));
    }
    if (e.has_opt_none && e.has_ndebug) {
      emit_finding(report, policy, "CHG009", Severity::Warning,
                   "Unoptimized build (-O0 or /Od) combined with -DNDEBUG for " + tu_disp,
                   compdb_display, 1u, 1u, "entry #" + std::to_string(e.index));
    }

    // CHG011: Unsafe RPATH or shell metacharacters
    for (const auto& rp : e.rpath_args) {
      if (is_unsafe_rpath(rp.raw_value)) {
        std::string shown = rp.raw_value.empty() ? "<empty>" : rp.raw_value;
        emit_finding(report, policy, "CHG011", Severity::Warning,
                     "Unsafe RPATH entry '" + rp.flag + " " + shown + "' for " + tu_disp,
                     compdb_display, 1u, 1u, "CWE-426");
      }
    }
    for (const auto& hz : e.shell_hazards) {
      emit_finding(report, policy, "CHG011", Severity::Warning,
                   hz.reason + " ('" + hz.token + "') in command for " + tu_disp,
                   compdb_display, 1u, 1u, "CWE-78");
    }
  }

  auto check_abi_conflict = [&](const std::string& label,
                                const std::map<std::string, std::vector<std::string>>& m) {
    if (m.size() < 2u) {
      return;
    }
    std::ostringstream detail;
    bool first = true;
    for (const auto& [val, tus] : m) {
      if (!first) detail << " vs ";
      first = false;
      detail << val << " (" << tus.front()
             << (tus.size() > 1u ? " +" + std::to_string(tus.size() - 1u) : "") << ")";
    }
    emit_finding(report, policy, "CHG004", Severity::Error,
                 "Conflicting " + label + " across translation units: " + detail.str(),
                 compdb_display, 1u, 1u, "ABI mismatch");
  };

  check_abi_conflict("C++ standard (-std=/std:)", std_map);
  check_abi_conflict("MSVC runtime library (/MT vs /MD)", rt_map);
  check_abi_conflict("_ITERATOR_DEBUG_LEVEL", idl_map);
  check_abi_conflict("_GLIBCXX_USE_CXX11_ABI", abi_map);
  check_abi_conflict("RTTI mode", rtti_map);
  check_abi_conflict("exceptions mode", exc_map);
}

std::string finding_key(const Finding& f) {
  return f.rule_id + "\n" + f.file + "\n" + std::to_string(f.line) + "\n" + f.message;
}

std::string collect_abi_summary(const std::vector<CompileEntry>& entries) {
  std::set<std::string> stds, rts, idls, abis, rttis, excs;
  for (const auto& e : entries) {
    if (!e.cpp_std.empty()) stds.insert(e.cpp_std);
    if (!e.msvc_runtime.empty()) rts.insert(e.msvc_runtime);
    if (!e.iterator_debug_level.empty()) idls.insert(e.iterator_debug_level);
    if (!e.glibcxx_cxx11_abi.empty()) abis.insert(e.glibcxx_cxx11_abi);
    if (!e.rtti_mode.empty()) rttis.insert(e.rtti_mode);
    if (!e.exceptions_mode.empty()) excs.insert(e.exceptions_mode);
  }
  auto join = [](const std::set<std::string>& s) {
    std::string out;
    for (const auto& v : s) {
      if (!out.empty()) out += ",";
      out += v;
    }
    return out;
  };
  return "std=" + join(stds) + ";rt=" + join(rts) + ";idl=" + join(idls) +
         ";cxx11_abi=" + join(abis) + ";rtti=" + join(rttis) + ";exc=" + join(excs);
}

void write_file_strict(const std::filesystem::path& p, std::string_view content) {
  std::filesystem::create_directories(p.parent_path());
  std::ofstream out(p, std::ios::binary | std::ios::trunc);
  out.write(content.data(), static_cast<std::streamsize>(content.size()));
}

}  // namespace

AuditResult audit_compdb(const std::string& compdb_path, const std::string& root_override,
                         const Policy& policy) {
  AuditResult res;
  std::error_code ec;
  const std::filesystem::path fs_compdb = to_fs_path(compdb_path);
  if (!std::filesystem::exists(fs_compdb, ec) || ec) {
    res.error = "compile_commands file not found: " + compdb_path;
    return res;
  }

  std::string compdb_abs =
      lexical_normalize(from_fs_path(std::filesystem::absolute(fs_compdb, ec)));
  std::string root = root_override.empty() ? parent_dir_of(compdb_abs)
                                           : resolve_abs_dir(root_override);

  auto loaded = load_compdb_file(compdb_path, root);
  if (!loaded.ok) {
    res.error = loaded.error;
    return res;
  }

  AuditReport report;
  report.mode = "audit";
  report.target = make_relative_display(compdb_abs, root);
  report.root = root;
  report.tu_count = loaded.entries.size();

  const std::string compdb_disp = make_relative_display(compdb_abs, root);
  evaluate_compdb_rules(loaded.entries, root, compdb_disp, policy, report);

  std::vector<FileContext> seeds;
  seeds.reserve(loaded.entries.size());
  for (const auto& e : loaded.entries) {
    FileContext fc;
    fc.abs_path = e.resolved_file;
    fc.display_path = make_relative_display(e.resolved_file, root);
    fc.is_header = is_header_extension(e.resolved_file);
    for (const auto& inc_arg : e.include_paths) {
      if (inc_arg.is_empty) {
        continue;
      }
      if (is_untrusted_include_path(inc_arg.raw_value, policy) &&
          (inc_arg.raw_value == "." || inc_arg.raw_value == "..")) {
        continue;
      }
      std::string resolved_sd = is_absolute_any(inc_arg.raw_value)
                                    ? lexical_normalize(inc_arg.raw_value)
                                    : join_and_normalize(e.resolved_directory, inc_arg.raw_value);
      fc.search_dirs.push_back(std::move(resolved_sd));
    }
    seeds.push_back(std::move(fc));
  }

  GraphBuildState state;
  scan_file_graph(seeds, root, policy, report, state, true, true);
  report.files_scanned = state.files_scanned;
  report.headers_scanned = state.headers_scanned;
  report.graph = analyze_include_graph(std::move(state.node_display), std::move(state.edges));
  report.has_graph = true;

  evaluate_graph_rules(report.graph, policy, report);
  sort_findings(report);

  res.ok = true;
  res.report = std::move(report);
  return res;
}

AuditResult scan_headers_dir(const std::string& dir_path, const std::string& root_override,
                             const Policy& policy) {
  AuditResult res;
  std::error_code ec;
  const std::filesystem::path fs_dir = to_fs_path(dir_path);
  if (!std::filesystem::is_directory(fs_dir, ec) || ec) {
    res.error = "Directory does not exist or is not readable: " + dir_path;
    return res;
  }

  std::string abs_dir = resolve_abs_dir(dir_path);
  std::string root = root_override.empty() ? abs_dir : resolve_abs_dir(root_override);

  std::vector<std::string> all_dirs;
  std::vector<std::string> source_files;
  all_dirs.push_back(abs_dir);
  for (std::filesystem::recursive_directory_iterator it(
           fs_dir, std::filesystem::directory_options::skip_permission_denied, ec);
       it != std::filesystem::recursive_directory_iterator() && !ec; it.increment(ec)) {
    if (it->is_directory(ec)) {
      all_dirs.push_back(lexical_normalize(from_fs_path(it->path())));
    } else if (it->is_regular_file(ec)) {
      std::string p = lexical_normalize(from_fs_path(it->path()));
      if (is_cpp_source_ext(p)) {
        source_files.push_back(std::move(p));
      }
    }
  }
  std::sort(source_files.begin(), source_files.end());

  std::vector<FileContext> seeds;
  seeds.reserve(source_files.size());
  for (const auto& sf : source_files) {
    FileContext fc;
    fc.abs_path = sf;
    fc.display_path = make_relative_display(sf, root);
    fc.is_header = is_header_extension(sf);
    fc.search_dirs = all_dirs;
    seeds.push_back(std::move(fc));
  }

  AuditReport report;
  report.mode = "scan-headers";
  report.target = make_relative_display(abs_dir, root);
  report.root = root;

  GraphBuildState state;
  scan_file_graph(seeds, root, policy, report, state, true, true);
  report.files_scanned = state.files_scanned;
  report.headers_scanned = state.headers_scanned;
  report.graph = analyze_include_graph(std::move(state.node_display), std::move(state.edges));
  report.has_graph = true;

  evaluate_graph_rules(report.graph, policy, report);
  sort_findings(report);

  res.ok = true;
  res.report = std::move(report);
  return res;
}

AuditResult build_graph_report(const std::string& target_path, const std::string& root_override,
                               const Policy& policy) {
  std::error_code ec;
  const auto fs = to_fs_path(target_path);
  if (std::filesystem::is_directory(fs, ec) && !ec) {
    auto res = scan_headers_dir(target_path, root_override, policy);
    if (res.ok) res.report.mode = "graph";
    return res;
  }
  auto res = audit_compdb(target_path, root_override, policy);
  if (res.ok) res.report.mode = "graph";
  return res;
}

DiffResult diff_compdb(const std::string& base_path, const std::string& candidate_path,
                       const std::string& root_override, const Policy& policy) {
  DiffResult res;
  auto base_res = audit_compdb(base_path, root_override, policy);
  if (!base_res.ok) {
    res.error = "Base audit failed: " + base_res.error;
    return res;
  }
  auto cand_res = audit_compdb(candidate_path, root_override, policy);
  if (!cand_res.ok) {
    res.error = "Candidate audit failed: " + cand_res.error;
    return res;
  }

  std::string base_root = root_override.empty() ? parent_dir_of(resolve_abs_dir(base_path))
                                                : resolve_abs_dir(root_override);
  std::string cand_root = root_override.empty() ? parent_dir_of(resolve_abs_dir(candidate_path))
                                                : resolve_abs_dir(root_override);
  auto base_db = load_compdb_file(base_path, base_root);
  auto cand_db = load_compdb_file(candidate_path, cand_root);

  DiffReport diff;
  diff.base_path = normalize_slashes(base_path);
  diff.candidate_path = normalize_slashes(candidate_path);
  diff.base_total = base_res.report.findings.size();
  diff.candidate_total = cand_res.report.findings.size();
  diff.base_tu_count = base_res.report.tu_count;
  diff.candidate_tu_count = cand_res.report.tu_count;

  // Normalize file name when comparing compdb-level findings between two different filenames.
  std::string base_name = from_fs_path(to_fs_path(base_path).filename());
  std::string cand_name = from_fs_path(to_fs_path(candidate_path).filename());
  auto norm_key = [&](const Finding& f, const std::string& own_name) {
    Finding copy = f;
    if (copy.file == own_name) {
      copy.file = "<compile_commands.json>";
    }
    return finding_key(copy);
  };

  std::unordered_set<std::string> base_keys;
  for (const auto& f : base_res.report.findings) {
    base_keys.insert(norm_key(f, base_name));
  }
  std::unordered_set<std::string> cand_keys;
  for (const auto& f : cand_res.report.findings) {
    cand_keys.insert(norm_key(f, cand_name));
  }

  for (const auto& f : cand_res.report.findings) {
    if (!base_keys.contains(norm_key(f, cand_name))) {
      diff.new_findings.push_back(f);
    }
  }
  for (const auto& f : base_res.report.findings) {
    if (!cand_keys.contains(norm_key(f, base_name))) {
      diff.resolved_findings.push_back(f);
    }
  }

  if (base_db.ok && cand_db.ok) {
    const std::string bsum = collect_abi_summary(base_db.entries);
    const std::string csum = collect_abi_summary(cand_db.entries);
    if (bsum != csum) {
      diff.abi_drift.push_back("base[" + bsum + "] -> candidate[" + csum + "]");
    }
  }

  if (!diff.new_findings.empty()) {
    diff.verdict = "regressed";
  } else if (!diff.resolved_findings.empty()) {
    diff.verdict = "improved";
  } else if (diff.candidate_total == 0u) {
    diff.verdict = "clean";
  } else {
    diff.verdict = "unchanged";
  }

  res.ok = true;
  res.diff = std::move(diff);
  return res;
}

DemoResult run_demo() {
  DemoResult res;
  const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
  const std::filesystem::path temp_dir =
      std::filesystem::temp_directory_path() / ("chg_demo_" + std::to_string(stamp));

  struct Cleanup {
    std::filesystem::path dir;
    ~Cleanup() {
      std::error_code ec;
      std::filesystem::remove_all(dir, ec);
    }
  } cleanup{temp_dir};

  try {
    // Clean fixture
    const auto clean_dir = temp_dir / "clean";
    write_file_strict(clean_dir / "include" / "math.hpp",
                      "#pragma once\ninline int add(int a, int b) { return a + b; }\n");
    write_file_strict(clean_dir / "src" / "main.cpp",
                      "#include \"math.hpp\"\nint main() { return add(1, 2) - 3; }\n");
    write_file_strict(
        clean_dir / "compile_commands.json",
        R"([
  {
    "directory": ".",
    "file": "src/main.cpp",
    "output": "build/main.o",
    "arguments": ["g++", "-std=c++20", "-Wall", "-Wextra", "-O2", "-DNDEBUG", "-fstack-protector-strong", "-D_FORTIFY_SOURCE=2", "-fPIE", "-Iinclude", "-c", "src/main.cpp", "-o", "build/main.o"]
  }
]
)");

    // Adversarial fixture hitting all 12 rules CHG001..CHG012
    const auto vuln_dir = temp_dir / "vulnerable";
    write_file_strict(vuln_dir / "include" / "cycle_a.hpp",
                      "#pragma once\n#include \"cycle_b.hpp\"\n");
    write_file_strict(vuln_dir / "include" / "cycle_b.hpp",
                      "#pragma once\n#include \"cycle_a.hpp\"\n");
    write_file_strict(vuln_dir / "include" / "unguarded.hpp",
                      "struct MissingGuard { int x; };\n");
    write_file_strict(vuln_dir / "include" / "db" / "store.hpp",
                      "#pragma once\nstruct DbStore {};\n");
    write_file_strict(vuln_dir / "include" / "CaseHeader.hpp",
                      "#pragma once\nstruct Cased {};\n");
    for (int d = 0; d <= 9; ++d) {
      std::string body = "#pragma once\n";
      if (d < 9) {
        body += "#include \"d" + std::to_string(d + 1) + ".hpp\"\n";
      }
      write_file_strict(vuln_dir / "include" / ("d" + std::to_string(d) + ".hpp"), body);
    }
    write_file_strict(vuln_dir / "src" / "ui" / "view.cpp",
                      "#include \"db/store.hpp\"\n#include \"d0.hpp\"\n#include \"cycle_a.hpp\"\n"
                      "#include \"unguarded.hpp\"\n#include \"caseheader.hpp\"\n"
                      "#include \"../../../../etc/passwd\"\n#include \"sub\\missing.hpp\"\n");
    write_file_strict(vuln_dir / "src" / "dup.cpp", "int dup_fn() { return 0; }\n");
    write_file_strict(
        vuln_dir / "compile_commands.json",
        R"([
  {
    "directory": ".",
    "file": "src/ui/view.cpp",
    "output": "build/shared.o",
    "command": "g++ -std=c++20 -frtti -fexceptions -D_GLIBCXX_USE_CXX11_ABI=1 -I. -I/tmp -Iinclude -Wl,-rpath,. -c src/ui/view.cpp -o build/shared.o; echo demo"
  },
  {
    "directory": ".",
    "file": "src/dup.cpp",
    "output": "build/shared.o",
    "arguments": ["g++", "-std=c++17", "-fno-rtti", "-fno-exceptions", "-D_GLIBCXX_USE_CXX11_ABI=0", "-w", "-Wno-error", "-O0", "-DNDEBUG", "-Iinclude", "-c", "src/dup.cpp", "-o", "build/shared.o"]
  },
  {
    "directory": ".",
    "file": "src/dup.cpp",
    "output": "build/dup2.o",
    "arguments": ["g++", "-std=c++17", "-Iinclude", "-c", "src/dup.cpp", "-o", "build/dup2.o"]
  },
  {
    "directory": ".",
    "file": "src/missing.cpp",
    "output": "build/missing.o",
    "arguments": ["g++", "-std=c++17", "-Iinclude", "-c", "src/missing.cpp", "-o", "build/missing.o"]
  }
]
)");

    Policy policy;
    policy.forbidden_edges.push_back(
        ForbiddenEdge{"src/ui/", "include/db/", "UI layer must not depend on database layer"});

    auto clean_res = audit_compdb(from_fs_path(clean_dir / "compile_commands.json"),
                                  from_fs_path(clean_dir), policy);
    auto vuln_res = audit_compdb(from_fs_path(vuln_dir / "compile_commands.json"),
                                 from_fs_path(vuln_dir), policy);
    if (!clean_res.ok || !vuln_res.ok) {
      res.error = !clean_res.ok ? clean_res.error : vuln_res.error;
      return res;
    }

    std::set<std::string> hit_rules;
    for (const auto& f : vuln_res.report.findings) {
      hit_rules.insert(f.rule_id);
    }

    bool all_12 = true;
    for (const auto& r : all_rules()) {
      if (!hit_rules.contains(std::string(r.id))) {
        all_12 = false;
      }
    }

    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
    const bool temp_cleaned = !std::filesystem::exists(temp_dir, ec);

    const bool all_passed = clean_res.report.findings.empty() && all_12 && temp_cleaned;

    JsonValue::Object root;
    root.emplace_back("tool", JsonValue{std::string(kToolName)});
    root.emplace_back("version", JsonValue{std::string(kToolVersion)});
    root.emplace_back("all_passed", JsonValue{all_passed});
    root.emplace_back("clean_findings",
                      JsonValue{static_cast<std::int64_t>(clean_res.report.findings.size())});
    root.emplace_back("vulnerable_findings",
                      JsonValue{static_cast<std::int64_t>(vuln_res.report.findings.size())});
    root.emplace_back("rules_hit_count", JsonValue{static_cast<std::int64_t>(hit_rules.size())});
    root.emplace_back("temp_dir_cleaned", JsonValue{temp_cleaned});

    JsonValue::Array rules_arr;
    for (const auto& rid : hit_rules) {
      rules_arr.push_back(JsonValue{rid});
    }
    root.emplace_back("rules_hit", JsonValue{std::move(rules_arr)});

    res.ok = all_passed;
    res.json_output = json_stringify(JsonValue{std::move(root)}, true) + "\n";
    return res;
  } catch (const std::exception& ex) {
    res.error = std::string("Demo failed: ") + ex.what();
    return res;
  }
}

}  // namespace chg
