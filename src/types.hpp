#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace chg {

inline constexpr std::string_view kToolName = "chg";
inline constexpr std::string_view kToolVersion = "0.1.0";
inline constexpr std::string_view kInfoUri = "https://github.com/dddd56656/cpp-compdb-hdr-guard";

enum class Severity {
  Error,
  Warning,
  Note,
};

std::string_view severity_to_string(Severity sev) noexcept;
std::string_view severity_to_sarif_level(Severity sev) noexcept;

struct RuleMeta {
  std::string_view id;
  std::string_view name;
  Severity severity;
  std::string_view cwe;
  std::string_view short_description;
  std::string_view help;
};

const std::vector<RuleMeta>& all_rules() noexcept;
const RuleMeta* find_rule(std::string_view rule_id) noexcept;

struct ForbiddenEdge {
  std::string from_prefix;
  std::string to_prefix;
  std::string reason;
};

struct Policy {
  std::size_t max_transitive_includes = 20u;
  std::size_t max_include_depth = 8u;
  bool require_hardening = true;
  bool allow_missing_sources = false;
  std::vector<ForbiddenEdge> forbidden_edges;
  std::unordered_set<std::string> disabled_rules;
  std::vector<std::string> extra_untrusted_paths;
};

struct PolicyLoadResult {
  bool ok = false;
  Policy policy;
  std::string error;
};

PolicyLoadResult parse_policy_json(std::string_view json_text);
PolicyLoadResult load_policy_file(const std::string& path);

struct Finding {
  std::string rule_id;
  Severity severity = Severity::Warning;
  std::string message;
  std::string file;
  std::size_t line = 1u;
  std::size_t column = 1u;
  std::string detail;
};

struct IncludeDirective {
  std::string raw_path;
  bool is_system = false;
  bool is_include_next = false;
  bool has_backslash = false;
  std::size_t line = 1u;
  std::size_t column = 1u;
};

struct HeaderScanResult {
  std::string path;
  bool is_header = false;
  bool has_pragma_once = false;
  bool has_ifndef_guard = false;
  std::string guard_macro;
  std::vector<IncludeDirective> includes;
};

struct IncludePathArg {
  std::string raw_value;
  std::string flag;
  bool is_empty = false;
};

struct RpathArg {
  std::string raw_value;
  std::string flag;
};

struct ShellHazard {
  std::string token;
  std::string reason;
};

enum class ToolchainFlavor {
  Unknown,
  GccClang,
  Msvc,
};

struct CompileEntry {
  std::size_t index = 0u;
  std::string directory;
  std::string file;
  std::string resolved_directory;
  std::string resolved_file;
  std::string output;
  std::string resolved_output;
  bool has_arguments = false;
  bool has_command = false;
  std::string raw_command;
  std::vector<std::string> args;
  ToolchainFlavor toolchain = ToolchainFlavor::Unknown;

  std::vector<IncludePathArg> include_paths;
  std::string cpp_std;
  std::string msvc_runtime;
  std::string iterator_debug_level;
  std::string glibcxx_cxx11_abi;
  std::string rtti_mode;
  std::string exceptions_mode;

  bool has_opt_none = false;
  bool has_ndebug = false;
  std::vector<std::string> warning_silencing_flags;

  bool has_stack_protector_strong = false;
  bool has_stack_protector_disabled = false;
  bool has_fortify_source = false;
  bool has_fortify_disabled = false;
  bool has_pie = false;
  bool has_msvc_gs = false;
  bool has_msvc_gs_disabled = false;
  bool has_msvc_guard_cf = false;
  bool has_msvc_dynamicbase = false;
  bool has_msvc_dynamicbase_disabled = false;
  bool has_msvc_nxcompat = false;
  bool has_msvc_nxcompat_disabled = false;
  bool has_msvc_sdl = false;

  std::vector<RpathArg> rpath_args;
  std::vector<ShellHazard> shell_hazards;
};

struct GraphEdge {
  std::size_t from = 0u;
  std::size_t to = 0u;
  std::size_t line = 1u;
  std::string raw_include;
};

struct GraphMetrics {
  std::vector<std::string> nodes;
  std::vector<GraphEdge> edges;
  std::vector<std::vector<std::size_t>> cycle_sccs;
  std::vector<std::size_t> fan_in;
  std::vector<std::size_t> fan_out;
  std::vector<std::size_t> transitive_counts;
  std::vector<std::size_t> max_depth_by_node;
  std::size_t max_depth = 0u;
  std::size_t max_transitive = 0u;
};

struct AuditReport {
  std::string mode;
  std::string target;
  std::string root;
  std::size_t files_scanned = 0u;
  std::size_t tu_count = 0u;
  std::size_t headers_scanned = 0u;
  std::size_t suppressed_count = 0u;
  std::vector<Finding> findings;
  GraphMetrics graph;
  bool has_graph = false;

  std::size_t count_by_severity(Severity sev) const noexcept;
  bool has_error() const noexcept { return count_by_severity(Severity::Error) > 0u; }
};

struct DiffReport {
  std::string base_path;
  std::string candidate_path;
  std::string verdict;
  std::size_t base_total = 0u;
  std::size_t candidate_total = 0u;
  std::size_t base_tu_count = 0u;
  std::size_t candidate_tu_count = 0u;
  std::vector<Finding> new_findings;
  std::vector<Finding> resolved_findings;
  std::vector<std::string> abi_drift;
  bool has_new_error() const noexcept;
};

}  // namespace chg
