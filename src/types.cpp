#include "types.hpp"

#include "json.hpp"

namespace chg {

std::string_view severity_to_string(Severity sev) noexcept {
  switch (sev) {
    case Severity::Error: return "error";
    case Severity::Warning: return "warning";
    case Severity::Note: return "note";
  }
  return "warning";
}

std::string_view severity_to_sarif_level(Severity sev) noexcept {
  switch (sev) {
    case Severity::Error: return "error";
    case Severity::Warning: return "warning";
    case Severity::Note: return "note";
  }
  return "warning";
}

const std::vector<RuleMeta>& all_rules() noexcept {
  static const std::vector<RuleMeta> kRules = {
      {
          "CHG001",
          "IncludePathTraversal",
          Severity::Error,
          "CWE-22",
          "Absolute or root-escaping path traversal in #include directive",
          "Replace absolute or '..' root-escaping #include paths with project-relative paths resolved via explicit -I/-isystem directories.",
      },
      {
          "CHG002",
          "UntrustedIncludeSearchPath",
          Severity::Error,
          "CWE-426",
          "Untrusted, empty, relative dot, or writable temporary include search path",
          "Remove empty -I, '.', '..', './', '../', and world-writable temp directories from include search paths to prevent header hijacking.",
      },
      {
          "CHG003",
          "CircularIncludeCycle",
          Severity::Error,
          "CWE-674",
          "Circular #include dependency cycle detected via Tarjan SCC",
          "Break circular header dependencies using forward declarations, interface extraction, or moving shared types into a leaf header.",
      },
      {
          "CHG004",
          "StandardOrAbiMismatch",
          Severity::Error,
          "CWE-704",
          "Conflicting C++ standard or ABI flags across translation units",
          "Align -std=/std:, /MT vs /MD, _ITERATOR_DEBUG_LEVEL, _GLIBCXX_USE_CXX11_ABI, RTTI, and exception flags across all translation units.",
      },
      {
          "CHG005",
          "MissingIncludeGuard",
          Severity::Warning,
          "CWE-710",
          "Header file lacks a valid #pragma once or #ifndef/#define include guard",
          "Wrap the entire header in #ifndef/#define/#endif with a unique macro name or place #pragma once before any code.",
      },
      {
          "CHG006",
          "TransitiveIncludeAmplification",
          Severity::Warning,
          "CWE-400",
          "Transitive include count or include depth exceeds policy threshold",
          "Reduce transitive header fan-out by forward-declaring types and trimming unnecessary includes in widely included headers.",
      },
      {
          "CHG007",
          "ForbiddenLayerInclude",
          Severity::Error,
          "CWE-284",
          "Cross-layer #include violates policy forbidden_edges boundary",
          "Refactor dependencies to respect architectural layer boundaries defined in policy forbidden_edges.",
      },
      {
          "CHG008",
          "MissingHardeningFlags",
          Severity::Warning,
          "CWE-693",
          "Translation unit is missing recommended compiler hardening flags",
          "Enable stack protector, FORTIFY_SOURCE, and PIE on GCC/Clang, or /GS, /guard:cf, /DYNAMICBASE, /NXCOMPAT, and /sdl on MSVC.",
      },
      {
          "CHG009",
          "WarningSilencingOrDebugReleaseConflict",
          Severity::Warning,
          "CWE-1177",
          "Warning-silencing diagnostic flags or -O0/Od combined with -DNDEBUG",
          "Remove blanket warning suppression (-w, -Wno-error, /w, /wdXXXX) and avoid mixing unoptimized builds (-O0//Od) with -DNDEBUG.",
      },
      {
          "CHG010",
          "CompdbEntryHygiene",
          Severity::Warning,
          "CWE-710",
          "Duplicate translation unit, missing source file, or conflicting output path",
          "Regenerate compile_commands.json from the build system so each TU maps cleanly to an existing source and unique output object.",
      },
      {
          "CHG011",
          "UnsafeRpathOrShellMetachar",
          Severity::Warning,
          "CWE-78",
          "Unsafe RPATH entry or unquoted shell metacharacter in command string",
          "Avoid relative/writable RPATHs (-rpath,., $ORIGIN/..) and prefer structured arguments arrays without shell metacharacters.",
      },
      {
          "CHG012",
          "NonPortableIncludeSpelling",
          Severity::Note,
          "CWE-710",
          "Backslash path separator or filename case mismatch in #include directive",
          "Use forward slashes '/' and match exact on-disk filename casing so builds stay portable to case-sensitive filesystems.",
      },
  };
  return kRules;
}

const RuleMeta* find_rule(std::string_view rule_id) noexcept {
  for (const auto& rule : all_rules()) {
    if (rule.id == rule_id) {
      return &rule;
    }
  }
  return nullptr;
}

PolicyLoadResult parse_policy_json(std::string_view json_text) {
  PolicyLoadResult out;
  auto parsed = parse_json(json_text);
  if (!parsed.ok) {
    out.error = "Invalid policy JSON at line " + std::to_string(parsed.line) + ", col " +
                std::to_string(parsed.column) + ": " + parsed.error;
    return out;
  }
  if (!parsed.value.is_object()) {
    out.error = "Policy JSON root must be an object";
    return out;
  }

  Policy pol;
  const auto& obj = parsed.value.as_object();
  for (const auto& [key, val] : obj) {
    if (key == "max_transitive_includes") {
      if (!val.is_int() || val.as_int() < 0) {
        out.error = "Policy 'max_transitive_includes' must be a non-negative integer";
        return out;
      }
      pol.max_transitive_includes = static_cast<std::size_t>(val.as_int());
    } else if (key == "max_include_depth") {
      if (!val.is_int() || val.as_int() < 0) {
        out.error = "Policy 'max_include_depth' must be a non-negative integer";
        return out;
      }
      pol.max_include_depth = static_cast<std::size_t>(val.as_int());
    } else if (key == "require_hardening") {
      if (!val.is_bool()) {
        out.error = "Policy 'require_hardening' must be a boolean";
        return out;
      }
      pol.require_hardening = val.as_bool();
    } else if (key == "allow_missing_sources") {
      if (!val.is_bool()) {
        out.error = "Policy 'allow_missing_sources' must be a boolean";
        return out;
      }
      pol.allow_missing_sources = val.as_bool();
    } else if (key == "disabled_rules") {
      if (!val.is_array()) {
        out.error = "Policy 'disabled_rules' must be an array of rule ID strings";
        return out;
      }
      for (const auto& item : val.as_array()) {
        if (!item.is_string()) {
          out.error = "Policy 'disabled_rules' elements must be strings";
          return out;
        }
        pol.disabled_rules.insert(item.as_string());
      }
    } else if (key == "extra_untrusted_paths") {
      if (!val.is_array()) {
        out.error = "Policy 'extra_untrusted_paths' must be an array of strings";
        return out;
      }
      for (const auto& item : val.as_array()) {
        if (!item.is_string()) {
          out.error = "Policy 'extra_untrusted_paths' elements must be strings";
          return out;
        }
        pol.extra_untrusted_paths.push_back(item.as_string());
      }
    } else if (key == "forbidden_edges") {
      if (!val.is_array()) {
        out.error = "Policy 'forbidden_edges' must be an array of objects";
        return out;
      }
      for (const auto& item : val.as_array()) {
        if (!item.is_object()) {
          out.error = "Each 'forbidden_edges' entry must be an object";
          return out;
        }
        const auto* from = item.find("from");
        const auto* to = item.find("to");
        const auto* reason = item.find("reason");
        if (!from || !from->is_string() || !to || !to->is_string()) {
          out.error = "Each 'forbidden_edges' entry requires string fields 'from' and 'to'";
          return out;
        }
        ForbiddenEdge edge;
        edge.from_prefix = from->as_string();
        edge.to_prefix = to->as_string();
        if (reason != nullptr) {
          if (!reason->is_string()) {
            out.error = "Optional 'reason' in 'forbidden_edges' must be a string";
            return out;
          }
          edge.reason = reason->as_string();
        }
        pol.forbidden_edges.push_back(std::move(edge));
      }
    } else {
      out.error = "Unknown policy field: " + key;
      return out;
    }
  }

  out.ok = true;
  out.policy = std::move(pol);
  return out;
}

PolicyLoadResult load_policy_file(const std::string& path) {
  auto parsed = parse_json_file(path);
  if (!parsed.ok) {
    PolicyLoadResult out;
    out.error = "Failed to load policy '" + path + "': " + parsed.error;
    return out;
  }
  return parse_policy_json(json_stringify(parsed.value, false));
}

std::size_t AuditReport::count_by_severity(Severity sev) const noexcept {
  std::size_t n = 0u;
  for (const auto& f : findings) {
    if (f.severity == sev) {
      ++n;
    }
  }
  return n;
}

bool DiffReport::has_new_error() const noexcept {
  for (const auto& f : new_findings) {
    if (f.severity == Severity::Error) {
      return true;
    }
  }
  return false;
}

}  // namespace chg
