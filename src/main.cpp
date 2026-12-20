#include <iostream>
#include <string>
#include <string_view>

#include "auditor.hpp"
#include "report.hpp"
#include "types.hpp"

namespace {

void print_usage(std::ostream& os) {
  os << "chg " << chg::kToolVersion
     << " - Offline C++20 compile_commands.json & #include graph auditor\n\n"
     << "Usage:\n"
     << "  chg --version\n"
     << "  chg rules [--format json|text]\n"
     << "  chg audit <compile_commands.json> [--root <dir>] [--policy <policy.json>] [--format json|md|sarif] [--strict]\n"
     << "  chg scan-headers <dir> [--root <dir>] [--policy <policy.json>] [--format json|md|sarif] [--strict]\n"
     << "  chg graph <compile_commands.json|dir> [--root <dir>] [--format json]\n"
     << "  chg diff-compdb <base.json> <candidate.json> [--root <dir>] [--policy <policy.json>] [--format json|md] [--strict]\n"
     << "  chg demo [--format json]\n";
}

bool require_value(int argc, char** argv, int& i, std::string& out, std::string_view flag) {
  if (i + 1 >= argc) {
    std::cerr << "Error: missing value for option " << flag << "\n";
    return false;
  }
  out = argv[++i];
  return true;
}

int emit_audit_report(const chg::AuditReport& report, const std::string& format, bool strict) {
  if (format == "json") {
    std::cout << chg::format_report_json(report);
  } else if (format == "md") {
    std::cout << chg::format_report_md(report);
  } else if (format == "sarif") {
    std::cout << chg::format_report_sarif(report);
  } else {
    std::cerr << "Error: unsupported format '" << format << "' (expected json, md, or sarif)\n";
    return 1;
  }
  if (report.has_error() || (strict && !report.findings.empty())) {
    return 2;
  }
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    print_usage(std::cerr);
    return 1;
  }

  const std::string cmd = argv[1];
  if (cmd == "--version" || cmd == "-V") {
    std::cout << chg::kToolName << " " << chg::kToolVersion << "\n";
    return 0;
  }
  if (cmd == "--help" || cmd == "-h") {
    print_usage(std::cout);
    return 0;
  }

  if (cmd == "rules") {
    std::string format = "text";
    for (int i = 2; i < argc; ++i) {
      std::string_view arg = argv[i];
      if (arg == "--format") {
        if (!require_value(argc, argv, i, format, arg)) return 1;
      } else {
        std::cerr << "Error: unknown option for rules: " << arg << "\n";
        return 1;
      }
    }
    if (format == "json") {
      std::cout << chg::format_rules_json();
    } else if (format == "text") {
      std::cout << chg::format_rules_text();
    } else {
      std::cerr << "Error: unsupported format '" << format << "' (expected json or text)\n";
      return 1;
    }
    return 0;
  }

  if (cmd == "audit" || cmd == "scan-headers") {
    if (argc < 3) {
      std::cerr << "Error: " << cmd << " requires a target path\n";
      return 1;
    }
    const std::string target = argv[2];
    std::string root;
    std::string policy_path;
    std::string format = "json";
    bool strict = false;
    for (int i = 3; i < argc; ++i) {
      std::string_view arg = argv[i];
      if (arg == "--root") {
        if (!require_value(argc, argv, i, root, arg)) return 1;
      } else if (arg == "--policy") {
        if (!require_value(argc, argv, i, policy_path, arg)) return 1;
      } else if (arg == "--format") {
        if (!require_value(argc, argv, i, format, arg)) return 1;
      } else if (arg == "--strict") {
        strict = true;
      } else {
        std::cerr << "Error: unknown option: " << arg << "\n";
        return 1;
      }
    }
    chg::Policy policy;
    if (!policy_path.empty()) {
      auto pol_res = chg::load_policy_file(policy_path);
      if (!pol_res.ok) {
        std::cerr << "Error: " << pol_res.error << "\n";
        return 1;
      }
      policy = std::move(pol_res.policy);
    }
    auto res = (cmd == "audit") ? chg::audit_compdb(target, root, policy)
                                : chg::scan_headers_dir(target, root, policy);
    if (!res.ok) {
      std::cerr << "Error: " << res.error << "\n";
      return 1;
    }
    return emit_audit_report(res.report, format, strict);
  }

  if (cmd == "graph") {
    if (argc < 3) {
      std::cerr << "Error: graph requires a compile_commands.json or directory path\n";
      return 1;
    }
    const std::string target = argv[2];
    std::string root;
    std::string format = "json";
    for (int i = 3; i < argc; ++i) {
      std::string_view arg = argv[i];
      if (arg == "--root") {
        if (!require_value(argc, argv, i, root, arg)) return 1;
      } else if (arg == "--format") {
        if (!require_value(argc, argv, i, format, arg)) return 1;
      } else {
        std::cerr << "Error: unknown option: " << arg << "\n";
        return 1;
      }
    }
    if (format != "json") {
      std::cerr << "Error: graph currently supports only --format json\n";
      return 1;
    }
    chg::Policy policy;
    auto res = chg::build_graph_report(target, root, policy);
    if (!res.ok) {
      std::cerr << "Error: " << res.error << "\n";
      return 1;
    }
    std::cout << chg::format_graph_json(res.report);
    return 0;
  }

  if (cmd == "diff-compdb") {
    if (argc < 4) {
      std::cerr << "Error: diff-compdb requires <base.json> <candidate.json>\n";
      return 1;
    }
    const std::string base_path = argv[2];
    const std::string cand_path = argv[3];
    std::string root;
    std::string policy_path;
    std::string format = "json";
    bool strict = false;
    for (int i = 4; i < argc; ++i) {
      std::string_view arg = argv[i];
      if (arg == "--root") {
        if (!require_value(argc, argv, i, root, arg)) return 1;
      } else if (arg == "--policy") {
        if (!require_value(argc, argv, i, policy_path, arg)) return 1;
      } else if (arg == "--format") {
        if (!require_value(argc, argv, i, format, arg)) return 1;
      } else if (arg == "--strict") {
        strict = true;
      } else {
        std::cerr << "Error: unknown option: " << arg << "\n";
        return 1;
      }
    }
    chg::Policy policy;
    if (!policy_path.empty()) {
      auto pol_res = chg::load_policy_file(policy_path);
      if (!pol_res.ok) {
        std::cerr << "Error: " << pol_res.error << "\n";
        return 1;
      }
      policy = std::move(pol_res.policy);
    }
    auto res = chg::diff_compdb(base_path, cand_path, root, policy);
    if (!res.ok) {
      std::cerr << "Error: " << res.error << "\n";
      return 1;
    }
    if (format == "json") {
      std::cout << chg::format_diff_json(res.diff);
    } else if (format == "md") {
      std::cout << chg::format_diff_md(res.diff);
    } else {
      std::cerr << "Error: unsupported format '" << format << "' (expected json or md)\n";
      return 1;
    }
    if (res.diff.has_new_error() || res.diff.verdict == "regressed" ||
        (strict && !res.diff.new_findings.empty())) {
      return 2;
    }
    return 0;
  }

  if (cmd == "demo") {
    std::string format = "json";
    for (int i = 2; i < argc; ++i) {
      std::string_view arg = argv[i];
      if (arg == "--format") {
        if (!require_value(argc, argv, i, format, arg)) return 1;
      } else {
        std::cerr << "Error: unknown option for demo: " << arg << "\n";
        return 1;
      }
    }
    if (format != "json") {
      std::cerr << "Error: demo supports only --format json\n";
      return 1;
    }
    auto res = chg::run_demo();
    if (!res.ok) {
      if (!res.json_output.empty()) {
        std::cout << res.json_output;
      }
      if (!res.error.empty()) {
        std::cerr << "Error: " << res.error << "\n";
      }
      return 1;
    }
    std::cout << res.json_output;
    return 0;
  }

  std::cerr << "Error: unknown subcommand '" << cmd << "'\n";
  print_usage(std::cerr);
  return 1;
}
