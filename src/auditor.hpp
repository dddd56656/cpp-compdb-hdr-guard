#pragma once

#include <string>

#include "types.hpp"

namespace chg {

struct AuditResult {
  bool ok = false;
  AuditReport report;
  std::string error;
};

struct DiffResult {
  bool ok = false;
  DiffReport diff;
  std::string error;
};

struct DemoResult {
  bool ok = false;
  std::string json_output;
  std::string error;
};

AuditResult audit_compdb(const std::string& compdb_path, const std::string& root_override,
                         const Policy& policy);
AuditResult scan_headers_dir(const std::string& dir_path, const std::string& root_override,
                             const Policy& policy);
AuditResult build_graph_report(const std::string& target_path, const std::string& root_override,
                               const Policy& policy);
DiffResult diff_compdb(const std::string& base_path, const std::string& candidate_path,
                       const std::string& root_override, const Policy& policy);
DemoResult run_demo();

}  // namespace chg
