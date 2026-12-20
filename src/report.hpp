#pragma once

#include <string>

#include "types.hpp"

namespace chg {

std::string format_rules_json();
std::string format_rules_text();

std::string format_report_json(const AuditReport& report);
std::string format_report_md(const AuditReport& report);
std::string format_report_sarif(const AuditReport& report);
std::string format_graph_json(const AuditReport& report);

std::string format_diff_json(const DiffReport& diff);
std::string format_diff_md(const DiffReport& diff);

}  // namespace chg
