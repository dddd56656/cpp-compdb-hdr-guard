#include "report.hpp"

#include <sstream>

#include "json.hpp"

namespace chg {
namespace {

JsonValue make_str(std::string_view s) { return JsonValue{std::string(s)}; }
JsonValue make_int(std::size_t v) { return JsonValue{static_cast<std::int64_t>(v)}; }

JsonValue finding_to_json(const Finding& f) {
  JsonValue::Object obj;
  obj.emplace_back("rule_id", make_str(f.rule_id));
  obj.emplace_back("severity", make_str(severity_to_string(f.severity)));
  obj.emplace_back("message", make_str(f.message));
  obj.emplace_back("file", make_str(f.file));
  obj.emplace_back("line", make_int(f.line));
  obj.emplace_back("column", make_int(f.column));
  if (!f.detail.empty()) {
    obj.emplace_back("detail", make_str(f.detail));
  }
  return JsonValue{std::move(obj)};
}

JsonValue graph_to_json(const GraphMetrics& g) {
  JsonValue::Object obj;
  obj.emplace_back("node_count", make_int(g.nodes.size()));
  obj.emplace_back("edge_count", make_int(g.edges.size()));
  obj.emplace_back("cycle_count", make_int(g.cycle_sccs.size()));
  obj.emplace_back("max_depth", make_int(g.max_depth));
  obj.emplace_back("max_transitive_includes", make_int(g.max_transitive));

  JsonValue::Array cycles_arr;
  for (const auto& scc : g.cycle_sccs) {
    JsonValue::Array c;
    for (std::size_t idx : scc) {
      c.push_back(make_str(g.nodes[idx]));
    }
    cycles_arr.push_back(JsonValue{std::move(c)});
  }
  obj.emplace_back("cycles", JsonValue{std::move(cycles_arr)});

  JsonValue::Array nodes_arr;
  for (std::size_t i = 0u; i < g.nodes.size(); ++i) {
    JsonValue::Object nobj;
    nobj.emplace_back("path", make_str(g.nodes[i]));
    nobj.emplace_back("fan_in", make_int(g.fan_in[i]));
    nobj.emplace_back("fan_out", make_int(g.fan_out[i]));
    nobj.emplace_back("transitive_includes", make_int(g.transitive_counts[i]));
    nobj.emplace_back("max_depth", make_int(g.max_depth_by_node[i]));
    nodes_arr.push_back(JsonValue{std::move(nobj)});
  }
  obj.emplace_back("nodes", JsonValue{std::move(nodes_arr)});

  JsonValue::Array edges_arr;
  for (const auto& e : g.edges) {
    JsonValue::Object eobj;
    eobj.emplace_back("from", make_str(g.nodes[e.from]));
    eobj.emplace_back("to", make_str(g.nodes[e.to]));
    eobj.emplace_back("line", make_int(e.line));
    eobj.emplace_back("raw_include", make_str(e.raw_include));
    edges_arr.push_back(JsonValue{std::move(eobj)});
  }
  obj.emplace_back("edges", JsonValue{std::move(edges_arr)});
  return JsonValue{std::move(obj)};
}

}  // namespace

std::string format_rules_json() {
  JsonValue::Object root;
  root.emplace_back("tool", make_str(kToolName));
  root.emplace_back("version", make_str(kToolVersion));
  JsonValue::Array rules_arr;
  for (const auto& r : all_rules()) {
    JsonValue::Object obj;
    obj.emplace_back("id", make_str(r.id));
    obj.emplace_back("name", make_str(r.name));
    obj.emplace_back("severity", make_str(severity_to_string(r.severity)));
    obj.emplace_back("cwe", make_str(r.cwe));
    obj.emplace_back("description", make_str(r.short_description));
    obj.emplace_back("help", make_str(r.help));
    rules_arr.push_back(JsonValue{std::move(obj)});
  }
  root.emplace_back("rules", JsonValue{std::move(rules_arr)});
  return json_stringify(JsonValue{std::move(root)}, true) + "\n";
}

std::string format_rules_text() {
  std::ostringstream oss;
  for (const auto& r : all_rules()) {
    oss << r.id << " [" << severity_to_string(r.severity) << "] (" << r.cwe << ") "
        << r.short_description << "\n";
  }
  return oss.str();
}

std::string format_report_json(const AuditReport& report) {
  JsonValue::Object root;
  root.emplace_back("schema_version", make_str("1.0"));
  root.emplace_back("tool", make_str(kToolName));
  root.emplace_back("version", make_str(kToolVersion));
  root.emplace_back("mode", make_str(report.mode));
  root.emplace_back("target", make_str(report.target));
  root.emplace_back("root", make_str(report.root));

  JsonValue::Object summary;
  summary.emplace_back("total", make_int(report.findings.size()));
  summary.emplace_back("error", make_int(report.count_by_severity(Severity::Error)));
  summary.emplace_back("warning", make_int(report.count_by_severity(Severity::Warning)));
  summary.emplace_back("note", make_int(report.count_by_severity(Severity::Note)));
  summary.emplace_back("suppressed", make_int(report.suppressed_count));
  summary.emplace_back("files_scanned", make_int(report.files_scanned));
  summary.emplace_back("tu_count", make_int(report.tu_count));
  summary.emplace_back("headers_scanned", make_int(report.headers_scanned));
  root.emplace_back("summary", JsonValue{std::move(summary)});

  JsonValue::Array findings_arr;
  findings_arr.reserve(report.findings.size());
  for (const auto& f : report.findings) {
    findings_arr.push_back(finding_to_json(f));
  }
  root.emplace_back("findings", JsonValue{std::move(findings_arr)});

  if (report.has_graph) {
    JsonValue::Object metrics;
    metrics.emplace_back("node_count", make_int(report.graph.nodes.size()));
    metrics.emplace_back("edge_count", make_int(report.graph.edges.size()));
    metrics.emplace_back("cycle_count", make_int(report.graph.cycle_sccs.size()));
    metrics.emplace_back("max_depth", make_int(report.graph.max_depth));
    metrics.emplace_back("max_transitive_includes", make_int(report.graph.max_transitive));
    root.emplace_back("graph_summary", JsonValue{std::move(metrics)});
  }

  return json_stringify(JsonValue{std::move(root)}, true) + "\n";
}

std::string format_report_md(const AuditReport& report) {
  std::ostringstream oss;
  oss << "# chg Audit Report (" << report.mode << ")\n\n";
  oss << "- Target: `" << report.target << "`\n";
  oss << "- Translation units: " << report.tu_count << "\n";
  oss << "- Headers scanned: " << report.headers_scanned << "\n";
  oss << "- Findings: " << report.findings.size()
      << " (error=" << report.count_by_severity(Severity::Error)
      << ", warning=" << report.count_by_severity(Severity::Warning)
      << ", note=" << report.count_by_severity(Severity::Note)
      << ", suppressed=" << report.suppressed_count << ")\n\n";
  if (report.has_graph) {
    oss << "- Graph: " << report.graph.nodes.size() << " nodes, "
        << report.graph.edges.size() << " edges, "
        << report.graph.cycle_sccs.size() << " cycle(s), "
        << "max depth " << report.graph.max_depth << ", "
        << "max transitive " << report.graph.max_transitive << "\n\n";
  }
  if (report.findings.empty()) {
    oss << "No findings.\n";
    return oss.str();
  }
  oss << "| Rule | Severity | Location | Message |\n";
  oss << "| --- | --- | --- | --- |\n";
  for (const auto& f : report.findings) {
    oss << "| " << f.rule_id << " | " << severity_to_string(f.severity) << " | `"
        << f.file << ":" << f.line << ":" << f.column << "` | " << f.message << " |\n";
  }
  return oss.str();
}

std::string format_report_sarif(const AuditReport& report) {
  JsonValue::Object driver;
  driver.emplace_back("name", make_str(kToolName));
  driver.emplace_back("version", make_str(kToolVersion));
  driver.emplace_back("informationUri", make_str(kInfoUri));

  JsonValue::Array rules_arr;
  for (const auto& r : all_rules()) {
    JsonValue::Object robj;
    robj.emplace_back("id", make_str(r.id));
    robj.emplace_back("name", make_str(r.name));
    JsonValue::Object short_desc;
    short_desc.emplace_back("text", make_str(r.short_description));
    robj.emplace_back("shortDescription", JsonValue{std::move(short_desc)});
    JsonValue::Object help_obj;
    help_obj.emplace_back("text", make_str(r.help));
    robj.emplace_back("help", JsonValue{std::move(help_obj)});
    JsonValue::Object def_cfg;
    def_cfg.emplace_back("level", make_str(severity_to_sarif_level(r.severity)));
    robj.emplace_back("defaultConfiguration", JsonValue{std::move(def_cfg)});
    JsonValue::Object props;
    JsonValue::Array tags;
    tags.push_back(make_str("security"));
    tags.push_back(make_str("cpp"));
    if (!r.cwe.empty()) {
      tags.push_back(make_str(r.cwe));
    }
    props.emplace_back("tags", JsonValue{std::move(tags)});
    robj.emplace_back("properties", JsonValue{std::move(props)});
    rules_arr.push_back(JsonValue{std::move(robj)});
  }
  driver.emplace_back("rules", JsonValue{std::move(rules_arr)});

  JsonValue::Array results_arr;
  for (const auto& f : report.findings) {
    JsonValue::Object res;
    res.emplace_back("ruleId", make_str(f.rule_id));
    res.emplace_back("level", make_str(severity_to_sarif_level(f.severity)));
    JsonValue::Object msg;
    msg.emplace_back("text", make_str(f.detail.empty() ? f.message : (f.message + " (" + f.detail + ")")));
    res.emplace_back("message", JsonValue{std::move(msg)});

    JsonValue::Object artifact_loc;
    artifact_loc.emplace_back("uri", make_str(f.file));
    JsonValue::Object region;
    region.emplace_back("startLine", make_int(f.line > 0u ? f.line : 1u));
    region.emplace_back("startColumn", make_int(f.column > 0u ? f.column : 1u));
    JsonValue::Object phys;
    phys.emplace_back("artifactLocation", JsonValue{std::move(artifact_loc)});
    phys.emplace_back("region", JsonValue{std::move(region)});
    JsonValue::Object loc;
    loc.emplace_back("physicalLocation", JsonValue{std::move(phys)});
    JsonValue::Array locs;
    locs.push_back(JsonValue{std::move(loc)});
    res.emplace_back("locations", JsonValue{std::move(locs)});
    results_arr.push_back(JsonValue{std::move(res)});
  }

  JsonValue::Object tool;
  tool.emplace_back("driver", JsonValue{std::move(driver)});
  JsonValue::Object run;
  run.emplace_back("tool", JsonValue{std::move(tool)});
  run.emplace_back("results", JsonValue{std::move(results_arr)});
  JsonValue::Array runs;
  runs.push_back(JsonValue{std::move(run)});

  JsonValue::Object sarif;
  sarif.emplace_back("$schema", make_str("https://json.schemastore.org/sarif-2.1.0.json"));
  sarif.emplace_back("version", make_str("2.1.0"));
  sarif.emplace_back("runs", JsonValue{std::move(runs)});
  return json_stringify(JsonValue{std::move(sarif)}, true) + "\n";
}

std::string format_graph_json(const AuditReport& report) {
  JsonValue::Object root;
  root.emplace_back("schema_version", make_str("1.0"));
  root.emplace_back("tool", make_str(kToolName));
  root.emplace_back("version", make_str(kToolVersion));
  root.emplace_back("target", make_str(report.target));
  root.emplace_back("root", make_str(report.root));
  root.emplace_back("graph", graph_to_json(report.graph));
  return json_stringify(JsonValue{std::move(root)}, true) + "\n";
}

std::string format_diff_json(const DiffReport& diff) {
  JsonValue::Object root;
  root.emplace_back("schema_version", make_str("1.0"));
  root.emplace_back("tool", make_str(kToolName));
  root.emplace_back("version", make_str(kToolVersion));
  root.emplace_back("base", make_str(diff.base_path));
  root.emplace_back("candidate", make_str(diff.candidate_path));
  root.emplace_back("verdict", make_str(diff.verdict));

  JsonValue::Object summary;
  summary.emplace_back("base_total", make_int(diff.base_total));
  summary.emplace_back("candidate_total", make_int(diff.candidate_total));
  summary.emplace_back("base_tu_count", make_int(diff.base_tu_count));
  summary.emplace_back("candidate_tu_count", make_int(diff.candidate_tu_count));
  summary.emplace_back("new_count", make_int(diff.new_findings.size()));
  summary.emplace_back("resolved_count", make_int(diff.resolved_findings.size()));
  root.emplace_back("summary", JsonValue{std::move(summary)});

  JsonValue::Array drift_arr;
  for (const auto& d : diff.abi_drift) {
    drift_arr.push_back(make_str(d));
  }
  root.emplace_back("abi_drift", JsonValue{std::move(drift_arr)});

  JsonValue::Array new_arr;
  for (const auto& f : diff.new_findings) {
    new_arr.push_back(finding_to_json(f));
  }
  root.emplace_back("new_findings", JsonValue{std::move(new_arr)});

  JsonValue::Array res_arr;
  for (const auto& f : diff.resolved_findings) {
    res_arr.push_back(finding_to_json(f));
  }
  root.emplace_back("resolved_findings", JsonValue{std::move(res_arr)});

  return json_stringify(JsonValue{std::move(root)}, true) + "\n";
}

std::string format_diff_md(const DiffReport& diff) {
  std::ostringstream oss;
  oss << "# chg compile_commands Diff\n\n";
  oss << "- Verdict: **" << diff.verdict << "**\n";
  oss << "- Base findings: " << diff.base_total << " (TUs: " << diff.base_tu_count << ")\n";
  oss << "- Candidate findings: " << diff.candidate_total << " (TUs: " << diff.candidate_tu_count << ")\n";
  oss << "- New: " << diff.new_findings.size() << ", Resolved: " << diff.resolved_findings.size() << "\n\n";
  if (!diff.abi_drift.empty()) {
    oss << "## ABI / Standard Drift\n\n";
    for (const auto& d : diff.abi_drift) {
      oss << "- " << d << "\n";
    }
    oss << "\n";
  }
  if (!diff.new_findings.empty()) {
    oss << "## New Findings\n\n";
    for (const auto& f : diff.new_findings) {
      oss << "- `" << f.rule_id << "` [" << severity_to_string(f.severity) << "] `"
          << f.file << ":" << f.line << "` " << f.message << "\n";
    }
  }
  return oss.str();
}

}  // namespace chg
