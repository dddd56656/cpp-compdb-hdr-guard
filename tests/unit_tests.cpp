#include <cassert>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <set>
#include <string>
#include <vector>

#include "auditor.hpp"
#include "compdb.hpp"
#include "graph.hpp"
#include "json.hpp"
#include "lexer.hpp"
#include "report.hpp"
#include "types.hpp"

namespace {

int g_passed = 0;
int g_failed = 0;

void expect_true(bool cond, const char* expr, int line) {
  if (cond) {
    ++g_passed;
  } else {
    ++g_failed;
    std::cerr << "FAIL [line " << line << "]: " << expr << "\n";
  }
}

#define EXPECT(cond) expect_true((cond), #cond, __LINE__)

void test_json_parser() {
  auto ok = chg::parse_json("{\"a\": 1, \"b\": [true, false, null, -3.5e2], \"s\": \"\\u4e2d\\u6587\\ud83d\\ude00\"}");
  EXPECT(ok.ok);
  EXPECT(ok.value.is_object());
  EXPECT(ok.value.find("a") != nullptr && ok.value.find("a")->as_int() == 1);
  EXPECT(ok.value.find("s") != nullptr && ok.value.find("s")->as_string().size() == 10u);

  // Duplicate key rejected
  auto dup = chg::parse_json(R"({"k": 1, "k": 2})");
  EXPECT(!dup.ok);

  // Trailing token rejected
  auto trail = chg::parse_json(R"({"k": 1} extra)");
  EXPECT(!trail.ok);

  // Trailing comma rejected
  auto comma = chg::parse_json(R"([1, 2,])");
  EXPECT(!comma.ok);

  // Leading zero rejected
  auto lz = chg::parse_json(R"([01])");
  EXPECT(!lz.ok);

  // Unescaped control char rejected
  std::string ctrl = "\"a";
  ctrl.push_back('\n');
  ctrl += "b\"";
  EXPECT(!chg::parse_json(ctrl).ok);

  // UTF-8 BOM rejected
  std::string bom = "\xEF\xBB\xBF{}";
  EXPECT(!chg::parse_json(bom).ok);

  // Invalid UTF-8 rejected
  std::string bad_utf8 = "\"\xC0\xAF\"";
  EXPECT(!chg::parse_json(bad_utf8).ok);

  // Unpaired high surrogate rejected
  EXPECT(!chg::parse_json("\"\\ud800\"").ok);

  // Lone low surrogate rejected
  EXPECT(!chg::parse_json("\"\\udc00\"").ok);

  // Bounded depth
  chg::JsonLimits lim;
  lim.max_depth = 8u;
  std::string deep(12u, '[');
  deep.append(12u, ']');
  EXPECT(!chg::parse_json(deep, lim).ok);

  // Bounded size
  chg::JsonLimits slim;
  slim.max_bytes = 10u;
  EXPECT(!chg::parse_json(R"({"hello":"world"})", slim).ok);

  // Round-trip stringify
  auto rt = chg::parse_json(chg::json_stringify(ok.value, false));
  EXPECT(rt.ok);
  EXPECT(rt.value.find("s")->as_string() == ok.value.find("s")->as_string());
}

void test_lexer_scanner() {
  const std::string src = R"cpp(// #include "in_line_comment.hpp"
/*
#include "in_block_comment.hpp"
*/
#pragma once
const char* s1 = "#include \"in_string.hpp\"";
const char c = '\'';
int n = 1'000'000;
const char* raw = R"delim(
#include "in_raw_string.hpp"
)delim";
const char* u8raw = u8R"x(#include "in_u8_raw.hpp")x";
#in\
clude "real_cont.hpp"
#include "sub\back.hpp"
#include <vector>
)cpp";
  auto res = chg::scan_cpp_source(src, "test.hpp", true);
  EXPECT(res.has_pragma_once);
  EXPECT(res.includes.size() == 3u);
  if (res.includes.size() == 3u) {
    EXPECT(res.includes[0].raw_path == "real_cont.hpp");
    EXPECT(res.includes[0].line == 13u);
    EXPECT(!res.includes[0].is_system);
    EXPECT(res.includes[1].raw_path == "sub\\back.hpp");
    EXPECT(res.includes[1].has_backslash);
    EXPECT(res.includes[2].raw_path == "vector");
    EXPECT(res.includes[2].is_system);
  }

  // Classic balanced #ifndef/#define guard
  auto g_ok = chg::scan_cpp_source(
      "/* leading comment */\n#ifndef FOO_HPP\n#define FOO_HPP\nint x;\n#endif\n",
      "foo.hpp", true);
  EXPECT(g_ok.has_ifndef_guard);
  EXPECT(g_ok.guard_macro == "FOO_HPP");

  // #if !defined(BAR_HPP)
  auto g_if = chg::scan_cpp_source(
      "#if !defined(BAR_HPP)\n#define BAR_HPP\n#if 1\nint y;\n#endif\n#endif\n",
      "bar.hpp", true);
  EXPECT(g_if.has_ifndef_guard);
  EXPECT(g_if.guard_macro == "BAR_HPP");

  // Guard closed early before trailing code -> invalid
  auto g_trail = chg::scan_cpp_source(
      "#ifndef BAD_HPP\n#define BAD_HPP\n#endif\nint trailing;\n",
      "bad.hpp", true);
  EXPECT(!g_trail.has_ifndef_guard);
  EXPECT(!g_trail.has_pragma_once);

  // Guard with #else at depth 1 -> invalid
  auto g_else = chg::scan_cpp_source(
      "#ifndef ELSE_HPP\n#define ELSE_HPP\n#else\nint alt;\n#endif\n",
      "else.hpp", true);
  EXPECT(!g_else.has_ifndef_guard);

  // Mismatched macro name -> invalid
  auto g_mis = chg::scan_cpp_source(
      "#ifndef ONE_HPP\n#define TWO_HPP\nint x;\n#endif\n",
      "mis.hpp", true);
  EXPECT(!g_mis.has_ifndef_guard);
}

void test_command_tokenizer() {
  // Windows path preservation and quoting
  auto win = chg::tokenize_command(
      R"("C:\Program Files\MSVC\cl.exe" /std:c++20 /Iinclude /DMSG=\"hi\" /c src\main.cpp)",
      true);
  EXPECT(win.ok);
  EXPECT(win.hazards.empty());
  EXPECT(win.args.size() == 6u);
  if (win.args.size() == 6u) {
    EXPECT(win.args[0] == R"(C:\Program Files\MSVC\cl.exe)");
    EXPECT(win.args[3] == R"(/DMSG="hi")");
    EXPECT(win.args[4] == "/c");
    EXPECT(win.args[5] == R"(src\main.cpp)");
  }

  // POSIX quotes suppress ';' and '|' hazards inside single quotes
  auto pos_safe = chg::tokenize_command(R"(g++ -DSEP='a;b|c' -c main.cpp)", false);
  EXPECT(pos_safe.ok);
  EXPECT(pos_safe.hazards.empty());
  EXPECT(pos_safe.args.size() == 4u);

  // Shell hazards detected outside quotes and inside double quotes (` and $())
  auto haz = chg::tokenize_command(R"cmd(g++ -DFOO="$(id)" -c main.cpp; echo pwned | cat && true)cmd", false);
  EXPECT(haz.ok);
  EXPECT(haz.hazards.size() >= 4u);

  auto bt = chg::tokenize_command(R"(g++ -DBAR="`whoami`" -c main.cpp)", false);
  EXPECT(bt.ok);
  EXPECT(!bt.hazards.empty());

  // Unterminated quote rejected
  auto bad = chg::tokenize_command(R"(g++ -c "main.cpp)", false);
  EXPECT(!bad.ok);
}

void test_graph_tarjan_and_depth() {
  // Diamond: 0 -> 1, 0 -> 2, 1 -> 3, 2 -> 3
  auto diamond = chg::analyze_include_graph(
      {"a.hpp", "b.hpp", "c.hpp", "d.hpp"},
      {{0, 1, 1, "b.hpp"}, {0, 2, 2, "c.hpp"}, {1, 3, 1, "d.hpp"}, {2, 3, 1, "d.hpp"}});
  EXPECT(diamond.cycle_sccs.empty());
  EXPECT(diamond.transitive_counts[0] == 3u);
  EXPECT(diamond.max_depth_by_node[0] == 2u);
  EXPECT(diamond.fan_in[3] == 2u);
  EXPECT(diamond.fan_out[0] == 2u);

  // 3-node cycle + self-loop
  auto cyc = chg::analyze_include_graph(
      {"x.hpp", "y.hpp", "z.hpp", "self.hpp"},
      {{0, 1, 1, "y.hpp"}, {1, 2, 1, "z.hpp"}, {2, 0, 1, "x.hpp"}, {3, 3, 1, "self.hpp"}});
  EXPECT(cyc.cycle_sccs.size() == 2u);
  EXPECT(cyc.cycle_sccs[0].size() == 3u);
  EXPECT(cyc.cycle_sccs[1].size() == 1u);

  // Deep 5000-node chain (must not overflow call stack)
  constexpr std::size_t kChain = 5000u;
  std::vector<std::string> nodes;
  std::vector<chg::GraphEdge> edges;
  nodes.reserve(kChain);
  edges.reserve(kChain - 1u);
  for (std::size_t i = 0u; i < kChain; ++i) {
    nodes.push_back("n" + std::to_string(i) + ".hpp");
    if (i + 1u < kChain) {
      edges.push_back(chg::GraphEdge{i, i + 1u, 1u, "next.hpp"});
    }
  }
  auto deep = chg::analyze_include_graph(std::move(nodes), std::move(edges));
  EXPECT(deep.cycle_sccs.empty());
  EXPECT(deep.max_depth == kChain - 1u);
  EXPECT(deep.transitive_counts[0] == kChain - 1u);
}

void test_compdb_msvc_abi_and_paths() {
  const std::string msvc_db = R"([
    {
      "directory": "C:/repo",
      "file": "src/a.cpp",
      "arguments": ["cl.exe", "/std:c++20", "/MT", "/D_ITERATOR_DEBUG_LEVEL=0", "/GR", "/EHsc", "/GS", "/guard:cf", "/DYNAMICBASE", "/NXCOMPAT", "/sdl", "/Iinclude", "/c", "src/a.cpp"]
    },
    {
      "directory": "C:/repo",
      "file": "src/b.cpp",
      "arguments": ["cl.exe", "/std:c++17", "/MD", "/D_ITERATOR_DEBUG_LEVEL=2", "/GR-", "/EHs-", "/GS-", "/wd4996", "/Od", "/DNDEBUG", "/I.", "/IC:\\Temp", "/c", "src/b.cpp"]
    }
  ])";
  auto loaded = chg::parse_compdb_json(msvc_db, "C:/repo");
  EXPECT(loaded.ok);
  EXPECT(loaded.entries.size() == 2u);
  if (loaded.entries.size() == 2u) {
    const auto& a = loaded.entries[0];
    const auto& b = loaded.entries[1];
    EXPECT(a.toolchain == chg::ToolchainFlavor::Msvc);
    EXPECT(a.cpp_std == "c++20");
    EXPECT(a.msvc_runtime == "/MT");
    EXPECT(a.has_msvc_gs && a.has_msvc_guard_cf && a.has_msvc_sdl);
    EXPECT(b.cpp_std == "c++17");
    EXPECT(b.msvc_runtime == "/MD");
    EXPECT(b.iterator_debug_level == "2");
    EXPECT(b.has_msvc_gs_disabled);
    EXPECT(b.has_opt_none && b.has_ndebug);
    EXPECT(b.warning_silencing_flags.size() == 1u);
    EXPECT(b.include_paths.size() == 2u);
  }

  chg::Policy pol;
  EXPECT(chg::is_untrusted_include_path("", pol));
  EXPECT(chg::is_untrusted_include_path(".", pol));
  EXPECT(chg::is_untrusted_include_path("..", pol));
  EXPECT(chg::is_untrusted_include_path("../ext", pol));
  EXPECT(chg::is_untrusted_include_path("/tmp", pol));
  EXPECT(chg::is_untrusted_include_path("/var/tmp/sub", pol));
  EXPECT(chg::is_untrusted_include_path("C:\\Temp", pol));
  EXPECT(!chg::is_untrusted_include_path("include", pol));

  EXPECT(chg::is_unsafe_rpath("."));
  EXPECT(chg::is_unsafe_rpath("$ORIGIN/.."));
  EXPECT(chg::is_unsafe_rpath("/tmp/lib"));
  EXPECT(!chg::is_unsafe_rpath("$ORIGIN/lib"));
  EXPECT(!chg::is_unsafe_rpath("/opt/app/lib"));

  EXPECT(chg::is_absolute_any("/etc/passwd"));
  EXPECT(chg::is_absolute_any("C:\\Windows\\System32"));
  EXPECT(chg::is_absolute_any("\\\\server\\share\\a.h"));
  EXPECT(chg::path_escapes_root("/etc/passwd", "/home/proj"));
  EXPECT(!chg::path_escapes_root("/home/proj/include/a.hpp", "/home/proj"));
}

void test_policy_parser() {
  auto ok = chg::parse_policy_json(
      R"({"max_transitive_includes": 15, "max_include_depth": 6, "require_hardening": false, "allow_missing_sources": true, "disabled_rules": ["CHG012"], "forbidden_edges": [{"from": "src/ui/", "to": "include/db/", "reason": "no direct db"}]})");
  EXPECT(ok.ok);
  EXPECT(ok.policy.max_transitive_includes == 15u);
  EXPECT(ok.policy.max_include_depth == 6u);
  EXPECT(!ok.policy.require_hardening);
  EXPECT(ok.policy.allow_missing_sources);
  EXPECT(ok.policy.disabled_rules.contains("CHG012"));
  EXPECT(ok.policy.forbidden_edges.size() == 1u);

  EXPECT(!chg::parse_policy_json(R"({"unknown_key": 1})").ok);
  EXPECT(!chg::parse_policy_json(R"({"max_include_depth": -1})").ok);
  EXPECT(!chg::parse_policy_json(R"({"forbidden_edges": [{"from": "a"}]})").ok);
}

void test_demo_and_sarif() {
  auto demo = chg::run_demo();
  EXPECT(demo.ok);
  auto parsed = chg::parse_json(demo.json_output);
  EXPECT(parsed.ok);
  if (parsed.ok) {
    EXPECT(parsed.value.find("all_passed")->as_bool());
    EXPECT(parsed.value.find("rules_hit_count")->as_int() == 12);
    EXPECT(parsed.value.find("clean_findings")->as_int() == 0);
    EXPECT(parsed.value.find("temp_dir_cleaned")->as_bool());
  }

  chg::AuditReport empty_rep;
  empty_rep.mode = "audit";
  empty_rep.target = "compile_commands.json";
  auto sarif = chg::parse_json(chg::format_report_sarif(empty_rep));
  EXPECT(sarif.ok);
  EXPECT(sarif.value.find("version")->as_string() == "2.1.0");
  EXPECT(sarif.value.find("runs")->as_array()[0].find("tool")->find("driver")->find("rules")->as_array().size() == 12u);
}

}  // namespace

int main() {
  test_json_parser();
  test_lexer_scanner();
  test_command_tokenizer();
  test_graph_tarjan_and_depth();
  test_compdb_msvc_abi_and_paths();
  test_policy_parser();
  test_demo_and_sarif();

  std::cout << "chg_unit_tests: passed=" << g_passed << " failed=" << g_failed << "\n";
  return g_failed == 0 ? 0 : 1;
}
