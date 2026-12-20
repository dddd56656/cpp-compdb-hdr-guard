#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <vector>

#include "json.hpp"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <sys/wait.h>
#include <unistd.h>
#endif

#ifndef CHG_SOURCE_DIR
#define CHG_SOURCE_DIR "."
#endif

#ifndef CHG_CLI_BIN
#define CHG_CLI_BIN "./chg"
#endif

namespace {

struct ProcResult {
  int exit_code = -1;
  std::string output;
};

#ifdef _WIN32
std::string win_quote(const std::string& s) {
  if (s.find_first_of(" \t\"") == std::string::npos && !s.empty()) {
    return s;
  }
  std::string out = "\"";
  std::size_t backslashes = 0u;
  for (char c : s) {
    if (c == '\\') {
      ++backslashes;
    } else if (c == '"') {
      out.append(backslashes * 2u + 1u, '\\');
      out.push_back('"');
      backslashes = 0u;
    } else {
      out.append(backslashes, '\\');
      backslashes = 0u;
      out.push_back(c);
    }
  }
  out.append(backslashes * 2u, '\\');
  out.push_back('"');
  return out;
}

ProcResult run_proc(const std::vector<std::string>& args) {
  ProcResult res;
  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.bInheritHandle = TRUE;
  HANDLE read_pipe = nullptr;
  HANDLE write_pipe = nullptr;
  if (!CreatePipe(&read_pipe, &write_pipe, &sa, 0)) {
    return res;
  }
  SetHandleInformation(read_pipe, HANDLE_FLAG_INHERIT, 0);

  STARTUPINFOA si{};
  si.cb = sizeof(si);
  si.dwFlags = STARTF_USESTDHANDLES;
  si.hStdOutput = write_pipe;
  si.hStdError = write_pipe;
  si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

  std::string cmdline;
  for (std::size_t i = 0u; i < args.size(); ++i) {
    if (i > 0u) cmdline.push_back(' ');
    cmdline += win_quote(args[i]);
  }

  PROCESS_INFORMATION pi{};
  BOOL ok = CreateProcessA(nullptr, cmdline.data(), nullptr, nullptr, TRUE, 0, nullptr, nullptr,
                           &si, &pi);
  CloseHandle(write_pipe);
  if (!ok) {
    CloseHandle(read_pipe);
    return res;
  }

  char buf[4096];
  DWORD bytes_read = 0;
  while (ReadFile(read_pipe, buf, sizeof(buf), &bytes_read, nullptr) && bytes_read > 0) {
    res.output.append(buf, static_cast<std::size_t>(bytes_read));
  }
  CloseHandle(read_pipe);

  WaitForSingleObject(pi.hProcess, INFINITE);
  DWORD code = 0;
  GetExitCodeProcess(pi.hProcess, &code);
  res.exit_code = static_cast<int>(code);
  CloseHandle(pi.hProcess);
  CloseHandle(pi.hThread);
  return res;
}
#else
ProcResult run_proc(const std::vector<std::string>& args) {
  ProcResult res;
  int pipefd[2];
  if (pipe(pipefd) != 0) {
    return res;
  }
  pid_t pid = fork();
  if (pid < 0) {
    close(pipefd[0]);
    close(pipefd[1]);
    return res;
  }
  if (pid == 0) {
    dup2(pipefd[1], STDOUT_FILENO);
    dup2(pipefd[1], STDERR_FILENO);
    close(pipefd[0]);
    close(pipefd[1]);
    std::vector<char*> argv;
    argv.reserve(args.size() + 1u);
    for (const auto& a : args) {
      argv.push_back(const_cast<char*>(a.c_str()));
    }
    argv.push_back(nullptr);
    execv(argv[0], argv.data());
    _exit(127);
  }
  close(pipefd[1]);
  char buf[4096];
  ssize_t n = 0;
  while ((n = read(pipefd[0], buf, sizeof(buf))) > 0) {
    res.output.append(buf, static_cast<std::size_t>(n));
  }
  close(pipefd[0]);
  int status = 0;
  waitpid(pid, &status, 0);
  if (WIFEXITED(status)) {
    res.exit_code = WEXITSTATUS(status);
  }
  return res;
}
#endif

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const char* msg, int line) {
  if (cond) {
    ++g_passed;
  } else {
    ++g_failed;
    std::cerr << "SMOKE FAIL [line " << line << "]: " << msg << "\n";
  }
}

#define CHECK(cond, msg) check((cond), (msg), __LINE__)

}  // namespace

int main() {
  const std::string bin = CHG_CLI_BIN;
  const std::filesystem::path src_dir = CHG_SOURCE_DIR;
  const std::string policy = (src_dir / "examples" / "policy.json").string();
  const std::string clean_db = (src_dir / "examples" / "clean" / "compile_commands.json").string();
  const std::string vuln_db =
      (src_dir / "examples" / "vulnerable" / "compile_commands.json").string();
  const std::string vuln_dir = (src_dir / "examples" / "vulnerable").string();

  // 1. --version
  auto ver = run_proc({bin, "--version"});
  CHECK(ver.exit_code == 0, "--version exit 0");
  CHECK(ver.output.find("chg 0.1.0") != std::string::npos, "--version output");

  // 2. rules --format json
  auto rules = run_proc({bin, "rules", "--format", "json"});
  CHECK(rules.exit_code == 0, "rules json exit 0");
  auto rjson = chg::parse_json(rules.output);
  CHECK(rjson.ok && rjson.value.find("rules")->as_array().size() == 12u, "rules has 12 entries");

  // 3. demo --format json
  auto demo = run_proc({bin, "demo", "--format", "json"});
  CHECK(demo.exit_code == 0, "demo exit 0");
  auto djson = chg::parse_json(demo.output);
  CHECK(djson.ok && djson.value.find("all_passed")->as_bool(), "demo all_passed");

  // 4. audit clean --strict -> exit 0
  auto clean = run_proc({bin, "audit", clean_db, "--policy", policy, "--format", "json", "--strict"});
  CHECK(clean.exit_code == 0, "audit clean --strict exit 0");
  auto cjson = chg::parse_json(clean.output);
  CHECK(cjson.ok && cjson.value.find("summary")->find("total")->as_int() == 0, "clean 0 findings");

  // 5. audit vulnerable --policy --format json --strict -> exit 2, hits all 12 rules
  auto vuln = run_proc({bin, "audit", vuln_db, "--policy", policy, "--format", "json", "--strict"});
  CHECK(vuln.exit_code == 2, "audit vulnerable exit 2");
  auto vjson = chg::parse_json(vuln.output);
  CHECK(vjson.ok, "vulnerable json valid");
  if (vjson.ok) {
    std::set<std::string> hit;
    for (const auto& f : vjson.value.find("findings")->as_array()) {
      hit.insert(f.find("rule_id")->as_string());
    }
    CHECK(hit.size() == 12u, "vulnerable json hits all 12 rules CHG001..CHG012");
  }

  // 6. audit vulnerable --policy --format sarif --strict -> exit 2, valid SARIF 2.1.0
  auto sarif =
      run_proc({bin, "audit", vuln_db, "--policy", policy, "--format", "sarif", "--strict"});
  CHECK(sarif.exit_code == 2, "audit vulnerable sarif exit 2");
  auto sjson = chg::parse_json(sarif.output);
  CHECK(sjson.ok && sjson.value.find("version")->as_string() == "2.1.0", "sarif version 2.1.0");
  if (sjson.ok) {
    const auto& run0 = sjson.value.find("runs")->as_array()[0];
    CHECK(run0.find("tool")->find("driver")->find("rules")->as_array().size() == 12u,
          "sarif has 12 rules");
    std::set<std::string> s_hit;
    for (const auto& r : run0.find("results")->as_array()) {
      s_hit.insert(r.find("ruleId")->as_string());
    }
    CHECK(s_hit.size() == 12u, "sarif hits all 12 rules");
  }

  // 7. audit vulnerable --format md
  auto md = run_proc({bin, "audit", vuln_db, "--policy", policy, "--format", "md"});
  CHECK(md.exit_code == 2, "audit vulnerable md exit 2");
  CHECK(md.output.find("CHG001") != std::string::npos, "md contains CHG001");

  // 8. scan-headers vulnerable
  auto sh = run_proc({bin, "scan-headers", vuln_dir, "--policy", policy, "--format", "json", "--strict"});
  CHECK(sh.exit_code == 2, "scan-headers vulnerable exit 2");

  // 9. graph vulnerable
  auto gr = run_proc({bin, "graph", vuln_db, "--format", "json"});
  CHECK(gr.exit_code == 0, "graph exit 0");
  auto gjson = chg::parse_json(gr.output);
  CHECK(gjson.ok && gjson.value.find("graph")->find("cycle_count")->as_int() >= 1,
        "graph detects cycle");

  // 10. diff-compdb clean -> vulnerable -> exit 2 regressed
  auto diff = run_proc({bin, "diff-compdb", clean_db, vuln_db, "--policy", policy, "--format", "json", "--strict"});
  CHECK(diff.exit_code == 2, "diff-compdb regressed exit 2");
  auto dfjson = chg::parse_json(diff.output);
  CHECK(dfjson.ok && dfjson.value.find("verdict")->as_string() == "regressed",
        "diff verdict regressed");

  // 11. missing / malformed inputs -> exit 1
  auto miss = run_proc({bin, "audit", (src_dir / "does_not_exist.json").string()});
  CHECK(miss.exit_code == 1, "missing file exit 1");

  const auto tmp_bad = std::filesystem::temp_directory_path() / "chg_bad_smoke.json";
  {
    std::ofstream out(tmp_bad, std::ios::binary | std::ios::trunc);
    out << R"([{"directory": ".", "directory": "."}])";
  }
  auto mal = run_proc({bin, "audit", tmp_bad.string()});
  std::error_code ec;
  std::filesystem::remove(tmp_bad, ec);
  CHECK(mal.exit_code == 1, "malformed duplicate-key json exit 1");

  std::cout << "chg_cli_smoke: passed=" << g_passed << " failed=" << g_failed << "\n";
  return g_failed == 0 ? 0 : 1;
}
