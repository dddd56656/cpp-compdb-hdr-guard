#include "lexer.hpp"

#include <algorithm>
#include <cctype>

namespace chg {
namespace {

struct LogicalChar {
  char ch = '\0';
  std::size_t line = 1u;
  std::size_t col = 1u;
};

bool is_ident_start(char c) noexcept {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
}

bool is_ident_char(char c) noexcept {
  return is_ident_start(c) || (c >= '0' && c <= '9');
}

bool is_horiz_ws(char c) noexcept {
  return c == ' ' || c == '\t' || c == '\v' || c == '\f';
}

bool is_hex_char(char c) noexcept {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

std::vector<LogicalChar> fold_line_continuations(std::string_view raw) {
  std::size_t i = 0u;
  if (raw.size() >= 3u && static_cast<unsigned char>(raw[0]) == 0xEFu &&
      static_cast<unsigned char>(raw[1]) == 0xBBu &&
      static_cast<unsigned char>(raw[2]) == 0xBFu) {
    i = 3u;
  }

  std::vector<LogicalChar> out;
  out.reserve(raw.size() - i);
  std::size_t line = 1u;
  std::size_t col = 1u;

  while (i < raw.size()) {
    const char c = raw[i];
    if (c == '\\') {
      if (i + 1u < raw.size() && raw[i + 1u] == '\n') {
        i += 2u;
        ++line;
        col = 1u;
        continue;
      }
      if (i + 2u < raw.size() && raw[i + 1u] == '\r' && raw[i + 2u] == '\n') {
        i += 3u;
        ++line;
        col = 1u;
        continue;
      }
      if (i + 1u < raw.size() && raw[i + 1u] == '\r') {
        i += 2u;
        ++line;
        col = 1u;
        continue;
      }
    }
    if (c == '\r') {
      if (i + 1u < raw.size() && raw[i + 1u] == '\n') {
        ++i;
      }
      out.push_back(LogicalChar{'\n', line, col});
      ++i;
      ++line;
      col = 1u;
      continue;
    }
    out.push_back(LogicalChar{c, line, col});
    ++i;
    if (c == '\n') {
      ++line;
      col = 1u;
    } else {
      ++col;
    }
  }
  return out;
}

bool match_raw_string_prefix(const std::vector<LogicalChar>& lc, std::size_t pos,
                             std::size_t& r_quote_pos) {
  // pos points at 'R', next char is '"'
  if (pos + 1u >= lc.size() || lc[pos].ch != 'R' || lc[pos + 1u].ch != '"') {
    return false;
  }
  // Check preceding identifier chars: allowed empty, u, U, L, u8
  if (pos > 0u && is_ident_char(lc[pos - 1u].ch)) {
    const char p1 = lc[pos - 1u].ch;
    if (p1 == 'L' || p1 == 'u' || p1 == 'U') {
      if (pos >= 2u && is_ident_char(lc[pos - 2u].ch)) {
        return false;
      }
    } else if (p1 == '8' && pos >= 2u && lc[pos - 2u].ch == 'u') {
      if (pos >= 3u && is_ident_char(lc[pos - 3u].ch)) {
        return false;
      }
    } else {
      return false;
    }
  }
  r_quote_pos = pos + 1u;
  return true;
}

bool consume_raw_string(const std::vector<LogicalChar>& lc, std::size_t quote_pos,
                        std::size_t& next_pos) {
  // C++ raw string delimiter: up to 16 chars, no whitespace, '(', ')', '\\'
  std::string delim;
  std::size_t i = quote_pos + 1u;
  while (i < lc.size() && lc[i].ch != '(') {
    char c = lc[i].ch;
    if (delim.size() >= 16u || c == ' ' || c == '\t' || c == '\v' || c == '\f' || c == '\n' ||
        c == ')' || c == '\\') {
      return false;
    }
    delim.push_back(c);
    ++i;
  }
  if (i >= lc.size() || lc[i].ch != '(') {
    return false;
  }
  ++i;
  while (i < lc.size()) {
    if (lc[i].ch == ')') {
      bool matched = true;
      if (i + delim.size() + 1u >= lc.size()) {
        i = lc.size();
        break;
      }
      for (std::size_t k = 0u; k < delim.size(); ++k) {
        if (lc[i + 1u + k].ch != delim[k]) {
          matched = false;
          break;
        }
      }
      if (matched && lc[i + 1u + delim.size()].ch == '"') {
        next_pos = i + 2u + delim.size();
        return true;
      }
    }
    ++i;
  }
  next_pos = lc.size();
  return true;
}

bool is_digit_separator(const std::vector<LogicalChar>& lc, std::size_t pos) {
  if (pos == 0u || pos + 1u >= lc.size() || lc[pos].ch != '\'') {
    return false;
  }
  const char prev = lc[pos - 1u].ch;
  const char next = lc[pos + 1u].ch;
  if (!is_hex_char(prev) || !is_hex_char(next)) {
    return false;
  }
  // Ensure we aren't looking at a char-literal prefix like u'a' or L'a'.
  if ((prev == 'u' || prev == 'U' || prev == 'L') &&
      (pos < 2u || !is_ident_char(lc[pos - 2u].ch))) {
    return false;
  }
  // Walk back to start of alphanumeric run to confirm it begins with a digit (numeric literal).
  std::size_t k = pos;
  while (k > 0u && is_ident_char(lc[k - 1u].ch)) {
    --k;
  }
  return lc[k].ch >= '0' && lc[k].ch <= '9';
}

std::string trim_view(std::string_view sv) {
  std::size_t start = 0u;
  while (start < sv.size() && is_horiz_ws(sv[start])) {
    ++start;
  }
  std::size_t end = sv.size();
  while (end > start && is_horiz_ws(sv[end - 1u])) {
    --end;
  }
  return std::string(sv.substr(start, end - start));
}

std::string read_ident(std::string_view sv, std::size_t& pos) {
  while (pos < sv.size() && is_horiz_ws(sv[pos])) {
    ++pos;
  }
  if (pos >= sv.size() || !is_ident_start(sv[pos])) {
    return {};
  }
  std::size_t start = pos;
  while (pos < sv.size() && is_ident_char(sv[pos])) {
    ++pos;
  }
  return std::string(sv.substr(start, pos - start));
}

std::string parse_not_defined_macro(std::string_view rest) {
  std::size_t p = 0u;
  while (p < rest.size() && is_horiz_ws(rest[p])) {
    ++p;
  }
  if (p >= rest.size() || rest[p] != '!') {
    return {};
  }
  ++p;
  std::string kw = read_ident(rest, p);
  if (kw != "defined") {
    return {};
  }
  while (p < rest.size() && is_horiz_ws(rest[p])) {
    ++p;
  }
  bool has_paren = false;
  if (p < rest.size() && rest[p] == '(') {
    has_paren = true;
    ++p;
  }
  std::string macro = read_ident(rest, p);
  if (macro.empty()) {
    return {};
  }
  while (p < rest.size() && is_horiz_ws(rest[p])) {
    ++p;
  }
  if (has_paren) {
    if (p >= rest.size() || rest[p] != ')') {
      return {};
    }
    ++p;
  }
  while (p < rest.size() && is_horiz_ws(rest[p])) {
    ++p;
  }
  if (p != rest.size()) {
    return {};
  }
  return macro;
}

std::string strip_line_comments_from_directive(const std::vector<LogicalChar>& lc,
                                               std::size_t start, std::size_t& end_pos) {
  std::string out;
  std::size_t i = start;
  while (i < lc.size() && lc[i].ch != '\n') {
    if (lc[i].ch == '/' && i + 1u < lc.size() && lc[i + 1u].ch == '/') {
      while (i < lc.size() && lc[i].ch != '\n') {
        ++i;
      }
      break;
    }
    if (lc[i].ch == '/' && i + 1u < lc.size() && lc[i + 1u].ch == '*') {
      i += 2u;
      bool closed = false;
      while (i + 1u < lc.size()) {
        if (lc[i].ch == '*' && lc[i + 1u].ch == '/') {
          i += 2u;
          closed = true;
          break;
        }
        ++i;
      }
      if (!closed) {
        i = lc.size();
        break;
      }
      out.push_back(' ');
      continue;
    }
    out.push_back(lc[i].ch);
    ++i;
  }
  end_pos = i;
  return out;
}

enum class GuardState {
  BeforeFirst,
  AwaitDefine,
  InsideGuard,
  ClosedAtEnd,
  Invalid,
};

}  // namespace

HeaderScanResult scan_cpp_source(std::string_view content, std::string_view path, bool is_header) {
  HeaderScanResult res;
  res.path = std::string(path);
  res.is_header = is_header;

  const std::vector<LogicalChar> lc = fold_line_continuations(content);
  const std::size_t n = lc.size();

  bool at_line_start = true;
  bool seen_code_token = false;
  std::size_t cond_depth = 0u;
  GuardState guard_state = GuardState::BeforeFirst;
  std::string candidate_macro;

  std::size_t i = 0u;
  while (i < n) {
    const char c = lc[i].ch;

    if (c == '\n') {
      at_line_start = true;
      ++i;
      continue;
    }
    if (is_horiz_ws(c)) {
      ++i;
      continue;
    }
    // Line comment
    if (c == '/' && i + 1u < n && lc[i + 1u].ch == '/') {
      i += 2u;
      while (i < n && lc[i].ch != '\n') {
        ++i;
      }
      continue;
    }
    // Block comment
    if (c == '/' && i + 1u < n && lc[i + 1u].ch == '*') {
      i += 2u;
      bool saw_nl = false;
      while (i + 1u < n) {
        if (lc[i].ch == '\n') {
          saw_nl = true;
        }
        if (lc[i].ch == '*' && lc[i + 1u].ch == '/') {
          i += 2u;
          break;
        }
        ++i;
      }
      if (i + 1u >= n && !(n >= 2u && lc[n - 2u].ch == '*' && lc[n - 1u].ch == '/')) {
        i = n;
      }
      if (saw_nl) {
        at_line_start = true;
      }
      continue;
    }

    // Preprocessor directive at logical line start
    if (at_line_start && c == '#') {
      const std::size_t hash_line = lc[i].line;
      const std::size_t hash_col = lc[i].col;
      std::size_t end_pos = i;
      std::string dir_text = strip_line_comments_from_directive(lc, i + 1u, end_pos);
      i = end_pos;
      at_line_start = true;  // next char is '\n' or EOF

      std::size_t dp = 0u;
      std::string kw = read_ident(dir_text, dp);
      std::string rest = trim_view(std::string_view(dir_text).substr(dp));

      if (kw == "include" || kw == "include_next") {
        if (guard_state == GuardState::BeforeFirst || guard_state == GuardState::ClosedAtEnd) {
          guard_state = GuardState::Invalid;
        } else if (guard_state == GuardState::AwaitDefine) {
          guard_state = GuardState::Invalid;
        }
        seen_code_token = true;

        if (!rest.empty() && (rest[0] == '"' || rest[0] == '<')) {
          const char close_ch = rest[0] == '"' ? '"' : '>';
          const std::size_t close_pos = rest.find(close_ch, 1u);
          if (close_pos != std::string::npos && close_pos > 1u) {
            IncludeDirective inc;
            inc.raw_path = rest.substr(1u, close_pos - 1u);
            inc.is_system = (rest[0] == '<');
            inc.is_include_next = (kw == "include_next");
            inc.has_backslash = (inc.raw_path.find('\\') != std::string::npos);
            inc.line = hash_line;
            inc.column = hash_col;
            res.includes.push_back(std::move(inc));
          }
        }
      } else if (kw == "pragma") {
        std::size_t pp = 0u;
        std::string arg = read_ident(rest, pp);
        std::string tail = trim_view(std::string_view(rest).substr(pp));
        if (arg == "once" && tail.empty() && cond_depth == 0u && !seen_code_token) {
          res.has_pragma_once = true;
        } else if (guard_state == GuardState::BeforeFirst ||
                   guard_state == GuardState::ClosedAtEnd) {
          guard_state = GuardState::Invalid;
        }
      } else if (kw == "ifndef") {
        std::size_t mp = 0u;
        std::string macro = read_ident(rest, mp);
        std::string tail = trim_view(std::string_view(rest).substr(mp));
        if (guard_state == GuardState::BeforeFirst && !seen_code_token && cond_depth == 0u &&
            !macro.empty() && tail.empty()) {
          candidate_macro = macro;
          guard_state = GuardState::AwaitDefine;
        } else if (guard_state == GuardState::ClosedAtEnd ||
                   guard_state == GuardState::BeforeFirst) {
          guard_state = GuardState::Invalid;
        }
        ++cond_depth;
      } else if (kw == "if") {
        if (guard_state == GuardState::BeforeFirst && !seen_code_token && cond_depth == 0u) {
          std::string macro = parse_not_defined_macro(rest);
          if (!macro.empty()) {
            candidate_macro = macro;
            guard_state = GuardState::AwaitDefine;
          } else {
            guard_state = GuardState::Invalid;
          }
        } else if (guard_state == GuardState::ClosedAtEnd) {
          guard_state = GuardState::Invalid;
        }
        ++cond_depth;
      } else if (kw == "ifdef") {
        if (guard_state == GuardState::BeforeFirst || guard_state == GuardState::ClosedAtEnd) {
          guard_state = GuardState::Invalid;
        }
        ++cond_depth;
      } else if (kw == "elif" || kw == "else") {
        if (cond_depth == 1u &&
            (guard_state == GuardState::AwaitDefine || guard_state == GuardState::InsideGuard)) {
          guard_state = GuardState::Invalid;
        }
      } else if (kw == "endif") {
        if (cond_depth > 0u) {
          --cond_depth;
          if (cond_depth == 0u && guard_state == GuardState::InsideGuard) {
            guard_state = GuardState::ClosedAtEnd;
          } else if (cond_depth == 0u && guard_state == GuardState::AwaitDefine) {
            guard_state = GuardState::Invalid;
          }
        }
      } else if (kw == "define") {
        std::size_t mp = 0u;
        std::string macro = read_ident(rest, mp);
        if (guard_state == GuardState::AwaitDefine && cond_depth == 1u && macro == candidate_macro) {
          // Reject function-like macro #define FOO(x)
          if (mp < rest.size() && rest[mp] == '(') {
            guard_state = GuardState::Invalid;
          } else {
            guard_state = GuardState::InsideGuard;
          }
        } else if (guard_state == GuardState::BeforeFirst ||
                   guard_state == GuardState::ClosedAtEnd) {
          guard_state = GuardState::Invalid;
        }
      } else {
        if (guard_state == GuardState::BeforeFirst || guard_state == GuardState::ClosedAtEnd) {
          guard_state = GuardState::Invalid;
        }
      }
      continue;
    }

    // Non-preprocessor code token
    at_line_start = false;
    seen_code_token = true;
    if (guard_state == GuardState::BeforeFirst || guard_state == GuardState::AwaitDefine ||
        guard_state == GuardState::ClosedAtEnd) {
      guard_state = GuardState::Invalid;
    }

    // Raw string literal R"delim(...)delim"
    std::size_t r_quote_pos = 0u;
    if (match_raw_string_prefix(lc, i, r_quote_pos)) {
      std::size_t next_pos = i;
      if (consume_raw_string(lc, r_quote_pos, next_pos)) {
        i = next_pos;
        continue;
      }
    }

    // Normal string literal
    if (c == '"') {
      ++i;
      while (i < n) {
        if (lc[i].ch == '\\' && i + 1u < n) {
          i += 2u;
          continue;
        }
        if (lc[i].ch == '"') {
          ++i;
          break;
        }
        if (lc[i].ch == '\n') {
          at_line_start = true;
          ++i;
          break;
        }
        ++i;
      }
      continue;
    }

    // Char literal (skip C++14 digit separator ')
    if (c == '\'') {
      if (is_digit_separator(lc, i)) {
        ++i;
        continue;
      }
      ++i;
      while (i < n) {
        if (lc[i].ch == '\\' && i + 1u < n) {
          i += 2u;
          continue;
        }
        if (lc[i].ch == '\'') {
          ++i;
          break;
        }
        if (lc[i].ch == '\n') {
          at_line_start = true;
          ++i;
          break;
        }
        ++i;
      }
      continue;
    }

    ++i;
  }

  if (guard_state == GuardState::ClosedAtEnd && !candidate_macro.empty()) {
    res.has_ifndef_guard = true;
    res.guard_macro = std::move(candidate_macro);
  }
  return res;
}

bool looks_like_windows_command(std::string_view command) noexcept {
  if (command.find(".exe") != std::string_view::npos ||
      command.find(".EXE") != std::string_view::npos ||
      command.find("/std:") != std::string_view::npos ||
      command.find("/EH") != std::string_view::npos ||
      command.find("/MT") != std::string_view::npos ||
      command.find("/MD") != std::string_view::npos ||
      command.find("/GS") != std::string_view::npos ||
      command.find("/sdl") != std::string_view::npos ||
      command.find("cl ") == 0u || command.find("cl.exe") == 0u) {
    return true;
  }
  for (std::size_t i = 0u; i + 2u < command.size(); ++i) {
    char c = command[i];
    if (((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) && command[i + 1u] == ':' &&
        (command[i + 2u] == '\\' || command[i + 2u] == '/')) {
      return true;
    }
  }
  return false;
}

CommandTokenizeResult tokenize_command(std::string_view command, bool windows_style) {
  CommandTokenizeResult res;
  std::string current;
  bool in_token = false;
  bool in_single = false;
  bool in_double = false;

  auto flush = [&]() {
    if (in_token) {
      res.args.push_back(std::move(current));
      current.clear();
      in_token = false;
    }
  };

  auto add_hazard = [&](std::string token, std::string reason) {
    for (const auto& existing : res.hazards) {
      if (existing.token == token && existing.reason == reason) {
        return;
      }
    }
    res.hazards.push_back(ShellHazard{std::move(token), std::move(reason)});
  };

  for (std::size_t i = 0u; i < command.size(); ++i) {
    const char c = command[i];

    // Command substitution/backticks execute in POSIX even inside double quotes.
    if (!in_single) {
      if (c == '`') {
        add_hazard("`", "Backtick command substitution in command string");
      } else if (c == '$' && i + 1u < command.size() && command[i + 1u] == '(') {
        add_hazard("$(", "POSIX subshell command substitution in command string");
      }
    }

    if (in_single) {
      if (c == '\'') {
        in_single = false;
      } else {
        current.push_back(c);
      }
      continue;
    }

    if (in_double) {
      if (c == '"') {
        if (windows_style && i + 1u < command.size() && command[i + 1u] == '"') {
          current.push_back('"');
          ++i;
        } else {
          in_double = false;
        }
        continue;
      }
      if (c == '\\' && i + 1u < command.size()) {
        const char next = command[i + 1u];
        if (windows_style) {
          if (next == '"' || next == '\\') {
            // Preserve double backslashes before non-quote in Windows paths, collapse only before ".
            std::size_t bs_count = 0u;
            while (i + bs_count < command.size() && command[i + bs_count] == '\\') {
              ++bs_count;
            }
            if (i + bs_count < command.size() && command[i + bs_count] == '"') {
              current.append(bs_count / 2u, '\\');
              if (bs_count % 2u == 1u) {
                current.push_back('"');
                i += bs_count;
              } else {
                i += bs_count - 1u;
              }
            } else {
              current.append(bs_count, '\\');
              i += bs_count - 1u;
            }
            continue;
          }
          current.push_back(c);
          continue;
        } else {
          if (next == '"' || next == '\\' || next == '$' || next == '`') {
            current.push_back(next);
            ++i;
            continue;
          }
        }
      }
      current.push_back(c);
      continue;
    }

    // Outside quotes
    if (c == '\n' || c == '\r') {
      add_hazard("\\n", "Embedded newline in command string");
      flush();
      continue;
    }
    if (c == ' ' || c == '\t') {
      flush();
      continue;
    }
    if (c == ';') {
      add_hazard(";", "Unquoted shell command separator ';'");
      flush();
      in_token = true;
      current.push_back(c);
      flush();
      continue;
    }
    if (c == '|') {
      if (i + 1u < command.size() && command[i + 1u] == '|') {
        add_hazard("||", "Unquoted shell conditional operator '||'");
        flush();
        res.args.emplace_back("||");
        ++i;
      } else {
        add_hazard("|", "Unquoted shell pipe operator '|'");
        flush();
        res.args.emplace_back("|");
      }
      continue;
    }
    if (c == '&') {
      if (i + 1u < command.size() && command[i + 1u] == '&') {
        add_hazard("&&", "Unquoted shell conditional operator '&&'");
        flush();
        res.args.emplace_back("&&");
        ++i;
      } else {
        add_hazard("&", "Unquoted shell background/chain operator '&'");
        flush();
        res.args.emplace_back("&");
      }
      continue;
    }
    if (c == '>' || c == '<') {
      add_hazard(std::string(1u, c), "Unquoted shell redirection operator");
      flush();
      res.args.emplace_back(1u, c);
      continue;
    }
    if (c == '"') {
      in_token = true;
      in_double = true;
      continue;
    }
    if (!windows_style && c == '\'') {
      in_token = true;
      in_single = true;
      continue;
    }
    if (!windows_style && c == '\\' && i + 1u < command.size()) {
      in_token = true;
      current.push_back(command[++i]);
      continue;
    }
    if (windows_style && c == '\\') {
      std::size_t bs_count = 0u;
      while (i + bs_count < command.size() && command[i + bs_count] == '\\') {
        ++bs_count;
      }
      in_token = true;
      if (i + bs_count < command.size() && command[i + bs_count] == '"') {
        current.append(bs_count / 2u, '\\');
        if (bs_count % 2u == 1u) {
          current.push_back('"');
          i += bs_count;
        } else {
          i += bs_count - 1u;
        }
      } else {
        current.append(bs_count, '\\');
        i += bs_count - 1u;
      }
      continue;
    }
    in_token = true;
    current.push_back(c);
  }

  flush();
  if (in_single || in_double) {
    res.ok = false;
    res.error = "Unterminated quote in compile_commands.json command string";
  }
  return res;
}

}  // namespace chg
