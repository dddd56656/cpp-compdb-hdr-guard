#include "json.hpp"

#include <charconv>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <limits>
#include <sstream>
#include <unordered_set>

namespace chg {
namespace {

bool append_utf8_codepoint(std::string& out, std::uint32_t cp) {
  if (cp <= 0x7Fu) {
    out.push_back(static_cast<char>(cp));
    return true;
  }
  if (cp <= 0x7FFu) {
    out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
    out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    return true;
  }
  if (cp >= 0xD800u && cp <= 0xDFFFu) {
    return false;
  }
  if (cp <= 0xFFFFu) {
    out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
    out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
    out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    return true;
  }
  if (cp <= 0x10FFFFu) {
    out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
    out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
    out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
    out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    return true;
  }
  return false;
}

class JsonParser {
 public:
  JsonParser(std::string_view input, JsonLimits limits) : input_(input), limits_(limits) {}

  JsonParseResult run() {
    if (input_.size() > limits_.max_bytes) {
      return fail("JSON input exceeds max_bytes limit");
    }
    if (!is_valid_utf8(input_)) {
      return fail("JSON input contains invalid UTF-8");
    }
    // Strip UTF-8 BOM only? RFC 8259 Section 8.1 forbids adding a byte order mark.
    if (input_.size() >= 3u && static_cast<unsigned char>(input_[0]) == 0xEFu &&
        static_cast<unsigned char>(input_[1]) == 0xBBu &&
        static_cast<unsigned char>(input_[2]) == 0xBFu) {
      return fail("JSON input must not start with a UTF-8 BOM (RFC 8259)");
    }

    skip_ws();
    if (pos_ >= input_.size()) {
      return fail("Empty JSON input");
    }
    JsonValue root;
    if (!parse_value(root, 0u)) {
      return error_result_;
    }
    skip_ws();
    if (pos_ < input_.size()) {
      return fail("Trailing token after top-level JSON value");
    }
    JsonParseResult res;
    res.ok = true;
    res.value = std::move(root);
    return res;
  }

 private:
  static bool is_ws(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
  }

  void advance(std::size_t n = 1u) noexcept {
    for (std::size_t i = 0; i < n && pos_ < input_.size(); ++i) {
      char c = input_[pos_++];
      if (c == '\n') {
        ++line_;
        col_ = 1u;
      } else {
        ++col_;
      }
    }
  }

  void skip_ws() noexcept {
    while (pos_ < input_.size() && is_ws(input_[pos_])) {
      advance();
    }
  }

  bool set_error(const std::string& msg) {
    if (!has_error_) {
      has_error_ = true;
      error_result_.ok = false;
      error_result_.error = msg;
      error_result_.line = line_;
      error_result_.column = col_;
    }
    return false;
  }

  JsonParseResult fail(const std::string& msg) {
    set_error(msg);
    return error_result_;
  }

  bool parse_hex4(std::uint32_t& out) {
    if (pos_ + 4u > input_.size()) {
      return set_error("Truncated \\uXXXX escape");
    }
    std::uint32_t val = 0;
    for (std::size_t i = 0; i < 4u; ++i) {
      char c = input_[pos_ + i];
      std::uint32_t digit = 0;
      if (c >= '0' && c <= '9') {
        digit = static_cast<std::uint32_t>(c - '0');
      } else if (c >= 'a' && c <= 'f') {
        digit = static_cast<std::uint32_t>(c - 'a' + 10);
      } else if (c >= 'A' && c <= 'F') {
        digit = static_cast<std::uint32_t>(c - 'A' + 10);
      } else {
        return set_error("Invalid hex digit in \\uXXXX escape");
      }
      val = (val << 4) | digit;
    }
    advance(4u);
    out = val;
    return true;
  }

  bool parse_string(std::string& out) {
    if (pos_ >= input_.size() || input_[pos_] != '"') {
      return set_error("Expected '\"'");
    }
    advance();
    out.clear();
    while (pos_ < input_.size()) {
      unsigned char uc = static_cast<unsigned char>(input_[pos_]);
      char c = input_[pos_];
      if (c == '"') {
        advance();
        return true;
      }
      if (uc < 0x20u) {
        return set_error("Unescaped control character in JSON string");
      }
      if (c == '\\') {
        advance();
        if (pos_ >= input_.size()) {
          return set_error("Unterminated escape sequence in JSON string");
        }
        char esc = input_[pos_++];
        ++col_;
        switch (esc) {
          case '"': out.push_back('"'); break;
          case '\\': out.push_back('\\'); break;
          case '/': out.push_back('/'); break;
          case 'b': out.push_back('\b'); break;
          case 'f': out.push_back('\f'); break;
          case 'n': out.push_back('\n'); break;
          case 'r': out.push_back('\r'); break;
          case 't': out.push_back('\t'); break;
          case 'u': {
            std::uint32_t cp = 0;
            if (!parse_hex4(cp)) {
              return false;
            }
            if (cp >= 0xD800u && cp <= 0xDBFFu) {
              if (pos_ + 2u > input_.size() || input_[pos_] != '\\' || input_[pos_ + 1u] != 'u') {
                return set_error("Unpaired high UTF-16 surrogate in JSON string");
              }
              advance(2u);
              std::uint32_t low = 0;
              if (!parse_hex4(low)) {
                return false;
              }
              if (low < 0xDC00u || low > 0xDFFFu) {
                return set_error("Invalid low UTF-16 surrogate in JSON string");
              }
              cp = 0x10000u + (((cp - 0xD800u) << 10) | (low - 0xDC00u));
            } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
              return set_error("Unexpected lone low UTF-16 surrogate in JSON string");
            }
            if (!append_utf8_codepoint(out, cp)) {
              return set_error("Invalid Unicode code point");
            }
            break;
          }
          default:
            return set_error("Invalid escape sequence in JSON string");
        }
      } else {
        out.push_back(c);
        advance();
      }
      if (out.size() > limits_.max_string_bytes) {
        return set_error("JSON string exceeds max_string_bytes limit");
      }
    }
    return set_error("Unterminated JSON string");
  }

  bool parse_number(JsonValue& out) {
    const std::size_t start = pos_;
    if (pos_ < input_.size() && input_[pos_] == '-') {
      advance();
    }
    if (pos_ >= input_.size()) {
      return set_error("Invalid JSON number");
    }
    if (input_[pos_] == '0') {
      advance();
      if (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') {
        return set_error("Leading zeros are not allowed in JSON numbers");
      }
    } else if (input_[pos_] >= '1' && input_[pos_] <= '9') {
      while (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') {
        advance();
      }
    } else {
      return set_error("Invalid JSON number");
    }

    bool is_float = false;
    if (pos_ < input_.size() && input_[pos_] == '.') {
      is_float = true;
      advance();
      if (pos_ >= input_.size() || input_[pos_] < '0' || input_[pos_] > '9') {
        return set_error("Expected digit after decimal point");
      }
      while (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') {
        advance();
      }
    }
    if (pos_ < input_.size() && (input_[pos_] == 'e' || input_[pos_] == 'E')) {
      is_float = true;
      advance();
      if (pos_ < input_.size() && (input_[pos_] == '+' || input_[pos_] == '-')) {
        advance();
      }
      if (pos_ >= input_.size() || input_[pos_] < '0' || input_[pos_] > '9') {
        return set_error("Expected digit in JSON number exponent");
      }
      while (pos_ < input_.size() && input_[pos_] >= '0' && input_[pos_] <= '9') {
        advance();
      }
    }

    const std::string_view token = input_.substr(start, pos_ - start);
    if (!is_float) {
      std::int64_t ival = 0;
      auto [ptr, ec] = std::from_chars(token.data(), token.data() + token.size(), ival);
      if (ec == std::errc{} && ptr == token.data() + token.size()) {
        out.data = ival;
        return true;
      }
    }
    // Parse floating-point via locale-independent std::strtod fallback buffer if needed,
    // using std::from_chars when available (MSVC & GCC 11+ support double; guard with std::istringstream).
    std::string buf(token);
    std::istringstream iss(buf);
    iss.imbue(std::locale::classic());
    double dval = 0.0;
    iss >> dval;
    if (!iss || !std::isfinite(dval)) {
      return set_error("JSON number overflow or non-finite value");
    }
    out.data = dval;
    return true;
  }

  bool parse_literal(std::string_view lit) {
    if (input_.substr(pos_, lit.size()) != lit) {
      return set_error("Invalid JSON literal");
    }
    advance(lit.size());
    return true;
  }

  bool parse_value(JsonValue& out, std::size_t depth) {
    if (++total_values_ > limits_.max_total_values) {
      return set_error("JSON document exceeds max_total_values limit");
    }
    if (depth > limits_.max_depth) {
      return set_error("JSON nesting exceeds max_depth limit");
    }
    skip_ws();
    if (pos_ >= input_.size()) {
      return set_error("Unexpected end of JSON input");
    }
    const char c = input_[pos_];
    if (c == 'n') {
      if (!parse_literal("null")) {
        return false;
      }
      out.data = nullptr;
      return true;
    }
    if (c == 't') {
      if (!parse_literal("true")) {
        return false;
      }
      out.data = true;
      return true;
    }
    if (c == 'f') {
      if (!parse_literal("false")) {
        return false;
      }
      out.data = false;
      return true;
    }
    if (c == '"') {
      std::string s;
      if (!parse_string(s)) {
        return false;
      }
      out.data = std::move(s);
      return true;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
      return parse_number(out);
    }
    if (c == '[') {
      if (depth + 1u > limits_.max_depth) {
        return set_error("JSON nesting exceeds max_depth limit");
      }
      advance();
      JsonValue::Array arr;
      skip_ws();
      if (pos_ < input_.size() && input_[pos_] == ']') {
        advance();
        out.data = std::move(arr);
        return true;
      }
      while (true) {
        JsonValue elem;
        if (!parse_value(elem, depth + 1u)) {
          return false;
        }
        arr.push_back(std::move(elem));
        skip_ws();
        if (pos_ >= input_.size()) {
          return set_error("Unterminated JSON array");
        }
        if (input_[pos_] == ']') {
          advance();
          out.data = std::move(arr);
          return true;
        }
        if (input_[pos_] != ',') {
          return set_error("Expected ',' or ']' in JSON array");
        }
        advance();
        skip_ws();
        if (pos_ < input_.size() && input_[pos_] == ']') {
          return set_error("Trailing comma in JSON array is not allowed");
        }
      }
    }
    if (c == '{') {
      if (depth + 1u > limits_.max_depth) {
        return set_error("JSON nesting exceeds max_depth limit");
      }
      advance();
      JsonValue::Object obj;
      std::unordered_set<std::string> seen_keys;
      skip_ws();
      if (pos_ < input_.size() && input_[pos_] == '}') {
        advance();
        out.data = std::move(obj);
        return true;
      }
      while (true) {
        skip_ws();
        if (pos_ >= input_.size() || input_[pos_] != '"') {
          return set_error("Expected string key in JSON object");
        }
        std::string key;
        if (!parse_string(key)) {
          return false;
        }
        if (!seen_keys.insert(key).second) {
          return set_error("Duplicate key in JSON object: " + key);
        }
        skip_ws();
        if (pos_ >= input_.size() || input_[pos_] != ':') {
          return set_error("Expected ':' after JSON object key");
        }
        advance();
        JsonValue val;
        if (!parse_value(val, depth + 1u)) {
          return false;
        }
        obj.emplace_back(std::move(key), std::move(val));
        skip_ws();
        if (pos_ >= input_.size()) {
          return set_error("Unterminated JSON object");
        }
        if (input_[pos_] == '}') {
          advance();
          out.data = std::move(obj);
          return true;
        }
        if (input_[pos_] != ',') {
          return set_error("Expected ',' or '}' in JSON object");
        }
        advance();
        skip_ws();
        if (pos_ < input_.size() && input_[pos_] == '}') {
          return set_error("Trailing comma in JSON object is not allowed");
        }
      }
    }
    return set_error(std::string("Unexpected character '") + c + "' in JSON");
  }

  std::string_view input_;
  JsonLimits limits_;
  std::size_t pos_ = 0u;
  std::size_t line_ = 1u;
  std::size_t col_ = 1u;
  std::size_t total_values_ = 0u;
  bool has_error_ = false;
  JsonParseResult error_result_;
};

void stringify_impl(const JsonValue& value, std::string& out, bool pretty, std::size_t indent,
                    std::size_t depth) {
  auto write_indent = [&](std::size_t d) {
    out.append(d * indent, ' ');
  };

  if (value.is_null()) {
    out += "null";
  } else if (value.is_bool()) {
    out += value.as_bool() ? "true" : "false";
  } else if (value.is_int()) {
    out += std::to_string(value.as_int());
  } else if (value.is_double()) {
    double d = value.as_double();
    if (!std::isfinite(d)) {
      out += "null";
    } else {
      std::ostringstream oss;
      oss.imbue(std::locale::classic());
      oss.precision(15);
      oss << d;
      out += oss.str();
    }
  } else if (value.is_string()) {
    out += json_escape(value.as_string());
  } else if (value.is_array()) {
    const auto& arr = value.as_array();
    if (arr.empty()) {
      out += "[]";
      return;
    }
    out.push_back('[');
    if (pretty) {
      out.push_back('\n');
    }
    for (std::size_t i = 0; i < arr.size(); ++i) {
      if (pretty) {
        write_indent(depth + 1u);
      }
      stringify_impl(arr[i], out, pretty, indent, depth + 1u);
      if (i + 1u < arr.size()) {
        out.push_back(',');
      }
      if (pretty) {
        out.push_back('\n');
      }
    }
    if (pretty) {
      write_indent(depth);
    }
    out.push_back(']');
  } else if (value.is_object()) {
    const auto& obj = value.as_object();
    if (obj.empty()) {
      out += "{}";
      return;
    }
    out.push_back('{');
    if (pretty) {
      out.push_back('\n');
    }
    for (std::size_t i = 0; i < obj.size(); ++i) {
      if (pretty) {
        write_indent(depth + 1u);
      }
      out += json_escape(obj[i].first);
      out.push_back(':');
      if (pretty) {
        out.push_back(' ');
      }
      stringify_impl(obj[i].second, out, pretty, indent, depth + 1u);
      if (i + 1u < obj.size()) {
        out.push_back(',');
      }
      if (pretty) {
        out.push_back('\n');
      }
    }
    if (pretty) {
      write_indent(depth);
    }
    out.push_back('}');
  }
}

std::filesystem::path utf8_path(const std::string& p) {
  std::u8string u8;
  u8.reserve(p.size());
  for (char c : p) {
    u8.push_back(static_cast<char8_t>(static_cast<unsigned char>(c)));
  }
  return std::filesystem::path(u8);
}

}  // namespace

bool is_valid_utf8(std::string_view text) noexcept {
  std::size_t i = 0;
  while (i < text.size()) {
    unsigned char b0 = static_cast<unsigned char>(text[i]);
    if (b0 <= 0x7Fu) {
      ++i;
    } else if (b0 >= 0xC2u && b0 <= 0xDFu) {
      if (i + 1u >= text.size()) {
        return false;
      }
      unsigned char b1 = static_cast<unsigned char>(text[i + 1u]);
      if ((b1 & 0xC0u) != 0x80u) {
        return false;
      }
      i += 2u;
    } else if (b0 >= 0xE0u && b0 <= 0xEFu) {
      if (i + 2u >= text.size()) {
        return false;
      }
      unsigned char b1 = static_cast<unsigned char>(text[i + 1u]);
      unsigned char b2 = static_cast<unsigned char>(text[i + 2u]);
      if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) {
        return false;
      }
      if (b0 == 0xE0u && b1 < 0xA0u) {
        return false;  // overlong
      }
      if (b0 == 0xEDu && b1 >= 0xA0u) {
        return false;  // UTF-16 surrogate
      }
      i += 3u;
    } else if (b0 >= 0xF0u && b0 <= 0xF4u) {
      if (i + 3u >= text.size()) {
        return false;
      }
      unsigned char b1 = static_cast<unsigned char>(text[i + 1u]);
      unsigned char b2 = static_cast<unsigned char>(text[i + 2u]);
      unsigned char b3 = static_cast<unsigned char>(text[i + 3u]);
      if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) {
        return false;
      }
      if (b0 == 0xF0u && b1 < 0x90u) {
        return false;  // overlong
      }
      if (b0 == 0xF4u && b1 >= 0x90u) {
        return false;  // > U+10FFFF
      }
      i += 4u;
    } else {
      return false;
    }
  }
  return true;
}

std::string json_escape(std::string_view text) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(text.size() + 2u);
  out.push_back('"');
  for (char ch : text) {
    unsigned char uc = static_cast<unsigned char>(ch);
    switch (ch) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\b': out += "\\b"; break;
      case '\f': out += "\\f"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (uc < 0x20u) {
          out += "\\u00";
          out.push_back(kHex[(uc >> 4) & 0x0Fu]);
          out.push_back(kHex[uc & 0x0Fu]);
        } else {
          out.push_back(ch);
        }
        break;
    }
  }
  out.push_back('"');
  return out;
}

std::string json_stringify(const JsonValue& value, bool pretty, std::size_t indent) {
  std::string out;
  stringify_impl(value, out, pretty, indent, 0u);
  return out;
}

JsonParseResult parse_json(std::string_view input, const JsonLimits& limits) {
  JsonParser parser(input, limits);
  return parser.run();
}

JsonParseResult parse_json_file(const std::string& path, const JsonLimits& limits) {
  JsonParseResult res;
  std::error_code ec;
  const std::filesystem::path fs_path = utf8_path(path);
  if (!std::filesystem::exists(fs_path, ec) || ec) {
    res.error = "File does not exist: " + path;
    return res;
  }
  if (!std::filesystem::is_regular_file(fs_path, ec) || ec) {
    res.error = "Path is not a regular file: " + path;
    return res;
  }
  const std::uintmax_t sz = std::filesystem::file_size(fs_path, ec);
  if (ec) {
    res.error = "Cannot determine file size: " + path;
    return res;
  }
  if (sz > limits.max_bytes) {
    res.error = "JSON file exceeds max_bytes limit: " + path;
    return res;
  }
  std::ifstream in(fs_path, std::ios::binary);
  if (!in) {
    res.error = "Cannot open file for reading: " + path;
    return res;
  }
  std::string contents;
  contents.resize(static_cast<std::size_t>(sz));
  if (sz > 0u) {
    in.read(contents.data(), static_cast<std::streamsize>(sz));
    if (!in && !in.eof()) {
      res.error = "Failed reading file: " + path;
      return res;
    }
    contents.resize(static_cast<std::size_t>(in.gcount()));
  }
  return parse_json(contents, limits);
}

}  // namespace chg
