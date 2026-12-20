#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace chg {

struct JsonLimits {
  std::size_t max_bytes = 32u * 1024u * 1024u;
  std::size_t max_depth = 64u;
  std::size_t max_string_bytes = 4u * 1024u * 1024u;
  std::size_t max_total_values = 2'000'000u;
};

struct JsonValue {
  using Array = std::vector<JsonValue>;
  using Object = std::vector<std::pair<std::string, JsonValue>>;
  using Storage =
      std::variant<std::nullptr_t, bool, std::int64_t, double, std::string, Array, Object>;

  Storage data = nullptr;

  bool is_null() const noexcept { return std::holds_alternative<std::nullptr_t>(data); }
  bool is_bool() const noexcept { return std::holds_alternative<bool>(data); }
  bool is_int() const noexcept { return std::holds_alternative<std::int64_t>(data); }
  bool is_double() const noexcept { return std::holds_alternative<double>(data); }
  bool is_number() const noexcept { return is_int() || is_double(); }
  bool is_string() const noexcept { return std::holds_alternative<std::string>(data); }
  bool is_array() const noexcept { return std::holds_alternative<Array>(data); }
  bool is_object() const noexcept { return std::holds_alternative<Object>(data); }

  bool as_bool() const { return std::get<bool>(data); }
  std::int64_t as_int() const { return std::get<std::int64_t>(data); }
  double as_double() const {
    return is_int() ? static_cast<double>(std::get<std::int64_t>(data)) : std::get<double>(data);
  }
  const std::string& as_string() const { return std::get<std::string>(data); }
  const Array& as_array() const { return std::get<Array>(data); }
  const Object& as_object() const { return std::get<Object>(data); }

  const JsonValue* find(std::string_view key) const noexcept {
    if (!is_object()) {
      return nullptr;
    }
    const auto& obj = std::get<Object>(data);
    for (const auto& kv : obj) {
      if (kv.first == key) {
        return &kv.second;
      }
    }
    return nullptr;
  }

  static JsonValue object() { return JsonValue{Object{}}; }
  static JsonValue array() { return JsonValue{Array{}}; }
};

struct JsonParseResult {
  bool ok = false;
  JsonValue value;
  std::string error;
  std::size_t line = 1;
  std::size_t column = 1;
};

JsonParseResult parse_json(std::string_view input, const JsonLimits& limits = {});
JsonParseResult parse_json_file(const std::string& path, const JsonLimits& limits = {});

bool is_valid_utf8(std::string_view text) noexcept;
std::string json_escape(std::string_view text);
std::string json_stringify(const JsonValue& value, bool pretty = false, std::size_t indent = 2);

}  // namespace chg
