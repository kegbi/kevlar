#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace MiniJson {

inline constexpr size_t kMaxDepth = 64;

enum class Type {
    Null,
    Bool,
    Int,
    Uint,
    Double,
    String,
    Array,
    Object,
};

struct Value {
    Type Kind = Type::Null;
    bool BoolVal = false;
    int64_t IntVal = 0;
    uint64_t UintVal = 0;
    double DoubleVal = 0.0;
    std::string StrVal;
    std::vector<Value> ArrVal;
    std::vector<std::pair<std::string, Value>> ObjVal;

    bool IsNull() const { return Kind == Type::Null; }
    bool IsBool() const { return Kind == Type::Bool; }
    bool IsNumber() const { return Kind == Type::Int || Kind == Type::Uint || Kind == Type::Double; }
    bool IsString() const { return Kind == Type::String; }
    bool IsArray() const { return Kind == Type::Array; }
    bool IsObject() const { return Kind == Type::Object; }

    const Value* Find(std::string_view Key) const;
    bool Contains(std::string_view Key) const { return Find(Key) != nullptr; }

    std::string GetString(std::string_view Key, const std::string& DefaultVal = {}) const;
    bool GetBoolOrInt(std::string_view Key, bool DefaultVal, bool& OutFound) const;
    double GetDouble(std::string_view Key, double DefaultVal, bool& OutFound) const;
    bool TryGetU64(uint64_t& Out) const;
    bool TryGetU64Field(std::string_view Key, uint64_t& Out) const;
    uint64_t GetU64Or(std::string_view Key, uint64_t DefaultVal) const;
};

bool Parse(std::string_view Input, Value& Out, std::string* OutError = nullptr);
std::string EscapeString(std::string_view In);
std::string Serialize(const Value& V);

} // namespace MiniJson
