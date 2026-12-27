#include "host/config/mini_json.h"

#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <iomanip>
#include <limits>
#include <sstream>

namespace MiniJson {

namespace {

bool IsWs(char C) {
    return C == ' ' || C == '\t' || C == '\n' || C == '\r';
}

bool IsDigit(char C) {
    return C >= '0' && C <= '9';
}

int HexVal(char C) {
    if (C >= '0' && C <= '9') return C - '0';
    if (C >= 'a' && C <= 'f') return 10 + (C - 'a');
    if (C >= 'A' && C <= 'F') return 10 + (C - 'A');
    return -1;
}

void AppendUtf8(std::string& Out, uint32_t Cp) {
    if (Cp <= 0x7Fu) {
        Out.push_back((char)Cp);
    } else if (Cp <= 0x7FFu) {
        Out.push_back((char)(0xC0u | (Cp >> 6)));
        Out.push_back((char)(0x80u | (Cp & 0x3Fu)));
    } else if (Cp <= 0xFFFFu) {
        Out.push_back((char)(0xE0u | (Cp >> 12)));
        Out.push_back((char)(0x80u | ((Cp >> 6) & 0x3Fu)));
        Out.push_back((char)(0x80u | (Cp & 0x3Fu)));
    } else {
        Out.push_back((char)(0xF0u | (Cp >> 18)));
        Out.push_back((char)(0x80u | ((Cp >> 12) & 0x3Fu)));
        Out.push_back((char)(0x80u | ((Cp >> 6) & 0x3Fu)));
        Out.push_back((char)(0x80u | (Cp & 0x3Fu)));
    }
}

bool ParseU64StringStrict(std::string_view S, uint64_t& Out) {
    if (S.empty()) return false;
    int Base = 10;
    size_t Off = 0;
    if (S.size() > 2 && S[0] == '0' && (S[1] == 'x' || S[1] == 'X')) {
        Base = 16;
        Off = 2;
    } else if (S[0] == '+' || S[0] == '-' || IsWs(S[0])) {
        return false;
    }
    if (Off >= S.size()) return false;
    const char* Begin = S.data() + Off;
    const char* End = S.data() + S.size();
    uint64_t Val = 0;
    auto Res = std::from_chars(Begin, End, Val, Base);
    if (Res.ec != std::errc() || Res.ptr != End) return false;
    Out = Val;
    return true;
}

class Parser {
public:
    explicit Parser(std::string_view In) : Data(In) {}

    bool Run(Value& Out, std::string* OutError) {
        SkipWs();
        if (!ParseValue(Out, 0)) {
            if (OutError) *OutError = ErrMsg;
            return false;
        }
        SkipWs();
        if (Pos != Data.size()) {
            SetError("Unexpected trailing characters after JSON value");
            if (OutError) *OutError = ErrMsg;
            return false;
        }
        return true;
    }

private:
    std::string_view Data;
    size_t Pos = 0;
    size_t Line = 1;
    size_t Col = 1;
    std::string ErrMsg;

    char Peek() const { return (Pos < Data.size()) ? Data[Pos] : '\0'; }

    char Advance() {
        char C = Data[Pos++];
        if (C == '\n') {
            Line++;
            Col = 1;
        } else {
            Col++;
        }
        return C;
    }

    bool SetError(const std::string& Msg) {
        if (ErrMsg.empty()) {
            char Prefix[64] = {};
            snprintf(Prefix, sizeof(Prefix), "line %zu, col %zu: ", Line, Col);
            ErrMsg = std::string(Prefix) + Msg;
        }
        return false;
    }

    void SkipWs() {
        while (Pos < Data.size() && IsWs(Data[Pos])) Advance();
    }

    bool ParseHex4(uint32_t& Out) {
        if (Pos + 4 > Data.size()) return SetError("Incomplete \\uXXXX escape");
        uint32_t Val = 0;
        for (int I = 0; I < 4; ++I) {
            int H = HexVal(Data[Pos]);
            if (H < 0) return SetError("Invalid hex digit in \\uXXXX escape");
            Val = (Val << 4) | (uint32_t)H;
            Advance();
        }
        Out = Val;
        return true;
    }

    bool ParseString(std::string& Out) {
        if (Pos >= Data.size() || Data[Pos] != '"') return SetError("Expected '\"'");
        Advance();
        Out.clear();
        while (Pos < Data.size()) {
            unsigned char C = (unsigned char)Data[Pos];
            if (C == '"') {
                Advance();
                return true;
            }
            if (C < 0x20u) return SetError("Unescaped control character in string");
            if (C == '\\') {
                Advance();
                if (Pos >= Data.size()) return SetError("Unterminated escape sequence");
                char Esc = Advance();
                switch (Esc) {
                case '"':  Out.push_back('"'); break;
                case '\\': Out.push_back('\\'); break;
                case '/':  Out.push_back('/'); break;
                case 'b':  Out.push_back('\b'); break;
                case 'f':  Out.push_back('\f'); break;
                case 'n':  Out.push_back('\n'); break;
                case 'r':  Out.push_back('\r'); break;
                case 't':  Out.push_back('\t'); break;
                case 'u': {
                    uint32_t Cp = 0;
                    if (!ParseHex4(Cp)) return false;
                    if (Cp >= 0xDC00u && Cp <= 0xDFFFu) {
                        return SetError("Unexpected lone low surrogate");
                    }
                    if (Cp >= 0xD800u && Cp <= 0xDBFFu) {
                        if (Pos + 2 > Data.size() || Data[Pos] != '\\' || Data[Pos + 1] != 'u') {
                            return SetError("Lone high surrogate missing low surrogate");
                        }
                        Advance();
                        Advance();
                        uint32_t Low = 0;
                        if (!ParseHex4(Low)) return false;
                        if (Low < 0xDC00u || Low > 0xDFFFu) {
                            return SetError("Invalid low surrogate following high surrogate");
                        }
                        Cp = 0x10000u + (((Cp - 0xD800u) << 10) | (Low - 0xDC00u));
                    }
                    AppendUtf8(Out, Cp);
                    break;
                }
                default:
                    return SetError("Invalid escape sequence");
                }
            } else {
                Out.push_back((char)Advance());
            }
        }
        return SetError("Unterminated string literal");
    }

    bool ParseNumber(Value& Out) {
        size_t Start = Pos;
        bool Negative = false;
        if (Pos < Data.size() && Data[Pos] == '-') {
            Negative = true;
            Advance();
        }
        if (Pos >= Data.size() || !IsDigit(Data[Pos])) {
            return SetError("Expected digit in number");
        }
        if (Data[Pos] == '0') {
            Advance();
            if (Pos < Data.size() && IsDigit(Data[Pos])) {
                return SetError("Leading zeros are not allowed in JSON numbers");
            }
        } else {
            while (Pos < Data.size() && IsDigit(Data[Pos])) Advance();
        }

        bool HasFracOrExp = false;
        if (Pos < Data.size() && Data[Pos] == '.') {
            HasFracOrExp = true;
            Advance();
            if (Pos >= Data.size() || !IsDigit(Data[Pos])) {
                return SetError("Expected digit after decimal point");
            }
            while (Pos < Data.size() && IsDigit(Data[Pos])) Advance();
        }
        if (Pos < Data.size() && (Data[Pos] == 'e' || Data[Pos] == 'E')) {
            HasFracOrExp = true;
            Advance();
            if (Pos < Data.size() && (Data[Pos] == '+' || Data[Pos] == '-')) Advance();
            if (Pos >= Data.size() || !IsDigit(Data[Pos])) {
                return SetError("Expected digit in exponent");
            }
            while (Pos < Data.size() && IsDigit(Data[Pos])) Advance();
        }

        std::string_view Token = Data.substr(Start, Pos - Start);
        if (!HasFracOrExp) {
            if (Negative) {
                int64_t IVal = 0;
                auto Res = std::from_chars(Token.data(), Token.data() + Token.size(), IVal, 10);
                if (Res.ec == std::errc() && Res.ptr == Token.data() + Token.size()) {
                    Out.Kind = Type::Int;
                    Out.IntVal = IVal;
                    return true;
                }
            } else {
                uint64_t UVal = 0;
                auto Res = std::from_chars(Token.data(), Token.data() + Token.size(), UVal, 10);
                if (Res.ec == std::errc() && Res.ptr == Token.data() + Token.size()) {
                    Out.Kind = Type::Uint;
                    Out.UintVal = UVal;
                    return true;
                }
            }
        }

        std::string Copy(Token);
        errno = 0;
        char* EndPtr = nullptr;
        double DVal = std::strtod(Copy.c_str(), &EndPtr);
        if (EndPtr != Copy.c_str() + Copy.size() || !std::isfinite(DVal) ||
            (errno == ERANGE && std::fabs(DVal) > 1.0)) {
            return SetError("Number out of finite IEEE-754 range");
        }
        Out.Kind = Type::Double;
        Out.DoubleVal = DVal;
        return true;
    }

    bool MatchLiteral(std::string_view Lit) {
        if (Data.substr(Pos, Lit.size()) != Lit) return false;
        for (size_t I = 0; I < Lit.size(); ++I) Advance();
        return true;
    }

    bool ParseArray(Value& Out, size_t Depth) {
        if (Depth >= kMaxDepth) return SetError("Maximum JSON nesting depth exceeded");
        Advance(); // '['
        Out.Kind = Type::Array;
        Out.ArrVal.clear();
        SkipWs();
        if (Pos < Data.size() && Data[Pos] == ']') {
            Advance();
            return true;
        }
        for (;;) {
            SkipWs();
            Value Elem;
            if (!ParseValue(Elem, Depth + 1)) return false;
            Out.ArrVal.push_back(std::move(Elem));
            SkipWs();
            if (Pos >= Data.size()) return SetError("Unterminated array");
            char C = Data[Pos];
            if (C == ']') {
                Advance();
                return true;
            }
            if (C != ',') return SetError("Expected ',' or ']' in array");
            Advance();
            SkipWs();
            if (Pos < Data.size() && Data[Pos] == ']') {
                return SetError("Trailing comma in array");
            }
        }
    }

    bool ParseObject(Value& Out, size_t Depth) {
        if (Depth >= kMaxDepth) return SetError("Maximum JSON nesting depth exceeded");
        Advance(); // '{'
        Out.Kind = Type::Object;
        Out.ObjVal.clear();
        SkipWs();
        if (Pos < Data.size() && Data[Pos] == '}') {
            Advance();
            return true;
        }
        for (;;) {
            SkipWs();
            if (Pos >= Data.size() || Data[Pos] != '"') {
                return SetError("Expected quoted string key in object");
            }
            std::string Key;
            if (!ParseString(Key)) return false;
            SkipWs();
            if (Pos >= Data.size() || Data[Pos] != ':') {
                return SetError("Expected ':' after object key");
            }
            Advance();
            SkipWs();
            Value Val;
            if (!ParseValue(Val, Depth + 1)) return false;
            Out.ObjVal.emplace_back(std::move(Key), std::move(Val));
            SkipWs();
            if (Pos >= Data.size()) return SetError("Unterminated object");
            char C = Data[Pos];
            if (C == '}') {
                Advance();
                return true;
            }
            if (C != ',') return SetError("Expected ',' or '}' in object");
            Advance();
            SkipWs();
            if (Pos < Data.size() && Data[Pos] == '}') {
                return SetError("Trailing comma in object");
            }
        }
    }

    bool ParseValue(Value& Out, size_t Depth) {
        if (Pos >= Data.size()) return SetError("Unexpected end of JSON input");
        char C = Peek();
        if (C == '{') return ParseObject(Out, Depth);
        if (C == '[') return ParseArray(Out, Depth);
        if (C == '"') {
            Out.Kind = Type::String;
            return ParseString(Out.StrVal);
        }
        if (C == 't') {
            if (!MatchLiteral("true")) return SetError("Invalid literal");
            Out.Kind = Type::Bool;
            Out.BoolVal = true;
            return true;
        }
        if (C == 'f') {
            if (!MatchLiteral("false")) return SetError("Invalid literal");
            Out.Kind = Type::Bool;
            Out.BoolVal = false;
            return true;
        }
        if (C == 'n') {
            if (!MatchLiteral("null")) return SetError("Invalid literal");
            Out.Kind = Type::Null;
            return true;
        }
        if (C == '-' || IsDigit(C)) {
            return ParseNumber(Out);
        }
        return SetError("Unexpected character in JSON input");
    }
};

void SerializeImpl(const Value& V, std::string& Out) {
    switch (V.Kind) {
    case Type::Null: Out += "null"; break;
    case Type::Bool: Out += (V.BoolVal ? "true" : "false"); break;
    case Type::Int: Out += std::to_string(V.IntVal); break;
    case Type::Uint: Out += std::to_string(V.UintVal); break;
    case Type::Double: {
        std::ostringstream Ss;
        Ss << std::setprecision(17) << (std::isfinite(V.DoubleVal) ? V.DoubleVal : 0.0);
        Out += Ss.str();
        break;
    }
    case Type::String:
        Out.push_back('"');
        Out += EscapeString(V.StrVal);
        Out.push_back('"');
        break;
    case Type::Array:
        Out.push_back('[');
        for (size_t I = 0; I < V.ArrVal.size(); ++I) {
            if (I) Out.push_back(',');
            SerializeImpl(V.ArrVal[I], Out);
        }
        Out.push_back(']');
        break;
    case Type::Object:
        Out.push_back('{');
        for (size_t I = 0; I < V.ObjVal.size(); ++I) {
            if (I) Out.push_back(',');
            Out.push_back('"');
            Out += EscapeString(V.ObjVal[I].first);
            Out += "\":";
            SerializeImpl(V.ObjVal[I].second, Out);
        }
        Out.push_back('}');
        break;
    }
}

} // namespace

const Value* Value::Find(std::string_view Key) const {
    if (Kind != Type::Object) return nullptr;
    for (auto It = ObjVal.rbegin(); It != ObjVal.rend(); ++It) {
        if (It->first == Key) return &It->second;
    }
    return nullptr;
}

std::string Value::GetString(std::string_view Key, const std::string& DefaultVal) const {
    const Value* V = Find(Key);
    return (V && V->IsString()) ? V->StrVal : DefaultVal;
}

bool Value::GetBoolOrInt(std::string_view Key, bool DefaultVal, bool& OutFound) const {
    OutFound = false;
    const Value* V = Find(Key);
    if (!V) return DefaultVal;
    if (V->Kind == Type::Bool) { OutFound = true; return V->BoolVal; }
    if (V->Kind == Type::Uint) { OutFound = true; return V->UintVal != 0; }
    if (V->Kind == Type::Int) { OutFound = true; return V->IntVal != 0; }
    return DefaultVal;
}

double Value::GetDouble(std::string_view Key, double DefaultVal, bool& OutFound) const {
    OutFound = false;
    const Value* V = Find(Key);
    if (!V) return DefaultVal;
    if (V->Kind == Type::Double) { OutFound = true; return V->DoubleVal; }
    if (V->Kind == Type::Uint) { OutFound = true; return (double)V->UintVal; }
    if (V->Kind == Type::Int) { OutFound = true; return (double)V->IntVal; }
    return DefaultVal;
}

bool Value::TryGetU64(uint64_t& Out) const {
    if (Kind == Type::Uint) { Out = UintVal; return true; }
    if (Kind == Type::Int && IntVal >= 0) { Out = (uint64_t)IntVal; return true; }
    if (Kind == Type::String) return ParseU64StringStrict(StrVal, Out);
    return false;
}

bool Value::TryGetU64Field(std::string_view Key, uint64_t& Out) const {
    const Value* V = Find(Key);
    return V && V->TryGetU64(Out);
}

uint64_t Value::GetU64Or(std::string_view Key, uint64_t DefaultVal) const {
    uint64_t Out = DefaultVal;
    return TryGetU64Field(Key, Out) ? Out : DefaultVal;
}

bool Parse(std::string_view Input, Value& Out, std::string* OutError) {
    Out = Value{};
    Parser P(Input);
    return P.Run(Out, OutError);
}

std::string EscapeString(std::string_view In) {
    std::string Out;
    Out.reserve(In.size() + 8);
    for (unsigned char C : In) {
        switch (C) {
        case '"':  Out += "\\\""; break;
        case '\\': Out += "\\\\"; break;
        case '\b': Out += "\\b"; break;
        case '\f': Out += "\\f"; break;
        case '\n': Out += "\\n"; break;
        case '\r': Out += "\\r"; break;
        case '\t': Out += "\\t"; break;
        default:
            if (C < 0x20u) {
                char Buf[8] = {};
                snprintf(Buf, sizeof(Buf), "\\u%04x", (unsigned)C);
                Out += Buf;
            } else {
                Out.push_back((char)C);
            }
            break;
        }
    }
    return Out;
}

std::string Serialize(const Value& V) {
    std::string Out;
    SerializeImpl(V, Out);
    return Out;
}

} // namespace MiniJson
