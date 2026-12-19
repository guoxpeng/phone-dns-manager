// json.hpp — V3.2 控制面严格 JSON 解析器（P0-03）
//
// 只用于 4096 字节以内的控制面请求/持久化文件，故意做成"最小但严格"：
//   · 限制输入长度 / 嵌套深度 / 键数 / 字符串长度 / 数组长度，超限直接拒绝；
//   · 拒绝重复键、尾随垃圾、非法数字（前导 0、小数、指数）、未闭合结构；
//   · 字符串仅接受可打印 ASCII 与合法转义（\" \\ \/ \b \f \n \r \t），拒绝 \uXXXX；
//   · 数字只接受十进制整数并检查 long long 溢出。
// 任何不符合规范的输入返回 false + 人类可读错误（仅用于诊断，不参与逻辑）。
#pragma once

#include <cstddef>
#include <cstdio>
#include <map>
#include <string>
#include <vector>

namespace pdm {
namespace json {

struct Limits {
    std::size_t maxInput = 4096;
    int maxDepth = 6;
    std::size_t maxKeys = 64;
    std::size_t maxStr = 512;
    std::size_t maxArray = 1024;
};

struct Value {
    enum class Type { Null, Bool, Number, String, Array, Object };
    Type type = Type::Null;
    bool b = false;
    long long num = 0;
    std::string str;
    std::vector<Value> arr;
    std::map<std::string, Value> obj;

    bool isNull() const { return type == Type::Null; }
    bool isBool() const { return type == Type::Bool; }
    bool isNumber() const { return type == Type::Number; }
    bool isString() const { return type == Type::String; }
    bool isArray() const { return type == Type::Array; }
    bool isObject() const { return type == Type::Object; }
};

namespace detail {

class Parser {
public:
    Parser(const std::string& s, const Limits& lim) : s_(s), lim_(lim) {}

    bool parse(Value& out) {
        if (s_.size() > lim_.maxInput) return fail("input too large");
        ws();
        if (!value(out, 0)) return false;
        ws();
        if (pos_ != s_.size()) return fail("trailing garbage");
        return true;
    }
    std::string err;

private:
    bool fail(const char* m) {
        if (err.empty()) err = m;
        return false;
    }
    void ws() {
        while (pos_ < s_.size()) {
            char c = s_[pos_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') ++pos_;
            else break;
        }
    }
    bool value(Value& v, int depth) {
        if (depth > lim_.maxDepth) return fail("depth exceeded");
        if (pos_ >= s_.size()) return fail("unexpected end");
        char c = s_[pos_];
        if (c == '{') return object(v, depth);
        if (c == '[') return array(v, depth);
        if (c == '"') { v.type = Value::Type::String; return string(v.str); }
        if (c == 't') return literal("true", v, true);
        if (c == 'f') return literal("false", v, false);
        if (c == 'n') return literal("null", v, false);
        if (c == '-' || (c >= '0' && c <= '9')) return number(v);
        return fail("unexpected character");
    }
    bool literal(const char* word, Value& v, bool bval) {
        std::size_t n = 0;
        while (word[n]) ++n;
        if (s_.compare(pos_, n, word) != 0) return fail("bad literal");
        pos_ += n;
        if (word[0] == 'n') v.type = Value::Type::Null;
        else { v.type = Value::Type::Bool; v.b = bval; }
        return true;
    }
    bool number(Value& v) {
        const std::size_t start = pos_;
        bool neg = false;
        if (s_[pos_] == '-') { neg = true; ++pos_; }
        if (pos_ >= s_.size()) return fail("bad number");
        if (s_[pos_] == '0') {
            ++pos_;
            // 前导 0 后不得再接数字
            if (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') return fail("leading zero");
        } else if (s_[pos_] >= '1' && s_[pos_] <= '9') {
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        } else {
            return fail("bad number");
        }
        // 小数/指数一律拒绝（控制面只使用整数）
        if (pos_ < s_.size() && (s_[pos_] == '.' || s_[pos_] == 'e' || s_[pos_] == 'E')) return fail("non-integer number");
        if (pos_ - start > 20) return fail("number too long");
        long long acc = 0;
        for (std::size_t i = start + (neg ? 1 : 0); i < pos_; ++i) {
            int d = s_[i] - '0';
            if (acc > (9223372036854775807LL - d) / 10) return fail("number overflow");
            acc = acc * 10 + d;
        }
        if (!neg) {
            if (acc > 9223372036854775807LL) return fail("number overflow");
            v.num = acc;
        } else {
            v.num = -acc;
        }
        v.type = Value::Type::Number;
        return true;
    }
    bool string(std::string& out) {
        if (pos_ >= s_.size() || s_[pos_] != '"') return fail("expected string");
        ++pos_;
        out.clear();
        while (pos_ < s_.size()) {
            unsigned char c = static_cast<unsigned char>(s_[pos_++]);
            if (c == '"') return true;
            if (c == '\\') {
                if (pos_ >= s_.size()) return fail("unterminated escape");
                char e = s_[pos_++];
                switch (e) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    default: return fail("unsupported escape");
                }
            } else if (c < 0x20) {
                return fail("control character in string");
            } else {
                out.push_back(static_cast<char>(c));
            }
            if (out.size() > lim_.maxStr) return fail("string too long");
        }
        return fail("unterminated string");
    }
    bool object(Value& v, int depth) {
        v.type = Value::Type::Object;
        v.obj.clear();
        ++pos_;  // '{'
        ws();
        if (pos_ < s_.size() && s_[pos_] == '}') { ++pos_; return true; }
        for (;;) {
            ws();
            std::string key;
            if (!string(key)) return false;
            ws();
            if (pos_ >= s_.size() || s_[pos_] != ':') return fail("expected ':'");
            ++pos_;
            ws();
            Value child;
            if (!value(child, depth + 1)) return false;
            if (v.obj.find(key) != v.obj.end()) return fail("duplicate key");
            if (v.obj.size() + 1 > lim_.maxKeys) return fail("too many keys");
            v.obj[key] = std::move(child);
            ws();
            if (pos_ >= s_.size()) return fail("unterminated object");
            if (s_[pos_] == ',') { ++pos_; continue; }
            if (s_[pos_] == '}') { ++pos_; return true; }
            return fail("expected ',' or '}'");
        }
    }
    bool array(Value& v, int depth) {
        v.type = Value::Type::Array;
        v.arr.clear();
        ++pos_;  // '['
        ws();
        if (pos_ < s_.size() && s_[pos_] == ']') { ++pos_; return true; }
        for (;;) {
            ws();
            Value child;
            if (!value(child, depth + 1)) return false;
            if (v.arr.size() + 1 > lim_.maxArray) return fail("array too large");
            v.arr.push_back(std::move(child));
            ws();
            if (pos_ >= s_.size()) return fail("unterminated array");
            if (s_[pos_] == ',') { ++pos_; continue; }
            if (s_[pos_] == ']') { ++pos_; return true; }
            return fail("expected ',' or ']'");
        }
    }

    const std::string& s_;
    Limits lim_;
    std::size_t pos_ = 0;
};

} // namespace detail

inline bool parse(const std::string& s, Value& out, std::string& err, const Limits& lim = Limits()) {
    detail::Parser p(s, lim);
    err.clear();
    if (!p.parse(out)) { err = p.err; return false; }
    return true;
}

inline bool parse(const std::string& s, Value& out, const Limits& lim = Limits()) {
    std::string ignored;
    return parse(s, out, ignored, lim);
}

// 写 JSON 字符串字面量内容（不含两侧引号）
inline std::string escape(const std::string& s) {
    std::string o;
    o.reserve(s.size() + 8);
    for (std::size_t i = 0; i < s.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        switch (c) {
            case '"': o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            default:
                if (c < 0x20) {
                    char b[8];
                    std::snprintf(b, sizeof(b), "\\u%04x", static_cast<unsigned>(c));
                    o += b;
                } else {
                    o.push_back(static_cast<char>(c));
                }
        }
    }
    return o;
}

} // namespace json
} // namespace pdm
