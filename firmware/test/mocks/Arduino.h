#pragma once

#include <algorithm>
#include <cctype>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#ifndef ARDUINO
#define ARDUINO 10819
#endif

#ifndef DEC
#define DEC 10
#endif
#ifndef HEX
#define HEX 16
#endif

namespace r00t_mock {
extern uint32_t g_millis;
}

inline uint32_t millis() {
    return r00t_mock::g_millis;
}

inline void delay(uint32_t ms) {
    r00t_mock::g_millis += ms;
}

template <typename T, typename Lo, typename Hi>
inline T constrain(T val, Lo lo, Hi hi) {
    if (val < static_cast<T>(lo)) return static_cast<T>(lo);
    if (val > static_cast<T>(hi)) return static_cast<T>(hi);
    return val;
}

class String {
public:
    String() = default;
    String(const char* s) : s_(s ? s : "") {}
    String(const std::string& s) : s_(s) {}
    String(char c) : s_(1, c) {}
    String(int v, unsigned char base = DEC) : s_(formatSigned(v, base)) {}
    String(unsigned int v, unsigned char base = DEC) : s_(formatUnsigned(v, base)) {}
    String(long v, unsigned char base = DEC) : s_(formatSigned(v, base)) {}
    String(unsigned long v, unsigned char base = DEC) : s_(formatUnsigned(v, base)) {}
    String(long long v, unsigned char base = DEC) : s_(formatSigned(v, base)) {}
    String(unsigned long long v, unsigned char base = DEC) : s_(formatUnsigned(v, base)) {}
    String(uint8_t v, unsigned char base = DEC) : s_(formatUnsigned(v, base)) {}

    String& operator=(const char* s) {
        s_ = s ? s : "";
        return *this;
    }

    const char* c_str() const { return s_.c_str(); }
    size_t      length() const { return s_.size(); }
    bool        isEmpty() const { return s_.empty(); }
    void        reserve(size_t n) { s_.reserve(n); }

    char&       operator[](size_t i) { return s_[i]; }
    const char& operator[](size_t i) const { return s_[i]; }

    void setCharAt(size_t i, char c) {
        if (i < s_.size()) {
            s_[i] = c;
        }
    }

    bool concat(const char* s) {
        if (s) s_.append(s);
        return true;
    }

    bool concat(const char* s, size_t n) {
        if (s && n > 0) s_.append(s, n);
        return true;
    }

    bool concat(const String& o) {
        s_.append(o.s_);
        return true;
    }

    bool concat(char c) {
        s_.push_back(c);
        return true;
    }

    String& operator+=(const String& o) {
        s_ += o.s_;
        return *this;
    }
    String& operator+=(const char* s) {
        if (s) s_ += s;
        return *this;
    }
    String& operator+=(char c) {
        s_.push_back(c);
        return *this;
    }

    bool operator==(const String& o) const { return s_ == o.s_; }
    bool operator==(const char* s) const { return s_ == (s ? s : ""); }
    bool operator!=(const String& o) const { return s_ != o.s_; }
    bool operator!=(const char* s) const { return s_ != (s ? s : ""); }
    bool operator<(const String& o) const { return s_ < o.s_; }

    bool equalsIgnoreCase(const String& o) const {
        if (s_.size() != o.s_.size()) return false;
        for (size_t i = 0; i < s_.size(); ++i) {
            if (std::tolower(static_cast<unsigned char>(s_[i])) !=
                std::tolower(static_cast<unsigned char>(o.s_[i]))) {
                return false;
            }
        }
        return true;
    }

    bool startsWith(const String& prefix) const {
        return s_.size() >= prefix.s_.size() &&
               s_.compare(0, prefix.s_.size(), prefix.s_) == 0;
    }

    bool endsWith(const String& suffix) const {
        return s_.size() >= suffix.s_.size() &&
               s_.compare(s_.size() - suffix.s_.size(), suffix.s_.size(), suffix.s_) == 0;
    }

    int indexOf(char c, int from = 0) const {
        if (from < 0 || static_cast<size_t>(from) >= s_.size()) return -1;
        size_t pos = s_.find(c, static_cast<size_t>(from));
        return (pos == std::string::npos) ? -1 : static_cast<int>(pos);
    }

    int indexOf(const char* sub, int from = 0) const {
        if (!sub || from < 0 || static_cast<size_t>(from) > s_.size()) return -1;
        size_t pos = s_.find(sub, static_cast<size_t>(from));
        return (pos == std::string::npos) ? -1 : static_cast<int>(pos);
    }

    int indexOf(const String& sub, int from = 0) const {
        return indexOf(sub.c_str(), from);
    }

    int lastIndexOf(char c) const {
        size_t pos = s_.rfind(c);
        return (pos == std::string::npos) ? -1 : static_cast<int>(pos);
    }

    String substring(size_t begin_idx) const {
        if (begin_idx >= s_.size()) return String("");
        return String(s_.substr(begin_idx));
    }

    String substring(size_t begin_idx, size_t end_idx) const {
        if (begin_idx > end_idx) std::swap(begin_idx, end_idx);
        if (begin_idx >= s_.size()) return String("");
        if (end_idx > s_.size()) end_idx = s_.size();
        return String(s_.substr(begin_idx, end_idx - begin_idx));
    }

    void trim() {
        size_t start = 0;
        while (start < s_.size() && std::isspace(static_cast<unsigned char>(s_[start]))) {
            start++;
        }
        size_t end = s_.size();
        while (end > start && std::isspace(static_cast<unsigned char>(s_[end - 1]))) {
            end--;
        }
        s_ = s_.substr(start, end - start);
    }

    void toUpperCase() {
        for (char& c : s_) {
            c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        }
    }

    void toLowerCase() {
        for (char& c : s_) {
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
    }

    void remove(size_t idx, size_t count = 1) {
        if (idx < s_.size()) {
            s_.erase(idx, count);
        }
    }

    long toInt() const {
        return std::strtol(s_.c_str(), nullptr, 10);
    }

    const std::string& std_str() const { return s_; }

private:
    static std::string formatSigned(long long v, unsigned char base) {
        if (base == HEX) {
            char buf[32];
            std::snprintf(buf, sizeof(buf), "%llx", static_cast<unsigned long long>(v));
            return std::string(buf);
        }
        return std::to_string(v);
    }

    static std::string formatUnsigned(unsigned long long v, unsigned char base) {
        if (base == HEX) {
            char buf[32];
            std::snprintf(buf, sizeof(buf), "%llx", v);
            return std::string(buf);
        }
        return std::to_string(v);
    }

    std::string s_;
};

inline String operator+(const String& a, const String& b) {
    String out = a;
    out += b;
    return out;
}
inline String operator+(const String& a, const char* b) {
    String out = a;
    out += b;
    return out;
}
inline String operator+(const char* a, const String& b) {
    String out(a);
    out += b;
    return out;
}
inline String operator+(const String& a, char b) {
    String out = a;
    out += b;
    return out;
}

class Print;

class Printable {
public:
    virtual ~Printable() = default;
    virtual size_t printTo(Print& p) const = 0;
};

class Print {
public:
    virtual ~Print() = default;
    virtual size_t write(uint8_t b) = 0;
    virtual size_t write(const uint8_t* buf, size_t len) {
        size_t n = 0;
        for (size_t i = 0; i < len; ++i) {
            n += write(buf[i]);
        }
        return n;
    }

    size_t print(const char* s) {
        if (!s) return 0;
        return write(reinterpret_cast<const uint8_t*>(s), std::strlen(s));
    }
    size_t print(const String& s) {
        return write(reinterpret_cast<const uint8_t*>(s.c_str()), s.length());
    }
    size_t println() {
        return print("\n");
    }
    size_t println(const char* s) {
        return print(s) + println();
    }
    size_t println(const String& s) {
        return print(s) + println();
    }
    size_t printf(const char* fmt, ...) {
        char buf[512];
        va_list ap;
        va_start(ap, fmt);
        int n = std::vsnprintf(buf, sizeof(buf), fmt, ap);
        va_end(ap);
        if (n <= 0) return 0;
        size_t to_write = static_cast<size_t>(n) < sizeof(buf) ? static_cast<size_t>(n) : sizeof(buf) - 1;
        return write(reinterpret_cast<const uint8_t*>(buf), to_write);
    }
};

class Stream : public Print {
public:
    virtual int available() = 0;
    virtual int read() = 0;
    virtual size_t readBytes(char* buf, size_t len) {
        size_t n = 0;
        while (n < len) {
            int c = read();
            if (c < 0) break;
            buf[n++] = static_cast<char>(c);
        }
        return n;
    }
};
