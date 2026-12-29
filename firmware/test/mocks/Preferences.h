#pragma once

#include <Arduino.h>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

class Preferences {
public:
    bool   begin(const char* ns, bool read_only = false);
    void   end();
    bool   isKey(const char* key) const;
    size_t getBytesLength(const char* key) const;
    size_t getBytes(const char* key, void* buf, size_t max_len) const;
    size_t putBytes(const char* key, const void* value, size_t len);
    String getString(const char* key, const String& default_val = "") const;
    size_t putString(const char* key, const String& value);
    uint16_t getUShort(const char* key, uint16_t default_val = 0) const;
    size_t   putUShort(const char* key, uint16_t value);
    bool     getBool(const char* key, bool default_val = false) const;
    size_t   putBool(const char* key, bool value);

private:
    std::string ns_;
    bool        open_      = false;
    bool        read_only_ = false;
};

namespace r00t_mock {
void clearPreferences();
void putPrefBytes(const char* ns, const char* key, const uint8_t* data, size_t len);
bool getPrefBytes(const char* ns, const char* key, std::vector<uint8_t>& out);
}  // namespace r00t_mock
