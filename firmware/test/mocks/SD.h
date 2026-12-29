#pragma once

#include <Arduino.h>
#include <SPI.h>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

constexpr const char* FILE_READ   = "r";
constexpr const char* FILE_WRITE  = "w";
constexpr const char* FILE_APPEND = "a";

enum sdcard_type_t {
    CARD_NONE = 0,
    CARD_SDHC = 3
};

class File : public Stream {
public:
    File() = default;
    File(std::string path, bool is_dir, bool writable, bool append);

    operator bool() const { return valid_; }
    bool        isDirectory() const { return is_dir_; }
    const char* name() const { return path_.c_str(); }
    size_t      size() const;
    bool        seek(uint32_t pos);
    void        close();

    int    available() override;
    int    read() override;
    size_t read(uint8_t* buf, size_t len);
    String readStringUntil(char terminator);

    size_t write(uint8_t b) override;
    size_t write(const uint8_t* buf, size_t len) override;

    File openNextFile();

private:
    bool                     valid_     = false;
    bool                     is_dir_    = false;
    bool                     writable_  = false;
    std::string              path_;
    size_t                   pos_       = 0;
    std::vector<std::string> dir_items_;
    size_t                   dir_index_ = 0;
};

class SDFS {
public:
    bool          begin(int cs_pin, SPIClass& spi, uint32_t freq = 20000000);
    sdcard_type_t cardType() const { return mounted_ ? CARD_SDHC : CARD_NONE; }
    bool          exists(const char* path) const;
    bool          mkdir(const char* path);
    File          open(const char* path, const char* mode = FILE_READ);
    bool          remove(const char* path);
    bool          rename(const char* from, const char* to);
    uint64_t      totalBytes() const;
    uint64_t      usedBytes() const;

private:
    bool mounted_ = false;
};

extern SDFS SD;

namespace r00t_mock {
void resetMockSd(uint64_t total_bytes = 32ULL * 1024ULL * 1024ULL * 1024ULL,
                 uint64_t base_used_bytes = 0);
bool readMockSdFile(const std::string& path, std::string& out);
void writeMockSdFile(const std::string& path, const std::string& data);
}  // namespace r00t_mock
