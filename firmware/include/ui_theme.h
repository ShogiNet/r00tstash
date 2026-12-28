#pragma once

#include <cstdint>

namespace r00t {

// Green-on-black phosphor terminal palette (RGB565) for 240x135 ST7789 TFT
namespace theme {
constexpr uint16_t BG_BLACK     = 0x0000;  // #000000
constexpr uint16_t PHOSPHOR     = 0x07E8;  // #00FF41
constexpr uint16_t MUTED_GREEN  = 0x02E3;  // #005F1A
constexpr uint16_t DIM_GREEN    = 0x04A5;  // #009428
constexpr uint16_t WARN_AMBER   = 0xFD80;  // #FFB000
constexpr uint16_t ALERT_RED    = 0xF986;  // #FF3131
constexpr uint16_t TEXT_WHITE   = 0xFFFF;  // #FFFFFF

constexpr int SCREEN_W = 240;
constexpr int SCREEN_H = 135;
}  // namespace theme

enum class UiView : uint8_t {
    LIVE_STATS = 0,
    WIFI_QR    = 1,
    SYSOP_INFO = 2
};

enum class UiAction : uint8_t {
    NONE = 0,
    LAUNCH_WIZARD,
    TRIGGER_CLOUD_SYNC
};

}  // namespace r00t
