#include "board_hal.h"

#include <M5Cardputer.h>

namespace r00t {

HardwareModel     BoardHAL::s_model       = HardwareModel::UNKNOWN;
SemaphoreHandle_t BoardHAL::s_spi_mutex   = nullptr;
SPIClass          BoardHAL::s_sd_spi(FSPI);
bool              BoardHAL::s_initialized = false;

bool BoardHAL::begin() {
    if (s_initialized) {
        return true;
    }

    auto cfg = M5.config();
    cfg.internal_spk = false;  // Save power in Convention Mode
    cfg.internal_mic = false;
    M5Cardputer.begin(cfg, true);

    // Ensure true 240x135 landscape orientation across all M5GFX versions:
    // - M5GFX >= 0.3.x sets panel offset_rotation = 1 for Cardputer v1.1 & ADV,
    //   so rotation 0 is upright 240x135 landscape (calling setRotation(1) rotates
    //   90 deg into 135x240 portrait!).
    // - Older M5GFX (< 0.3.x) uses offset_rotation = 0, where rotation 1 is 240x135.
    // Probing width() < height() guarantees upright 240x135 landscape on both.
    M5Cardputer.Display.setRotation(0);
    if (M5Cardputer.Display.width() < M5Cardputer.Display.height()) {
        M5Cardputer.Display.setRotation(1);
    }
    M5Cardputer.Display.setTextWrap(false);
    M5Cardputer.Display.setBrightness(160);
    M5Cardputer.Display.fillScreen(TFT_BLACK);

    // Runtime board detection (universal binary for Cardputer v1.1 and Cardputer ADV)
    auto board = M5.getBoard();
    if (board == m5::board_t::board_M5CardputerADV) {
        s_model = HardwareModel::CARDPUTER_ADV;
    } else if (board == m5::board_t::board_M5Cardputer) {
        s_model = HardwareModel::CARDPUTER_V1_1;
    } else {
        s_model = HardwareModel::CARDPUTER_V1_1;
    }

    // Create shared SPI mutex protecting MicroSD bus (especially ADV shared EXT header)
    s_spi_mutex = xSemaphoreCreateRecursiveMutex();
    if (s_spi_mutex == nullptr) {
        return false;
    }

    // On Cardputer ADV, pull rear EXT header CS (GPIO 5) HIGH to prevent SPI bus contention
    if (s_model == HardwareModel::CARDPUTER_ADV) {
        pinMode(PIN_ADV_EXT_CS, OUTPUT);
        digitalWrite(PIN_ADV_EXT_CS, HIGH);
    }

    pinMode(PIN_SD_CS, OUTPUT);
    digitalWrite(PIN_SD_CS, HIGH);
    s_sd_spi.begin(PIN_SD_SCK, PIN_SD_MISO, PIN_SD_MOSI, PIN_SD_CS);

    s_initialized = true;
    return true;
}

HardwareModel BoardHAL::getModel() {
    return s_model;
}

const char* BoardHAL::getModelTag() {
    switch (s_model) {
        case HardwareModel::CARDPUTER_ADV:  return "ADV";
        case HardwareModel::CARDPUTER_V1_1: return "v1.1";
        default:                            return "S3";
    }
}

const char* BoardHAL::getModelApiName() {
    switch (s_model) {
        case HardwareModel::CARDPUTER_ADV:  return "cardputer_adv";
        case HardwareModel::CARDPUTER_V1_1: return "cardputer_v1_1";
        default:                            return "cardputer_unknown";
    }
}

SPIClass& BoardHAL::sdSpi() {
    return s_sd_spi;
}

SemaphoreHandle_t BoardHAL::spiMutex() {
    return s_spi_mutex;
}

bool BoardHAL::lockSpi(TickType_t timeout) {
    if (s_spi_mutex == nullptr) {
        return false;
    }
    return xSemaphoreTakeRecursive(s_spi_mutex, timeout) == pdTRUE;
}

void BoardHAL::unlockSpi() {
    if (s_spi_mutex != nullptr) {
        xSemaphoreGiveRecursive(s_spi_mutex);
    }
}

int32_t BoardHAL::getBatteryPercent() {
    int32_t lvl = M5Cardputer.Power.getBatteryLevel();
    if (lvl < 0) {
        return 0;
    }
    if (lvl > 100) {
        return 100;
    }
    return lvl;
}

bool BoardHAL::isBatteryCharging() {
    return M5Cardputer.Power.isCharging() == m5::Power_Class::is_charging_t::is_charging;
}

void BoardHAL::setDisplayBrightness(uint8_t brightness) {
    M5Cardputer.Display.setBrightness(brightness);
}

}  // namespace r00t
