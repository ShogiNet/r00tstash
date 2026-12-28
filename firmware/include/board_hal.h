#pragma once

#include <Arduino.h>
#include <SPI.h>
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include "config_types.h"

namespace r00t {

// MicroSD SPI pins shared across Cardputer v1.1 and Cardputer ADV
constexpr int PIN_SD_SCK   = 40;
constexpr int PIN_SD_MISO  = 39;
constexpr int PIN_SD_MOSI  = 14;
constexpr int PIN_SD_CS    = 12;

// Cardputer ADV rear 14-pin EXT header shared SPI CS (must be held HIGH before SD init)
constexpr int PIN_ADV_EXT_CS = 5;

class BoardHAL {
public:
    static bool begin();

    static HardwareModel getModel();
    static const char*   getModelTag();       // "v1.1" | "ADV" | "ESP32S3"
    static const char*   getModelApiName();   // "cardputer_v1_1" | "cardputer_adv"

    static SPIClass&         sdSpi();
    static SemaphoreHandle_t spiMutex();
    static bool              lockSpi(TickType_t timeout = pdMS_TO_TICKS(2000));
    static void              unlockSpi();

    static int32_t getBatteryPercent();
    static bool    isBatteryCharging();

    static void setDisplayBrightness(uint8_t brightness);

private:
    static HardwareModel     s_model;
    static SemaphoreHandle_t s_spi_mutex;
    static SPIClass          s_sd_spi;
    static bool              s_initialized;
};

// RAII guard for the shared MicroSD SPI mutex
class SpiLockGuard {
public:
    explicit SpiLockGuard(TickType_t timeout = pdMS_TO_TICKS(2000))
        : locked_(BoardHAL::lockSpi(timeout)) {}
    ~SpiLockGuard() {
        if (locked_) {
            BoardHAL::unlockSpi();
        }
    }
    bool locked() const { return locked_; }
    SpiLockGuard(const SpiLockGuard&) = delete;
    SpiLockGuard& operator=(const SpiLockGuard&) = delete;

private:
    bool locked_;
};

}  // namespace r00t
