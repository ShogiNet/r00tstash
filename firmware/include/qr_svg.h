#pragma once

#include <Arduino.h>
#include <cstdint>

namespace r00t {

// Generates a compact, standards-compliant, offline inline SVG QR code
// using the lgfx_qrcode encoder already compiled in M5GFX.
// ecc: 0 = LOW (7%), 1 = MEDIUM (15%), 2 = QUARTILE (25%), 3 = HIGH (30%).
String generateQrSvg(const String& text, uint8_t ecc = 0, uint16_t px_size = 180);

}  // namespace r00t
