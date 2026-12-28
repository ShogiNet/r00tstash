#include "qr_svg.h"

#include <lgfx/utility/lgfx_qrcode.h>
#include <vector>

namespace r00t {

namespace {

// Byte-mode capacity table for QR versions 1..15 at ECC_LOW (0) and ECC_MEDIUM (1)
constexpr uint16_t kByteCapLow[15] = {
    17, 32, 53, 78, 106, 134, 154, 192, 230, 271, 321, 367, 425, 458, 520
};
constexpr uint16_t kByteCapMed[15] = {
    14, 26, 42, 62, 84, 106, 122, 152, 180, 213, 251, 287, 331, 362, 412
};

uint8_t pickQrVersion(size_t byte_len, uint8_t ecc) {
    const uint16_t* table = (ecc == ECC_MEDIUM) ? kByteCapMed : kByteCapLow;
    for (uint8_t v = 1; v <= 15; ++v) {
        if (byte_len <= table[v - 1]) {
            return v;
        }
    }
    return 15;
}

}  // namespace

String generateQrSvg(const String& text, uint8_t ecc, uint16_t px_size) {
    if (text.length() == 0) {
        return "";
    }

    uint8_t use_ecc = (ecc == ECC_MEDIUM) ? ECC_MEDIUM : ECC_LOW;
    uint8_t version = pickQrVersion(text.length(), use_ecc);

    uint16_t buf_size = lgfx_qrcode_getBufferSize(version);
    std::vector<uint8_t> modules(buf_size, 0);

    QRCode qr = {};
    int8_t rc = lgfx_qrcode_initText(&qr, modules.data(), version, use_ecc, text.c_str());
    if (rc != 0 || qr.size == 0) {
        // Fallback to ECC_LOW + version bump if init fails
        if (version < 15) {
            version++;
            buf_size = lgfx_qrcode_getBufferSize(version);
            modules.assign(buf_size, 0);
            rc = lgfx_qrcode_initText(&qr, modules.data(), version, ECC_LOW, text.c_str());
        }
        if (rc != 0 || qr.size == 0) {
            return "";
        }
    }

    const int quiet = 4;
    const int vb    = static_cast<int>(qr.size) + quiet * 2;

    String svg;
    svg.reserve(static_cast<size_t>(qr.size) * 48 + 256);
    svg += "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 ";
    svg += String(vb);
    svg += " ";
    svg += String(vb);
    svg += "\" width=\"";
    svg += String(px_size);
    svg += "\" height=\"";
    svg += String(px_size);
    svg += "\" shape-rendering=\"crispEdges\" role=\"img\" aria-label=\"QR Code\">";
    svg += "<rect width=\"100%\" height=\"100%\" fill=\"#fff\"/>";
    svg += "<path fill=\"none\" stroke=\"#000\" stroke-width=\"1\" transform=\"translate(";
    svg += String(quiet);
    svg += " ";
    svg += String(quiet);
    svg += ".5)\" d=\"";

    // Horizontal run-length encoding keeps SVG compact (<1.2 KB for Lobby, <3.5 KB for Claim)
    for (uint8_t y = 0; y < qr.size; ++y) {
        uint8_t x = 0;
        while (x < qr.size) {
            if (!lgfx_qrcode_getModule(&qr, x, y)) {
                x++;
                continue;
            }
            uint8_t run = 1;
            while (static_cast<uint8_t>(x + run) < qr.size && lgfx_qrcode_getModule(&qr, x + run, y)) {
                run++;
            }
            svg += 'M';
            svg += String(x);
            svg += ' ';
            svg += String(y);
            svg += 'h';
            svg += String(run);
            x += run;
        }
    }

    svg += "\"/></svg>";
    return svg;
}

}  // namespace r00t
