#include "chat_manager.h"

#include <ArduinoJson.h>
#include <SD.h>
#include "board_hal.h"

namespace r00t {

namespace {
constexpr size_t   MAX_RAM_MESSAGES    = 50;
constexpr size_t   MAX_CHAT_RATES      = 32;
constexpr uint32_t CHAT_COOLDOWN_MS    = 2000;  // 1 message / 2s per MAC for Members
constexpr size_t   MAX_CHAT_TEXT_CHARS = 280;
}  // namespace

String ChatManager::sanitizeMessageText(const String& raw, size_t max_len) {
    String out;
    out.reserve(min(raw.length(), max_len));
    for (size_t i = 0; i < raw.length() && out.length() < max_len; ++i) {
        char c = raw[i];
        if (c == '\r' || c == '\n' || c == '\t') {
            out += ' ';
        } else if (static_cast<uint8_t>(c) >= 0x20 && static_cast<uint8_t>(c) <= 0x7E) {
            out += c;
        }
    }
    out.trim();
    return out;
}

String ChatManager::serializeMessageLine(const ChatMessage& m) {
    String line;
    line.reserve(m.text.length() + 128);
    line += "{\"seq\":";
    line += String(m.seq);
    line += ",\"boot_id\":";
    line += String(m.boot_id);
    line += ",\"uptime_ms\":";
    line += String(m.uptime_ms);
    line += ",\"handle\":\"";
    line += StorageSD::escapeJsonString(m.handle);
    line += "\",\"role\":\"";
    line += StorageSD::escapeJsonString(m.role);
    line += "\",\"msg\":\"";
    line += StorageSD::escapeJsonString(m.text);
    line += "\"}";
    return line;
}

bool ChatManager::begin(StorageSD& storage) {
    ring_.clear();
    latest_seq_ = 0;
    epoch_      = 1;

    if (!storage.isMounted()) {
        return false;
    }

    SpiLockGuard lock;
    if (!lock.locked()) {
        return false;
    }

    if (!SD.exists(SD_FILE_CHAT_LOG)) {
        return true;
    }

    File f = SD.open(SD_FILE_CHAT_LOG, FILE_READ);
    if (!f) {
        return false;
    }

    // Read tail window if log is large
    constexpr size_t kTailWindow = 16384;
    size_t sz = f.size();
    if (sz > kTailWindow) {
        f.seek(sz - kTailWindow);
        f.readStringUntil('\n');
    }

    while (f.available()) {
        String line = f.readStringUntil('\n');
        line.trim();
        if (line.length() == 0) {
            continue;
        }
        JsonDocument doc;
        if (deserializeJson(doc, line)) {
            continue;
        }
        ChatMessage m;
        m.seq       = doc["seq"] | 0u;
        m.boot_id   = doc["boot_id"] | 0u;
        m.uptime_ms = doc["uptime_ms"] | 0u;
        m.handle    = doc["handle"] | "";
        m.role      = doc["role"] | "Member";
        m.text      = doc["msg"] | "";
        if (m.seq > 0 && m.handle.length() > 0 && m.text.length() > 0) {
            if (m.seq > latest_seq_) {
                latest_seq_ = m.seq;
            }
            if (ring_.size() >= MAX_RAM_MESSAGES) {
                ring_.erase(ring_.begin());
            }
            ring_.push_back(m);
        }
    }

    f.close();
    return true;
}

bool ChatManager::postMessage(const String& handle,
                              const String& role,
                              const String& raw_text,
                              const String& mac_hash,
                              bool          enforce_rate_limit,
                              StorageSD&    storage,
                              RuntimeStats& stats,
                              ChatMessage&  out_msg,
                              String&       out_error,
                              int&          out_http_status) {
    uint32_t now = millis();
    if (enforce_rate_limit && mac_hash.length() > 0) {
        for (const auto& r : rates_) {
            if (r.mac_hash == mac_hash && (now - r.last_post_ms) < CHAT_COOLDOWN_MS) {
                out_error       = "Slow down: wait 2s between chat messages.";
                out_http_status = 429;
                return false;
            }
        }
    }

    String clean = sanitizeMessageText(raw_text, MAX_CHAT_TEXT_CHARS);
    if (clean.length() == 0) {
        out_error       = "Message cannot be empty (printable ASCII, max 280 chars).";
        out_http_status = 400;
        return false;
    }

    latest_seq_++;
    ChatMessage m;
    m.seq       = latest_seq_;
    m.boot_id   = stats.boot_id;
    m.uptime_ms = now;
    m.handle    = handle;
    m.role      = role;
    m.text      = clean;

    String line = serializeMessageLine(m);
    if (!storage.appendLineLocked(SD_FILE_CHAT_LOG, line)) {
        out_error       = "Failed to persist chat message to SD.";
        out_http_status = 500;
        return false;
    }

    if (ring_.size() >= MAX_RAM_MESSAGES) {
        ring_.erase(ring_.begin());
    }
    ring_.push_back(m);

    if (enforce_rate_limit && mac_hash.length() > 0) {
        bool updated = false;
        for (auto& r : rates_) {
            if (r.mac_hash == mac_hash) {
                r.last_post_ms = now;
                updated        = true;
                break;
            }
        }
        if (!updated) {
            if (rates_.size() >= MAX_CHAT_RATES) {
                rates_.erase(rates_.begin());
            }
            ChatRate cr;
            cr.mac_hash     = mac_hash;
            cr.last_post_ms = now;
            rates_.push_back(cr);
        }
    }

    storage.appendAuditEvent(
        stats,
        "CHAT_POST",
        role.c_str(),
        handle.c_str(),
        mac_hash.c_str(),
        "/api/chat/messages",
        clean.length(),
        201);

    out_msg         = m;
    out_http_status = 201;
    return true;
}

std::vector<ChatMessage> ChatManager::getMessagesSince(uint32_t after_seq, size_t limit) const {
    std::vector<ChatMessage> out;
    if (limit == 0) {
        return out;
    }
    if (limit > MAX_RAM_MESSAGES) {
        limit = MAX_RAM_MESSAGES;
    }

    for (const auto& m : ring_) {
        if (m.seq > after_seq) {
            out.push_back(m);
        }
    }
    if (out.size() > limit) {
        out.erase(out.begin(), out.end() - static_cast<ptrdiff_t>(limit));
    }
    return out;
}

std::vector<ChatMessage> ChatManager::getRecentMessages(size_t count) const {
    std::vector<ChatMessage> out;
    if (count == 0 || ring_.empty()) {
        return out;
    }
    size_t start = (ring_.size() > count) ? (ring_.size() - count) : 0;
    for (size_t i = start; i < ring_.size(); ++i) {
        out.push_back(ring_[i]);
    }
    return out;
}

bool ChatManager::rewriteLogLocked(StorageSD& storage) const {
    String body;
    body.reserve(ring_.size() * 96);
    for (const auto& m : ring_) {
        body += serializeMessageLine(m);
        body += "\n";
    }
    return storage.writeFileAtomicLocked(SD_FILE_CHAT_LOG, body);
}

bool ChatManager::deleteMessageBySeq(uint32_t seq, StorageSD& storage) {
    bool found = false;
    for (auto it = ring_.begin(); it != ring_.end(); ++it) {
        if (it->seq == seq) {
            ring_.erase(it);
            found = true;
            break;
        }
    }
    if (!found) {
        return false;
    }
    epoch_++;
    return rewriteLogLocked(storage);
}

bool ChatManager::clearAll(StorageSD& storage) {
    ring_.clear();
    epoch_++;
    return storage.writeFileAtomicLocked(SD_FILE_CHAT_LOG, "");
}

}  // namespace r00t
