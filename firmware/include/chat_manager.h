#pragma once

#include <Arduino.h>
#include <cstdint>
#include <vector>
#include "config_types.h"
#include "storage_sd.h"

namespace r00t {

struct ChatMessage {
    uint32_t seq       = 0;
    uint16_t boot_id   = 0;
    uint32_t uptime_ms = 0;
    String   handle;
    String   role;     // "Member" or "Admin"
    String   text;
};

// Manages append-only /r00tstash/chat/messages.jsonl plus a fast RAM ring buffer
// for lightweight 3-5s short polling (zero SSE/WebSockets) and Cardputer SysOp chat.
class ChatManager {
public:
    bool begin(StorageSD& storage);

    // Appends a sanitized message to /r00tstash/chat/messages.jsonl and RAM ring buffer
    bool postMessage(const String& handle,
                     const String& role,
                     const String& raw_text,
                     const String& mac_hash,
                     bool          enforce_rate_limit,
                     StorageSD&    storage,
                     RuntimeStats& stats,
                     ChatMessage&  out_msg,
                     String&       out_error,
                     int&          out_http_status);

    // Returns messages with seq > after_seq (up to limit)
    std::vector<ChatMessage> getMessagesSince(uint32_t after_seq, size_t limit = 25) const;

    // Returns the most recent N messages (for Cardputer TFT View 3)
    std::vector<ChatMessage> getRecentMessages(size_t count = 6) const;

    // Admin moderation: delete a single message by seq or clear all chat messages
    bool deleteMessageBySeq(uint32_t seq, StorageSD& storage);
    bool clearAll(StorageSD& storage);

    uint32_t latestSeq() const { return latest_seq_; }
    uint32_t epoch() const { return epoch_; }
    size_t   bufferedCount() const { return ring_.size(); }

    static String sanitizeMessageText(const String& raw, size_t max_len = 280);

private:
    struct ChatRate {
        String   mac_hash;
        uint32_t last_post_ms = 0;
    };

    bool rewriteLogLocked(StorageSD& storage) const;
    static String serializeMessageLine(const ChatMessage& m);

    std::vector<ChatMessage> ring_;
    std::vector<ChatRate>    rates_;
    uint32_t                 latest_seq_ = 0;
    uint32_t                 epoch_      = 1;
};

}  // namespace r00t
