#pragma once

#include <Arduino.h>
#include "chat_manager.h"
#include "config_types.h"
#include "nvs_vault.h"
#include "power_manager.h"
#include "storage_sd.h"
#include "ui_theme.h"

namespace r00t {

class UiDashboard {
public:
    void showBootSplash(const RuntimeStats& stats);
    void showFatalSdError();
    void attachChat(ChatManager* chat) { chat_ = chat; }

    // Renders the currently active view (skipped automatically if TFT is asleep)
    void render(const NodeConfig& cfg, const RuntimeStats& stats, bool force = false);

    // Handles global 56-key shortcuts (Fn+W setup wizard, Fn+S v2 Cloud Sync, etc.).
    UiAction handleKeyboard(NodeConfig&   cfg,
                            RuntimeStats& stats,
                            PowerManager& power,
                            StorageSD&    storage);

    void setView(UiView view);
    UiView view() const { return current_view_; }

    // Flash a brief status toast on the dashboard
    void setToast(const String& msg, uint32_t duration_ms = 2200);
    void markDirty() { dirty_ = true; }

private:
    void renderLiveStats(const NodeConfig& cfg, const RuntimeStats& stats);
    void renderWifiQr(const NodeConfig& cfg, const RuntimeStats& stats);
    void renderSysopInfo(const NodeConfig& cfg, const RuntimeStats& stats);

    static String formatUptime(uint32_t ms);
    static String formatBytes(uint64_t bytes);
    static String truncate(const String& s, size_t max_chars);

    UiView       current_view_   = UiView::LIVE_STATS;
    bool         dirty_          = true;
    uint32_t     last_render_ms_ = 0;
    String       toast_msg_;
    uint32_t     toast_until_ms_ = 0;
    String       sysop_input_;
    ChatManager* chat_           = nullptr;
};

}  // namespace r00t
