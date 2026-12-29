#pragma once

#include <Arduino.h>
#include "config_types.h"
#include "qr_svg.h"

namespace r00t {

inline String escapeHtml(const String& s) {
    String out;
    out.reserve(s.length() + 16);
    for (size_t i = 0; i < s.length(); ++i) {
        char c = s[i];
        switch (c) {
            case '&':  out += "&amp;";  break;
            case '<':  out += "&lt;";   break;
            case '>':  out += "&gt;";   break;
            case '"':  out += "&quot;"; break;
            case '\'': out += "&#39;";  break;
            default:   out += c;        break;
        }
    }
    return out;
}

// Self-contained Captive Portal Briefing Lobby (< 12 KB, zero external assets).
// Strictly a briefing lobby: NEVER serves the full CTF/Vault app inside OS CNA webviews.
inline String renderBriefingLobbyHtml(const NodeConfig& cfg, const String& ap_ip) {
    const String qr_svg     = generateQrSvg(DEFAULT_HUB_URL, 1 /* ECC_MEDIUM */, 156);
    const String local_url  = "http://" + ap_ip;
    const String safe_node  = escapeHtml(cfg.node_handle);
    const String safe_ssid  = escapeHtml(cfg.wifi.ssid);
    const String safe_local = escapeHtml(local_url);
    const String safe_hub   = escapeHtml(String(DEFAULT_HUB_URL));

    String html;
    html.reserve(7200);
    html += F(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        "<title>r00tstash // Offline Briefing</title><style>"
        "*{box-sizing:border-box}"
        "body{margin:0;padding:14px;background:#090b0e;color:#e6edf3;"
        "font:14px/1.5 system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;"
        "-webkit-font-smoothing:antialiased}"
        ".w{max-width:440px;margin:0 auto;display:flex;flex-direction:column;gap:12px}"
        ".al{background:rgba(245,158,11,.12);color:#f59e0b;border:1px solid rgba(245,158,11,.35);"
        "border-radius:10px;padding:10px 12px;font:600 12px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;"
        "text-align:center;letter-spacing:.3px}"
        ".hd{background:#111419;border:1px solid #232933;border-radius:10px;padding:14px}"
        ".brand{display:flex;align-items:center;gap:8px;font:700 17px/1.2 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}"
        ".dot{width:8px;height:8px;border-radius:50%;background:#22c55e;box-shadow:0 0 0 3px rgba(34,197,94,.2);flex-shrink:0}"
        ".sub{color:#8b949e;font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;margin:6px 0 0;word-break:break-word}"
        ".box{background:#111419;border:1px solid #232933;border-radius:10px;padding:14px}"
        ".lbl{font:600 11px/1.3 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:#8b949e;"
        "text-transform:uppercase;letter-spacing:.6px;margin-bottom:10px}"
        ".cp{display:flex;flex-direction:column;gap:8px;width:100%}"
        ".url{width:100%;background:#181c23;color:#e6edf3;border:1px solid #323a47;border-radius:6px;"
        "padding:10px 11px;font:600 13px/1.3 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;"
        "letter-spacing:-.2px;outline:none}"
        ".url:focus{border-color:#22c55e}"
        "button{width:100%;background:#22c55e;color:#041209;border:0;border-radius:6px;padding:10px 12px;"
        "font:600 13px/1.2 inherit;min-height:40px;cursor:pointer}"
        "button:active{background:#16a34a}"
        "button.sec{background:#181c23;color:#e6edf3;border:1px solid #323a47}"
        "button.sec:active{border-color:#22c55e;color:#22c55e}"
        ".steps{margin:12px 0 0;padding-left:18px;color:#8b949e;font-size:13px}"
        ".steps li{margin:6px 0}.steps b{color:#e6edf3}"
        ".qr{display:flex;flex-direction:column;align-items:center;gap:10px;text-align:center}"
        ".qrf{background:#fff;padding:8px;border-radius:8px;display:inline-flex}"
        ".qrf svg{display:block;max-width:100%;height:auto}"
        ".sm{font-size:12px;color:#8b949e;line-height:1.45}"
        ".ok{color:#22c55e;font:600 12px/1.3 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;min-height:16px;margin-top:8px}"
        "</style></head><body><div class=\"w\">"
        "<div class=\"al\">NO INTERNET ACCESS &middot; OFFLINE LOCAL NODE</div>"
        "<div class=\"hd\"><div class=\"brand\"><span class=\"dot\"></span>r00tstash // Briefing Lobby</div>"
        "<p class=\"sub\">NODE: ");
    html += safe_node;
    html += F(" &middot; SSID: ");
    html += safe_ssid;
    html += F(
        "</p></div><div class=\"box\"><div class=\"lbl\">1. Open in a Real Phone Browser</div>"
        "<div class=\"cp\"><input id=\"u1\" class=\"url\" readonly value=\"");
    html += safe_local;
    html += F(
        "\"><button type=\"button\" onclick=\"cp('u1','Local IP copied!')\">Copy Local IP</button></div>"
        "<ol class=\"steps\">"
        "<li><b>iOS:</b> Tap <b>Cancel</b> &rarr; <b>Use Without Internet</b>, then open <b>Safari</b>.</li>"
        "<li><b>Android:</b> Keep this Wi-Fi connection (ignore &ldquo;No Internet&rdquo;), then open <b>Chrome</b>.</li>"
        "<li>Paste <b>");
    html += safe_local;
    html += F(
        "</b> in your real browser to solve the 3-stage Mobile CTF &amp; unlock The Vault.</li>"
        "</ol><div id=\"st\" class=\"ok\"></div></div>"
        "<div class=\"box qr\"><div class=\"lbl\" style=\"margin-bottom:2px\">2. Cloud Hub &amp; Claim Redemption</div>"
        "<div class=\"qrf\">");
    html += qr_svg;
    html += F("</div><div class=\"cp\"><input id=\"u2\" class=\"url\" readonly value=\"");
    html += safe_hub;
    html += F(
        "\"><button type=\"button\" class=\"sec\" onclick=\"cp('u2','Hub URL copied!')\">Copy Hub URL</button></div>"
        "<div class=\"sm\">Bookmark or scan later once back online to redeem your Ed25519 Proof-of-Pwn code.</div>"
        "</div></div><script>"
        "function cp(id,m){var e=document.getElementById(id);e.focus();e.select();try{e.setSelectionRange(0,99);}catch(_){}"
        "var ok=false;try{ok=document.execCommand('copy');}catch(_){}"
        "if(!ok&&navigator.clipboard){navigator.clipboard.writeText(e.value).catch(function(){});}"
        "document.getElementById('st').textContent=m;}"
        "</script></body></html>");
    return html;
}

// Main Mobile CTF, Auth, Proof-of-Pwn, Vault, Guestbook, Short-Polled Chat, Admin Panel,
// and touch-friendly Pocket Inspector SPA embedded in PROGMEM (zero external assets).
static const char kPortalHtml[] PROGMEM = R"R00T_HTML(<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1">
<title>r00tstash // Offline Node</title>
<style>
*{box-sizing:border-box}
:root{
  color-scheme:dark;
  --bg:#090b0e;--card:#111419;--el:#181c23;
  --bd:#232933;--bds:#323a47;
  --fg:#e6edf3;--dim:#8b949e;--mut:#6e7681;
  --ac:#22c55e;--ach:#16a34a;--acs:rgba(34,197,94,.12);--acb:rgba(34,197,94,.35);
  --warn:#f59e0b;--warns:rgba(245,158,11,.12);--warnb:rgba(245,158,11,.35);
  --err:#ef4444;--errs:rgba(239,68,68,.12);--errb:rgba(239,68,68,.35);
  --sans:system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;
  --mono:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;
}
html,body{margin:0;padding:0;min-height:100%;background:var(--bg);color:var(--fg);font:14px/1.5 var(--sans);-webkit-font-smoothing:antialiased}
body{padding:12px 12px 86px}
code,.mono{font-family:var(--mono);font-size:12.5px}
code{background:var(--el);border:1px solid var(--bd);border-radius:4px;padding:1px 5px;color:#86efac}
.wrap{max-width:740px;margin:0 auto}
.top{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:12px 14px;margin-bottom:12px;display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px}
.brand{font:700 16px/1.2 var(--mono);letter-spacing:-.2px;display:flex;align-items:center;gap:8px;color:var(--fg)}
.dot{width:8px;height:8px;border-radius:50%;background:var(--ac);box-shadow:0 0 0 3px rgba(34,197,94,.2);flex-shrink:0}
.badge{display:inline-flex;align-items:center;padding:3px 9px;border-radius:999px;border:1px solid var(--acb);background:var(--acs);color:var(--ac);font:600 11px/1.2 var(--mono);letter-spacing:.3px}
.badge.warn{border-color:var(--warnb);background:var(--warns);color:var(--warn)}
.badge.admin{border-color:var(--errb);background:var(--errs);color:var(--err)}
.badge.sysop{background:var(--ac);color:#041209;border-color:var(--ac);font-weight:700}
.nav{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px;background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:6px}
.nav button{flex:1 1 auto;background:transparent;color:var(--dim);border:1px solid transparent;border-radius:7px;padding:8px 11px;font:600 13px/1.2 var(--sans);cursor:pointer;min-height:38px;transition:background .12s,color .12s}
.nav button:hover{color:var(--fg);background:var(--el)}
.nav button.on{background:var(--acs);color:var(--ac);border-color:var(--acb)}
.btn{background:var(--el);color:var(--fg);border:1px solid var(--bds);border-radius:7px;padding:9px 13px;font:600 13px/1.2 var(--sans);cursor:pointer;min-height:40px;text-decoration:none;display:inline-flex;align-items:center;justify-content:center;gap:6px;white-space:nowrap}
.btn:hover{border-color:var(--ac)}
.btn:active{transform:translateY(1px)}
.btn:disabled{opacity:.45;cursor:not-allowed}
.btn.pri{background:var(--ac);color:#041209;border-color:var(--ac);font-weight:700}
.btn.pri:hover{background:var(--ach);border-color:var(--ach)}
.btn.warn{background:var(--warns);border-color:var(--warnb);color:var(--warn)}
.btn.err{background:var(--errs);border-color:var(--errb);color:var(--err)}
.btn.sm{padding:6px 10px;min-height:32px;font-size:12px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:14px;margin-bottom:12px;box-shadow:0 4px 18px rgba(0,0,0,.28)}
.card h2{margin:0 0 10px;font:600 13px/1.3 var(--mono);letter-spacing:.4px;color:var(--fg);border-bottom:1px solid var(--bd);padding-bottom:8px;display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap}
.card p{margin:0 0 10px}
.prog{display:grid;grid-template-columns:repeat(4,1fr);gap:6px;margin-bottom:12px}
.st{background:var(--card);border:1px solid var(--bd);border-radius:8px;padding:8px 4px;text-align:center;font:600 11px/1.2 var(--mono);color:var(--mut)}
.st.done{border-color:var(--acb);background:var(--acs);color:var(--ac)}
.st.cur{border-color:var(--warnb);background:var(--warns);color:var(--warn)}
.banner{border:1px solid var(--warnb);background:var(--warns);color:#fcd34d;border-radius:10px;padding:11px 13px;margin-bottom:12px;font-size:13px;line-height:1.45}
.banner b{color:#fef3c7}
.banner.ro{border-color:var(--errb);background:var(--errs);color:#fca5a5}
.bar-bg{width:100%;height:8px;background:var(--bg);border:1px solid var(--bd);border-radius:999px;overflow:hidden;margin:8px 0}
.bar-fg{height:100%;background:var(--ac);width:0%;border-radius:999px;transition:width .2s}
.bar-fg.warn{background:var(--warn)}
.bar-fg.err{background:var(--err)}
label.dim{display:block;margin-bottom:3px;font-weight:500}
input,textarea,select{width:100%;background:var(--el);color:var(--fg);border:1px solid var(--bds);border-radius:7px;padding:10px 11px;font:14px/1.35 var(--mono);margin:4px 0 8px}
input[type=file]{padding:8px;font-family:var(--sans);font-size:13px}
input:focus,textarea:focus,select:focus{outline:none;border-color:var(--ac);box-shadow:0 0 0 3px rgba(34,197,94,.16)}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.row>*{flex:1;min-width:130px}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px;margin-bottom:10px}
.stat{background:var(--el);border:1px solid var(--bd);border-radius:8px;padding:10px}
.stat .k{font:600 10.5px/1.2 var(--mono);color:var(--dim);text-transform:uppercase;letter-spacing:.4px}
.stat .v{font:700 14px/1.3 var(--mono);font-variant-numeric:tabular-nums;color:var(--fg);margin-top:4px}
.msg{padding:9px 11px;border-radius:8px;border:1px solid var(--bd);background:var(--el);font:12.5px/1.45 var(--mono);margin-top:8px;white-space:pre-wrap;word-break:break-word}
.msg.ok{border-color:var(--acb);background:var(--acs);color:#86efac}
.msg.err{border-color:var(--errb);background:var(--errs);color:#fca5a5}
.msg.warn{border-color:var(--warnb);background:var(--warns);color:#fcd34d}
.dim{color:var(--dim);font-size:12.5px}
.hide{display:none!important}
.term,.feed{background:var(--bg);border:1px solid var(--bd);border-radius:8px;padding:10px;height:235px;overflow-y:auto;font:12.5px/1.45 var(--mono);margin-bottom:10px}
.term{color:#86efac;white-space:pre-wrap;word-break:break-word}
.cmsg{padding:8px 9px;border-bottom:1px solid var(--bd);word-break:break-word;display:flex;justify-content:space-between;align-items:flex-start;gap:8px;font-family:var(--sans);font-size:13.5px}
.cmsg:last-child{border-bottom:0}
.cmsg.sysop{background:var(--acs);border-left:3px solid var(--ac);border-radius:6px;margin:2px 0}
.cmeta{font:11px/1.2 var(--mono);color:var(--mut)}
.flist{display:flex;flex-direction:column;gap:8px}
.fitem{background:var(--el);border:1px solid var(--bd);border-radius:9px;padding:10px 12px;display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
.fname{font:600 13.5px/1.3 var(--mono);color:var(--fg);word-break:break-all}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px}
.chips button{background:var(--el);color:var(--dim);border:1px solid var(--bd);border-radius:6px;padding:6px 9px;font:12px/1.2 var(--mono);cursor:pointer;min-height:32px}
.chips button:hover,.chips button:active{border-color:var(--ac);color:var(--fg)}
.qrbox{display:flex;flex-direction:column;align-items:center;gap:12px;background:var(--bg);border:1px solid var(--bd);border-radius:10px;padding:16px;margin:10px 0}
.qrbox svg{background:#fff;padding:8px;border-radius:8px;max-width:100%;height:auto;display:block}
.codebox{width:100%;background:var(--el);color:var(--ac);border:1px solid var(--acb);border-radius:8px;padding:10px;font:600 12px/1.4 var(--mono);word-break:break-all;text-align:center}
.pi-bar{position:fixed;left:0;right:0;bottom:0;z-index:50;background:rgba(17,20,25,.96);backdrop-filter:blur(10px);border-top:1px solid var(--acb);padding:10px 14px;display:flex;justify-content:space-between;align-items:center;gap:10px;cursor:pointer;box-shadow:0 -8px 24px rgba(0,0,0,.5)}
.pi-bar b{font:700 12.5px/1.2 var(--mono);color:var(--ac);letter-spacing:.3px}
.pi-drawer{position:fixed;left:0;right:0;bottom:48px;z-index:49;background:var(--card);border-top:1px solid var(--bds);border-radius:14px 14px 0 0;max-height:70vh;overflow-y:auto;padding:12px 14px 16px;box-shadow:0 -12px 36px rgba(0,0,0,.65)}
.pi-tabs{display:flex;gap:6px;margin-bottom:10px;flex-wrap:wrap;background:var(--bg);padding:4px;border-radius:8px;border:1px solid var(--bd)}
.pi-tabs button{flex:1;min-width:72px;background:transparent;color:var(--dim);border:1px solid transparent;border-radius:6px;padding:7px 6px;font:600 11.5px/1.2 var(--mono);cursor:pointer;min-height:34px}
.pi-tabs button.on{background:var(--ac);color:#041209;border-color:var(--ac);font-weight:700}
pre.raw{margin:6px 0 10px;padding:10px;background:var(--bg);border:1px solid var(--bd);border-radius:8px;color:#c9d1d9;overflow-x:auto;font:11.5px/1.45 var(--mono);white-space:pre-wrap;word-break:break-word;max-height:220px}
@media(max-width:440px){
  body{padding:10px 10px 84px}
  .row>*{min-width:100%}
  .prog{gap:4px}
  .st{font-size:10px;padding:7px 2px}
}
</style>
</head>
<body>
<div class="wrap">
  <div class="top">
    <div>
      <div class="brand"><span class="dot"></span>r00tstash // <span id="nodeName">OFFLINE NODE</span></div>
      <div class="dim mono" style="margin-top:3px">NO INTERNET &middot; LOCAL ESP32-S3 &middot; <span id="nodeId">r00t-...</span></div>
    </div>
    <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
      <span id="roleBadge" class="badge">GUEST</span>
      <span id="handleLabel" class="dim mono"></span>
      <button id="btnLogout" class="btn sm warn hide" onclick="doLogout()">LOGOUT</button>
    </div>
  </div>

  <div class="nav">
    <button id="tabCtf" class="on" onclick="showTab('ctf')">CTF</button>
    <button id="tabVault" class="hide" onclick="showTab('vault')">The Vault</button>
    <button id="tabChat" class="hide" onclick="showTab('chat')">Local Chat</button>
    <button id="tabMember" class="hide" onclick="showTab('member')">Proof of Pwn</button>
    <button id="tabAdmin" class="hide" onclick="showTab('admin')">Admin</button>
    <button id="tabAuth" onclick="showTab('auth')">Login / SysOp</button>
  </div>

  <!-- CTF VIEW -->
  <div id="viewCtf">
    <div class="prog">
      <div id="p1" class="st cur">[1] RECON</div>
      <div id="p2" class="st">[2] GATE</div>
      <div id="p3" class="st">[3] /sh</div>
      <div id="p4" class="st">[4] CLAIM</div>
    </div>

    <div class="card" id="cardS1">
      <h2>STAGE 1 // RECON &amp; SIGNAL DECODE</h2>
      <p class="dim">Open the <b>Pocket Inspector</b> drawer at the bottom to inspect the <code>X-R00t-Beacon</code> response header, follow <code>/robots.txt</code>, fetch the signal endpoint, and decode <b>Base64 &rarr; ROT13</b> using the built-in Codec tab.</p>
      <div class="row">
        <input id="s1Key" placeholder="6-char Stage 1 passkey" autocomplete="off">
        <button class="btn pri" style="flex:0 0 auto" onclick="submitS1()">VERIFY STAGE 1</button>
      </div>
      <div id="s1Msg" class="msg hide"></div>
    </div>

    <div class="card" id="cardS2">
      <h2>STAGE 2 // CLIENT-STATE GATE BYPASS</h2>
      <p class="dim">Probe the simulated guest gate below, then open <b>Pocket Inspector</b> to toggle <code>debug=1</code> in <b>Query &amp; Replay</b> and tamper with the sandbox cookie <code>ctf_clearance</code> in <b>Cookies</b>.</p>
      <div class="row" style="margin-bottom:8px">
        <button class="btn" onclick="probeS2()">PROBE /api/ctf/s2/gate?debug=0</button>
      </div>
      <div class="row">
        <input id="s2Chal" placeholder="Server challenge token (8 hex)" autocomplete="off">
        <button class="btn pri" style="flex:0 0 auto" onclick="submitS2()">VERIFY STAGE 2</button>
      </div>
      <div id="s2Msg" class="msg hide"></div>
    </div>

    <div class="card" id="cardS3">
      <h2>STAGE 3 // POCKET /sh ESCALATION</h2>
      <p class="dim">Inspect virtual <code>/etc/stash.conf</code>, check <code>env</code>, XOR your Stage 2 fragment with <code>SESSION_SALT</code>, and run <code>unlock &lt;S1_KEY&gt;-&lt;XOR_HEX&gt;</code>.</p>
      <div class="chips">
        <button onclick="runChip('help')">help</button>
        <button onclick="runChip('ls')">ls</button>
        <button onclick="runChip('ls /etc')">ls /etc</button>
        <button onclick="runChip('cat /etc/stash.conf')">cat /etc/stash.conf</button>
        <button onclick="runChip('env')">env</button>
        <button onclick="fillCmd('xor ')">xor ...</button>
        <button onclick="fillCmd('unlock ')">unlock ...</button>
      </div>
      <div id="termOut" class="term">r00tstash pocket /sh ready. Complete Stages 1 &amp; 2 to gain shell access.</div>
      <div class="row">
        <input id="shCmd" placeholder="$ enter /sh command..." autocomplete="off" onkeydown="if(event.key==='Enter')sendSh()">
        <button class="btn pri" style="flex:0 0 auto" onclick="sendSh()">EXEC</button>
      </div>
    </div>

    <div class="card hide" id="cardReg">
      <h2>STAGE 4 // REGISTER MEMBER ACCOUNT</h2>
      <p class="dim">Single-use, MAC-bound <code>ctf_pass_token</code> minted! Choose your handle and PIN to unlock The Vault, Local Chat, and sign your Ed25519 Proof-of-Pwn claim code.</p>
      <label class="dim">CTF Pass Token (auto-filled)</label>
      <input id="regToken" readonly>
      <div class="row">
        <div><label class="dim">Handle (3-20 chars: A-Z, 0-9, _, -)</label><input id="regHandle" maxlength="20" autocomplete="off"></div>
        <div><label class="dim">PIN (4-16 chars)</label><input id="regPin" type="password" maxlength="16" autocomplete="new-password"></div>
      </div>
      <button class="btn pri" onclick="doRegister()">CREATE ACCOUNT &amp; ENTER THE VAULT</button>
      <div id="regMsg" class="msg hide"></div>
    </div>
  </div>

  <!-- THE VAULT VIEW (Member & Admin) -->
  <div id="viewVault" class="hide">
    <div class="banner" id="vaultEthos">
      <b>HOUSE RULES // DEAD DROP ETHOS:</b> Don't leech &mdash; drop a tool, guide, zine, or sign <code>signatures.txt</code> below.
      All Member uploads are <b>strictly immutable</b> (no deletes or overwrites). Downloads are served as safe attachments (<code>nosniff</code>).
    </div>
    <div class="banner ro hide" id="vaultRoBanner">
      [!] VAULT IS READ-ONLY (SysOp lock or SD safety floor reached). Downloads &amp; Chat remain online.
    </div>

    <div class="card">
      <h2>YOUR UPLOAD QUOTA <span class="dim mono" id="quotaSummary">loading...</span></h2>
      <div class="bar-bg"><div id="quotaBar" class="bar-fg"></div></div>
      <div class="dim mono" id="quotaDetail">Max single file: 5 MB &middot; Per-device quota: 25 MB</div>
    </div>

    <div class="card" id="cardUpload">
      <h2>DROP A FILE INTO /vault (IMMUTABLE)</h2>
      <p class="dim">Allowed filename chars: <code>A-Z a-z 0-9 . _ -</code> (spaces are auto-converted to <code>_</code>). Collisions return <code>409 Conflict</code>.</p>
      <input id="upFile" type="file" onchange="previewUploadName()">
      <div class="row">
        <input id="upName" placeholder="Sanitized target filename (e.g. bus_zine.pdf)" maxlength="64">
        <button id="btnUpload" class="btn pri" style="flex:0 0 auto" onclick="doUpload()">UPLOAD FILE</button>
      </div>
      <div id="upProgWrap" class="bar-bg hide"><div id="upProgBar" class="bar-fg"></div></div>
      <div id="upMsg" class="msg hide"></div>
    </div>

    <div class="card">
      <h2>VAULT FILES <button class="btn sm" onclick="loadVault()">REFRESH</button></h2>
      <div id="vaultList" class="flist"><div class="dim">Loading Vault...</div></div>
    </div>

    <div class="card">
      <h2>GUESTBOOK // signatures.txt <button class="btn sm" onclick="loadSignatures()">REFRESH</button></h2>
      <p class="dim">Leave your mark in <code>/r00tstash/signatures.txt</code> (one entry per Member account).</p>
      <div class="row" id="sigFormRow">
        <input id="sigNote" maxlength="160" placeholder="Leave a note for fellow travelers (max 160 chars)..." onkeydown="if(event.key==='Enter')doSign()">
        <button id="btnSign" class="btn pri" style="flex:0 0 auto" onclick="doSign()">SIGN GUESTBOOK</button>
      </div>
      <div id="sigMsg" class="msg hide"></div>
      <pre id="sigList" class="raw" style="margin-top:8px">(loading signatures...)</pre>
    </div>
  </div>

  <!-- LOCAL CHAT VIEW (Short Polling 3-5s, 10s BG backoff — ZERO SSE/WS) -->
  <div id="viewChat" class="hide">
    <div class="card">
      <h2>LOCAL CHAT // SHORT POLL <span class="badge" id="chatPollBadge">IDLE</span></h2>
      <div id="chatFeed" class="feed"><div class="dim">Connecting to local chat...</div></div>
      <div class="row">
        <input id="chatIn" maxlength="280" placeholder="Type message (max 280 chars)..." onkeydown="if(event.key==='Enter')sendChat()">
        <button class="btn pri" style="flex:0 0 auto" onclick="sendChat()">SEND</button>
      </div>
      <div class="dim">Lightweight HTTP short polling (3-5s jitter, 10s background backoff). SysOp messages from the Cardputer appear with <span class="badge sysop">SYSOP</span>.</div>
      <div id="chatMsg" class="msg hide"></div>
    </div>
  </div>

  <!-- AUTHENTICATED MEMBER / PROOF OF PWN VIEW -->
  <div id="viewMember" class="hide">
    <div class="card">
      <h2>SIGNED PROOF OF PWN // ED25519 CLAIM CODE</h2>
      <p class="dim">Cryptographically signed offline by this Cardputer's NVS Ed25519 key. Scan or copy now and redeem at <b>https://r00tstash.cloud.run/claim</b> once back online.</p>
      <div id="claimArea" class="qrbox">
        <div class="dim">Loading signed claim...</div>
      </div>
      <div class="row">
        <button class="btn pri" onclick="copyText(window._claimCode,'Claim code copied!')">COPY CLAIM CODE</button>
        <button class="btn" onclick="copyText(window._claimUrl,'Claim URL copied!')">COPY CLAIM URL</button>
        <button class="btn" onclick="loadClaim()">REFRESH</button>
      </div>
      <div id="claimMsg" class="msg hide"></div>
    </div>

    <div class="card">
      <h2>SESSION STATUS</h2>
      <div id="memberMeta" class="dim mono"></div>
    </div>
  </div>

  <!-- ADMIN PANEL VIEW (Admin Only) -->
  <div id="viewAdmin" class="hide">
    <div class="card">
      <h2>NODE TELEMETRY &amp; SD HEALTH <button class="btn sm" onclick="loadAdminAll()">REFRESH ALL</button></h2>
      <div id="adminStatsGrid" class="grid2"></div>
      <div class="row" style="margin-top:8px">
        <button id="btnToggleLock" class="btn warn" onclick="adminToggleLock()">TOGGLE VAULT READ-ONLY</button>
        <button class="btn err" onclick="adminClearChat()">CLEAR ALL CHAT</button>
        <button class="btn warn" onclick="adminRotateSeed()">ROTATE CTF SEED</button>
      </div>
      <div id="adminActMsg" class="msg hide"></div>
    </div>

    <div class="card">
      <h2>CONNECTED STAs (HASHED MAC)</h2>
      <pre id="adminStas" class="raw">(loading...)</pre>
    </div>

    <div class="card">
      <h2>QUOTAS, BEACON &amp; UPLINK WI-FI (NVS ONLY)</h2>
      <div class="row">
        <div>
          <label class="dim">Per-MAC Quota (MB, 5-512)</label>
          <input id="admQuotaMb" type="number" min="5" max="512">
        </div>
        <div>
          <label class="dim">Max Single File (MB, 1-50)</label>
          <input id="admFileMb" type="number" min="1" max="50">
        </div>
        <div>
          <label class="dim">Geocacher Beacon Visibility</label>
          <select id="admBeacon">
            <option value="ghost">GHOST (Private Default)</option>
            <option value="public">PUBLIC (300-500m Fuzzed)</option>
          </select>
        </div>
      </div>
      <div class="row">
        <div>
          <label class="dim">Uplink Wi-Fi SSID (Stored in NVS)</label>
          <input id="admUplinkSsid" maxlength="32" placeholder="Hotspot / Home Wi-Fi SSID">
        </div>
        <div>
          <label class="dim">Uplink Wi-Fi Password (NVS Only — leave blank to keep)</label>
          <input id="admUplinkPass" type="password" maxlength="64" placeholder="••••••••">
        </div>
      </div>
      <div class="dim mono" id="admNvsNote" style="margin-bottom:8px"></div>
      <button class="btn pri" onclick="adminSaveConfig()">SAVE NODE CONFIG &amp; UPLINK</button>
    </div>

    <div class="card">
      <h2>AUDIT LOG TAIL (/r00tstash/logs/audit.jsonl) <button class="btn sm" onclick="loadAdminAudit()">RELOAD</button></h2>
      <pre id="adminAudit" class="raw">(loading audit tail...)</pre>
    </div>
  </div>

  <!-- LOGIN / SYSOP VIEW -->
  <div id="viewAuth" class="hide">
    <div class="card">
      <h2>RETURNING MEMBER OR SYSOP ADMIN LOGIN</h2>
      <p class="dim">Returning Members sign in with their registered handle &amp; PIN. Node owners authenticate as <b>sysop</b> using the Admin PIN stored in ESP32-S3 NVS.</p>
      <label class="dim">Handle (or <b>sysop</b> for Admin)</label>
      <input id="loginHandle" placeholder="handle or sysop" autocomplete="username">
      <label class="dim">PIN</label>
      <input id="loginPin" type="password" placeholder="PIN" autocomplete="current-password" onkeydown="if(event.key==='Enter')doLogin()">
      <button class="btn pri" onclick="doLogin()">AUTHENTICATE</button>
      <div id="loginMsg" class="msg hide"></div>
    </div>
  </div>
</div>

<!-- TOUCH-FRIENDLY POCKET INSPECTOR DRAWER -->
<div id="piDrawer" class="pi-drawer hide">
  <div class="pi-tabs">
    <button id="ptHdr" class="on" onclick="piTab('hdr')">HEADERS</button>
    <button id="ptQry" onclick="piTab('qry')">QUERY/REPLAY</button>
    <button id="ptCok" onclick="piTab('cok')">COOKIES</button>
    <button id="ptCod" onclick="piTab('cod')">CODEC</button>
  </div>

  <div id="piHdr">
    <div class="dim mono">Last Request: <b id="piLastReq">-</b></div>
    <div class="dim" style="margin-top:6px">Raw Response Headers:</div>
    <pre id="piHeaders" class="raw">(no request captured yet)</pre>
    <div class="dim">Response Body:</div>
    <pre id="piBody" class="raw"></pre>
  </div>

  <div id="piQry" class="hide">
    <div class="chips">
      <button onclick="piPreset('/robots.txt','')">/robots.txt</button>
      <button onclick="piPreset('/api/ctf/s1/signal','')">/api/ctf/s1/signal</button>
      <button onclick="piPreset('/api/ctf/s2/gate','debug=0')">/api/ctf/s2/gate?debug=0</button>
      <button onclick="piPreset('/api/ctf/s2/gate','debug=1')">?debug=1</button>
    </div>
    <label class="dim">Path</label>
    <input id="piPath" value="/robots.txt">
    <label class="dim">Query String (key=val&amp;...)</label>
    <input id="piQuery" placeholder="debug=1">
    <button class="btn pri" onclick="piReplay()">REPLAY GET REQUEST</button>
  </div>

  <div id="piCok" class="hide">
    <div class="dim">Readable JS cookies (note: <code>r00t_sid</code> is <code>HttpOnly</code> &amp; protected server-side):</div>
    <pre id="piCookieList" class="raw">(none)</pre>
    <div class="row">
      <input id="piCokName" placeholder="Cookie name (e.g. ctf_clearance)" value="ctf_clearance">
      <input id="piCokVal" placeholder="Value (e.g. operator)">
    </div>
    <button class="btn pri" onclick="piSetCookie()">SET COOKIE</button>
    <div id="piCokMsg" class="dim" style="margin-top:6px"></div>
  </div>

  <div id="piCod" class="hide">
    <label class="dim">Scratchpad Input</label>
    <textarea id="piCodIn" rows="2" placeholder="Paste Base64, ROT13, or two hex strings (HEX1 HEX2)"></textarea>
    <div class="chips">
      <button onclick="codB64()">Base64 Decode</button>
      <button onclick="codRot13()">ROT13</button>
      <button onclick="codXor()">Hex XOR (A B)</button>
      <button onclick="codSwap()">Use Output as Input</button>
    </div>
    <pre id="piCodOut" class="raw">(output)</pre>
  </div>
</div>

<div class="pi-bar" onclick="togglePi()">
  <div style="min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">
    <b id="piArrow">&#9650; POCKET INSPECTOR</b>
    <span class="dim mono" id="piSummary" style="margin-left:8px">Tap to inspect headers, cookies &amp; replay</span>
  </div>
  <span class="badge" id="piCode">READY</span>
</div>

<script>
var S={stage_mask:0,role:'Guest',authenticated:false,handle:'guest',pass_token:'',tab:'ctf'};
var CHAT={seq:0,epoch:0,timer:null,msgs:[]};

function $(id){return document.getElementById(id);}
function setMsg(id,text,cls){var e=$(id);e.textContent=text;e.className='msg '+(cls||'');e.classList.remove('hide');}
function fmtBytes(b){
  b=Number(b)||0;
  if(b>=1073741824)return (b/1073741824).toFixed(2)+' GB';
  if(b>=1048576)return (b/1048576).toFixed(2)+' MB';
  if(b>=1024)return (b/1024).toFixed(1)+' KB';
  return b+' B';
}
function fmtUptime(ms){
  var s=Math.floor((Number(ms)||0)/1000),h=Math.floor(s/3600),m=Math.floor((s%3600)/60),sc=s%60;
  return String(h).padStart(2,'0')+':'+String(m).padStart(2,'0')+':'+String(sc).padStart(2,'0');
}

async function rFetch(url,opts,silent){
  opts=opts||{};
  opts.credentials='same-origin';
  var method=(opts.method||'GET').toUpperCase();
  var res=await fetch(url,opts);
  var txt=(res.status===204)?'':await res.text();
  if(!silent){
    var hdrs='';
    res.headers.forEach(function(v,k){hdrs+=k+': '+v+'\n';});
    $('piLastReq').textContent=method+' '+url+' -> '+res.status+' '+res.statusText;
    $('piHeaders').textContent=hdrs||'(none)';
    $('piBody').textContent=txt.length>4000?(txt.slice(0,4000)+'...'):txt;
    $('piSummary').textContent=method+' '+url;
    $('piCode').textContent=res.status;
    var qIdx=url.indexOf('?');
    if(method==='GET'){
      $('piPath').value=qIdx>=0?url.slice(0,qIdx):url;
      $('piQuery').value=qIdx>=0?url.slice(qIdx+1):'';
    }
    refreshCookies();
  }
  var data=null;
  if(txt){try{data=JSON.parse(txt);}catch(_){}}
  return {ok:res.ok,status:res.status,text:txt,data:data,headers:res.headers};
}

function togglePi(){
  var d=$('piDrawer');
  var hidden=d.classList.toggle('hide');
  $('piArrow').innerHTML=hidden?'&#9650; POCKET INSPECTOR':'&#9660; POCKET INSPECTOR';
  if(!hidden) refreshCookies();
}
function piTab(t){
  ['hdr','qry','cok','cod'].forEach(function(k){
    $('pi'+k[0].toUpperCase()+k.slice(1)).classList.toggle('hide',k!==t);
    $('pt'+k[0].toUpperCase()+k.slice(1)).classList.toggle('on',k===t);
  });
  if(t==='cok') refreshCookies();
}
function piPreset(p,q){$('piPath').value=p;$('piQuery').value=q;}
async function piReplay(){
  var p=$('piPath').value.trim()||'/';
  var q=$('piQuery').value.trim();
  var u=q?(p+(p.indexOf('?')>=0?'&':'?')+q):p;
  var r=await rFetch(u);
  if(r.data&&r.data.challenge){$('s2Chal').value=r.data.challenge;}
  piTab('hdr');
}
function refreshCookies(){
  $('piCookieList').textContent=document.cookie?document.cookie.split(';').map(function(s){return s.trim();}).join('\n'):'(no JS-visible cookies)';
}
function piSetCookie(){
  var n=$('piCokName').value.trim(),v=$('piCokVal').value.trim();
  if(!n)return;
  document.cookie=n+'='+v+'; path=/; SameSite=Strict';
  refreshCookies();
  $('piCokMsg').textContent='Updated cookie '+n+'='+v+'. Switch to QUERY/REPLAY to replay.';
}
function codB64(){
  try{$('piCodOut').textContent=atob($('piCodIn').value.trim());}
  catch(e){$('piCodOut').textContent='Invalid Base64';}
}
function codRot13(){
  $('piCodOut').textContent=$('piCodIn').value.replace(/[A-Za-z]/g,function(c){
    var b=c<='Z'?65:97;return String.fromCharCode(((c.charCodeAt(0)-b+13)%26)+b);
  });
}
function codXor(){
  var p=$('piCodIn').value.trim().split(/\s+/);
  if(p.length<2||p[0].length!==8||p[1].length!==8){$('piCodOut').textContent='Enter two 8-char hex strings separated by a space.';return;}
  var a=parseInt(p[0],16)>>>0,b=parseInt(p[1],16)>>>0;
  $('piCodOut').textContent=((a^b)>>>0).toString(16).toUpperCase().padStart(8,'0');
}
function codSwap(){$('piCodIn').value=$('piCodOut').textContent;}

function showTab(t){
  S.tab=t;
  var views={ctf:'viewCtf',vault:'viewVault',chat:'viewChat',member:'viewMember',admin:'viewAdmin',auth:'viewAuth'};
  var tabs={ctf:'tabCtf',vault:'tabVault',chat:'tabChat',member:'tabMember',admin:'tabAdmin',auth:'tabAuth'};
  Object.keys(views).forEach(function(k){
    $(views[k]).classList.toggle('hide',k!==t);
    $(tabs[k]).classList.toggle('on',k===t);
  });
  if(t!=='chat') stopChatPoll();
  if(t==='vault'&&S.authenticated){loadVault();loadSignatures();}
  if(t==='chat'&&S.authenticated){startChatPoll(true);}
  if(t==='member'&&S.authenticated){loadClaim();}
  if(t==='admin'&&S.role==='Admin'){loadAdminAll();}
}

function renderState(){
  var m=S.stage_mask||0;
  $('p1').className='st '+((m&1)?'done':'cur');
  $('p2').className='st '+((m&2)?'done':((m&1)?'cur':''));
  $('p3').className='st '+((m&4)?'done':((m&3)===3?'cur':''));
  $('p4').className='st '+(S.authenticated?'done':((m&4)?'cur':''));

  $('roleBadge').textContent=(S.role||'Guest').toUpperCase();
  $('roleBadge').className='badge '+(S.role==='Admin'?'admin':(S.role==='Member'?'':'warn'));
  $('handleLabel').textContent=S.authenticated?('@'+S.handle):'';
  $('btnLogout').classList.toggle('hide',!S.authenticated);
  $('tabVault').classList.toggle('hide',!S.authenticated);
  $('tabChat').classList.toggle('hide',!S.authenticated);
  $('tabMember').classList.toggle('hide',!S.authenticated);
  $('tabAdmin').classList.toggle('hide',S.role!=='Admin');

  if(S.pass_token&&!S.authenticated){
    $('regToken').value=S.pass_token;
    $('cardReg').classList.remove('hide');
  }
  if(S.authenticated){
    $('memberMeta').textContent='Signed in as @'+S.handle+' | Role: '+S.role+' (server-verified HttpOnly session)';
  }
}

async function init(){
  var r=await rFetch('/api/ctf/state');
  if(r.data){
    S.stage_mask=r.data.stage_mask||0;
    S.role=r.data.role||'Guest';
    S.authenticated=!!r.data.authenticated;
    S.handle=r.data.handle||'guest';
    if(r.data.pass_token) S.pass_token=r.data.pass_token;
    $('nodeName').textContent=r.data.node_handle||'r00tstash';
    $('nodeId').textContent=r.data.node_id||'r00t';
    renderState();
    var path=location.pathname;
    if(S.authenticated){
      if(path==='/chat') showTab('chat');
      else if(path==='/admin'&&S.role==='Admin') showTab('admin');
      else showTab('vault');
    }else if(path==='/admin'){
      showTab('auth');
    }else if(path==='/sh'){
      $('cardS3').scrollIntoView();
    }
  }
}

/* ---- CTF ---- */
async function submitS1(){
  var r=await rFetch('/api/ctf/s1/verify',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({key:$('s1Key').value.trim()})});
  if(r.ok&&r.data){S.stage_mask=r.data.stage_mask;setMsg('s1Msg',r.data.message,'ok');renderState();}
  else{setMsg('s1Msg',(r.data&&r.data.error)||'Stage 1 failed','err');}
}
async function probeS2(){
  var r=await rFetch('/api/ctf/s2/gate?debug=0');
  if(r.data&&r.data.challenge){$('s2Chal').value=r.data.challenge;}
  setMsg('s2Msg',(r.data&&(r.data.message||r.data.error))||'Gate probed — open Pocket Inspector!',r.ok?'ok':'warn');
}
async function submitS2(){
  var r=await rFetch('/api/ctf/s2/verify',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({challenge:$('s2Chal').value.trim()})});
  if(r.ok&&r.data){S.stage_mask=r.data.stage_mask;setMsg('s2Msg',r.data.message,'ok');renderState();}
  else{setMsg('s2Msg',(r.data&&r.data.error)||'Stage 2 failed','err');}
}
function fillCmd(prefix){$('shCmd').value=prefix;$('shCmd').focus();}
function runChip(c){$('shCmd').value=c;sendSh();}
async function sendSh(){
  var cmd=$('shCmd').value.trim();
  if(!cmd)return;
  $('shCmd').value='';
  if(cmd.toLowerCase()==='clear'){$('termOut').textContent='';return;}
  var out=$('termOut');
  out.textContent+='\n$ '+cmd+'\n';
  var r=await rFetch('/api/ctf/s3/exec',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({cmd:cmd})});
  if(r.data){
    out.textContent+=(r.data.output||r.data.error||'')+'\n';
    if(r.data.stage_mask!==undefined) S.stage_mask=r.data.stage_mask;
    if(r.data.ctf_pass_token){
      S.pass_token=r.data.ctf_pass_token;
      renderState();
      $('cardReg').scrollIntoView({behavior:'smooth'});
    }
  }
  out.scrollTop=out.scrollHeight;
}

/* ---- AUTH ---- */
async function doRegister(){
  var r=await rFetch('/api/auth/register',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
    ctf_pass_token:$('regToken').value.trim(),
    handle:$('regHandle').value.trim(),
    pin:$('regPin').value
  })});
  if(r.ok&&r.data){
    S.authenticated=true;S.role=r.data.role;S.handle=r.data.handle;S.pass_token='';
    setMsg('regMsg','Account created! Welcome to The Vault.','ok');
    renderState();
    showTab('vault');
  }else{
    setMsg('regMsg',(r.data&&r.data.error)||'Registration failed','err');
  }
}
async function doLogin(){
  var r=await rFetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
    handle:$('loginHandle').value.trim(),
    pin:$('loginPin').value
  })});
  if(r.ok&&r.data){
    S.authenticated=true;S.role=r.data.role;S.handle=r.data.handle;
    $('loginPin').value='';
    setMsg('loginMsg','Authenticated as '+r.data.role+' @'+r.data.handle,'ok');
    renderState();
    showTab(S.role==='Admin'?'admin':'vault');
  }else{
    setMsg('loginMsg',(r.data&&r.data.error)||'Login failed','err');
  }
}
async function doLogout(){
  stopChatPoll();
  await rFetch('/api/auth/logout',{method:'POST'});
  S.authenticated=false;S.role='Guest';S.handle='guest';
  CHAT={seq:0,epoch:0,timer:null,msgs:[]};
  renderState();
  showTab('ctf');
}

/* ---- THE VAULT & GUESTBOOK ---- */
function sanitizeClientFilename(name){
  var clean=name.replace(/[^A-Za-z0-9._-]+/g,'_').replace(/^[._-]+/,'');
  if(!clean) clean='drop.bin';
  if(clean.length>64) clean=clean.slice(0,64);
  return clean;
}
function previewUploadName(){
  var f=$('upFile').files[0];
  if(f) $('upName').value=sanitizeClientFilename(f.name);
}
async function loadVault(){
  var r=await rFetch('/api/vault/list');
  if(!r.ok||!r.data)return;
  var d=r.data,q=d.quota||{};
  $('vaultRoBanner').classList.toggle('hide',!d.vault_read_only);
  $('btnUpload').disabled=!!d.vault_read_only;

  var used=Number(q.used_bytes)||0,lim=Number(q.limit_bytes)||1,rem=Number(q.remaining_bytes)||0;
  var pct=Math.min(100,Math.round((used*100)/lim));
  $('quotaSummary').textContent=fmtBytes(rem)+' remaining ('+fmtBytes(used)+' / '+fmtBytes(lim)+')';
  var bar=$('quotaBar');
  bar.style.width=pct+'%';
  bar.className='bar-fg'+(pct>=90?' err':(pct>=70?' warn':''));
  $('quotaDetail').textContent='Max single file: '+fmtBytes(q.max_single_file_bytes)+' | SD Free: '+fmtBytes(d.sd_free_bytes)+' (Safety floor: '+fmtBytes(d.sd_floor_bytes)+')';

  var box=$('vaultList');
  box.innerHTML='';
  var files=d.files||[];
  if(!files.length){
    var emp=document.createElement('div');
    emp.className='msg warn';
    emp.textContent='Vault is fresh — be the first to drop a tool, guide, or zine!';
    box.appendChild(emp);
    return;
  }
  files.forEach(function(f){
    var row=document.createElement('div');
    row.className='fitem';
    var left=document.createElement('div');
    var nm=document.createElement('div');
    nm.className='fname';
    nm.textContent=f.name;
    var meta=document.createElement('div');
    meta.className='dim mono';
    meta.textContent=fmtBytes(f.size)+' · by @'+(f.uploader||'seed')+(f.boot_id?(' · boot #'+f.boot_id):'');
    left.appendChild(nm);
    left.appendChild(meta);

    var right=document.createElement('div');
    right.style.display='flex';
    right.style.gap='6px';
    var dl=document.createElement('a');
    dl.className='btn sm pri';
    dl.href='/vault/'+encodeURIComponent(f.name);
    dl.textContent='DOWNLOAD';
    right.appendChild(dl);

    if(S.role==='Admin'){
      var del=document.createElement('button');
      del.className='btn sm err';
      del.textContent='DELETE';
      del.onclick=function(){adminDeleteVault(f.name);};
      right.appendChild(del);
    }
    row.appendChild(left);
    row.appendChild(right);
    box.appendChild(row);
  });
}

function doUpload(){
  var f=$('upFile').files[0];
  if(!f){setMsg('upMsg','Select a file first.','warn');return;}
  var targetName=($('upName').value.trim())||sanitizeClientFilename(f.name);
  var fd=new FormData();
  fd.append('file',f,targetName);

  var xhr=new XMLHttpRequest();
  xhr.open('POST','/api/vault/upload',true);
  xhr.withCredentials=true;
  $('upProgWrap').classList.remove('hide');
  $('upProgBar').style.width='0%';
  $('btnUpload').disabled=true;
  setMsg('upMsg','Streaming '+targetName+' ('+fmtBytes(f.size)+')...','warn');

  xhr.upload.onprogress=function(e){
    if(e.lengthComputable){
      var p=Math.round((e.loaded*100)/e.total);
      $('upProgBar').style.width=p+'%';
    }
  };
  xhr.onload=function(){
    $('btnUpload').disabled=false;
    var data=null;
    try{data=JSON.parse(xhr.responseText);}catch(_){}
    if(xhr.status>=200&&xhr.status<300&&data&&data.ok){
      $('upProgBar').style.width='100%';
      $('upFile').value='';
      $('upName').value='';
      setMsg('upMsg','Uploaded '+data.filename+' ('+fmtBytes(data.bytes)+') · SHA-256: '+(data.sha256||'').slice(0,16)+'...','ok');
      loadVault();
    }else{
      setMsg('upMsg','Upload failed ('+xhr.status+'): '+((data&&data.error)||xhr.statusText),'err');
      loadVault();
    }
  };
  xhr.onerror=function(){
    $('btnUpload').disabled=false;
    setMsg('upMsg','Network error during upload (connection interrupted).','err');
  };
  xhr.send(fd);
}

async function loadSignatures(){
  var r=await rFetch('/api/vault/signatures',{},true);
  if(!r.ok||!r.data)return;
  var entries=r.data.entries||[];
  $('sigList').textContent=entries.length?entries.join('\n'):'(no signatures yet — be the first!)';
  if(r.data.already_signed&&S.role!=='Admin'){
    $('btnSign').disabled=true;
    $('sigNote').disabled=true;
    $('sigNote').placeholder='You already signed signatures.txt on this node.';
  }
}
async function doSign(){
  var note=$('sigNote').value.trim();
  if(!note){setMsg('sigMsg','Enter a short note first.','warn');return;}
  var r=await rFetch('/api/vault/sign',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({note:note})});
  if(r.ok&&r.data){
    $('sigNote').value='';
    setMsg('sigMsg','Signed: '+r.data.entry,'ok');
    loadSignatures();
  }else{
    setMsg('sigMsg',(r.data&&r.data.error)||'Failed to sign guestbook','err');
  }
}

/* ---- LOCAL CHAT (3-5s Jittered Short Polling, 10s BG Backoff, Zero SSE/WS) ---- */
function stopChatPoll(){
  if(CHAT.timer){clearTimeout(CHAT.timer);CHAT.timer=null;}
  $('chatPollBadge').textContent='PAUSED';
}
function scheduleChatPoll(){
  stopChatPoll();
  if(S.tab!=='chat'||!S.authenticated)return;
  var hidden=(document.visibilityState==='hidden');
  var delay=hidden?10000:(3000+Math.floor(Math.random()*2000));
  $('chatPollBadge').textContent=hidden?'POLL 10s (BG)':'POLL 3-5s (LIVE)';
  CHAT.timer=setTimeout(function(){pollChat(false);},delay);
}
function startChatPoll(immediate){
  stopChatPoll();
  if(immediate) pollChat(false);
  else scheduleChatPoll();
}
function renderChatFeed(){
  var box=$('chatFeed');
  box.innerHTML='';
  if(!CHAT.msgs.length){
    var e=document.createElement('div');
    e.className='dim';
    e.textContent='No messages yet. Say hi to the node!';
    box.appendChild(e);
    return;
  }
  CHAT.msgs.forEach(function(m){
    var row=document.createElement('div');
    var isSysop=(m.role==='Admin');
    row.className='cmsg'+(isSysop?' sysop':'');
    var left=document.createElement('div');
    var head=document.createElement('div');
    if(isSysop){
      var b=document.createElement('span');
      b.className='badge sysop';
      b.textContent='SYSOP';
      head.appendChild(b);
      head.appendChild(document.createTextNode(' '));
    }else{
      var h=document.createElement('b');
      h.textContent='@'+m.handle+' ';
      head.appendChild(h);
    }
    var meta=document.createElement('span');
    meta.className='cmeta';
    meta.textContent='#'+m.seq+' · b'+m.boot_id;
    head.appendChild(meta);

    var body=document.createElement('div');
    body.textContent=m.msg;
    left.appendChild(head);
    left.appendChild(body);
    row.appendChild(left);

    if(S.role==='Admin'){
      var del=document.createElement('button');
      del.className='btn sm err';
      del.textContent='X';
      del.onclick=function(){adminDeleteChatSeq(m.seq);};
      row.appendChild(del);
    }
    box.appendChild(row);
  });
  box.scrollTop=box.scrollHeight;
}
async function pollChat(forceReset){
  if(S.tab!=='chat'||!S.authenticated)return;
  var url='/api/chat/messages?after_seq='+(forceReset?0:CHAT.seq)+'&epoch='+(forceReset?0:CHAT.epoch)+'&limit=30';
  try{
    var r=await rFetch(url,{},true);
    if(r.status===200&&r.data&&r.data.ok){
      if(r.data.reset||forceReset) CHAT.msgs=[];
      var incoming=r.data.messages||[];
      incoming.forEach(function(m){
        if(!CHAT.msgs.some(function(x){return x.seq===m.seq;})) CHAT.msgs.push(m);
      });
      if(CHAT.msgs.length>60) CHAT.msgs=CHAT.msgs.slice(CHAT.msgs.length-60);
      CHAT.seq=r.data.latest_seq||CHAT.seq;
      CHAT.epoch=r.data.epoch||CHAT.epoch;
      renderChatFeed();
    }
  }catch(_){}
  scheduleChatPoll();
}
async function sendChat(){
  var txt=$('chatIn').value.trim();
  if(!txt)return;
  $('chatIn').value='';
  var r=await rFetch('/api/chat/messages',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({msg:txt})});
  if(r.ok&&r.data){
    $('chatMsg').classList.add('hide');
    pollChat(false);
  }else{
    setMsg('chatMsg',(r.data&&r.data.error)||'Failed to send message','err');
  }
}
document.addEventListener('visibilitychange',function(){
  if(S.tab==='chat'&&S.authenticated){
    if(document.visibilityState==='visible') startChatPoll(true);
    else scheduleChatPoll();
  }
});

/* ---- PROOF OF PWN ---- */
async function loadClaim(){
  var r=await rFetch('/api/claim');
  if(r.ok&&r.data&&r.data.ok){
    window._claimCode=r.data.claim_code;
    window._claimUrl=r.data.claim_url;
    $('claimArea').innerHTML=r.data.qr_svg+
      '<div class="codebox">'+r.data.claim_code+'</div>'+
      '<div class="dim mono">Node: '+r.data.node_id+' &middot; Boot #'+r.data.boot_id+' &middot; Seq #'+r.data.claim_seq+' &middot; Mask: 0x0'+r.data.stage_mask.toString(16)+'</div>';
  }else{
    setMsg('claimMsg',(r.data&&r.data.error)||'Failed to load claim','err');
  }
}

/* ---- ADMIN PANEL ---- */
async function loadAdminAll(){
  await loadAdminStatus();
  await loadAdminAudit();
}
async function loadAdminStatus(){
  var r=await rFetch('/api/admin/status');
  if(!r.ok||!r.data)return;
  var d=r.data,sd=d.sd||{},cfg=d.config||{};
  var items=[
    ['STAs / Visitors',d.connected_stas+' / '+d.unique_visitors],
    ['CTF Solves / Members',d.ctf_solves+' / '+d.registered_members],
    ['Vault Files',d.vault_file_count+(d.empty_vault_warning?' [EMPTY]':' [SEEDED]')],
    ['Vault State',d.vault_read_only?'READ-ONLY':'WRITABLE'],
    ['SD Free',fmtBytes(sd.free_bytes)+' ('+sd.free_percent+'%)'],
    ['SD Floor',fmtBytes(sd.floor_bytes)],
    ['Battery / Mode',d.battery_percent+'%'+(d.battery_charging?'+':'')+' · '+(d.convention_mode?'CONV':'NORM')],
    ['Radio / CPU / Up',Number(d.active_tx_dbm).toFixed(1)+'dBm · '+d.current_cpu_mhz+'M · '+fmtUptime(d.uptime_ms)]
  ];
  var g=$('adminStatsGrid');
  g.innerHTML='';
  items.forEach(function(it){
    var c=document.createElement('div');c.className='stat';
    var k=document.createElement('div');k.className='k';k.textContent=it[0];
    var v=document.createElement('div');v.className='v';v.textContent=it[1];
    c.appendChild(k);c.appendChild(v);g.appendChild(c);
  });

  $('btnToggleLock').textContent=d.manual_vault_lock?'UNLOCK VAULT (ENABLE UPLOADS)':'LOCK VAULT (READ-ONLY)';
  $('admQuotaMb').value=cfg.max_per_mac_mb||25;
  $('admFileMb').value=cfg.max_single_file_mb||5;
  $('admBeacon').value=(cfg.visibility_mode==='public')?'public':'ghost';
  $('admUplinkSsid').value=cfg.uplink_ssid||'';
  $('admUplinkPass').value='';
  $('admNvsNote').textContent='CTF Seed: '+(cfg.ctf_seed||'-')+' | Sync Hub: '+(cfg.sync_endpoint||'-')+' | NVS Uplink Pass: '+(cfg.uplink_pass_set?'SAVED':'NOT SET');

  var stas=d.stas||[];
  $('adminStas').textContent=stas.length
    ? stas.map(function(s,i){return '#'+(i+1)+' mac_hash='+s.mac_hash+'  rssi='+s.rssi+' dBm';}).join('\n')
    : '(no stations currently connected)';
}
async function loadAdminAudit(){
  var r=await rFetch('/api/admin/audit?limit=30',{},true);
  if(!r.ok||!r.data)return;
  var lines=r.data.entries||[];
  $('adminAudit').textContent=lines.length?lines.slice().reverse().join('\n'):'(audit log empty)';
}
async function adminToggleLock(){
  var r=await rFetch('/api/admin/vault/lock',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
  if(r.ok&&r.data){
    setMsg('adminActMsg','Vault manual lock: '+(r.data.manual_vault_lock?'ON (READ-ONLY)':'OFF'),'ok');
    loadAdminAll();
  }else{setMsg('adminActMsg',(r.data&&r.data.error)||'Failed to toggle lock','err');}
}
async function adminDeleteVault(filename){
  if(!confirm('Delete Vault file "'+filename+'"?'))return;
  var r=await rFetch('/api/vault/'+encodeURIComponent(filename),{method:'DELETE'});
  if(r.ok&&r.data){
    setMsg('upMsg','Deleted '+r.data.deleted,'ok');
    loadVault();
  }else{
    setMsg('upMsg',(r.data&&r.data.error)||'Delete failed','err');
  }
}
async function adminDeleteChatSeq(seq){
  var r=await rFetch('/api/admin/chat/'+seq,{method:'DELETE'});
  if(r.ok){pollChat(true);}
}
async function adminClearChat(){
  if(!confirm('Clear ALL local chat messages?'))return;
  var r=await rFetch('/api/admin/chat/clear',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
  if(r.ok){
    CHAT.msgs=[];CHAT.seq=0;
    setMsg('adminActMsg','Chat history cleared.','ok');
    loadAdminAudit();
  }else{setMsg('adminActMsg',(r.data&&r.data.error)||'Failed to clear chat','err');}
}
async function adminRotateSeed(){
  if(!confirm('Rotate CTF seed? Active unsolved CTF sessions will reset.'))return;
  var r=await rFetch('/api/admin/config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({rotate_ctf_seed:true})});
  if(r.ok&&r.data){
    setMsg('adminActMsg','Rotated CTF seed -> '+r.data.ctf_seed,'ok');
    loadAdminAll();
  }else{setMsg('adminActMsg',(r.data&&r.data.error)||'Seed rotation failed','err');}
}
async function adminSaveConfig(){
  var payload={
    max_per_mac_mb:parseInt($('admQuotaMb').value,10),
    max_single_file_mb:parseInt($('admFileMb').value,10),
    visibility_mode:$('admBeacon').value,
    uplink_ssid:$('admUplinkSsid').value.trim()
  };
  var upass=$('admUplinkPass').value;
  if(upass.length>0) payload.uplink_pass=upass;
  var r=await rFetch('/api/admin/config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
  if(r.ok&&r.data){
    $('admUplinkPass').value='';
    setMsg('adminActMsg','Saved config: '+(r.data.changes||'no changes'),'ok');
    loadAdminAll();
  }else{setMsg('adminActMsg',(r.data&&r.data.error)||'Config update failed','err');}
}

function copyText(val,msg){
  if(!val)return;
  var t=document.createElement('textarea');t.value=val;document.body.appendChild(t);t.select();
  try{document.execCommand('copy');}catch(_){}
  document.body.removeChild(t);
  if(navigator.clipboard){navigator.clipboard.writeText(val).catch(function(){});}
  setMsg('claimMsg',msg,'ok');
}

init();
</script>
</body>
</html>
)R00T_HTML";

}  // namespace r00t
