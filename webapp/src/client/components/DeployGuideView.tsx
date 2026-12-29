import {
  CpuIcon,
  ExternalLinkIcon,
  HardDriveIcon,
  LockIcon,
  RadioIcon,
  ShieldCheckIcon,
  TerminalIcon,
} from './Icons';

interface DeployGuideViewProps {
  onNavigate: (path: string) => void;
}

export function DeployGuideView({ onNavigate }: DeployGuideViewProps) {
  return (
    <section className="page-container">
      <div className="page-heading-row">
        <div>
          <div className="eyebrow">
            <CpuIcon size={14} />
            <span>Open-Source Hardware</span>
          </div>
          <h1>Deploy a r00tstash Node</h1>
          <p className="lead">
            Turn an M5Stack Cardputer (v1.1 or ADV) into a battery-powered offline PirateBox,
            immutable Dead Drop, and 3-stage mobile CTF node with 6+ hour Convention Mode runtime.
          </p>
        </div>
        <div className="btn-row">
          <a
            href="https://github.com/ShogiNet/r00tstash"
            target="_blank"
            rel="noopener noreferrer"
            className="btn btn-primary"
          >
            <span>View on GitHub</span>
            <ExternalLinkIcon size={15} />
          </a>
          <button type="button" className="btn btn-secondary" onClick={() => onNavigate('/dashboard')}>
            Open Owner Console
          </button>
        </div>
      </div>

      {/* 3-Step M5Launcher Quick-Start */}
      <div className="steps-grid">
        <article className="step-card">
          <span className="step-number">01</span>
          <h2>Download Universal .bin</h2>
          <p className="field-hint" style={{ margin: 0 }}>
            Grab the latest single universal M5Launcher firmware binary from GitHub Releases or
            build from <span className="mono">/firmware</span> with PlatformIO. Auto-detects both
            Cardputer v1.1 (GPIO matrix) and Cardputer ADV (TCA8418 I2C keypad).
          </p>
          <pre className="code-block">
            <code>{`git clone --depth 1 \\\n  https://github.com/ShogiNet/r00tstash\ncd r00tstash/firmware && pio run`}</code>
          </pre>
        </article>

        <article className="step-card">
          <span className="step-number">02</span>
          <h2>Flash via M5Launcher</h2>
          <p className="field-hint" style={{ margin: 0 }}>
            Copy <span className="mono">r00tstash.bin</span> onto a FAT32 microSD card and install
            it directly from M5Launcher. On boot, the firmware auto-provisions{' '}
            <span className="mono">/r00tstash/&#123;vault,chat,logs,web&#125;</span> and generates
            your device&rsquo;s hardware-bound Ed25519 keypair in ESP32-S3 NVS.
          </p>
          <pre className="code-block">
            <code>{`/r00tstash/\n├── config.json\n├── README_VAULT.txt\n├── signatures.txt\n├── vault/   (immutable)\n└── logs/    (hash-chained)`}</code>
          </pre>
        </article>

        <article className="step-card">
          <span className="step-number">03</span>
          <h2>First-Boot Setup &amp; Fn+S Sync</h2>
          <p className="field-hint" style={{ margin: 0 }}>
            Save your one-time AES-256-GCM recovery key shown once on the TFT, set a SysOp PIN and
            uplink Wi-Fi in <span className="mono">/admin</span>, then press{' '}
            <kbd className="kbd-chip">Fn+S</kbd> to register your node&rsquo;s Ed25519 public key
            and sync encrypted backups.
          </p>
          <div className="btn-row" style={{ marginBlockStart: 'auto', paddingBlockStart: '0.5rem' }}>
            <span className="pill">Fn+C · Convention Mode</span>
            <span className="pill">Fn+G · Ghost / Public</span>
            <span className="pill">Fn+S · Cloud Sync</span>
          </div>
        </article>
      </div>

      {/* Hardware & Security Architecture Highlights */}
      <div className="two-col-grid">
        <div className="card">
          <div className="card-header">
            <h2>Hardware &amp; Power Profile</h2>
            <span className="pill pill-emerald">6+ hr Battery</span>
          </div>
          <div className="form-stack" style={{ gap: '0.85rem' }}>
            <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'flex-start' }}>
              <RadioIcon size={18} style={{ color: 'var(--accent)', flexShrink: 0, marginTop: '2px' }} />
              <div>
                <h3>Convention Mode (Default)</h3>
                <p className="field-hint" style={{ margin: '0.15rem 0 0' }}>
                  20s TFT backlight auto-sleep, 80/240 MHz ESP32-S3 DFS clock scaling, and 10.0 dBm
                  Wi-Fi TX power for 8&ndash;10 hour estimated runtime on buses and conferences.
                </p>
              </div>
            </div>
            <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'flex-start' }}>
              <HardDriveIcon size={18} style={{ color: 'var(--accent)', flexShrink: 0, marginTop: '2px' }} />
              <div>
                <h3>Immutable Vault &amp; Safety Floor</h3>
                <p className="field-hint" style={{ margin: '0.15rem 0 0' }}>
                  Member uploads can never overwrite or delete existing files. Downloads enforce
                  attachment + nosniff headers with a 15% / 256 MiB SD free-space floor.
                </p>
              </div>
            </div>
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <h2>Zero-Trust Cryptographic Design</h2>
            <span className="pill">Ed25519 + AES-GCM</span>
          </div>
          <div className="form-stack" style={{ gap: '0.85rem' }}>
            <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'flex-start' }}>
              <ShieldCheckIcon size={18} style={{ color: 'var(--accent)', flexShrink: 0, marginTop: '2px' }} />
              <div>
                <h3>Offline Proof-of-Pwn Codes</h3>
                <p className="field-hint" style={{ margin: '0.15rem 0 0' }}>
                  Solving the 3-stage phone-native CTF mints a 24-byte binary payload signed with
                  the node&rsquo;s NVS Ed25519 key, verifiable later with zero shared secrets.
                </p>
              </div>
            </div>
            <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'flex-start' }}>
              <LockIcon size={18} style={{ color: 'var(--accent)', flexShrink: 0, marginTop: '2px' }} />
              <div>
                <h3>Client-Side Encrypted Backups &amp; Ghost Mode</h3>
                <p className="field-hint" style={{ margin: '0.15rem 0 0' }}>
                  Vault files are chunk-encrypted on-device with HKDF-SHA256 + AES-256-GCM before
                  leaving the Cardputer. Beacons default to Ghost Mode and fuzz public coordinates
                  to 300&ndash;500m H3 res-8 zones.
                </p>
              </div>
            </div>
          </div>
        </div>
      </div>

      <div className="card" style={{ marginBlockStart: '1.25rem' }}>
        <div className="card-header" style={{ marginBlockEnd: 0, paddingBlockEnd: 0, borderBlockEnd: 0 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
            <TerminalIcon size={20} style={{ color: 'var(--accent)', flexShrink: 0 }} />
            <div>
              <h2>Ready to verify a Proof-of-Pwn code?</h2>
              <p className="card-subtitle">
                Scan the QR code from any r00tstash node or paste your <span className="mono">R00T-...</span> code directly.
              </p>
            </div>
          </div>
          <button type="button" className="btn btn-primary" onClick={() => onNavigate('/claim')}>
            Open Claim Portal
          </button>
        </div>
      </div>
    </section>
  );
}
