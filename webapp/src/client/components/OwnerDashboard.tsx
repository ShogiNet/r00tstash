import { useEffect, useState, type FormEvent, type KeyboardEvent } from 'react';
import type { User } from 'firebase/auth';
import { collection, onSnapshot, query, where } from 'firebase/firestore';
import {
  db,
  getAuthHeader,
  getStandaloneBrowserUrl,
  handleFirestoreError,
  OperationType,
} from '../firebase';
import type { OwnerNodeBundle } from '../types';
import {
  ActivityIcon,
  AlertTriangleIcon,
  CheckIcon,
  CpuIcon,
  EyeOffIcon,
  HardDriveIcon,
  LinkIcon,
  LockIcon,
  MapPinIcon,
  RadioIcon,
  RefreshIcon,
  ShieldCheckIcon,
} from './Icons';

interface OwnerDashboardProps {
  user: User | null;
  authNeedsStandalone: boolean;
  onSignIn: () => Promise<void>;
}

type ConsoleTab = 'nodes' | 'telemetry' | 'backups' | 'beacon';

const CONSOLE_TABS: Array<{ id: ConsoleTab; label: string }> = [
  { id: 'nodes', label: 'Nodes' },
  { id: 'telemetry', label: 'Telemetry & Audit' },
  { id: 'backups', label: 'Encrypted Backups' },
  { id: 'beacon', label: 'Beacon Ping' },
];

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB'];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
}

export function OwnerDashboard({ user, authNeedsStandalone, onSignIn }: OwnerDashboardProps) {
  const [activeTab, setActiveTab] = useState<ConsoleTab>('nodes');
  const [bundles, setBundles] = useState<OwnerNodeBundle[]>([]);
  const [selectedNodeId, setSelectedNodeId] = useState<string>('');
  const [driveConfigured, setDriveConfigured] = useState<boolean>(false);
  const [liveNodeCount, setLiveNodeCount] = useState<number>(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Link node form
  const [linkNodeId, setLinkNodeId] = useState('');
  const [linkPubkeyPrefix, setLinkPubkeyPrefix] = useState('');
  const [linking, setLinking] = useState(false);

  // Edit profile form
  const [editHandle, setEditHandle] = useState('');
  const [editBio, setEditBio] = useState('');
  const [savingMeta, setSavingMeta] = useState(false);

  // Manual phone GPS beacon ping state
  const [pingStatusLabel, setPingStatusLabel] = useState('Mobile Stash Active');
  const [pingTtlMinutes, setPingTtlMinutes] = useState(30);
  const [pingBusy, setPingBusy] = useState(false);

  const activeBundle =
    bundles.find((b) => b.node.node_id === selectedNodeId) ?? bundles[0] ?? null;

  async function refreshOwnerData() {
    if (!user) return;
    setLoading(true);
    setError(null);
    try {
      const resp = await fetch('/api/v2/owner/nodes', {
        headers: await getAuthHeader(),
      });
      const json = (await resp.json().catch(() => null)) as {
        nodes?: OwnerNodeBundle[];
        drive_configured?: boolean;
        error?: string;
      } | null;
      if (!resp.ok) {
        throw new Error(json?.error || `Failed to load owner console (${resp.status}).`);
      }
      const list = json?.nodes ?? [];
      setBundles(list);
      setDriveConfigured(Boolean(json?.drive_configured));
      if (list.length > 0) {
        const current = list.find((b) => b.node.node_id === selectedNodeId) ?? list[0];
        setSelectedNodeId(current.node.node_id);
        setEditHandle(current.node.node_handle);
        setEditBio(current.node.bio);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch owner console.');
    } finally {
      setLoading(false);
    }
  }

  // Real-time owner-scoped Firestore subscription gated strictly inside authenticated user state
  useEffect(() => {
    if (!user) {
      setBundles([]);
      setLiveNodeCount(0);
      return;
    }

    void refreshOwnerData();

    const q = query(collection(db, 'nodes'), where('owner_uid', '==', user.uid));
    const unsub = onSnapshot(
      q,
      (snap) => {
        setLiveNodeCount(snap.size);
      },
      (err) => {
        const info = handleFirestoreError(err, OperationType.LIST, 'nodes');
        setError(`Realtime sync warning: ${info.error}`);
      }
    );

    return () => unsub();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [user]);

  function selectActiveNode(nodeId: string) {
    setSelectedNodeId(nodeId);
    const found = bundles.find((b) => b.node.node_id === nodeId);
    if (found) {
      setEditHandle(found.node.node_handle);
      setEditBio(found.node.bio);
    }
  }

  function handleTabKeyDown(e: KeyboardEvent<HTMLButtonElement>, idx: number) {
    if (e.key === 'ArrowRight') {
      e.preventDefault();
      setActiveTab(CONSOLE_TABS[(idx + 1) % CONSOLE_TABS.length].id);
    } else if (e.key === 'ArrowLeft') {
      e.preventDefault();
      setActiveTab(CONSOLE_TABS[(idx - 1 + CONSOLE_TABS.length) % CONSOLE_TABS.length].id);
    }
  }

  async function handleLinkNode(e: FormEvent) {
    e.preventDefault();
    setLinking(true);
    setError(null);
    setNotice(null);
    try {
      const resp = await fetch('/api/v2/owner/nodes/link', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(await getAuthHeader()),
        },
        body: JSON.stringify({
          node_id: linkNodeId.trim(),
          ed25519_pubkey_prefix: linkPubkeyPrefix.trim(),
        }),
      });
      const json = (await resp.json().catch(() => null)) as { error?: string } | null;
      if (!resp.ok) {
        throw new Error(json?.error || `Link failed (${resp.status}).`);
      }
      setNotice(`Linked node ${linkNodeId.trim()} to your operator account.`);
      setLinkNodeId('');
      setLinkPubkeyPrefix('');
      await refreshOwnerData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to link node.');
    } finally {
      setLinking(false);
    }
  }

  async function handleSaveProfile(e: FormEvent) {
    e.preventDefault();
    if (!activeBundle) return;
    setSavingMeta(true);
    setError(null);
    setNotice(null);
    try {
      const resp = await fetch(`/api/v2/owner/nodes/${encodeURIComponent(activeBundle.node.node_id)}`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          ...(await getAuthHeader()),
        },
        body: JSON.stringify({
          node_handle: editHandle.trim(),
          bio: editBio.trim(),
        }),
      });
      const json = (await resp.json().catch(() => null)) as { error?: string } | null;
      if (!resp.ok) {
        throw new Error(json?.error || `Update failed (${resp.status}).`);
      }
      setNotice(`Saved profile metadata for ${activeBundle.node.node_id}.`);
      await refreshOwnerData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update node profile.');
    } finally {
      setSavingMeta(false);
    }
  }

  async function triggerPhoneGpsPing() {
    if (!activeBundle) {
      setError('Link a Cardputer node first before broadcasting a beacon.');
      return;
    }
    if (!('geolocation' in navigator)) {
      setError('Browser Geolocation API is unavailable on this device.');
      return;
    }
    setPingBusy(true);
    setError(null);
    setNotice(null);

    navigator.geolocation.getCurrentPosition(
      async (pos) => {
        try {
          const resp = await fetch('/api/v2/beacons/ping', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              ...(await getAuthHeader()),
            },
            body: JSON.stringify({
              node_id: activeBundle.node.node_id,
              visibility_mode: 'public',
              lat: pos.coords.latitude,
              lon: pos.coords.longitude,
              ttl_minutes: pingTtlMinutes,
              status_label: pingStatusLabel.trim() || 'Roaming Node',
            }),
          });
          const json = (await resp.json().catch(() => null)) as {
            fuzz_radius_m?: number;
            h3_cell?: string;
            error?: string;
          } | null;
          if (!resp.ok) {
            throw new Error(json?.error || `Beacon ping failed (${resp.status}).`);
          }
          setNotice(
            `Public fuzzy beacon active for ${activeBundle.node.node_handle} (±${json?.fuzz_radius_m}m · ${json?.h3_cell}). Raw GPS discarded server-side.`
          );
          await refreshOwnerData();
        } catch (err) {
          setError(err instanceof Error ? err.message : 'Beacon ping failed.');
        } finally {
          setPingBusy(false);
        }
      },
      (geoErr) => {
        setPingBusy(false);
        setError(`GPS permission/lookup failed: ${geoErr.message}`);
      },
      { enableHighAccuracy: false, timeout: 10_000, maximumAge: 60_000 }
    );
  }

  async function clearBeaconGhostMode() {
    if (!activeBundle) return;
    setPingBusy(true);
    setError(null);
    setNotice(null);
    try {
      const resp = await fetch('/api/v2/beacons/ping', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(await getAuthHeader()),
        },
        body: JSON.stringify({
          node_id: activeBundle.node.node_id,
          visibility_mode: 'ghost',
        }),
      });
      if (!resp.ok) {
        const json = (await resp.json().catch(() => null)) as { error?: string } | null;
        throw new Error(json?.error || `Ghost Mode clear failed (${resp.status}).`);
      }
      setNotice(`Cleared public beacon for ${activeBundle.node.node_handle} (Ghost Mode restored).`);
      await refreshOwnerData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to clear beacon.');
    } finally {
      setPingBusy(false);
    }
  }

  if (!user) {
    return (
      <section className="page-container narrow">
        <div className="page-heading">
          <div className="eyebrow">
            <LockIcon size={14} />
            <span>Operator Access</span>
          </div>
          <h1>Owner Console</h1>
          <p className="lead">
            Link your registered Cardputer hardware, review synced telemetry and encrypted vault
            backups, and trigger manual fuzzed GPS beacon pings from your phone.
          </p>
        </div>

        <div className="card">
          <div className="card-header">
            <div>
              <h2>Sign in to manage your nodes</h2>
              <p className="card-subtitle">
                Public map browsing, rankings, and Proof-of-Pwn verification remain accessible
                without an account.
              </p>
            </div>
            <span className="pill pill-amber">Signed Out</span>
          </div>

          <div className="btn-row">
            <button type="button" className="btn btn-primary btn-lg" onClick={() => void onSignIn()}>
              Sign in with Google
            </button>
            {authNeedsStandalone && (
              <a
                className="btn btn-secondary btn-lg"
                href={getStandaloneBrowserUrl()}
                target="_blank"
                rel="noopener noreferrer"
              >
                Open in Browser to Sign In
              </a>
            )}
          </div>
        </div>
      </section>
    );
  }

  const totalBlobs = bundles.reduce((sum, b) => sum + (b.node.backup_blob_count || 0), 0);
  const totalCiphertext = bundles.reduce((sum, b) => sum + (b.node.backup_total_bytes || 0), 0);
  const activePublicCount = bundles.filter((b) => Boolean(b.active_beacon)).length;

  return (
    <section className="page-container">
      <div className="page-heading-row">
        <div>
          <div className="eyebrow">
            <CpuIcon size={14} />
            <span>Operator Console</span>
          </div>
          <h1>Fleet &amp; Telemetry</h1>
          <p className="lead">
            Signed in as <span className="mono">{user.email || user.uid}</span>
          </p>
        </div>
        <div className="btn-row">
          {bundles.length > 1 && (
            <select
              aria-label="Active node filter"
              value={activeBundle?.node.node_id || ''}
              onChange={(e) => selectActiveNode(e.target.value)}
              style={{ inlineSize: 'auto', minInlineSize: '14rem' }}
            >
              {bundles.map((b) => (
                <option key={b.node.node_id} value={b.node.node_id}>
                  {b.node.node_handle} ({b.node.node_id})
                </option>
              ))}
            </select>
          )}
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => void refreshOwnerData()}
            disabled={loading}
          >
            <RefreshIcon size={15} />
            <span>{loading ? 'Refreshing...' : 'Refresh'}</span>
          </button>
        </div>
      </div>

      {error && (
        <div role="alert" className="banner banner-error">
          <AlertTriangleIcon className="banner-icon" />
          <span>{error}</span>
        </div>
      )}
      {notice && (
        <div role="status" aria-live="polite" className="banner banner-success">
          <CheckIcon className="banner-icon" />
          <span>{notice}</span>
        </div>
      )}

      {/* KPI Stat Strip */}
      <div className="kpi-grid">
        <div className="kpi-card">
          <span className="kpi-label">
            <span>Linked Nodes</span>
            <CpuIcon size={15} />
          </span>
          <span className="kpi-value">{Math.max(bundles.length, liveNodeCount)}</span>
          <span className="kpi-meta tnum">{activePublicCount} public beacons active</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">
            <span>Encrypted Blobs</span>
            <LockIcon size={15} />
          </span>
          <span className="kpi-value">{totalBlobs}</span>
          <span className="kpi-meta tnum">{formatBytes(totalCiphertext)} AES-256-GCM</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">
            <span>Backup Target</span>
            <HardDriveIcon size={15} />
          </span>
          <span className={`kpi-value ${driveConfigured ? 'accent' : 'amber'}`} style={{ fontSize: '1.05rem' }}>
            {driveConfigured ? 'Drive Connected' : 'Credentials Unset'}
          </span>
          <span className="kpi-meta">
            {driveConfigured ? '1 TB OAuth resumable stream ready' : 'Set GDRIVE_* env vars'}
          </span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">
            <span>Last Clock Anchor</span>
            <ActivityIcon size={15} />
          </span>
          <span className="kpi-value" style={{ fontSize: '1.05rem' }}>
            {activeBundle?.node.clock_anchor
              ? `boot ${activeBundle.node.clock_anchor.boot_id}`
              : '—'}
          </span>
          <span className="kpi-meta tnum">
            {activeBundle?.node.last_sync_at
              ? `Synced ${new Date(activeBundle.node.last_sync_at).toLocaleDateString()}`
              : 'No telemetry synced yet'}
          </span>
        </div>
      </div>

      {/* Console Tablist */}
      <div className="tablist" role="tablist" aria-label="Owner console sections">
        {CONSOLE_TABS.map((t, idx) => (
          <button
            key={t.id}
            type="button"
            role="tab"
            id={`console-tab-${t.id}`}
            className="tab-btn"
            aria-selected={activeTab === t.id}
            onClick={() => setActiveTab(t.id)}
            onKeyDown={(e) => handleTabKeyDown(e, idx)}
          >
            {t.id === 'nodes' && <CpuIcon size={15} />}
            {t.id === 'telemetry' && <ActivityIcon size={15} />}
            {t.id === 'backups' && <HardDriveIcon size={15} />}
            {t.id === 'beacon' && <RadioIcon size={15} />}
            <span>{t.label}</span>
          </button>
        ))}
      </div>

      {/* Tab 1: Nodes */}
      <div role="tabpanel" aria-labelledby="console-tab-nodes" hidden={activeTab !== 'nodes'}>
        <div className="two-col-grid">
          <div className="card">
            <div className="card-header">
              <div>
                <h2>Link a Cardputer Node</h2>
                <p className="card-subtitle">
                  Verify ownership using the Ed25519 public key from <span className="mono">/r00tstash/config.json</span>.
                </p>
              </div>
              <span className="pill">
                <LinkIcon size={13} />
                <span>Key Proof</span>
              </span>
            </div>
            <form className="form-stack" onSubmit={(e) => void handleLinkNode(e)}>
              <div className="field">
                <label htmlFor="link-node-id">
                  Node ID <span aria-hidden="true">*</span>
                </label>
                <span id="link-node-id-hint" className="field-hint">
                  Run <kbd className="kbd-chip">Fn+S</kbd> on your Cardputer first to register its key.
                </span>
                <input
                  id="link-node-id"
                  type="text"
                  className="mono-input"
                  required
                  pattern="r00t-[a-f0-9]{8}"
                  value={linkNodeId}
                  onChange={(e) => setLinkNodeId(e.target.value)}
                  aria-describedby="link-node-id-hint"
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  placeholder="r00t-a9f3c210"
                />
              </div>

              <div className="field">
                <label htmlFor="link-pubkey-prefix">
                  Ed25519 Public Key Prefix (8+ chars) <span aria-hidden="true">*</span>
                </label>
                <input
                  id="link-pubkey-prefix"
                  type="text"
                  className="mono-input"
                  required
                  minLength={8}
                  value={linkPubkeyPrefix}
                  onChange={(e) => setLinkPubkeyPrefix(e.target.value)}
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  placeholder="First 8+ Base64URL chars"
                />
              </div>

              <button type="submit" className="btn btn-primary" disabled={linking}>
                <LinkIcon size={15} />
                <span>{linking ? 'Linking Node...' : 'Link Node to Account'}</span>
              </button>
            </form>
          </div>

          <div className="card">
            <div className="card-header">
              <div>
                <h2>Public Node Profile</h2>
                <p className="card-subtitle">
                  {activeBundle
                    ? `Editing ${activeBundle.node.node_id}`
                    : 'Link a node to customize its public handle and bio.'}
                </p>
              </div>
              {activeBundle && (
                <span className={activeBundle.active_beacon ? 'pill pill-emerald' : 'pill'}>
                  {activeBundle.active_beacon ? 'Public Beacon' : 'Ghost Mode'}
                </span>
              )}
            </div>

            {activeBundle ? (
              <form className="form-stack" onSubmit={(e) => void handleSaveProfile(e)}>
                <div className="field">
                  <label htmlFor="edit-node-handle">Node Handle</label>
                  <input
                    id="edit-node-handle"
                    type="text"
                    className="mono-input"
                    maxLength={48}
                    required
                    value={editHandle}
                    onChange={(e) => setEditHandle(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="edit-node-bio">Public Bio</label>
                  <textarea
                    id="edit-node-bio"
                    maxLength={280}
                    value={editBio}
                    onChange={(e) => setEditBio(e.target.value)}
                    placeholder="Conference roaming node, bus zines, and 3-stage mobile CTF."
                  />
                </div>
                <button type="submit" className="btn btn-secondary" disabled={savingMeta}>
                  {savingMeta ? 'Saving Changes...' : 'Save Profile'}
                </button>
              </form>
            ) : (
              <p className="field-hint">
                No nodes linked yet. Once your Cardputer completes its first <kbd className="kbd-chip">Fn+S</kbd> sync,
                link it using the form on the left.
              </p>
            )}
          </div>
        </div>
      </div>

      {/* Tab 2: Telemetry & Audit */}
      <div
        role="tabpanel"
        aria-labelledby="console-tab-telemetry"
        hidden={activeTab !== 'telemetry'}
      >
        {activeBundle ? (
          <div className="two-col-grid">
            <div tabIndex={0} role="region" aria-labelledby="sync-runs-caption" className="table-container">
              <table className="data-table">
                <caption id="sync-runs-caption">
                  Recent Sync Runs &amp; Clock Anchors ({activeBundle.node.node_handle})
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Boot</th>
                    <th scope="col">Ack Seq</th>
                    <th scope="col">Chain</th>
                    <th scope="col">Synced</th>
                  </tr>
                </thead>
                <tbody>
                  {activeBundle.syncRuns.length === 0 ? (
                    <tr>
                      <td colSpan={4} className="empty-cell">
                        No telemetry sync runs recorded yet.
                      </td>
                    </tr>
                  ) : (
                    activeBundle.syncRuns.map((run) => (
                      <tr key={run.sync_run_id}>
                        <th scope="row" className="mono tnum">
                          b{run.boot_id}
                        </th>
                        <td data-label="Ack Seq" className="mono tnum">
                          #{run.ack_audit_seq}
                        </td>
                        <td data-label="Chain">
                          <span className={run.chain_valid ? 'pill pill-emerald' : 'pill pill-danger'}>
                            {run.chain_valid ? 'Valid' : 'Broken'}
                          </span>
                        </td>
                        <td data-label="Synced" style={{ color: 'var(--text-secondary)' }}>
                          {new Date(run.created_at).toLocaleString()}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>

            <div tabIndex={0} role="region" aria-labelledby="audit-caption" className="table-container">
              <table className="data-table">
                <caption id="audit-caption">
                  Hash-Chained Audit Log ({activeBundle.auditEvents.length} events)
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Seq</th>
                    <th scope="col">Event</th>
                    <th scope="col">Actor</th>
                    <th scope="col">HTTP</th>
                  </tr>
                </thead>
                <tbody>
                  {activeBundle.auditEvents.length === 0 ? (
                    <tr>
                      <td colSpan={4} className="empty-cell">
                        No audit events synced yet.
                      </td>
                    </tr>
                  ) : (
                    activeBundle.auditEvents.slice(0, 25).map((ev) => (
                      <tr key={ev.seq}>
                        <th scope="row" className="mono tnum">
                          #{ev.seq}
                        </th>
                        <td data-label="Event" className="mono">
                          {ev.evt}
                        </td>
                        <td data-label="Actor" className="mono">
                          {ev.actor || ev.role}
                        </td>
                        <td data-label="HTTP">
                          <span
                            className={
                              ev.status >= 400
                                ? 'pill pill-amber'
                                : 'pill pill-emerald'
                            }
                          >
                            {ev.status}
                          </span>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        ) : (
          <div className="card">
            <p className="field-hint" style={{ margin: 0 }}>
              Link a node under the Nodes tab to inspect its monotonic clock anchors and audit trail.
            </p>
          </div>
        )}
      </div>

      {/* Tab 3: Encrypted Backups */}
      <div
        role="tabpanel"
        aria-labelledby="console-tab-backups"
        hidden={activeTab !== 'backups'}
      >
        <div tabIndex={0} role="region" aria-labelledby="blobs-caption" className="table-container">
          <table className="data-table">
            <caption id="blobs-caption">
              Zero-Knowledge Client-Side AES-256-GCM Backups (.r00tenc)
            </caption>
            <thead>
              <tr>
                <th scope="col">Orig SHA-256</th>
                <th scope="col">Ciphertext Size</th>
                <th scope="col">Chunks</th>
                <th scope="col">Uploaded</th>
              </tr>
            </thead>
            <tbody>
              {!activeBundle || activeBundle.vaultBlobs.length === 0 ? (
                <tr>
                  <td colSpan={4} className="empty-cell">
                    No encrypted <span className="mono">.r00tenc</span> blobs synced for this node yet.
                  </td>
                </tr>
              ) : (
                activeBundle.vaultBlobs.map((blob) => (
                  <tr key={blob.orig_sha256}>
                    <th scope="row" className="mono">
                      {blob.orig_sha256.slice(0, 18)}&hellip;
                    </th>
                    <td data-label="Ciphertext Size" className="mono tnum">
                      {formatBytes(blob.ciphertext_bytes)}
                    </td>
                    <td data-label="Chunks" className="mono tnum">
                      {blob.chunk_count}
                    </td>
                    <td data-label="Uploaded" style={{ color: 'var(--text-secondary)' }}>
                      {new Date(blob.uploaded_at).toLocaleString()}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Tab 4: Beacon Ping */}
      <div role="tabpanel" aria-labelledby="console-tab-beacon" hidden={activeTab !== 'beacon'}>
        <div className="beacon-action-card" style={{ maxInlineSize: '42rem' }}>
          <div className="card-header">
            <div>
              <h2>Ping My Phone GPS (Fuzzed 300&ndash;500m)</h2>
              <p className="card-subtitle">
                Broadcast a temporary public Geocacher zone for your linked Cardputer while roaming.
              </p>
            </div>
            <span className={activeBundle?.active_beacon ? 'pill pill-emerald' : 'pill'}>
              {activeBundle?.active_beacon ? 'Active on Map' : 'Ghost Mode'}
            </span>
          </div>

          <div className="privacy-callout">
            <ShieldCheckIcon size={18} />
            <div>
              <strong>Zero Raw Location Storage:</strong> Your browser sends coordinates once over
              TLS. The server immediately snaps them to an H3 resolution-8 cell, applies a
              300&ndash;500&nbsp;m cryptographic offset, discards the raw GPS reading, and expires
              the pin automatically after the selected TTL.
            </div>
          </div>

          <div className="form-stack">
            <div className="field">
              <label htmlFor="ping-status-label">Status Label</label>
              <input
                id="ping-status-label"
                type="text"
                maxLength={80}
                value={pingStatusLabel}
                onChange={(e) => setPingStatusLabel(e.target.value)}
                placeholder="DEF CON Lobby · Bus 42"
              />
            </div>

            <div className="field">
              <label htmlFor="ping-ttl-select">Beacon TTL</label>
              <select
                id="ping-ttl-select"
                value={pingTtlMinutes}
                onChange={(e) => setPingTtlMinutes(Number(e.target.value))}
              >
                <option value={15}>15 minutes</option>
                <option value={30}>30 minutes (default)</option>
                <option value={60}>60 minutes</option>
                <option value={120}>120 minutes (max)</option>
              </select>
            </div>

            <div className="btn-row">
              <button
                type="button"
                className="btn btn-primary btn-lg"
                disabled={pingBusy || !activeBundle}
                onClick={() => void triggerPhoneGpsPing()}
              >
                <MapPinIcon size={17} />
                <span>
                  {pingBusy ? 'Broadcasting Fuzzed Zone...' : 'Ping My Phone GPS (Fuzzed 300–500m)'}
                </span>
              </button>
              {activeBundle && (
                <button
                  type="button"
                  className="btn btn-danger btn-lg"
                  disabled={pingBusy}
                  onClick={() => void clearBeaconGhostMode()}
                >
                  <EyeOffIcon size={16} />
                  <span>Restore Ghost Mode</span>
                </button>
              )}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
