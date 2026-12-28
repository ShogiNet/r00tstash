import { useEffect, useState, type FormEvent } from 'react';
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

interface OwnerDashboardProps {
  user: User | null;
  authNeedsStandalone: boolean;
  onSignIn: () => Promise<void>;
}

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
  const [bundles, setBundles] = useState<OwnerNodeBundle[]>([]);
  const [driveConfigured, setDriveConfigured] = useState<boolean>(false);
  const [liveNodeCount, setLiveNodeCount] = useState<number>(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Link node form
  const [linkNodeId, setLinkNodeId] = useState('');
  const [linkPubkeyPrefix, setLinkPubkeyPrefix] = useState('');
  const [linking, setLinking] = useState(false);

  // Manual phone-based GPS beacon ping state
  const [pingNodeId, setPingNodeId] = useState('');
  const [pingStatusLabel, setPingStatusLabel] = useState('Mobile Stash Active');
  const [pingTtlMinutes, setPingTtlMinutes] = useState(30);
  const [pingBusy, setPingBusy] = useState(false);

  // Node bio/handle edit state
  const [editNodeId, setEditNodeId] = useState('');
  const [editHandle, setEditHandle] = useState('');
  const [editBio, setEditBio] = useState('');
  const [savingMeta, setSavingMeta] = useState(false);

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
        if (!pingNodeId) setPingNodeId(list[0].node.node_id);
        if (!editNodeId) {
          setEditNodeId(list[0].node.node_id);
          setEditHandle(list[0].node.node_handle);
          setEditBio(list[0].node.bio);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch owner dashboard.');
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
    if (!editNodeId) return;
    setSavingMeta(true);
    setError(null);
    setNotice(null);
    try {
      const resp = await fetch(`/api/v2/owner/nodes/${encodeURIComponent(editNodeId)}`, {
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
      setNotice(`Updated profile metadata for ${editNodeId}.`);
      await refreshOwnerData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update node profile.');
    } finally {
      setSavingMeta(false);
    }
  }

  async function triggerPhoneGpsPing() {
    if (!pingNodeId) {
      setError('Select a linked node first.');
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
              node_id: pingNodeId,
              visibility_mode: 'public',
              lat: pos.coords.latitude,
              lon: pos.coords.longitude,
              ttl_minutes: pingTtlMinutes,
              status_label: pingStatusLabel.trim() || 'Roaming Node',
            }),
          });
          const json = (await resp.json().catch(() => null)) as {
            fuzzed_lat?: number;
            fuzzed_lon?: number;
            fuzz_radius_m?: number;
            h3_cell?: string;
            expires_at?: string;
            error?: string;
          } | null;
          if (!resp.ok) {
            throw new Error(json?.error || `Beacon ping failed (${resp.status}).`);
          }
          setNotice(
            `Public fuzzy beacon active for ${pingNodeId} (±${json?.fuzz_radius_m}m, cell ${json?.h3_cell}). Raw GPS discarded server-side.`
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

  async function clearBeaconGhostMode(nodeId: string) {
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
          node_id: nodeId,
          visibility_mode: 'ghost',
        }),
      });
      if (!resp.ok) {
        const json = (await resp.json().catch(() => null)) as { error?: string } | null;
        throw new Error(json?.error || `Ghost Mode clear failed (${resp.status}).`);
      }
      setNotice(`Cleared public beacon for ${nodeId} (Ghost Mode restored).`);
      await refreshOwnerData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to clear beacon.');
    } finally {
      setPingBusy(false);
    }
  }

  if (!user) {
    return (
      <section>
        <div className="page-header">
          <h1>OPERATOR OWNER DASHBOARD</h1>
          <p className="page-subtitle">
            Sign in with Google to link your Cardputer hardware nodes, inspect synced telemetry and
            encrypted vault backups, and trigger opt-in phone-based GPS beacon pings.
          </p>
        </div>

        <div className="panel">
          <div className="panel-header">
            <h2>Operator Authentication Required</h2>
            <span className="badge badge-amber">SIGNED OUT</span>
          </div>
          <p>
            Public map exploration, leaderboards, and Proof-of-Pwn verification remain open without
            an account. Operator actions require verified sign-in.
          </p>
          <div className="btn-row">
            <button type="button" className="btn" onClick={() => void onSignIn()}>
              Sign in with Google
            </button>
            {authNeedsStandalone && (
              <a
                className="btn btn-secondary"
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

  return (
    <section>
      <div className="page-header">
        <h1>OPERATOR OWNER DASHBOARD</h1>
        <p className="page-subtitle">
          Operator: <strong>{user.email || user.uid}</strong> &bull; Linked nodes:{' '}
          <strong>{Math.max(bundles.length, liveNodeCount)}</strong>
        </p>
      </div>

      {error && (
        <div role="alert" className="alert-banner">
          [ERR] {error}
        </div>
      )}
      {notice && (
        <div role="status" aria-live="polite" className="status-banner">
          [OK] {notice}
        </div>
      )}

      <div className="stats-grid">
        <div className="stat-card">
          <span className="stat-label">Linked Nodes</span>
          <span className="stat-value">{bundles.length}</span>
        </div>
        <div className="stat-card">
          <span className="stat-label">Encrypted Backup Target</span>
          <span className="stat-value" style={{ fontSize: '1.05rem' }}>
            {driveConfigured ? 'ONLINE (READY)' : 'ENV NOT SET'}
          </span>
          <span className="field-hint">
            {driveConfigured
              ? 'Client-side AES-256-GCM .r00tenc vault stream active'
              : 'Configure GDRIVE_* OAuth env vars to enable blob uploads'}
          </span>
        </div>
        <div className="stat-card">
          <span className="stat-label">Total Encrypted Blobs</span>
          <span className="stat-value">
            {bundles.reduce((sum, b) => sum + (b.node.backup_blob_count || 0), 0)}
          </span>
        </div>
      </div>

      <div className="two-col">
        <div className="panel">
          <div className="panel-header">
            <h2>Link a Cardputer Node</h2>
            <span className="badge">PROOF OF KEY</span>
          </div>
          <form className="form-stack" onSubmit={(e) => void handleLinkNode(e)}>
            <div className="form-field">
              <label htmlFor="link-node-id">
                Node ID <span aria-hidden="true">*</span>
              </label>
              <span id="link-node-id-hint" className="field-hint">
                Found in <code>/r00tstash/config.json</code> after running <code>Fn+S</code> sync.
              </span>
              <input
                id="link-node-id"
                type="text"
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

            <div className="form-field">
              <label htmlFor="link-pubkey-prefix">
                Ed25519 Public Key Prefix (8+ chars) <span aria-hidden="true">*</span>
              </label>
              <span id="link-pubkey-hint" className="field-hint">
                Copy the first 8+ characters of <code>ed25519_pubkey</code> from your SD card&rsquo;s{' '}
                <code>config.json</code>.
              </span>
              <input
                id="link-pubkey-prefix"
                type="text"
                required
                minLength={8}
                value={linkPubkeyPrefix}
                onChange={(e) => setLinkPubkeyPrefix(e.target.value)}
                aria-describedby="link-pubkey-hint"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                placeholder="Base64URL prefix..."
              />
            </div>

            <button type="submit" className="btn" disabled={linking}>
              {linking ? 'Linking...' : 'Link Node to Account'}
            </button>
          </form>
        </div>

        <div className="panel">
          <div className="panel-header">
            <h2>Manual Phone GPS Beacon Ping</h2>
            <span className="badge badge-amber">300&ndash;500m FUZZED</span>
          </div>
          <p className="field-hint">
            Use your phone&rsquo;s GPS to broadcast an opt-in Public Mode zone for a linked node.
            Exact coordinates are fuzzed server-side into an H3 res-8 zone and immediately
            discarded.
          </p>
          <div className="form-stack">
            <div className="form-field">
              <label htmlFor="ping-node-select">Target Linked Node</label>
              <select
                id="ping-node-select"
                value={pingNodeId}
                onChange={(e) => setPingNodeId(e.target.value)}
                disabled={bundles.length === 0}
              >
                {bundles.length === 0 ? (
                  <option value="">No linked nodes yet</option>
                ) : (
                  bundles.map((b) => (
                    <option key={b.node.node_id} value={b.node.node_id}>
                      {b.node.node_handle} ({b.node.node_id})
                    </option>
                  ))
                )}
              </select>
            </div>

            <div className="form-field">
              <label htmlFor="ping-status-label">Status Label</label>
              <input
                id="ping-status-label"
                type="text"
                maxLength={80}
                value={pingStatusLabel}
                onChange={(e) => setPingStatusLabel(e.target.value)}
                placeholder="DEF CON Lobby / Bus 42"
              />
            </div>

            <div className="form-field">
              <label htmlFor="ping-ttl-input">TTL (Minutes, 10&ndash;120)</label>
              <input
                id="ping-ttl-input"
                type="number"
                min={10}
                max={120}
                value={pingTtlMinutes}
                onChange={(e) => setPingTtlMinutes(Number(e.target.value) || 30)}
              />
            </div>

            <div className="btn-row">
              <button
                type="button"
                className="btn"
                disabled={pingBusy || !pingNodeId}
                onClick={() => void triggerPhoneGpsPing()}
              >
                {pingBusy ? 'Broadcasting...' : 'Broadcast Phone GPS Beacon'}
              </button>
              {pingNodeId && (
                <button
                  type="button"
                  className="btn btn-danger"
                  disabled={pingBusy}
                  onClick={() => void clearBeaconGhostMode(pingNodeId)}
                >
                  Switch to Ghost Mode
                </button>
              )}
            </div>
          </div>
        </div>
      </div>

      {bundles.length > 0 && (
        <div className="panel">
          <div className="panel-header">
            <h2>Edit Node Public Profile</h2>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => void refreshOwnerData()}
              disabled={loading}
            >
              {loading ? 'Refreshing...' : 'Refresh Telemetry'}
            </button>
          </div>
          <form className="form-stack" onSubmit={(e) => void handleSaveProfile(e)}>
            <div className="form-field">
              <label htmlFor="edit-node-select">Node</label>
              <select
                id="edit-node-select"
                value={editNodeId}
                onChange={(e) => {
                  const id = e.target.value;
                  setEditNodeId(id);
                  const found = bundles.find((b) => b.node.node_id === id);
                  if (found) {
                    setEditHandle(found.node.node_handle);
                    setEditBio(found.node.bio);
                  }
                }}
              >
                {bundles.map((b) => (
                  <option key={b.node.node_id} value={b.node.node_id}>
                    {b.node.node_handle} ({b.node.node_id})
                  </option>
                ))}
              </select>
            </div>
            <div className="form-field">
              <label htmlFor="edit-node-handle">Node Handle</label>
              <input
                id="edit-node-handle"
                type="text"
                maxLength={48}
                required
                value={editHandle}
                onChange={(e) => setEditHandle(e.target.value)}
              />
            </div>
            <div className="form-field">
              <label htmlFor="edit-node-bio">Public Bio</label>
              <textarea
                id="edit-node-bio"
                maxLength={280}
                value={editBio}
                onChange={(e) => setEditBio(e.target.value)}
              />
            </div>
            <button type="submit" className="btn" disabled={savingMeta}>
              {savingMeta ? 'Saving...' : 'Save Node Profile'}
            </button>
          </form>
        </div>
      )}

      {bundles.map((bundle) => (
        <div className="panel" key={bundle.node.node_id}>
          <div className="panel-header">
            <h2>
              {bundle.node.node_handle} ({bundle.node.node_id})
            </h2>
            <span className={bundle.active_beacon ? 'badge' : 'badge badge-muted'}>
              {bundle.active_beacon
                ? `PUBLIC BEACON: ${bundle.active_beacon.h3_cell}`
                : 'GHOST MODE'}
            </span>
          </div>

          <div className="stats-grid">
            <div className="stat-card">
              <span className="stat-label">Last Sync</span>
              <span className="stat-value" style={{ fontSize: '0.95rem' }}>
                {bundle.node.last_sync_at
                  ? new Date(bundle.node.last_sync_at).toLocaleString()
                  : 'Never'}
              </span>
            </div>
            <div className="stat-card">
              <span className="stat-label">Clock Anchor</span>
              <span className="stat-value" style={{ fontSize: '0.95rem' }}>
                {bundle.node.clock_anchor
                  ? `boot ${bundle.node.clock_anchor.boot_id} • ${Math.round(bundle.node.clock_anchor.uptime_ms / 1000)}s`
                  : 'None'}
              </span>
            </div>
            <div className="stat-card">
              <span className="stat-label">Encrypted Backups</span>
              <span className="stat-value">
                {bundle.vaultBlobs.length} blobs
              </span>
              <span className="field-hint">
                {formatBytes(bundle.node.backup_total_bytes)} ciphertext
              </span>
            </div>
            <div className="stat-card">
              <span className="stat-label">SD Free / Audit Seq</span>
              <span className="stat-value" style={{ fontSize: '1.05rem' }}>
                {formatBytes(bundle.node.latest_stats.sd_free_bytes)}
              </span>
              <span className="field-hint">Audit seq #{bundle.node.last_audit_seq}</span>
            </div>
          </div>

          <div className="two-col">
            <div>
              <h3>Encrypted Vault Backups (.r00tenc)</h3>
              <div
                tabIndex={0}
                role="region"
                aria-label={`Encrypted backup blobs for ${bundle.node.node_handle}`}
                className="table-wrapper"
                style={{ marginTop: '0.5rem' }}
              >
                <table className="terminal-table">
                  <thead>
                    <tr>
                      <th scope="col">SHA-256</th>
                      <th scope="col">Ciphertext</th>
                      <th scope="col">Chunks</th>
                    </tr>
                  </thead>
                  <tbody>
                    {bundle.vaultBlobs.length === 0 ? (
                      <tr>
                        <td colSpan={3} data-label="Status">
                          No encrypted blobs synced yet.
                        </td>
                      </tr>
                    ) : (
                      bundle.vaultBlobs.map((blob) => (
                        <tr key={blob.orig_sha256}>
                          <th scope="row">{blob.orig_sha256.slice(0, 14)}&hellip;</th>
                          <td data-label="Ciphertext">{formatBytes(blob.ciphertext_bytes)}</td>
                          <td data-label="Chunks">{blob.chunk_count}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div>
              <h3>Recent Hash-Chained Audit Events</h3>
              <div
                tabIndex={0}
                role="region"
                aria-label={`Audit log for ${bundle.node.node_handle}`}
                className="table-wrapper"
                style={{ marginTop: '0.5rem' }}
              >
                <table className="terminal-table">
                  <thead>
                    <tr>
                      <th scope="col">Seq</th>
                      <th scope="col">Event</th>
                      <th scope="col">Actor</th>
                      <th scope="col">Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {bundle.auditEvents.length === 0 ? (
                      <tr>
                        <td colSpan={4} data-label="Status">
                          No audit events synced yet.
                        </td>
                      </tr>
                    ) : (
                      bundle.auditEvents.slice(0, 15).map((ev) => (
                        <tr key={ev.seq}>
                          <th scope="row">#{ev.seq}</th>
                          <td data-label="Event">{ev.evt}</td>
                          <td data-label="Actor">
                            {ev.actor || ev.role}
                          </td>
                          <td data-label="Status">{ev.status}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      ))}
    </section>
  );
}
