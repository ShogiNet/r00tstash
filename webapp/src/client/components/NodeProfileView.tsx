import { useEffect, useState } from 'react';
import type { NodeProfileResponse, PublicNodeDto } from '../types';

interface NodeProfileViewProps {
  selectedNodeId: string | null;
  onSelectNode: (nodeId: string | null) => void;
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

export function NodeProfileView({ selectedNodeId, onSelectNode }: NodeProfileViewProps) {
  const [nodes, setNodes] = useState<PublicNodeDto[]>([]);
  const [profile, setProfile] = useState<NodeProfileResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    async function load() {
      setLoading(true);
      setError(null);
      try {
        if (selectedNodeId) {
          const resp = await fetch(`/api/v2/nodes/${encodeURIComponent(selectedNodeId)}`);
          const json = (await resp.json().catch(() => null)) as
            | (NodeProfileResponse & { error?: string })
            | null;
          if (!resp.ok || !json?.node) {
            throw new Error(json?.error || `Node ${selectedNodeId} not found.`);
          }
          if (active) setProfile(json);
        } else {
          const resp = await fetch('/api/v2/nodes');
          const json = (await resp.json().catch(() => null)) as {
            nodes?: PublicNodeDto[];
            error?: string;
          } | null;
          if (!resp.ok) {
            throw new Error(json?.error || `Failed to load nodes (${resp.status}).`);
          }
          if (active) {
            setProfile(null);
            setNodes(json?.nodes ?? []);
          }
        }
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : 'Unable to load node data.');
      } finally {
        if (active) setLoading(false);
      }
    }
    void load();
    return () => {
      active = false;
    };
  }, [selectedNodeId]);

  if (selectedNodeId) {
    return (
      <section>
        <div className="page-header">
          <div className="btn-row" style={{ marginBottom: '0.6rem' }}>
            <button type="button" className="btn btn-secondary" onClick={() => onSelectNode(null)}>
              &larr; All Nodes
            </button>
          </div>
          <h1>{profile ? `${profile.node.node_handle} // ${profile.node.node_id}` : selectedNodeId}</h1>
          <p className="page-subtitle">
            {profile?.node.bio || 'Loading node profile...'}
          </p>
        </div>

        {error && (
          <div role="alert" className="alert-banner">
            [ERR] {error}
          </div>
        )}

        {profile && (
          <>
            <div className="stats-grid">
              <div className="stat-card">
                <span className="stat-label">Hardware / Firmware</span>
                <span className="stat-value" style={{ fontSize: '1.05rem' }}>
                  {profile.node.hw_model} v{profile.node.fw_version}
                </span>
              </div>
              <div className="stat-card">
                <span className="stat-label">Verified Claims</span>
                <span className="stat-value">{profile.node.verified_claims_count}</span>
              </div>
              <div className="stat-card">
                <span className="stat-label">Vault Files</span>
                <span className="stat-value">{profile.node.latest_stats.vault_files}</span>
                <span className="field-hint">
                  {formatBytes(profile.node.latest_stats.vault_bytes)} stored
                </span>
              </div>
              <div className="stat-card">
                <span className="stat-label">Beacon Status</span>
                <span className="stat-value" style={{ fontSize: '1.05rem' }}>
                  {profile.active_beacon ? 'PUBLIC ACTIVE' : 'GHOST MODE'}
                </span>
                <span className="field-hint">
                  {profile.active_beacon
                    ? `±${profile.active_beacon.fuzz_radius_m}m • ${profile.active_beacon.h3_cell}`
                    : 'No location published'}
                </span>
              </div>
            </div>

            <div className="two-col">
              <div className="panel">
                <div className="panel-header">
                  <h2>Guestbook Signatures</h2>
                  <span className="badge">{profile.signatures.length} ENTRIES</span>
                </div>
                <div
                  tabIndex={0}
                  role="region"
                  aria-labelledby="sig-table-caption"
                  className="table-wrapper"
                >
                  <table className="terminal-table">
                    <caption id="sig-table-caption">
                      Synced signatures.txt guestbook entries from {profile.node.node_handle}
                    </caption>
                    <thead>
                      <tr>
                        <th scope="col">#</th>
                        <th scope="col">Handle</th>
                        <th scope="col">Message</th>
                      </tr>
                    </thead>
                    <tbody>
                      {profile.signatures.length === 0 ? (
                        <tr>
                          <td colSpan={3} data-label="Status">
                            No guestbook signatures synced yet.
                          </td>
                        </tr>
                      ) : (
                        profile.signatures.map((s) => (
                          <tr key={s.seq}>
                            <th scope="row">#{s.seq}</th>
                            <td data-label="Handle">{s.handle}</td>
                            <td data-label="Message">{s.message}</td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              <div className="panel">
                <div className="panel-header">
                  <h2>Verified Proof-of-Pwn Solves</h2>
                  <span className="badge">{profile.recent_claims.length} RECENT</span>
                </div>
                <div
                  tabIndex={0}
                  role="region"
                  aria-labelledby="claims-table-caption"
                  className="table-wrapper"
                >
                  <table className="terminal-table">
                    <caption id="claims-table-caption">
                      Recent cryptographically verified CTF solves on {profile.node.node_handle}
                    </caption>
                    <thead>
                      <tr>
                        <th scope="col">Seq</th>
                        <th scope="col">Hunter</th>
                        <th scope="col">Stages</th>
                      </tr>
                    </thead>
                    <tbody>
                      {profile.recent_claims.length === 0 ? (
                        <tr>
                          <td colSpan={3} data-label="Status">
                            No verified redemptions recorded for this node yet.
                          </td>
                        </tr>
                      ) : (
                        profile.recent_claims.map((c) => (
                          <tr key={`${c.boot_id}-${c.claim_seq}`}>
                            <th scope="row">
                              b{c.boot_id}:#{c.claim_seq}
                            </th>
                            <td data-label="Hunter">{c.claimer_handle}</td>
                            <td data-label="Stages">0x{c.stage_mask.toString(16).toUpperCase()}</td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          </>
        )}
      </section>
    );
  }

  return (
    <section>
      <div className="page-header">
        <h1>REGISTERED STASH NODES</h1>
        <p className="page-subtitle">
          Public directory of Cardputer r00tstash nodes that have synced their Ed25519 public key
          and telemetry.
        </p>
      </div>

      {error && (
        <div role="alert" className="alert-banner">
          [ERR] {error}
        </div>
      )}

      <div className="panel">
        <div
          tabIndex={0}
          role="region"
          aria-labelledby="directory-caption"
          className="table-wrapper"
        >
          <table className="terminal-table">
            <caption id="directory-caption">Registered r00tstash hardware nodes</caption>
            <thead>
              <tr>
                <th scope="col">Node</th>
                <th scope="col">Bio &amp; Status</th>
                <th scope="col">Hardware</th>
                <th scope="col">Solves</th>
                <th scope="col">Vault</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={5} data-label="Status">
                    Scanning registry...
                  </td>
                </tr>
              ) : nodes.length === 0 ? (
                <tr>
                  <td colSpan={5} data-label="Status">
                    No nodes registered yet. Press Fn+S on your Cardputer to run first-time sync.
                  </td>
                </tr>
              ) : (
                nodes.map((n) => (
                  <tr key={n.node_id}>
                    <th scope="row">
                      <button
                        type="button"
                        className="nav-btn"
                        onClick={() => onSelectNode(n.node_id)}
                      >
                        {n.node_handle} ({n.node_id})
                      </button>
                    </th>
                    <td data-label="Bio & Status">
                      <div>
                        {n.beacon_active ? (
                          <span className="badge">PUBLIC BEACON</span>
                        ) : (
                          <span className="badge badge-muted">GHOST</span>
                        )}{' '}
                        <strong>{n.status_label}</strong>
                      </div>
                      <div className="field-hint">{n.bio}</div>
                    </td>
                    <td data-label="Hardware">
                      {n.hw_model} v{n.fw_version}
                    </td>
                    <td data-label="Solves">{n.verified_claims_count}</td>
                    <td data-label="Vault">
                      {n.latest_stats.vault_files} files ({formatBytes(n.latest_stats.vault_bytes)})
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
