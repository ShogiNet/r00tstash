import { useEffect, useState } from 'react';
import type { NodeProfileResponse, PublicNodeDto } from '../types';
import {
  AlertTriangleIcon,
  ArrowLeftIcon,
  CpuIcon,
  EyeOffIcon,
  HardDriveIcon,
  RadioIcon,
  ShieldCheckIcon,
} from './Icons';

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
      <section className="page-container">
        <div className="page-heading">
          <div style={{ marginBlockEnd: '1rem' }}>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => onSelectNode(null)}
            >
              <ArrowLeftIcon size={15} />
              <span>All Registered Nodes</span>
            </button>
          </div>
          <div className="page-heading-row" style={{ marginBlockEnd: 0 }}>
            <div>
              <div className="eyebrow">
                <CpuIcon size={14} />
                <span>{profile?.node.node_id || selectedNodeId}</span>
              </div>
              <h1>{profile?.node.node_handle || selectedNodeId}</h1>
              <p className="lead">{profile?.node.bio || (loading ? 'Loading node profile...' : '')}</p>
            </div>
            {profile && (
              <div className="btn-row">
                <span className="pill">
                  {profile.node.hw_model} &middot; v{profile.node.fw_version}
                </span>
                {profile.active_beacon ? (
                  <span className="pill pill-emerald">
                    <span className="status-dot live" />
                    <span>Public Beacon Active</span>
                  </span>
                ) : (
                  <span className="pill">
                    <EyeOffIcon size={13} />
                    <span>Ghost Mode</span>
                  </span>
                )}
              </div>
            )}
          </div>
        </div>

        {error && (
          <div role="alert" className="banner banner-error">
            <AlertTriangleIcon className="banner-icon" />
            <span>{error}</span>
          </div>
        )}

        {profile && (
          <>
            <div className="kpi-grid">
              <div className="kpi-card">
                <span className="kpi-label">
                  <span>Verified Claims</span>
                  <ShieldCheckIcon size={15} />
                </span>
                <span className="kpi-value accent">{profile.node.verified_claims_count}</span>
                <span className="kpi-meta tnum">
                  {profile.node.latest_stats.ctf_solves} local solves synced
                </span>
              </div>
              <div className="kpi-card">
                <span className="kpi-label">
                  <span>Vault Files</span>
                  <HardDriveIcon size={15} />
                </span>
                <span className="kpi-value">{profile.node.latest_stats.vault_files}</span>
                <span className="kpi-meta tnum">
                  {formatBytes(profile.node.latest_stats.vault_bytes)} stored
                </span>
              </div>
              <div className="kpi-card">
                <span className="kpi-label">
                  <span>Beacon Privacy</span>
                  <RadioIcon size={15} />
                </span>
                <span className="kpi-value" style={{ fontSize: '1.05rem' }}>
                  {profile.active_beacon
                    ? `±${profile.active_beacon.fuzz_radius_m}m`
                    : 'Ghost Mode'}
                </span>
                <span className="kpi-meta mono">
                  {profile.active_beacon ? profile.active_beacon.h3_cell : 'No coords published'}
                </span>
              </div>
              <div className="kpi-card">
                <span className="kpi-label">
                  <span>Last Sync</span>
                  <CpuIcon size={15} />
                </span>
                <span className="kpi-value" style={{ fontSize: '1rem' }}>
                  {profile.node.last_sync_at
                    ? new Date(profile.node.last_sync_at).toLocaleDateString()
                    : 'Never'}
                </span>
                <span className="kpi-meta">
                  {profile.node.last_sync_at
                    ? new Date(profile.node.last_sync_at).toLocaleTimeString()
                    : 'Awaiting Fn+S sync'}
                </span>
              </div>
            </div>

            <div className="two-col-grid">
              <div tabIndex={0} role="region" aria-labelledby="sig-caption" className="table-container">
                <table className="data-table">
                  <caption id="sig-caption">
                    Guestbook Signatures ({profile.signatures.length})
                  </caption>
                  <thead>
                    <tr>
                      <th scope="col">Seq</th>
                      <th scope="col">Handle</th>
                      <th scope="col">Message</th>
                    </tr>
                  </thead>
                  <tbody>
                    {profile.signatures.length === 0 ? (
                      <tr>
                        <td colSpan={3} className="empty-cell">
                          No guestbook signatures synced yet.
                        </td>
                      </tr>
                    ) : (
                      profile.signatures.map((s) => (
                        <tr key={s.seq}>
                          <th scope="row" className="mono tnum">
                            #{s.seq}
                          </th>
                          <td data-label="Handle" className="mono">
                            {s.handle}
                          </td>
                          <td data-label="Message">{s.message}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>

              <div tabIndex={0} role="region" aria-labelledby="claims-caption" className="table-container">
                <table className="data-table">
                  <caption id="claims-caption">
                    Verified Proof-of-Pwn Claims ({profile.recent_claims.length})
                  </caption>
                  <thead>
                    <tr>
                      <th scope="col">Boot / Seq</th>
                      <th scope="col">Hunter</th>
                      <th scope="col">Stages</th>
                    </tr>
                  </thead>
                  <tbody>
                    {profile.recent_claims.length === 0 ? (
                      <tr>
                        <td colSpan={3} className="empty-cell">
                          No verified claims recorded for this node yet.
                        </td>
                      </tr>
                    ) : (
                      profile.recent_claims.map((c) => (
                        <tr key={`${c.boot_id}-${c.claim_seq}`}>
                          <th scope="row" className="mono tnum">
                            b{c.boot_id}:#{c.claim_seq}
                          </th>
                          <td data-label="Hunter" className="mono">
                            {c.claimer_handle}
                          </td>
                          <td data-label="Stages">
                            <span className="pill pill-emerald">
                              0x{c.stage_mask.toString(16).toUpperCase()}
                            </span>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        )}
      </section>
    );
  }

  return (
    <section className="page-container">
      <div className="page-heading">
        <div className="eyebrow">
          <CpuIcon size={14} />
          <span>Hardware Registry</span>
        </div>
        <h1>Registered Nodes</h1>
        <p className="lead">
          Cardputer r00tstash nodes that have synced their Ed25519 public key and non-secret
          telemetry.
        </p>
      </div>

      {error && (
        <div role="alert" className="banner banner-error">
          <AlertTriangleIcon className="banner-icon" />
          <span>{error}</span>
        </div>
      )}

      <div tabIndex={0} role="region" aria-labelledby="dir-caption" className="table-container">
        <table className="data-table">
          <caption id="dir-caption">Registered r00tstash hardware nodes ({nodes.length})</caption>
          <thead>
            <tr>
              <th scope="col">Node</th>
              <th scope="col">Status</th>
              <th scope="col">Hardware</th>
              <th scope="col">Verified Claims</th>
              <th scope="col">Vault</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan={5} className="empty-cell">
                  Loading hardware registry...
                </td>
              </tr>
            ) : nodes.length === 0 ? (
              <tr>
                <td colSpan={5} className="empty-cell">
                  No nodes registered yet. Press Fn+S on your Cardputer to run first-time sync.
                </td>
              </tr>
            ) : (
              nodes.map((n) => (
                <tr key={n.node_id}>
                  <th scope="row">
                    <button
                      type="button"
                      className="row-link-btn"
                      onClick={() => onSelectNode(n.node_id)}
                    >
                      <span>{n.node_handle}</span>
                      <span className="mono" style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>
                        {n.node_id}
                      </span>
                    </button>
                  </th>
                  <td data-label="Status">
                    {n.beacon_active ? (
                      <span className="pill pill-emerald">
                        <span className="status-dot live" />
                        <span>Public</span>
                      </span>
                    ) : (
                      <span className="pill">Ghost</span>
                    )}
                  </td>
                  <td data-label="Hardware" className="mono">
                    {n.hw_model} v{n.fw_version}
                  </td>
                  <td data-label="Verified Claims">
                    <span className="pill pill-emerald tnum">{n.verified_claims_count}</span>
                  </td>
                  <td data-label="Vault" className="mono tnum">
                    {n.latest_stats.vault_files} files &middot; {formatBytes(n.latest_stats.vault_bytes)}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
