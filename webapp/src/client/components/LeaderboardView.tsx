import { useEffect, useState, type KeyboardEvent } from 'react';
import type { LeaderboardResponse } from '../types';
import { AlertTriangleIcon, CpuIcon, TrophyIcon } from './Icons';

interface LeaderboardViewProps {
  onSelectNode: (nodeId: string) => void;
}

type LeaderboardTab = 'hunters' | 'nodes';

export function LeaderboardView({ onSelectNode }: LeaderboardViewProps) {
  const [activeTab, setActiveTab] = useState<LeaderboardTab>('hunters');
  const [data, setData] = useState<LeaderboardResponse>({ hunters: [], nodes: [] });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    async function load() {
      setLoading(true);
      setError(null);
      try {
        const resp = await fetch('/api/v2/leaderboard');
        const json = (await resp.json().catch(() => null)) as LeaderboardResponse | null;
        if (!resp.ok || !json) {
          throw new Error(`Failed to fetch leaderboard (${resp.status}).`);
        }
        if (active) setData(json);
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : 'Unable to load leaderboard.');
      } finally {
        if (active) setLoading(false);
      }
    }
    void load();
    return () => {
      active = false;
    };
  }, []);

  function onTabKeyDown(e: KeyboardEvent<HTMLButtonElement>) {
    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
      e.preventDefault();
      setActiveTab((t) => (t === 'hunters' ? 'nodes' : 'hunters'));
    }
  }

  return (
    <section className="page-container">
      <div className="page-heading-row">
        <div>
          <div className="eyebrow">
            <TrophyIcon size={14} />
            <span>Global Standings</span>
          </div>
          <h1>CTF Leaderboard</h1>
          <p className="lead">
            Cryptographically verified Proof-of-Pwn solves across roaming Cardputer hardware nodes.
          </p>
        </div>
        <div className="btn-row">
          <span className="pill tnum">{data.hunters.length} Hunters</span>
          <span className="pill tnum">{data.nodes.length} Nodes</span>
        </div>
      </div>

      {error && (
        <div role="alert" className="banner banner-error">
          <AlertTriangleIcon className="banner-icon" />
          <span>{error}</span>
        </div>
      )}

      <div className="tablist" role="tablist" aria-label="Leaderboard views">
        <button
          type="button"
          role="tab"
          id="tab-hunters"
          className="tab-btn"
          aria-selected={activeTab === 'hunters'}
          onClick={() => setActiveTab('hunters')}
          onKeyDown={onTabKeyDown}
        >
          <TrophyIcon size={15} />
          <span>Top Hunters</span>
          <span className="pill tnum">{data.hunters.length}</span>
        </button>
        <button
          type="button"
          role="tab"
          id="tab-nodes"
          className="tab-btn"
          aria-selected={activeTab === 'nodes'}
          onClick={() => setActiveTab('nodes')}
          onKeyDown={onTabKeyDown}
        >
          <CpuIcon size={15} />
          <span>Stash Nodes</span>
          <span className="pill tnum">{data.nodes.length}</span>
        </button>
      </div>

      <div
        role="tabpanel"
        aria-labelledby="tab-hunters"
        hidden={activeTab !== 'hunters'}
      >
        <div tabIndex={0} role="region" aria-labelledby="hunters-caption" className="table-container">
          <table className="data-table">
            <caption id="hunters-caption">
              Top hunters ranked by verified offline Proof-of-Pwn redemptions
            </caption>
            <thead>
              <tr>
                <th scope="col">Rank</th>
                <th scope="col">Hunter Handle</th>
                <th scope="col">Verified Solves</th>
                <th scope="col">Unique Nodes</th>
                <th scope="col">Last Claim</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={5} className="empty-cell">
                    Loading global rankings...
                  </td>
                </tr>
              ) : data.hunters.length === 0 ? (
                <tr>
                  <td colSpan={5} className="empty-cell">
                    No Proof-of-Pwn claims redeemed yet. Solve a node&rsquo;s 3-stage CTF and
                    verify your code on the Claim page.
                  </td>
                </tr>
              ) : (
                data.hunters.map((h, idx) => (
                  <tr key={h.handle}>
                    <th scope="row">
                      <span
                        className={`rank-badge${
                          idx === 0 ? ' rank-1' : idx < 3 ? ` rank-${idx + 1}` : ''
                        }`}
                      >
                        #{idx + 1}
                      </span>
                    </th>
                    <td data-label="Handle" className="mono">
                      {h.handle}
                    </td>
                    <td data-label="Solves">
                      <span className="pill pill-emerald tnum">{h.solves}</span>
                    </td>
                    <td data-label="Unique Nodes" className="mono tnum">
                      {h.unique_nodes}
                    </td>
                    <td data-label="Last Claim" style={{ color: 'var(--text-secondary)' }}>
                      {h.latest_redeemed_at
                        ? new Date(h.latest_redeemed_at).toLocaleDateString()
                        : '—'}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      <div
        role="tabpanel"
        aria-labelledby="tab-nodes"
        hidden={activeTab !== 'nodes'}
      >
        <div tabIndex={0} role="region" aria-labelledby="nodes-caption" className="table-container">
          <table className="data-table">
            <caption id="nodes-caption">
              Registered r00tstash hardware nodes ranked by verified claims and synced solves
            </caption>
            <thead>
              <tr>
                <th scope="col">Rank</th>
                <th scope="col">Node</th>
                <th scope="col">Hardware</th>
                <th scope="col">Verified / Reported</th>
                <th scope="col">Vault Files</th>
                <th scope="col">Last Sync</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={6} className="empty-cell">
                    Loading registered nodes...
                  </td>
                </tr>
              ) : data.nodes.length === 0 ? (
                <tr>
                  <td colSpan={6} className="empty-cell">
                    No hardware nodes registered yet. Run Fn+S cloud sync on a Cardputer to appear
                    here.
                  </td>
                </tr>
              ) : (
                data.nodes.map((n, idx) => (
                  <tr key={n.node_id}>
                    <th scope="row">
                      <span
                        className={`rank-badge${
                          idx === 0 ? ' rank-1' : idx < 3 ? ` rank-${idx + 1}` : ''
                        }`}
                      >
                        #{idx + 1}
                      </span>
                    </th>
                    <td data-label="Node">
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
                    </td>
                    <td data-label="Hardware">
                      <span className="pill">{n.hw_model}</span>
                    </td>
                    <td data-label="Solves" className="mono tnum">
                      <span className="pill pill-emerald">{n.verified_claims_count}</span>{' '}
                      <span style={{ color: 'var(--text-tertiary)' }}>/ {n.reported_ctf_solves}</span>
                    </td>
                    <td data-label="Vault Files" className="mono tnum">
                      {n.vault_files}
                    </td>
                    <td data-label="Last Sync" style={{ color: 'var(--text-secondary)' }}>
                      {n.last_sync_at ? new Date(n.last_sync_at).toLocaleDateString() : 'Never'}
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
