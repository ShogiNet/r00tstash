import { useEffect, useState } from 'react';
import type { LeaderboardResponse } from '../types';

interface LeaderboardViewProps {
  onSelectNode: (nodeId: string) => void;
}

export function LeaderboardView({ onSelectNode }: LeaderboardViewProps) {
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

  return (
    <section>
      <div className="page-header">
        <h1>GLOBAL CTF LEADERBOARD</h1>
        <p className="page-subtitle">
          Cryptographically verified Ed25519 Proof-of-Pwn solves across roaming r00tstash hardware
          nodes.
        </p>
      </div>

      {error && (
        <div role="alert" className="alert-banner">
          [ERR] {error}
        </div>
      )}

      <div className="two-col">
        <div className="panel">
          <div className="panel-header">
            <h2>Top Hunters</h2>
            <span className="badge">{data.hunters.length} VERIFIED</span>
          </div>
          <div
            tabIndex={0}
            role="region"
            aria-labelledby="hunters-caption"
            className="table-wrapper"
          >
            <table className="terminal-table">
              <caption id="hunters-caption">
                Ranked CTF players by verified offline Proof-of-Pwn redemptions
              </caption>
              <thead>
                <tr>
                  <th scope="col">Rank</th>
                  <th scope="col">Handle</th>
                  <th scope="col">Solves</th>
                  <th scope="col">Nodes</th>
                </tr>
              </thead>
              <tbody>
                {loading ? (
                  <tr>
                    <td colSpan={4} data-label="Status">
                      Loading rankings...
                    </td>
                  </tr>
                ) : data.hunters.length === 0 ? (
                  <tr>
                    <td colSpan={4} data-label="Status">
                      No claims redeemed yet. Solve a node&rsquo;s 3-stage CTF and verify your code
                      in /claim.
                    </td>
                  </tr>
                ) : (
                  data.hunters.map((h, idx) => (
                    <tr key={h.handle}>
                      <th scope="row">#{idx + 1}</th>
                      <td data-label="Handle">{h.handle}</td>
                      <td data-label="Solves">{h.solves}</td>
                      <td data-label="Nodes">{h.unique_nodes}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="panel">
          <div className="panel-header">
            <h2>Top Stash Nodes</h2>
            <span className="badge">{data.nodes.length} NODES</span>
          </div>
          <div
            tabIndex={0}
            role="region"
            aria-labelledby="nodes-lb-caption"
            className="table-wrapper"
          >
            <table className="terminal-table">
              <caption id="nodes-lb-caption">
                Registered r00tstash nodes ranked by verified claims and CTF solves
              </caption>
              <thead>
                <tr>
                  <th scope="col">Node</th>
                  <th scope="col">Hardware</th>
                  <th scope="col">Verified</th>
                  <th scope="col">Vault Files</th>
                </tr>
              </thead>
              <tbody>
                {loading ? (
                  <tr>
                    <td colSpan={4} data-label="Status">
                      Loading node telemetry...
                    </td>
                  </tr>
                ) : data.nodes.length === 0 ? (
                  <tr>
                    <td colSpan={4} data-label="Status">
                      No nodes synced yet. Press Fn+S on a Cardputer to register and sync.
                    </td>
                  </tr>
                ) : (
                  data.nodes.map((n) => (
                    <tr key={n.node_id}>
                      <th scope="row">
                        <button
                          type="button"
                          className="nav-btn"
                          onClick={() => onSelectNode(n.node_id)}
                        >
                          {n.node_handle}
                        </button>
                      </th>
                      <td data-label="Hardware">{n.hw_model}</td>
                      <td data-label="Verified">
                        {n.verified_claims_count} / {n.reported_ctf_solves}
                      </td>
                      <td data-label="Vault Files">{n.vault_files}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </section>
  );
}
