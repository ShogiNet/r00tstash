import { useEffect, useState } from 'react';
import {
  AdvancedMarker,
  APIProvider,
  InfoWindow,
  Map as GoogleMap,
  Pin,
  useMap,
} from '@vis.gl/react-google-maps';
import type { ActiveBeacon } from '../types';

interface GeocacherMapProps {
  onSelectNode: (nodeId: string) => void;
}

function FuzzyRadiusCircle({
  beacon,
  selected,
}: {
  beacon: ActiveBeacon;
  selected: boolean;
}) {
  const map = useMap();

  useEffect(() => {
    if (!map || typeof google === 'undefined' || !google.maps?.Circle) {
      return;
    }
    const circle = new google.maps.Circle({
      map,
      center: { lat: beacon.fuzzed_lat, lng: beacon.fuzzed_lon },
      radius: beacon.fuzz_radius_m,
      strokeColor: selected ? '#ffb000' : '#00ff41',
      strokeOpacity: 0.9,
      strokeWeight: selected ? 2.5 : 1.5,
      fillColor: selected ? '#ffb000' : '#00ff41',
      fillOpacity: selected ? 0.22 : 0.14,
      clickable: false,
    });
    return () => {
      circle.setMap(null);
    };
  }, [map, beacon.fuzzed_lat, beacon.fuzzed_lon, beacon.fuzz_radius_m, selected]);

  return null;
}

function formatTtlRemaining(expiresIso: string): string {
  const diffMs = Date.parse(expiresIso) - Date.now();
  if (!Number.isFinite(diffMs) || diffMs <= 0) return 'Expired';
  const mins = Math.ceil(diffMs / 60_000);
  return `${mins} min left`;
}

export function GeocacherMap({ onSelectNode }: GeocacherMapProps) {
  const apiKey = import.meta.env.VITE_GOOGLE_MAPS_API_KEY || '';
  const mapId = import.meta.env.VITE_GOOGLE_MAPS_MAP_ID || 'DEMO_MAP_ID';

  const [beacons, setBeacons] = useState<ActiveBeacon[]>([]);
  const [selected, setSelected] = useState<ActiveBeacon | null>(null);
  const [loading, setLoading] = useState(true);
  const [fetchError, setFetchError] = useState<string | null>(null);
  const [mapsAuthError, setMapsAuthError] = useState<string | null>(null);

  useEffect(() => {
    const win = window as unknown as { gm_authFailure?: () => void };
    win.gm_authFailure = () => {
      setMapsAuthError(
        'Map authentication failed (gm_authFailure). Verify the Maps Client API key and allowed HTTP referrers.'
      );
    };
    return () => {
      win.gm_authFailure = undefined;
    };
  }, []);

  async function loadActiveBeacons() {
    setLoading(true);
    setFetchError(null);
    try {
      const resp = await fetch('/api/v2/beacons/active');
      const data = (await resp.json().catch(() => null)) as {
        beacons?: ActiveBeacon[];
        error?: string;
      } | null;
      if (!resp.ok) {
        throw new Error(data?.error || `Failed to load active beacons (${resp.status}).`);
      }
      setBeacons(data?.beacons ?? []);
    } catch (err) {
      setFetchError(err instanceof Error ? err.message : 'Unable to fetch live beacons.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadActiveBeacons();
    const timer = window.setInterval(() => {
      void loadActiveBeacons();
    }, 30_000);
    return () => window.clearInterval(timer);
  }, []);

  const defaultCenter =
    beacons.length > 0
      ? { lat: beacons[0].fuzzed_lat, lng: beacons[0].fuzzed_lon }
      : { lat: 37.7749, lng: -122.4194 };

  const totalSolves = beacons.reduce((sum, b) => sum + (b.ctf_solves || 0), 0);

  return (
    <section>
      <div className="page-header">
        <h1>LIVE GEOCACHER BEACON MAP</h1>
        <p className="page-subtitle">
          Opt-in public r00tstash nodes only. Every coordinate is fuzzed server-side to an H3
          resolution-8 zone (300&ndash;500&nbsp;m privacy radius) and automatically expires via TTL.
          Nodes default to Ghost Mode and never broadcast unless enabled.
        </p>
      </div>

      <div className="stats-grid">
        <div className="stat-card">
          <span className="stat-label">Active Public Beacons</span>
          <span className="stat-value">{beacons.length}</span>
        </div>
        <div className="stat-card">
          <span className="stat-label">Privacy Fuzz Radius</span>
          <span className="stat-value">300&ndash;500 m</span>
        </div>
        <div className="stat-card">
          <span className="stat-label">Broadcast CTF Solves</span>
          <span className="stat-value">{totalSolves}</span>
        </div>
      </div>

      {fetchError && (
        <div role="alert" className="alert-banner">
          [ERR] {fetchError}
        </div>
      )}

      {(!apiKey || mapsAuthError) && (
        <div role="alert" className="alert-banner">
          [MAP WARN]{' '}
          {mapsAuthError ??
            'Missing VITE_GOOGLE_MAPS_API_KEY. Configure a restricted Maps JavaScript Client Key to render the interactive map.'}
        </div>
      )}

      <div className="panel">
        <div className="panel-header">
          <h2>Fuzzy Beacon Radar (Public Mode Only)</h2>
          <button type="button" className="btn btn-secondary" onClick={() => void loadActiveBeacons()}>
            {loading ? 'Scanning...' : 'Refresh Beacons'}
          </button>
        </div>

        {apiKey && !mapsAuthError ? (
          <APIProvider apiKey={apiKey}>
            <div className="map-frame">
              <GoogleMap
                defaultCenter={defaultCenter}
                defaultZoom={beacons.length > 0 ? 13 : 3}
                mapId={mapId}
                colorScheme="DARK"
                internalUsageAttributionIds={['gmp_git_agentskills_v1']}
                gestureHandling="greedy"
                style={{ width: '100%', height: '100%' }}
              >
                {beacons.map((b) => (
                  <div key={b.node_id}>
                    <FuzzyRadiusCircle
                      beacon={b}
                      selected={selected?.node_id === b.node_id}
                    />
                    <AdvancedMarker
                      position={{ lat: b.fuzzed_lat, lng: b.fuzzed_lon }}
                      title={`${b.node_handle} (${b.fuzz_radius_m}m fuzzy zone)`}
                      onClick={() => setSelected(b)}
                    >
                      <Pin
                        background={selected?.node_id === b.node_id ? '#ffb000' : '#00ff41'}
                        borderColor="#030704"
                        glyphColor="#030704"
                        glyphText="R0"
                      />
                    </AdvancedMarker>
                  </div>
                ))}

                {selected && (
                  <InfoWindow
                    position={{ lat: selected.fuzzed_lat, lng: selected.fuzzed_lon }}
                    onCloseClick={() => setSelected(null)}
                  >
                    <div className="map-infowindow">
                      <h3>{selected.node_handle}</h3>
                      <p>
                        <strong>Status:</strong> {selected.status_label}
                      </p>
                      {selected.bio && <p>{selected.bio}</p>}
                      <p>
                        <strong>CTF Solves:</strong> {selected.ctf_solves} &bull;{' '}
                        <strong>Zone:</strong> ~{selected.fuzz_radius_m}m ({selected.h3_cell})
                      </p>
                      <p>
                        <strong>TTL:</strong> {formatTtlRemaining(selected.expires_at)}
                      </p>
                      <button
                        type="button"
                        onClick={() => onSelectNode(selected.node_id)}
                        style={{
                          marginTop: '6px',
                          padding: '6px 10px',
                          background: '#064e1f',
                          color: '#00ff41',
                          border: '1px solid #00ff41',
                          cursor: 'pointer',
                          fontFamily: 'monospace',
                          fontWeight: 700,
                        }}
                      >
                        Inspect Node Profile &rarr;
                      </button>
                    </div>
                  </InfoWindow>
                )}
              </GoogleMap>
            </div>
          </APIProvider>
        ) : null}

        {!loading && beacons.length === 0 && (
          <div className="warn-banner" style={{ marginTop: '1rem' }}>
            [GHOST MODE] No public beacons are broadcasting right now. Toggle{' '}
            <code>Fn+G</code> on a Cardputer to switch from Ghost to Public mode, or trigger a
            manual phone GPS beacon ping from the Owner Dashboard.
          </div>
        )}
      </div>

      <div className="panel">
        <div className="panel-header">
          <h2>Active Public Beacons Roster</h2>
          <span className="badge">H3 RES-8 / FUZZED</span>
        </div>
        <div
          tabIndex={0}
          role="region"
          aria-labelledby="beacons-table-caption"
          className="table-wrapper"
        >
          <table className="terminal-table">
            <caption id="beacons-table-caption">
              Currently active opt-in public r00tstash nodes (approximate fuzzy zones only)
            </caption>
            <thead>
              <tr>
                <th scope="col">Node</th>
                <th scope="col">Status &amp; Bio</th>
                <th scope="col">Solves</th>
                <th scope="col">Fuzzy Zone</th>
                <th scope="col">Expires</th>
              </tr>
            </thead>
            <tbody>
              {beacons.length === 0 ? (
                <tr>
                  <td colSpan={5} data-label="Status">
                    No active public beacons. All roaming nodes are currently in Ghost Mode.
                  </td>
                </tr>
              ) : (
                beacons.map((b) => (
                  <tr key={b.node_id}>
                    <th scope="row">
                      <button
                        type="button"
                        className="nav-btn"
                        onClick={() => onSelectNode(b.node_id)}
                      >
                        {b.node_handle} ({b.node_id})
                      </button>
                    </th>
                    <td data-label="Status & Bio">
                      <div>
                        <strong>{b.status_label}</strong>
                      </div>
                      <div className="field-hint">{b.bio}</div>
                    </td>
                    <td data-label="Solves">{b.ctf_solves}</td>
                    <td data-label="Fuzzy Zone">
                      &plusmn;{b.fuzz_radius_m}m &bull; <code>{b.h3_cell}</code>
                    </td>
                    <td data-label="Expires">{formatTtlRemaining(b.expires_at)}</td>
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
