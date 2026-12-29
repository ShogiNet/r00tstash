import { useEffect, useState } from 'react';
import {
  AdvancedMarker,
  APIProvider,
  Map as GoogleMap,
  useMap,
} from '@vis.gl/react-google-maps';
import type { ActiveBeacon } from '../types';
import {
  AlertTriangleIcon,
  ArrowRightIcon,
  EyeOffIcon,
  ListIcon,
  RadioIcon,
  RefreshIcon,
  XIcon,
} from './Icons';

interface GeocacherMapProps {
  onSelectNode: (nodeId: string) => void;
  onNavigate: (path: string) => void;
  onActiveCountChange?: (count: number) => void;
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
      strokeColor: selected ? '#F59E0B' : '#22C55E',
      strokeOpacity: selected ? 0.85 : 0.65,
      strokeWeight: selected ? 2 : 1.5,
      fillColor: selected ? '#F59E0B' : '#22C55E',
      fillOpacity: selected ? 0.16 : 0.11,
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
  if (mins >= 60) {
    const h = Math.floor(mins / 60);
    const m = mins % 60;
    return m > 0 ? `${h}h ${m}m left` : `${h}h left`;
  }
  return `${mins}m left`;
}

export function GeocacherMap({
  onSelectNode,
  onNavigate,
  onActiveCountChange,
}: GeocacherMapProps) {
  const apiKey = import.meta.env.VITE_GOOGLE_MAPS_API_KEY || '';
  const mapId = import.meta.env.VITE_GOOGLE_MAPS_MAP_ID || 'DEMO_MAP_ID';

  const [beacons, setBeacons] = useState<ActiveBeacon[]>([]);
  const [selected, setSelected] = useState<ActiveBeacon | null>(null);
  const [showRoster, setShowRoster] = useState(false);
  const [emptyDismissed, setEmptyDismissed] = useState(false);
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
      const list = data?.beacons ?? [];
      setBeacons(list);
      onActiveCountChange?.(list.length);
      if (selected) {
        const stillThere = list.find((b) => b.node_id === selected.node_id) ?? null;
        setSelected(stillThere);
      }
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
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const defaultCenter =
    beacons.length > 0
      ? { lat: beacons[0].fuzzed_lat, lng: beacons[0].fuzzed_lon }
      : { lat: 37.7749, lng: -122.4194 };

  return (
    <section aria-label="Live Geocacher Beacon Map" className="map-hero-shell">
      <h1 className="visually-hidden">Live Geocacher Beacon Map</h1>

      {/* Floating Tactical HUD Bar */}
      <div className="map-hud-bar">
        <div className="map-hud-cluster">
          <div className="hud-chip tnum">
            <span className={beacons.length > 0 ? 'status-dot live' : 'status-dot'} />
            <span>
              {loading
                ? 'Scanning beacons...'
                : `${beacons.length} ${beacons.length === 1 ? 'public node' : 'public nodes'} live`}
            </span>
          </div>
          <div className="hud-chip mono" style={{ color: 'var(--text-secondary)' }}>
            <RadioIcon size={15} />
            <span>300&ndash;500m &middot; H3 res-8</span>
          </div>
        </div>

        <div className="map-hud-cluster">
          {beacons.length > 0 && (
            <button
              type="button"
              className="hud-chip hud-chip-btn"
              onClick={() => {
                setShowRoster((v) => !v);
                setSelected(null);
              }}
              aria-expanded={showRoster}
            >
              <ListIcon size={15} />
              <span>Roster</span>
            </button>
          )}
          <button
            type="button"
            className="hud-chip hud-chip-btn"
            onClick={() => void loadActiveBeacons()}
            disabled={loading}
          >
            <RefreshIcon size={15} />
            <span>{loading ? 'Refreshing' : 'Refresh'}</span>
          </button>
        </div>
      </div>

      {/* Error Alerts */}
      {(fetchError || !apiKey || mapsAuthError) && (
        <div className="map-error-toast">
          {fetchError && (
            <div role="alert" className="banner banner-error">
              <AlertTriangleIcon className="banner-icon" />
              <span>{fetchError}</span>
            </div>
          )}
          {(!apiKey || mapsAuthError) && (
            <div role="alert" className="banner banner-error">
              <AlertTriangleIcon className="banner-icon" />
              <span>
                {mapsAuthError ??
                  'Missing VITE_GOOGLE_MAPS_API_KEY. Configure a restricted Maps JavaScript Client Key to render the map.'}
              </span>
            </div>
          )}
        </div>
      )}

      {/* Full-Height Dark Tactical Google Map */}
      {apiKey && !mapsAuthError && (
        <div className="map-canvas-host">
          <APIProvider apiKey={apiKey}>
            <GoogleMap
              defaultCenter={defaultCenter}
              defaultZoom={beacons.length > 0 ? 13 : 3}
              mapId={mapId}
              colorScheme="DARK"
              internalUsageAttributionIds={['gmp_git_agentskills_v1']}
              gestureHandling="greedy"
              streetViewControl={false}
              mapTypeControl={false}
              fullscreenControl={false}
              clickableIcons={false}
              style={{ width: '100%', height: '100%' }}
              onClick={() => setSelected(null)}
            >
              {beacons.map((b) => {
                const isSelected = selected?.node_id === b.node_id;
                return (
                  <div key={b.node_id}>
                    <FuzzyRadiusCircle beacon={b} selected={isSelected} />
                    <AdvancedMarker
                      position={{ lat: b.fuzzed_lat, lng: b.fuzzed_lon }}
                      title={`${b.node_handle} (${b.fuzz_radius_m}m privacy radius)`}
                      onClick={() => {
                        setShowRoster(false);
                        setSelected(b);
                      }}
                    >
                      <button
                        type="button"
                        className={`radar-marker${isSelected ? ' is-selected' : ''}`}
                        aria-label={`Inspect node ${b.node_handle}`}
                      >
                        <span className="radar-marker-pulse" />
                        <span className="radar-marker-core" />
                      </button>
                    </AdvancedMarker>
                  </div>
                );
              })}
            </GoogleMap>
          </APIProvider>
        </div>
      )}

      {/* Sleek Floating Obsidian Side Panel (Desktop) / Bottom Sheet (Mobile) */}
      {selected && (
        <aside
          className="map-inspector-panel"
          aria-label={`Selected node ${selected.node_handle}`}
        >
          <div className="inspector-header">
            <div>
              <div className="pill pill-emerald" style={{ marginBlockEnd: '0.45rem' }}>
                <span className="status-dot live" />
                <span>{selected.status_label}</span>
              </div>
              <h2>{selected.node_handle}</h2>
              <div className="mono" style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>
                {selected.node_id}
              </div>
            </div>
            <button
              type="button"
              className="inspector-close"
              onClick={() => setSelected(null)}
              aria-label="Close node details"
            >
              <XIcon size={16} />
            </button>
          </div>

          {selected.bio && (
            <p style={{ margin: '0 0 0.75rem', fontSize: '0.875rem', color: 'var(--text-secondary)' }}>
              {selected.bio}
            </p>
          )}

          <div className="inspector-stats">
            <div className="inspector-stat">
              <span className="inspector-stat-label">CTF Solves</span>
              <span className="inspector-stat-val">{selected.ctf_solves}</span>
            </div>
            <div className="inspector-stat">
              <span className="inspector-stat-label">TTL Remaining</span>
              <span className="inspector-stat-val">{formatTtlRemaining(selected.expires_at)}</span>
            </div>
            <div className="inspector-stat">
              <span className="inspector-stat-label">Privacy Radius</span>
              <span className="inspector-stat-val">&plusmn;{selected.fuzz_radius_m} m</span>
            </div>
            <div className="inspector-stat">
              <span className="inspector-stat-label">H3 Cell (Res-8)</span>
              <span className="inspector-stat-val" style={{ fontSize: '0.75rem' }}>
                {selected.h3_cell}
              </span>
            </div>
          </div>

          <button
            type="button"
            className="btn btn-primary"
            style={{ inlineSize: '100%' }}
            onClick={() => onSelectNode(selected.node_id)}
          >
            <span>Inspect Node Profile</span>
            <ArrowRightIcon size={15} />
          </button>
        </aside>
      )}

      {/* Floating Roster Panel when toggled */}
      {showRoster && !selected && beacons.length > 0 && (
        <aside className="map-inspector-panel" aria-label="Active public beacons roster">
          <div className="inspector-header">
            <div>
              <h2>Active Public Beacons</h2>
              <div className="field-hint">Select a node to inspect its fuzzy zone</div>
            </div>
            <button
              type="button"
              className="inspector-close"
              onClick={() => setShowRoster(false)}
              aria-label="Close roster"
            >
              <XIcon size={16} />
            </button>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
            {beacons.map((b) => (
              <button
                key={b.node_id}
                type="button"
                className="btn btn-ghost"
                style={{
                  inlineSize: '100%',
                  justifyContent: 'space-between',
                  padding: '0.65rem 0.8rem',
                  minBlockSize: 'auto',
                  textAlign: 'start',
                }}
                onClick={() => {
                  setShowRoster(false);
                  setSelected(b);
                }}
              >
                <div>
                  <div style={{ color: 'var(--text-primary)', fontWeight: 600 }}>{b.node_handle}</div>
                  <div className="mono" style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                    {b.node_id} &middot; {b.ctf_solves} solves
                  </div>
                </div>
                <span className="pill pill-emerald">{formatTtlRemaining(b.expires_at)}</span>
              </button>
            ))}
          </div>
        </aside>
      )}

      {/* Clean Floating Empty-State Overlay when 0 Public Beacons Active */}
      {!loading && beacons.length === 0 && !emptyDismissed && !fetchError && (
        <div className="map-empty-overlay" role="status" aria-live="polite">
          <div className="map-empty-head">
            <div className="map-empty-title">
              <EyeOffIcon size={17} style={{ color: 'var(--amber)' }} />
              <span>All Nodes in Ghost Mode</span>
            </div>
            <button
              type="button"
              className="inspector-close"
              onClick={() => setEmptyDismissed(true)}
              aria-label="Dismiss overlay"
            >
              <XIcon size={15} />
            </button>
          </div>
          <p className="map-empty-copy">
            No public beacons are broadcasting right now. Every Cardputer defaults to Ghost Mode
            for privacy. Press <kbd className="kbd-chip">Fn+G</kbd> on your hardware to opt in, or
            trigger a fuzzed 300&ndash;500m phone GPS ping from the Owner Console.
          </p>
          <div className="btn-row">
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => onNavigate('/dashboard')}
            >
              Open Owner Console
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => onNavigate('/about')}
            >
              Deploy a Node
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
