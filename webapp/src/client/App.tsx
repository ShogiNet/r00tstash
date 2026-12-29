import { useEffect, useState } from 'react';
import { onAuthStateChanged, type User } from 'firebase/auth';
import { ClaimPortal } from './components/ClaimPortal';
import { DeployGuideView } from './components/DeployGuideView';
import { GeocacherMap } from './components/GeocacherMap';
import {
  AlertTriangleIcon,
  CpuIcon,
  LogoMark,
  LogOutIcon,
  RadarIcon,
  ShieldCheckIcon,
  TerminalIcon,
  TrophyIcon,
  UserIcon,
} from './components/Icons';
import { LeaderboardView } from './components/LeaderboardView';
import { NodeProfileView } from './components/NodeProfileView';
import { OwnerDashboard } from './components/OwnerDashboard';
import {
  auth,
  getStandaloneBrowserUrl,
  signInWithGooglePopup,
  signOutAccount,
} from './firebase';

type RouteKey = 'map' | 'claim' | 'leaderboard' | 'about' | 'nodes' | 'dashboard';

interface ParsedLocation {
  route: RouteKey;
  nodeId: string | null;
  claimCode: string;
}

function parseBrowserLocation(): ParsedLocation {
  const pathname = window.location.pathname.replace(/\/+$/, '') || '/';
  const params = new URLSearchParams(window.location.search);
  const claimCode = params.get('c') || '';

  if (pathname === '/claim') {
    return { route: 'claim', nodeId: null, claimCode };
  }
  if (pathname === '/leaderboard') {
    return { route: 'leaderboard', nodeId: null, claimCode: '' };
  }
  if (pathname === '/about' || pathname === '/deploy') {
    return { route: 'about', nodeId: null, claimCode: '' };
  }
  if (pathname === '/dashboard') {
    return { route: 'dashboard', nodeId: null, claimCode: '' };
  }
  if (pathname === '/nodes') {
    return { route: 'nodes', nodeId: null, claimCode: '' };
  }
  if (pathname.startsWith('/nodes/')) {
    const nodeId = decodeURIComponent(pathname.slice('/nodes/'.length));
    return { route: 'nodes', nodeId: nodeId || null, claimCode: '' };
  }
  return { route: 'map', nodeId: null, claimCode };
}

const NAV_ITEMS: Array<{
  key: RouteKey;
  path: string;
  label: string;
  mobileLabel: string;
}> = [
  { key: 'map', path: '/', label: 'Live Map', mobileLabel: 'Map' },
  { key: 'claim', path: '/claim', label: 'Claim', mobileLabel: 'Claim' },
  { key: 'leaderboard', path: '/leaderboard', label: 'Leaderboard', mobileLabel: 'Ranks' },
  { key: 'about', path: '/about', label: 'Deploy', mobileLabel: 'Deploy' },
  { key: 'dashboard', path: '/dashboard', label: 'Console', mobileLabel: 'Console' },
];

export function App() {
  const [loc, setLoc] = useState<ParsedLocation>(() => parseBrowserLocation());
  const [user, setUser] = useState<User | null>(null);
  const [activePublicNodes, setActivePublicNodes] = useState<number>(0);
  const [authError, setAuthError] = useState<string | null>(null);
  const [authNeedsStandalone, setAuthNeedsStandalone] = useState(false);

  useEffect(() => {
    const unsub = onAuthStateChanged(auth, (u) => {
      setUser(u);
      if (u) {
        setAuthError(null);
        setAuthNeedsStandalone(false);
      }
    });
    const onPop = () => setLoc(parseBrowserLocation());
    window.addEventListener('popstate', onPop);

    // Fetch live public beacon count for the top status pill
    let mounted = true;
    async function fetchCount() {
      try {
        const resp = await fetch('/api/v2/beacons/active');
        if (!resp.ok) return;
        const json = (await resp.json().catch(() => null)) as { beacons?: unknown[] } | null;
        if (mounted && Array.isArray(json?.beacons)) {
          setActivePublicNodes(json.beacons.length);
        }
      } catch {
        // Silent background status refresh
      }
    }
    void fetchCount();
    const timer = window.setInterval(() => void fetchCount(), 30_000);

    return () => {
      mounted = false;
      window.clearInterval(timer);
      unsub();
      window.removeEventListener('popstate', onPop);
    };
  }, []);

  function navigate(path: string) {
    window.history.pushState({}, '', path);
    setLoc(parseBrowserLocation());
    window.scrollTo({ top: 0, behavior: 'auto' });
  }

  async function handleSignIn() {
    setAuthError(null);
    const res = await signInWithGooglePopup();
    if (res.error) {
      setAuthError(res.error);
      setAuthNeedsStandalone(res.needsStandaloneTab);
    }
  }

  function renderNavIcon(key: RouteKey, size = 16) {
    switch (key) {
      case 'map':
        return <RadarIcon size={size} />;
      case 'claim':
        return <ShieldCheckIcon size={size} />;
      case 'leaderboard':
        return <TrophyIcon size={size} />;
      case 'about':
        return <CpuIcon size={size} />;
      case 'dashboard':
        return <TerminalIcon size={size} />;
      default:
        return <CpuIcon size={size} />;
    }
  }

  return (
    <div className={`app-shell${loc.route === 'map' ? ' is-map-route' : ''}`}>
      <a href="#main-content" className="skip-link">
        Skip to main content
      </a>

      {/* Sticky 56px Top Navigation Bar */}
      <header className="top-bar">
        <div className="top-bar-inner">
          <a
            href="/"
            className="brand-group"
            onClick={(e) => {
              e.preventDefault();
              navigate('/');
            }}
          >
            <LogoMark size={26} />
            <span className="brand-wordmark">r00tstash</span>
          </a>

          <nav className="desktop-nav" aria-label="Primary">
            <ul>
              {NAV_ITEMS.map((item) => {
                const isCurrent =
                  loc.route === item.key || (loc.route === 'nodes' && item.key === 'leaderboard');
                return (
                  <li key={item.key}>
                    <a
                      href={item.path}
                      className="nav-link"
                      aria-current={isCurrent ? 'page' : undefined}
                      onClick={(e) => {
                        e.preventDefault();
                        navigate(item.path);
                      }}
                    >
                      {item.label}
                    </a>
                  </li>
                );
              })}
            </ul>
          </nav>

          <div className="top-bar-actions">
            <a
              href="/"
              className={`live-pill${activePublicNodes > 0 ? ' is-active' : ''}`}
              onClick={(e) => {
                e.preventDefault();
                navigate('/');
              }}
              aria-label={`${activePublicNodes} active public nodes`}
            >
              <span className={activePublicNodes > 0 ? 'status-dot live' : 'status-dot'} />
              <span>{activePublicNodes} live</span>
            </a>

            {user ? (
              <>
                <span className="account-chip" title={user.email || user.uid}>
                  <UserIcon size={14} />
                  <span>{user.email || user.uid.slice(0, 10)}</span>
                </span>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => void signOutAccount()}
                  aria-label="Sign out"
                >
                  <LogOutIcon size={15} />
                  <span className="visually-hidden">Sign out</span>
                </button>
              </>
            ) : (
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => void handleSignIn()}
              >
                Sign in
              </button>
            )}
          </div>
        </div>
      </header>

      <main id="main-content" className="main-content" tabIndex={-1}>
        {authError && (
          <div className="page-container" style={{ paddingBlock: '1rem 0' }}>
            <div role="alert" className="banner banner-error" style={{ marginBlockEnd: 0 }}>
              <AlertTriangleIcon className="banner-icon" />
              <div>
                <span>{authError}</span>
                {authNeedsStandalone && (
                  <>
                    {' '}
                    <a
                      className="inline-link"
                      href={getStandaloneBrowserUrl()}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      Open in Browser to Sign In
                    </a>
                  </>
                )}
              </div>
            </div>
          </div>
        )}

        {loc.route === 'map' && (
          <GeocacherMap
            onSelectNode={(id) => navigate(`/nodes/${encodeURIComponent(id)}`)}
            onNavigate={navigate}
            onActiveCountChange={setActivePublicNodes}
          />
        )}
        {loc.route === 'claim' && (
          <ClaimPortal
            initialCode={loc.claimCode}
            user={user}
            onSignIn={handleSignIn}
            onSelectNode={(id) => navigate(`/nodes/${encodeURIComponent(id)}`)}
          />
        )}
        {loc.route === 'leaderboard' && (
          <LeaderboardView onSelectNode={(id) => navigate(`/nodes/${encodeURIComponent(id)}`)} />
        )}
        {loc.route === 'about' && <DeployGuideView onNavigate={navigate} />}
        {loc.route === 'nodes' && (
          <NodeProfileView
            selectedNodeId={loc.nodeId}
            onSelectNode={(id) => navigate(id ? `/nodes/${encodeURIComponent(id)}` : '/nodes')}
          />
        )}
        {loc.route === 'dashboard' && (
          <OwnerDashboard
            user={user}
            authNeedsStandalone={authNeedsStandalone}
            onSignIn={handleSignIn}
          />
        )}
      </main>

      {loc.route !== 'map' && (
        <footer className="site-footer">
          <div className="footer-inner">
            <span>r00tstash &mdash; Open-source Cardputer PirateBox, Dead Drop &amp; Mobile CTF</span>
            <span>Ghost Mode default &middot; 300&ndash;500m H3 fuzzing &middot; AES-256-GCM backups</span>
          </div>
        </footer>
      )}

      {/* Native-feeling Mobile Bottom Navigation Bar */}
      <nav className="mobile-bottom-nav" aria-label="Mobile navigation">
        <ul>
          {NAV_ITEMS.map((item) => {
            const isCurrent =
              loc.route === item.key || (loc.route === 'nodes' && item.key === 'leaderboard');
            return (
              <li key={item.key}>
                <a
                  href={item.path}
                  className="mobile-nav-link"
                  aria-current={isCurrent ? 'page' : undefined}
                  onClick={(e) => {
                    e.preventDefault();
                    navigate(item.path);
                  }}
                >
                  {renderNavIcon(item.key, 19)}
                  <span>{item.mobileLabel}</span>
                </a>
              </li>
            );
          })}
        </ul>
      </nav>
    </div>
  );
}
