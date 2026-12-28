import { useEffect, useState } from 'react';
import { onAuthStateChanged, type User } from 'firebase/auth';
import { ClaimPortal } from './components/ClaimPortal';
import { GeocacherMap } from './components/GeocacherMap';
import { LeaderboardView } from './components/LeaderboardView';
import { NodeProfileView } from './components/NodeProfileView';
import { OwnerDashboard } from './components/OwnerDashboard';
import {
  auth,
  getStandaloneBrowserUrl,
  signInWithGooglePopup,
  signOutAccount,
} from './firebase';

type RouteKey = 'map' | 'claim' | 'leaderboard' | 'nodes' | 'dashboard';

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

export function App() {
  const [loc, setLoc] = useState<ParsedLocation>(() => parseBrowserLocation());
  const [user, setUser] = useState<User | null>(null);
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
    return () => {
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

  return (
    <div className="app-shell">
      <a href="#main-content" className="skip-link">
        Skip to main content
      </a>

      <header className="site-header">
        <div className="header-inner">
          <a
            href="/"
            className="brand-link"
            onClick={(e) => {
              e.preventDefault();
              navigate('/');
            }}
          >
            <span>r00tstash</span>
            <span className="brand-tag">HUB v2</span>
          </a>

          <nav className="primary-nav" aria-label="Primary">
            <ul>
              <li>
                <a
                  href="/"
                  className="nav-btn"
                  aria-current={loc.route === 'map' ? 'page' : undefined}
                  onClick={(e) => {
                    e.preventDefault();
                    navigate('/');
                  }}
                >
                  Live Map
                </a>
              </li>
              <li>
                <a
                  href="/claim"
                  className="nav-btn"
                  aria-current={loc.route === 'claim' ? 'page' : undefined}
                  onClick={(e) => {
                    e.preventDefault();
                    navigate('/claim');
                  }}
                >
                  /claim
                </a>
              </li>
              <li>
                <a
                  href="/leaderboard"
                  className="nav-btn"
                  aria-current={loc.route === 'leaderboard' ? 'page' : undefined}
                  onClick={(e) => {
                    e.preventDefault();
                    navigate('/leaderboard');
                  }}
                >
                  Leaderboard
                </a>
              </li>
              <li>
                <a
                  href="/nodes"
                  className="nav-btn"
                  aria-current={loc.route === 'nodes' ? 'page' : undefined}
                  onClick={(e) => {
                    e.preventDefault();
                    navigate('/nodes');
                  }}
                >
                  Nodes
                </a>
              </li>
              <li>
                <a
                  href="/dashboard"
                  className="nav-btn"
                  aria-current={loc.route === 'dashboard' ? 'page' : undefined}
                  onClick={(e) => {
                    e.preventDefault();
                    navigate('/dashboard');
                  }}
                >
                  Owner Console
                </a>
              </li>
            </ul>
          </nav>

          <div className="auth-controls">
            {user ? (
              <>
                <span className="user-pill" title={user.email || user.uid}>
                  {user.email || user.uid.slice(0, 10)}
                </span>
                <button
                  type="button"
                  className="nav-btn"
                  onClick={() => void signOutAccount()}
                >
                  Sign Out
                </button>
              </>
            ) : (
              <button type="button" className="nav-btn" onClick={() => void handleSignIn()}>
                Sign in with Google
              </button>
            )}
          </div>
        </div>
      </header>

      <main id="main-content" className="main-content" tabIndex={-1}>
        {authError && (
          <div role="alert" className="alert-banner">
            [AUTH] {authError}{' '}
            {authNeedsStandalone && (
              <a
                href={getStandaloneBrowserUrl()}
                target="_blank"
                rel="noopener noreferrer"
                style={{ marginInlineStart: '0.5rem' }}
              >
                Open in Browser to Sign In
              </a>
            )}
          </div>
        )}

        {loc.route === 'map' && (
          <GeocacherMap onSelectNode={(id) => navigate(`/nodes/${encodeURIComponent(id)}`)} />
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

      <footer className="site-footer">
        <div className="footer-inner">
          <span>r00tstash // Open-Source Cardputer PirateBox, Dead Drop &amp; Mobile CTF</span>
          <span>Privacy-first: Ghost Mode default &bull; Zero-knowledge AES-256-GCM backups</span>
        </div>
      </footer>
    </div>
  );
}
