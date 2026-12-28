import { useEffect, useState, type FormEvent } from 'react';
import type { User } from 'firebase/auth';
import { getAuthHeader } from '../firebase';
import type { ClaimVerifyResponse } from '../types';

interface ClaimPortalProps {
  initialCode: string;
  user: User | null;
  onSignIn: () => Promise<void>;
  onSelectNode: (nodeId: string) => void;
}

export function ClaimPortal({ initialCode, user, onSignIn, onSelectNode }: ClaimPortalProps) {
  const [claimCode, setClaimCode] = useState(initialCode);
  const [claimerHandle, setClaimerHandle] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [result, setResult] = useState<ClaimVerifyResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (initialCode) {
      setClaimCode(initialCode);
    }
  }, [initialCode]);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    const trimmed = claimCode.trim();
    if (!trimmed) {
      setError('Paste or scan your R00T-... Proof-of-Pwn claim code first.');
      return;
    }

    setSubmitting(true);
    setError(null);
    setResult(null);

    try {
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        ...(await getAuthHeader()),
      };
      const resp = await fetch('/api/v2/claims/verify', {
        method: 'POST',
        headers,
        body: JSON.stringify({
          claim_code: trimmed,
          ...(claimerHandle.trim() ? { claimer_handle: claimerHandle.trim() } : {}),
        }),
      });
      const data = (await resp.json().catch(() => null)) as ClaimVerifyResponse | null;
      if (!resp.ok || !data?.valid) {
        setError(data?.error || `Verification failed (HTTP ${resp.status}).`);
        return;
      }
      setResult(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Network error verifying claim code.');
    } finally {
      setSubmitting(false);
    }
  }

  const stageMask = result?.stage_mask ?? 0;

  return (
    <section>
      <div className="page-header">
        <h1>PROOF-OF-PWN CLAIM REDEMPTION</h1>
        <p className="page-subtitle">
          Verify an offline Ed25519-signed <code>R00T-...</code> claim code minted by a physical
          Cardputer node. Links scanned from a node&rsquo;s QR code (<code>?c=R00T-...</code>)
          auto-populate below.
        </p>
      </div>

      <div className="panel">
        <div className="panel-header">
          <h2>Verify Signed Claim Code</h2>
          {user ? (
            <span className="badge">[LINKED] Badges bind to {user.email || user.uid.slice(0, 8)}</span>
          ) : (
            <button type="button" className="btn btn-secondary" onClick={() => void onSignIn()}>
              Sign in with Google to Save Badge
            </button>
          )}
        </div>

        <form className="form-stack" onSubmit={(e) => void handleSubmit(e)}>
          <div className="form-field">
            <label htmlFor="claim-code-input">
              Claim Code <span aria-hidden="true">*</span>
            </label>
            <span id="claim-code-hint" className="field-hint">
              Format: <code>R00T-&lt;39-char Base32 payload&gt;-&lt;103-char Ed25519 signature&gt;</code>
            </span>
            <textarea
              id="claim-code-input"
              name="claim_code"
              required
              value={claimCode}
              onChange={(e) => {
                setClaimCode(e.target.value);
                if (error) setError(null);
              }}
              aria-describedby="claim-code-hint"
              aria-invalid={error ? 'true' : undefined}
              autoCorrect="off"
              autoCapitalize="characters"
              spellCheck={false}
              placeholder="R00T-..."
            />
          </div>

          <div className="form-field">
            <label htmlFor="claimer-handle-input">Your Handle (Optional)</label>
            <span id="claimer-handle-hint" className="field-hint">
              Enter the exact handle you registered on the Cardputer (3&ndash;20 chars) to confirm
              the SHA-256 handle hash inside the signed payload and appear on the leaderboard.
            </span>
            <input
              id="claimer-handle-input"
              name="claimer_handle"
              type="text"
              value={claimerHandle}
              onChange={(e) => setClaimerHandle(e.target.value)}
              aria-describedby="claimer-handle-hint"
              pattern="[A-Za-z0-9_-]{3,20}"
              autoComplete="username"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              placeholder="n0mad"
            />
          </div>

          <div className="btn-row">
            <button type="submit" className="btn" disabled={submitting}>
              {submitting ? 'Verifying Ed25519 Signature...' : 'Verify Proof of Pwn'}
            </button>
          </div>
        </form>
      </div>

      {error && (
        <div role="alert" className="alert-banner">
          [VERIFY FAILED] {error}
        </div>
      )}

      {result && result.valid && (
        <div role="status" aria-live="polite" className="panel" style={{ borderColor: 'var(--phosphor)' }}>
          <div className="panel-header">
            <h2>[OK] CRYPTOGRAPHIC PROOF VERIFIED</h2>
            <span className={result.first_redemption ? 'badge' : 'badge badge-amber'}>
              {result.first_redemption ? 'FIRST REDEMPTION' : 'ALREADY REDEEMED'}
            </span>
          </div>

          <div className="stats-grid">
            <div className="stat-card">
              <span className="stat-label">Issuing Node</span>
              <span className="stat-value" style={{ fontSize: '1.1rem' }}>
                {result.node_handle}
              </span>
              <span className="field-hint">{result.node_id}</span>
            </div>
            <div className="stat-card">
              <span className="stat-label">Claim Sequence</span>
              <span className="stat-value">
                #{result.claim_seq} (boot {result.boot_id})
              </span>
            </div>
            <div className="stat-card">
              <span className="stat-label">Handle Proof</span>
              <span className="stat-value" style={{ fontSize: '1.05rem' }}>
                {result.claimer_handle || 'Anonymous'}
              </span>
              <span className="field-hint">
                {result.handle_verified ? 'SHA-256 handle hash matched' : 'Signature valid (handle unverified)'}
              </span>
            </div>
          </div>

          <div className="stage-strip" aria-label="Completed CTF stages">
            <span className={stageMask & 0x01 ? 'badge' : 'badge badge-muted'}>
              {stageMask & 0x01 ? '[✓]' : '[ ]'} Stage 1: Recon &amp; Signal Decode
            </span>
            <span className={stageMask & 0x02 ? 'badge' : 'badge badge-muted'}>
              {stageMask & 0x02 ? '[✓]' : '[ ]'} Stage 2: Client-State Tampering
            </span>
            <span className={stageMask & 0x04 ? 'badge' : 'badge badge-muted'}>
              {stageMask & 0x04 ? '[✓]' : '[ ]'} Stage 3: Pocket Terminal Escalation
            </span>
          </div>

          <p className="field-hint">
            Claim Hash: <code className="mono-code">{result.claim_hash}</code>
          </p>

          <div className="btn-row">
            {result.node_id && (
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => onSelectNode(result.node_id!)}
              >
                View {result.node_handle} Profile &rarr;
              </button>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
