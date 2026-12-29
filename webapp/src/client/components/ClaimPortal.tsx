import { useEffect, useMemo, useState, type FormEvent } from 'react';
import type { User } from 'firebase/auth';
import { getAuthHeader } from '../firebase';
import type { ClaimVerifyResponse } from '../types';
import {
  AlertTriangleIcon,
  ArrowRightIcon,
  CheckIcon,
  CopyIcon,
  ShieldCheckIcon,
} from './Icons';

interface ClaimPortalProps {
  initialCode: string;
  user: User | null;
  onSignIn: () => Promise<void>;
  onSelectNode: (nodeId: string) => void;
}

const CROCKFORD_RE = /^[0-9A-HJKMNP-TV-Z]+$/i;

function evaluateClaimFormat(raw: string): {
  state: 'empty' | 'valid' | 'incomplete' | 'invalid';
  message: string;
} {
  const trimmed = raw.trim().toUpperCase();
  if (!trimmed) {
    return { state: 'empty', message: 'Expected R00T-<39-char payload>-<103-char Ed25519 signature>' };
  }
  if (!trimmed.startsWith('R00T-')) {
    return { state: 'invalid', message: 'Claim codes must begin with the R00T- prefix.' };
  }
  const rest = trimmed.slice(5);
  const compact = rest.replace(/-/g, '');
  if (!CROCKFORD_RE.test(compact)) {
    return { state: 'invalid', message: 'Contains invalid characters outside Crockford Base32.' };
  }
  if (compact.length < 142) {
    return {
      state: 'incomplete',
      message: `${compact.length} / 142 Base32 characters entered`,
    };
  }
  if (compact.length > 142) {
    return {
      state: 'invalid',
      message: `Code is too long (${compact.length} chars; expected 142 Base32 chars after R00T-).`,
    };
  }
  return {
    state: 'valid',
    message: 'Format valid · 24-byte payload + 64-byte Ed25519 signature ready to verify',
  };
}

export function ClaimPortal({ initialCode, user, onSignIn, onSelectNode }: ClaimPortalProps) {
  const [claimCode, setClaimCode] = useState(initialCode);
  const [claimerHandle, setClaimerHandle] = useState('');
  const [touched, setTouched] = useState(Boolean(initialCode));
  const [submitting, setSubmitting] = useState(false);
  const [result, setResult] = useState<ClaimVerifyResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copiedHash, setCopiedHash] = useState(false);

  useEffect(() => {
    if (initialCode) {
      setClaimCode(initialCode);
      setTouched(true);
    }
  }, [initialCode]);

  const formatCheck = useMemo(() => evaluateClaimFormat(claimCode), [claimCode]);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setTouched(true);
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

  async function copyClaimHash(hash: string) {
    try {
      await navigator.clipboard.writeText(hash);
      setCopiedHash(true);
      window.setTimeout(() => setCopiedHash(false), 1800);
    } catch {
      // Clipboard blocked in restricted contexts
    }
  }

  const stageMask = result?.stage_mask ?? 0;

  return (
    <section className="page-container narrow">
      <div className="page-heading">
        <div className="eyebrow">
          <ShieldCheckIcon size={14} />
          <span>Ed25519 Offline Verification</span>
        </div>
        <h1>Redeem Proof of Pwn</h1>
        <p className="lead">
          Verify an offline <span className="mono">R00T-...</span> claim code minted by a physical
          Cardputer node. QR links containing <span className="mono">?c=</span> populate
          automatically.
        </p>
      </div>

      <div className="card">
        <div className="card-header">
          <div>
            <h2>Claim Code</h2>
            <p className="card-subtitle">
              {user
                ? `Signed in as ${user.email || user.uid.slice(0, 10)} — verified passes bind to your account.`
                : 'Verify anonymously or sign in to save badges to your account.'}
            </p>
          </div>
          {!user && (
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => void onSignIn()}>
              Sign in with Google
            </button>
          )}
        </div>

        <form className="form-stack" onSubmit={(e) => void handleSubmit(e)}>
          <div className="field">
            <label htmlFor="claim-code-input">
              Signed Claim Payload <span aria-hidden="true">*</span>
            </label>
            <textarea
              id="claim-code-input"
              name="claim_code"
              className="claim-input-large"
              required
              value={claimCode}
              onChange={(e) => {
                setClaimCode(e.target.value);
                if (error) setError(null);
              }}
              onBlur={() => setTouched(true)}
              aria-describedby="claim-format-status"
              aria-invalid={error || (touched && formatCheck.state === 'invalid') ? 'true' : undefined}
              autoCorrect="off"
              autoCapitalize="characters"
              spellCheck={false}
              placeholder="R00T-..."
            />
            <div
              id="claim-format-status"
              className={`format-indicator${
                formatCheck.state === 'valid'
                  ? ' valid'
                  : touched && formatCheck.state === 'invalid'
                    ? ' invalid'
                    : ''
              }`}
            >
              {formatCheck.state === 'valid' ? (
                <CheckIcon size={14} />
              ) : touched && formatCheck.state === 'invalid' ? (
                <AlertTriangleIcon size={14} />
              ) : null}
              <span>{formatCheck.message}</span>
            </div>
          </div>

          <div className="field">
            <label htmlFor="claimer-handle-input">Handle (Optional)</label>
            <span id="claimer-handle-hint" className="field-hint">
              Match the handle registered on the node (3&ndash;20 chars) to prove handle ownership
              and appear on the leaderboard.
            </span>
            <input
              id="claimer-handle-input"
              name="claimer_handle"
              type="text"
              className="mono-input"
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
            <button
              type="submit"
              className="btn btn-primary btn-lg"
              style={{ inlineSize: '100%' }}
              disabled={submitting}
            >
              <ShieldCheckIcon size={17} />
              <span>{submitting ? 'Verifying Ed25519 Signature...' : 'Verify Proof of Pwn'}</span>
            </button>
          </div>
        </form>
      </div>

      {error && (
        <div role="alert" className="banner banner-error" style={{ marginBlockStart: '1.25rem' }}>
          <AlertTriangleIcon className="banner-icon" />
          <span>{error}</span>
        </div>
      )}

      {result && result.valid && (
        <article className="pwn-pass" role="status" aria-live="polite" aria-label="Verified Pwn Pass">
          <div className="pwn-pass-header">
            <div className="pwn-pass-seal">
              <div className="pwn-pass-icon">
                <ShieldCheckIcon size={22} />
              </div>
              <div>
                <div className="eyebrow" style={{ marginBlockEnd: '0.15rem' }}>
                  Verified Pwn Pass
                </div>
                <h2>{result.node_handle}</h2>
                <div className="mono" style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>
                  {result.node_id}
                </div>
              </div>
            </div>
            <span className={result.first_redemption ? 'pill pill-emerald' : 'pill pill-amber'}>
              {result.first_redemption ? 'First Redemption' : 'Already Claimed'}
            </span>
          </div>

          <div className="pwn-pass-meta">
            <div className="pwn-pass-cell">
              <span className="inspector-stat-label">Claim Sequence</span>
              <span className="inspector-stat-val tnum">#{result.claim_seq}</span>
            </div>
            <div className="pwn-pass-cell">
              <span className="inspector-stat-label">Boot Cycle</span>
              <span className="inspector-stat-val tnum">boot {result.boot_id}</span>
            </div>
            <div className="pwn-pass-cell">
              <span className="inspector-stat-label">Hunter Handle</span>
              <span className="inspector-stat-val">
                {result.claimer_handle || 'Anonymous'}
              </span>
            </div>
          </div>

          <div className="stage-grid" aria-label="Unlocked CTF Stages">
            <div className={`stage-chip${stageMask & 0x01 ? ' unlocked' : ''}`}>
              <CheckIcon size={15} />
              <span>S1 · Recon</span>
            </div>
            <div className={`stage-chip${stageMask & 0x02 ? ' unlocked' : ''}`}>
              <CheckIcon size={15} />
              <span>S2 · Tamper</span>
            </div>
            <div className={`stage-chip${stageMask & 0x04 ? ' unlocked' : ''}`}>
              <CheckIcon size={15} />
              <span>S3 · Terminal</span>
            </div>
          </div>

          {result.claim_hash && (
            <div className="hash-box">
              <code>{result.claim_hash}</code>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => void copyClaimHash(result.claim_hash!)}
                aria-label="Copy claim hash"
              >
                {copiedHash ? <CheckIcon size={14} /> : <CopyIcon size={14} />}
                <span>{copiedHash ? 'Copied' : 'Copy'}</span>
              </button>
            </div>
          )}

          <div className="btn-row" style={{ justifyContent: 'space-between' }}>
            <span className="field-hint">
              {result.handle_verified
                ? 'SHA-256 handle hash matched signed payload.'
                : 'Ed25519 signature valid against node public key.'}
            </span>
            {result.node_id && (
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => onSelectNode(result.node_id!)}
              >
                <span>View Node Profile</span>
                <ArrowRightIcon size={14} />
              </button>
            )}
          </div>
        </article>
      )}
    </section>
  );
}
