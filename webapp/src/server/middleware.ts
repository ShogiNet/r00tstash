import type { NextFunction, Request, Response } from 'express';
import {
  NODE_ID_REGEX,
  NONCE_REGEX,
  verifySignedRequest,
} from './crypto.js';
import type { HubRepository } from './repository.js';
import type { NodeRecord, VerifiedFirebaseUser } from './types.js';

export const REPLAY_WINDOW_SECONDS = 300;

export interface AuthenticatedRequest extends Request {
  rawBody?: Buffer;
  nodeId?: string;
  nodeRecord?: NodeRecord;
  firebaseUser?: VerifiedFirebaseUser | null;
}

export function extractEd25519Headers(req: Request): {
  nodeId: string;
  timestamp: string;
  nonce: string;
  signature: string;
} | null {
  const nodeId = req.header('X-Node-Id')?.trim() || '';
  const timestamp = req.header('X-Timestamp')?.trim() || '';
  const nonce = req.header('X-Nonce')?.trim() || '';
  const signature = req.header('X-Signature')?.trim() || '';
  if (!nodeId || !timestamp || !nonce || !signature) {
    return null;
  }
  return { nodeId, timestamp, nonce, signature };
}

export function validateTimestampWindow(
  timestampStr: string,
  nowMs = Date.now()
): { ok: true; timestampSec: number } | { ok: false; error: string } {
  if (!/^\d{9,12}$/.test(timestampStr)) {
    return { ok: false, error: 'Invalid X-Timestamp header.' };
  }
  const timestampSec = Number(timestampStr);
  const nowSec = Math.floor(nowMs / 1000);
  if (!Number.isSafeInteger(timestampSec) || Math.abs(nowSec - timestampSec) > REPLAY_WINDOW_SECONDS) {
    return { ok: false, error: 'Request timestamp outside 300s replay window.' };
  }
  return { ok: true, timestampSec };
}

/**
 * Stateless Ed25519 request-signature verification middleware matching firmware/src/sync_client.cpp verbatim:
 *   Headers: X-Node-Id, X-Timestamp, X-Nonce, X-Signature
 *   Canonical input: METHOD + "\n" + PATH + "\n" + TIMESTAMP + "\n" + NONCE + "\n" + SHA256(BODY)
 *   Replay defense: |now - X-Timestamp| <= 300s + atomic nonce uniqueness check.
 */
export function createEd25519AuthMiddleware(
  repo: HubRepository,
  nowProvider: () => number = () => Date.now()
) {
  return async (req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> => {
    try {
      const headers = extractEd25519Headers(req);
      if (!headers) {
        res.status(401).json({
          error: 'Missing Ed25519 authentication headers (X-Node-Id, X-Timestamp, X-Nonce, X-Signature).',
        });
        return;
      }

      if (!NODE_ID_REGEX.test(headers.nodeId)) {
        res.status(401).json({ error: 'Invalid X-Node-Id format.' });
        return;
      }
      if (!NONCE_REGEX.test(headers.nonce)) {
        res.status(401).json({ error: 'Invalid X-Nonce format.' });
        return;
      }

      const tsCheck = validateTimestampWindow(headers.timestamp, nowProvider());
      if (!tsCheck.ok) {
        res.status(401).json({ error: tsCheck.error });
        return;
      }

      const node = await repo.getNode(headers.nodeId);
      if (!node) {
        res.status(404).json({ error: 'Node not registered.' });
        return;
      }

      const rawBody = Buffer.isBuffer(req.rawBody)
        ? req.rawBody
        : Buffer.isBuffer(req.body)
          ? req.body
          : Buffer.alloc(0);

      const valid = verifySignedRequest({
        pubkeyB64Url: node.ed25519_pubkey,
        method: req.method,
        pathWithQuery: req.originalUrl,
        timestamp: headers.timestamp,
        nonce: headers.nonce,
        rawBody,
        signatureB64Url: headers.signature,
      });

      if (!valid) {
        res.status(401).json({ error: 'Invalid Ed25519 request signature.' });
        return;
      }

      const freshNonce = await repo.consumeReplayNonce(
        headers.nodeId,
        headers.nonce,
        REPLAY_WINDOW_SECONDS
      );
      if (!freshNonce) {
        res.status(401).json({ error: 'Replay nonce already consumed.' });
        return;
      }

      req.nodeId = node.node_id;
      req.nodeRecord = node;
      next();
    } catch (err) {
      next(err);
    }
  };
}

export function createOptionalFirebaseAuthMiddleware(repo: HubRepository) {
  return async (req: AuthenticatedRequest, _res: Response, next: NextFunction): Promise<void> => {
    const authHeader = req.header('Authorization') || '';
    if (authHeader.startsWith('Bearer ')) {
      const token = authHeader.slice(7).trim();
      if (token.length > 0) {
        req.firebaseUser = await repo.verifyFirebaseIdToken(token);
      }
    }
    next();
  };
}

export function createRequiredFirebaseAuthMiddleware(repo: HubRepository) {
  return async (req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> => {
    const authHeader = req.header('Authorization') || '';
    if (!authHeader.startsWith('Bearer ')) {
      res.status(401).json({ error: 'Firebase Authentication required (missing Bearer ID token).' });
      return;
    }
    const token = authHeader.slice(7).trim();
    const user = token ? await repo.verifyFirebaseIdToken(token) : null;
    if (!user) {
      res.status(401).json({ error: 'Invalid or expired Firebase ID token.' });
      return;
    }
    req.firebaseUser = user;
    next();
  };
}
