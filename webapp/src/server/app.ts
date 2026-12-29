import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express, { type NextFunction, type Response } from 'express';
import {
  computeHandleHash,
  computeNodeIdHash,
  decodeBase64Url,
  deriveNodeIdFromPubkey,
  HANDLE_REGEX,
  NODE_ID_REGEX,
  NONCE_REGEX,
  parseAeadHeaderB64,
  parseProofOfPwnCode,
  SHA256_HEX_REGEX,
  verifyEd25519Raw,
  verifySignedRequest,
} from './crypto.js';
import type { DriveStorageBackend } from './driveStorage.js';
import { fuzzCoordinates } from './fuzz.js';
import {
  createEd25519AuthMiddleware,
  createOptionalFirebaseAuthMiddleware,
  createRequiredFirebaseAuthMiddleware,
  extractEd25519Headers,
  REPLAY_WINDOW_SECONDS,
  validateTimestampWindow,
  type AuthenticatedRequest,
} from './middleware.js';
import type { HubRepository } from './repository.js';
import type {
  AuditEventRecord,
  BeaconRecord,
  ClaimIndexRecord,
  NodeRecord,
  NodeStats,
  SignatureRecord,
  SyncRunRecord,
  VaultBlobRecord,
  VerifiedClaimRecord,
} from './types.js';

export interface AppDependencies {
  repo: HubRepository;
  driveStorage: DriveStorageBackend;
  nowProvider?: () => number;
  staticDir?: string;
}

const DEFAULT_STATS: NodeStats = {
  unique_macs: 0,
  ctf_solves: 0,
  registered_members: 0,
  vault_files: 0,
  vault_bytes: 0,
  sd_free_bytes: 0,
};

function sanitizeString(value: unknown, maxLen: number, fallback = ''): string {
  if (typeof value !== 'string') return fallback;
  return value.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, maxLen);
}

function toSafeInt(value: unknown, fallback = 0, min = 0, max = Number.MAX_SAFE_INTEGER): number {
  const n = typeof value === 'number' ? value : Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(n)));
}

function toPublicNodeDto(node: NodeRecord) {
  return {
    node_id: node.node_id,
    node_handle: node.node_handle,
    bio: node.bio,
    hw_model: node.hw_model,
    fw_version: node.fw_version,
    status_label: node.status_label,
    created_at: node.created_at,
    last_sync_at: node.last_sync_at,
    verified_claims_count: node.verified_claims_count,
    latest_stats: node.latest_stats,
    claimed_by_owner: Boolean(node.owner_uid),
  };
}

export function createApp(deps: AppDependencies) {
  const { repo, driveStorage } = deps;
  const nowProvider = deps.nowProvider ?? (() => Date.now());

  const app = express();
  app.disable('x-powered-by');

  // Security headers across all API & HTML responses
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  // Capture raw bytes for exact Ed25519 SHA256(BODY) verification on JSON routes
  const jsonParser = express.json({
    limit: '512kb',
    verify: (req, _res, buf) => {
      (req as AuthenticatedRequest).rawBody = Buffer.from(buf);
    },
  });

  // Raw binary parser for 64 KiB + 16 B GCM tag chunk uploads
  const rawBinaryParser = express.raw({
    type: 'application/octet-stream',
    limit: '256kb',
    verify: (req, _res, buf) => {
      (req as AuthenticatedRequest).rawBody = Buffer.from(buf);
    },
  });

  const requireEd25519 = createEd25519AuthMiddleware(repo, nowProvider);
  const optionalFirebaseAuth = createOptionalFirebaseAuthMiddleware(repo);
  const requireFirebaseAuth = createRequiredFirebaseAuthMiddleware(repo);

  // Health probe
  app.get('/api/health', (_req, res) => {
    res.json({
      ok: true,
      server_utc_ms: nowProvider(),
      drive_configured: driveStorage.isConfigured(),
    });
  });

  // =========================================================================
  // 1. POST /api/v2/nodes/register (Ed25519 self-signed PoP + optional Firebase owner link)
  // =========================================================================
  app.post(
    '/api/v2/nodes/register',
    jsonParser,
    optionalFirebaseAuth,
    async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
      try {
        const headers = extractEd25519Headers(req);
        if (!headers) {
          res.status(401).json({
            error: 'Missing Ed25519 headers (X-Node-Id, X-Timestamp, X-Nonce, X-Signature).',
          });
          return;
        }
        if (!NONCE_REGEX.test(headers.nonce)) {
          res.status(401).json({ error: 'Invalid X-Nonce header.' });
          return;
        }
        const tsCheck = validateTimestampWindow(headers.timestamp, nowProvider());
        if (!tsCheck.ok) {
          res.status(401).json({ error: tsCheck.error });
          return;
        }

        const body = req.body as Record<string, unknown>;
        const nodeId = sanitizeString(body?.node_id, 64);
        const nodeHandle = sanitizeString(body?.node_handle, 48) || nodeId;
        const pubkeyB64Url = sanitizeString(body?.ed25519_pubkey, 64);
        const hwModel = sanitizeString(body?.hw_model, 48) || 'cardputer';
        const fwVersion = sanitizeString(body?.fw_version, 32) || '1.0.0';
        const bio = sanitizeString(body?.bio, 280);

        if (!NODE_ID_REGEX.test(nodeId) || headers.nodeId !== nodeId) {
          res.status(400).json({ error: 'node_id must match X-Node-Id and pattern r00t-<8 hex>.' });
          return;
        }

        const rawPub = decodeBase64Url(pubkeyB64Url);
        if (!rawPub || rawPub.length !== 32) {
          res.status(400).json({ error: 'ed25519_pubkey must be a valid 32-byte base64url key.' });
          return;
        }

        const expectedNodeId = deriveNodeIdFromPubkey(rawPub);
        if (expectedNodeId !== nodeId) {
          res.status(400).json({
            error: 'node_id does not match derived SHA-256 fingerprint of ed25519_pubkey.',
          });
          return;
        }

        const rawBody = req.rawBody ?? Buffer.alloc(0);
        const validSig = verifySignedRequest({
          pubkeyB64Url,
          method: req.method,
          pathWithQuery: req.originalUrl,
          timestamp: headers.timestamp,
          nonce: headers.nonce,
          rawBody,
          signatureB64Url: headers.signature,
        });
        if (!validSig) {
          res.status(401).json({ error: 'Invalid Ed25519 self-signed proof-of-possession.' });
          return;
        }

        const freshNonce = await repo.consumeReplayNonce(
          nodeId,
          headers.nonce,
          REPLAY_WINDOW_SECONDS
        );
        if (!freshNonce) {
          res.status(401).json({ error: 'Replay nonce already consumed.' });
          return;
        }

        const existing = await repo.getNode(nodeId);
        const serverUtcMs = nowProvider();
        if (existing) {
          if (existing.ed25519_pubkey !== pubkeyB64Url) {
            res.status(409).json({ error: 'Node ID already registered with a different public key.' });
            return;
          }
          const updated: NodeRecord = {
            ...existing,
            node_handle: nodeHandle || existing.node_handle,
            hw_model: hwModel,
            fw_version: fwVersion,
            owner_uid: existing.owner_uid || req.firebaseUser?.uid || null,
          };
          await repo.upsertNodeRegistration(updated);
          res.status(200).json({
            registered: true,
            already_registered: true,
            node_id: nodeId,
            server_utc_ms: serverUtcMs,
          });
          return;
        }

        const newNode: NodeRecord = {
          node_id: nodeId,
          node_id_hash: computeNodeIdHash(nodeId),
          node_handle: nodeHandle,
          bio: bio || 'Offline M5Stack Cardputer PirateBox & CTF node.',
          ed25519_pubkey: pubkeyB64Url,
          hw_model: hwModel,
          fw_version: fwVersion,
          owner_uid: req.firebaseUser?.uid || null,
          status_label: 'Roaming Node',
          created_at: new Date(serverUtcMs).toISOString(),
          last_sync_at: null,
          last_audit_seq: 0,
          last_audit_hash: '0'.repeat(64),
          verified_claims_count: 0,
          backup_blob_count: 0,
          backup_total_bytes: 0,
          latest_stats: { ...DEFAULT_STATS },
          clock_anchor: null,
        };
        await repo.upsertNodeRegistration(newNode);

        res.status(201).json({
          registered: true,
          node_id: nodeId,
          server_utc_ms: serverUtcMs,
        });
      } catch (err) {
        next(err);
      }
    }
  );

  // =========================================================================
  // 2. POST /api/v2/sync/telemetry (Ed25519-signed -> Firestore)
  // =========================================================================
  app.post(
    '/api/v2/sync/telemetry',
    jsonParser,
    requireEd25519,
    async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
      try {
        const node = req.nodeRecord!;
        const body = req.body as Record<string, unknown>;
        const serverUtcMs = nowProvider();

        const bootId = toSafeInt(body?.boot_id, 0, 0, 65535);
        const uptimeMs = toSafeInt(body?.uptime_ms, 0, 0);
        const deviceUtcMs = toSafeInt(body?.device_utc_ms, serverUtcMs, 0);
        const bootEpochMs = toSafeInt(body?.boot_epoch_ms, Math.max(0, serverUtcMs - uptimeMs), 0);

        const rawStats = (body?.stats as Record<string, unknown>) || {};
        const stats: NodeStats = {
          unique_macs: toSafeInt(rawStats.unique_macs, node.latest_stats?.unique_macs ?? 0),
          ctf_solves: toSafeInt(rawStats.ctf_solves, node.latest_stats?.ctf_solves ?? 0),
          registered_members: toSafeInt(
            rawStats.registered_members,
            node.latest_stats?.registered_members ?? 0
          ),
          vault_files: toSafeInt(rawStats.vault_files, node.latest_stats?.vault_files ?? 0),
          vault_bytes: toSafeInt(rawStats.vault_bytes, node.latest_stats?.vault_bytes ?? 0),
          sd_free_bytes: toSafeInt(rawStats.sd_free_bytes, node.latest_stats?.sd_free_bytes ?? 0),
        };

        const rawAudit = Array.isArray(body?.audit_delta) ? body.audit_delta : [];
        const auditDelta: AuditEventRecord[] = [];
        let maxAuditSeq = node.last_audit_seq || 0;
        let lastAuditHash = node.last_audit_hash || '0'.repeat(64);
        let chainValid = true;
        let prevSeq = maxAuditSeq;

        for (const item of rawAudit.slice(0, 100)) {
          if (!item || typeof item !== 'object') {
            chainValid = false;
            continue;
          }
          const r = item as Record<string, unknown>;
          const seq = toSafeInt(r.seq, 0, 1);
          const evBoot = toSafeInt(r.boot_id, bootId, 0, 65535);
          const evUptime = toSafeInt(r.uptime_ms, 0, 0);
          const prevHash = sanitizeString(r.prev_hash, 64);

          if (seq <= 0 || !SHA256_HEX_REGEX.test(prevHash)) {
            chainValid = false;
          }
          if (prevSeq > 0 && seq < prevSeq) {
            chainValid = false;
          }
          prevSeq = Math.max(prevSeq, seq);

          const projectedUtcMs =
            evBoot === bootId && bootEpochMs > 0 ? bootEpochMs + evUptime : null;

          const record: AuditEventRecord = {
            seq,
            boot_id: evBoot,
            uptime_ms: evUptime,
            evt: sanitizeString(r.evt, 48) || 'UNKNOWN',
            role: sanitizeString(r.role, 24) || 'Guest',
            actor: sanitizeString(r.actor, 48),
            mac_hash: sanitizeString(r.mac_hash, 32),
            path: sanitizeString(r.path, 128),
            bytes: toSafeInt(r.bytes, 0),
            status: toSafeInt(r.status, 200, 0, 999),
            prev_hash: prevHash,
            projected_utc_ms: projectedUtcMs,
          };
          auditDelta.push(record);
          if (seq > maxAuditSeq) {
            maxAuditSeq = seq;
            lastAuditHash = prevHash;
          }
        }

        const syncedIso = new Date(serverUtcMs).toISOString();
        const rawSigs = Array.isArray(body?.signatures_delta) ? body.signatures_delta : [];
        const signaturesDelta: SignatureRecord[] = rawSigs
          .slice(0, 100)
          .filter((s): s is Record<string, unknown> => Boolean(s && typeof s === 'object'))
          .map((s) => ({
            seq: toSafeInt(s.seq, 0, 1),
            handle: sanitizeString(s.handle, 32) || 'anon',
            claim_prefix: sanitizeString(s.claim_prefix, 32),
            message: sanitizeString(s.message, 280),
            synced_at: syncedIso,
          }))
          .filter((s) => s.seq > 0 && s.message.length > 0);

        const rawClaims = Array.isArray(body?.claim_index) ? body.claim_index : [];
        const claimIndexDelta: ClaimIndexRecord[] = rawClaims
          .slice(0, 100)
          .filter((c): c is Record<string, unknown> => Boolean(c && typeof c === 'object'))
          .map((c) => {
            const cBoot = toSafeInt(c.boot_id, bootId, 0, 65535);
            const cUptime = toSafeInt(c.created_uptime_ms, 0, 0);
            return {
              claim_seq: toSafeInt(c.claim_seq, 0, 1),
              boot_id: cBoot,
              handle: sanitizeString(c.handle, 32),
              stage_mask: toSafeInt(c.stage_mask, 7, 0, 255),
              created_uptime_ms: cUptime,
              projected_utc_ms: cBoot === bootId && bootEpochMs > 0 ? bootEpochMs + cUptime : null,
              synced_at: syncedIso,
            };
          })
          .filter((c) => c.claim_seq > 0);

        const syncRunId = `run_${crypto.randomBytes(8).toString('hex')}`;
        const clockAnchor = {
          boot_id: bootId,
          uptime_ms: uptimeMs,
          device_utc_ms: deviceUtcMs,
          boot_epoch_ms: bootEpochMs,
          server_utc_ms: serverUtcMs,
        };
        const syncRun: SyncRunRecord = {
          sync_run_id: syncRunId,
          ...clockAnchor,
          ack_audit_seq: maxAuditSeq,
          chain_valid: chainValid,
          audit_count: auditDelta.length,
          signatures_count: signaturesDelta.length,
          claims_count: claimIndexDelta.length,
          created_at: syncedIso,
        };

        await repo.ingestTelemetry({
          nodeId: node.node_id,
          syncRun,
          clockAnchor,
          stats,
          auditDelta,
          signaturesDelta,
          claimIndexDelta,
          lastAuditSeq: maxAuditSeq,
          lastAuditHash,
        });

        res.status(200).json({
          sync_run_id: syncRunId,
          ack_audit_seq: maxAuditSeq,
          chain_valid: chainValid,
          server_utc_ms: serverUtcMs,
        });
      } catch (err) {
        next(err);
      }
    }
  );

  // =========================================================================
  // 3. Encrypted Vault Blob Sync (init -> chunk -> complete) -> 1 TB Google Drive
  // =========================================================================
  app.post(
    '/api/v2/sync/blobs/init',
    jsonParser,
    requireEd25519,
    async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
      try {
        const nodeId = req.nodeId!;
        const body = req.body as Record<string, unknown>;

        const origSha256 = sanitizeString(body?.orig_sha256, 64).toLowerCase();
        const filenameHash = sanitizeString(body?.filename_hash, 64).toLowerCase();
        const headerB64 = sanitizeString(body?.header_b64, 128);
        const origSize = toSafeInt(body?.orig_size, 0, 0, 50 * 1024 * 1024);
        const ciphertextBytes = toSafeInt(body?.ciphertext_bytes, 0, 16, 60 * 1024 * 1024);
        const chunkSize = toSafeInt(body?.chunk_size, 65536, 16384, 65536);
        const chunkCount = toSafeInt(body?.chunk_count, 1, 1, 2048);

        if (!SHA256_HEX_REGEX.test(origSha256) || !SHA256_HEX_REGEX.test(filenameHash)) {
          res.status(400).json({ error: 'orig_sha256 and filename_hash must be 64-char hex SHA-256.' });
          return;
        }

        const parsedHeader = parseAeadHeaderB64(headerB64);
        if (!parsedHeader) {
          res.status(400).json({ error: 'Invalid 48-byte AEAD v2 header_b64 (expected magic R00T + ver 0x02).' });
          return;
        }

        // Deduplicate against already backed up blobs in Firestore
        const existing = await repo.getVaultBlob(nodeId, origSha256);
        if (existing) {
          res.status(200).json({
            already_exists: true,
            drive_file_id: existing.drive_file_id,
          });
          return;
        }

        if (!driveStorage.isConfigured()) {
          console.warn(
            `[r00tstash-api] /api/v2/sync/blobs/init rejected (${nodeId}): DRIVE_NOT_CONFIGURED`
          );
          res.status(501).json({
            code: 'DRIVE_NOT_CONFIGURED',
            error:
              'Google Drive backup backend not configured. Set GDRIVE_CLIENT_ID, GDRIVE_CLIENT_SECRET, GDRIVE_REFRESH_TOKEN, and GDRIVE_ROOT_FOLDER_ID.',
          });
          return;
        }

        const { uploadId } = await driveStorage.initUpload({
          nodeId,
          origSha256,
          filenameHash,
          origSize: origSize || parsedHeader.origSize,
          ciphertextBytes,
          chunkSize,
          chunkCount,
          rawHeader: parsedHeader.rawHeader,
          headerB64,
        });

        res.status(201).json({
          upload_id: uploadId,
          already_exists: false,
        });
      } catch (err) {
        next(err);
      }
    }
  );

  app.put(
    '/api/v2/sync/blobs/:uploadId/chunk',
    rawBinaryParser,
    requireEd25519,
    async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
      try {
        const nodeId = req.nodeId!;
        const uploadId = sanitizeString(req.params.uploadId, 64);
        const indexRaw = req.query.index;
        const index =
          typeof indexRaw === 'string' && /^\d+$/.test(indexRaw) ? Number(indexRaw) : -1;
        if (!uploadId || index < 0) {
          res.status(400).json({ error: 'Valid uploadId and non-negative integer ?index= required.' });
          return;
        }

        const chunkBytes = Buffer.isBuffer(req.rawBody)
          ? req.rawBody
          : Buffer.isBuffer(req.body)
            ? req.body
            : Buffer.alloc(0);

        if (chunkBytes.length < 16) {
          res.status(400).json({ error: 'AEAD chunk must contain at least the 16-byte GCM auth tag.' });
          return;
        }

        const result = await driveStorage.appendChunk(uploadId, nodeId, index, chunkBytes);
        res.status(200).json({
          received_index: result.receivedIndex,
          next_index: result.nextIndex,
        });
      } catch (err) {
        next(err);
      }
    }
  );

  app.post(
    '/api/v2/sync/blobs/:uploadId/complete',
    jsonParser,
    requireEd25519,
    async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
      try {
        const nodeId = req.nodeId!;
        const uploadId = sanitizeString(req.params.uploadId, 64);
        const body = req.body as Record<string, unknown>;
        const origSha256 = sanitizeString(body?.orig_sha256, 64).toLowerCase();
        const chunkCount = toSafeInt(body?.chunk_count, 0, 1, 2048);
        const ciphertextBytes = toSafeInt(body?.ciphertext_bytes, 0, 16);

        if (!SHA256_HEX_REGEX.test(origSha256) || chunkCount <= 0 || ciphertextBytes < 16) {
          res.status(400).json({ error: 'Invalid completion payload (orig_sha256, chunk_count, ciphertext_bytes).' });
          return;
        }

        const { driveFileId, session } = await driveStorage.completeUpload(
          uploadId,
          nodeId,
          origSha256,
          chunkCount,
          ciphertextBytes
        );

        const blobRecord: VaultBlobRecord = {
          blob_id: uploadId,
          filename_hash: session.filenameHash,
          orig_sha256: origSha256,
          orig_size: session.origSize,
          ciphertext_bytes: ciphertextBytes,
          chunk_size: session.chunkSize,
          chunk_count: chunkCount,
          drive_file_id: driveFileId,
          aead_header_b64: session.headerB64,
          uploaded_at: new Date(nowProvider()).toISOString(),
        };

        await repo.saveVaultBlob(nodeId, blobRecord);

        res.status(200).json({
          stored: true,
          drive_file_id: driveFileId,
          orig_sha256: origSha256,
        });
      } catch (err) {
        next(err);
      }
    }
  );

  // =========================================================================
  // 4. Opt-In Geocacher Beacon API (Device Ed25519 OR Owner Firebase Auth GPS Ping)
  // =========================================================================
  app.post(
    '/api/v2/beacons/ping',
    jsonParser,
    optionalFirebaseAuth,
    async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
      try {
        let node: NodeRecord | null = null;
        const body = req.body as Record<string, unknown>;

        if (req.header('X-Signature')) {
          // Path A: Cardputer Ed25519-signed ping
          const headers = extractEd25519Headers(req);
          if (!headers || !NODE_ID_REGEX.test(headers.nodeId) || !NONCE_REGEX.test(headers.nonce)) {
            res.status(401).json({ error: 'Invalid Ed25519 headers.' });
            return;
          }
          const tsCheck = validateTimestampWindow(headers.timestamp, nowProvider());
          if (!tsCheck.ok) {
            res.status(401).json({ error: tsCheck.error });
            return;
          }
          node = await repo.getNode(headers.nodeId);
          if (!node) {
            res.status(404).json({ error: 'Node not registered.' });
            return;
          }
          const validSig = verifySignedRequest({
            pubkeyB64Url: node.ed25519_pubkey,
            method: req.method,
            pathWithQuery: req.originalUrl,
            timestamp: headers.timestamp,
            nonce: headers.nonce,
            rawBody: req.rawBody ?? Buffer.alloc(0),
            signatureB64Url: headers.signature,
          });
          if (!validSig) {
            res.status(401).json({ error: 'Invalid Ed25519 signature.' });
            return;
          }
          const freshNonce = await repo.consumeReplayNonce(
            node.node_id,
            headers.nonce,
            REPLAY_WINDOW_SECONDS
          );
          if (!freshNonce) {
            res.status(401).json({ error: 'Replay nonce already consumed.' });
            return;
          }
        } else if (req.firebaseUser) {
          // Path B: Manual phone-based GPS beacon ping from Owner Dashboard
          const targetNodeId = sanitizeString(body?.node_id, 64);
          if (!NODE_ID_REGEX.test(targetNodeId)) {
            res.status(400).json({ error: 'Valid node_id required for owner beacon ping.' });
            return;
          }
          node = await repo.getNode(targetNodeId);
          if (!node) {
            res.status(404).json({ error: 'Node not found.' });
            return;
          }
          if (node.owner_uid !== req.firebaseUser.uid) {
            res.status(403).json({ error: 'Only the linked node owner can trigger a manual beacon ping.' });
            return;
          }
        } else {
          res.status(401).json({
            error: 'Authentication required (Ed25519 device headers or Owner Firebase Bearer token).',
          });
          return;
        }

        const visibilityMode = sanitizeString(body?.visibility_mode, 16).toLowerCase();
        // Ghost Mode Enforcement: immediately delete beacon and never touch coordinates
        if (visibilityMode !== 'public') {
          await repo.deleteBeacon(node.node_id);
          res.status(200).json({
            active: false,
            node_id: node.node_id,
            visibility_mode: 'ghost',
          });
          return;
        }

        const rawLat = typeof body?.lat === 'number' ? body.lat : Number(body?.lat);
        const rawLon = typeof body?.lon === 'number' ? body.lon : Number(body?.lon);
        if (
          !Number.isFinite(rawLat) ||
          !Number.isFinite(rawLon) ||
          rawLat < -90 ||
          rawLat > 90 ||
          rawLon < -180 ||
          rawLon > 180
        ) {
          res.status(400).json({ error: 'Valid lat (-90..90) and lon (-180..180) required for public beacon.' });
          return;
        }

        // Server-side 300-500 m + H3 res-8 fuzzing; raw coordinates are immediately discarded
        const fuzzed = fuzzCoordinates(rawLat, rawLon);
        const ttlMinutes = toSafeInt(body?.ttl_minutes, 30, 10, 120);
        const nowMs = nowProvider();
        const expiresAtMs = nowMs + ttlMinutes * 60_000;

        const statusLabel =
          sanitizeString(body?.status_label, 80) || node.status_label || 'Roaming Node';
        const onlineClients = toSafeInt(body?.online_clients, 0, 0, 64);
        const ctfSolves = Math.max(
          toSafeInt(body?.ctf_solves, node.latest_stats?.ctf_solves ?? 0, 0),
          node.verified_claims_count
        );

        const beacon: BeaconRecord = {
          node_id: node.node_id,
          node_handle: node.node_handle,
          bio: node.bio,
          visibility_mode: 'public',
          fuzzed_lat: fuzzed.fuzzed_lat,
          fuzzed_lon: fuzzed.fuzzed_lon,
          fuzz_radius_m: fuzzed.fuzz_radius_m,
          h3_cell: fuzzed.h3_cell,
          status_label: statusLabel,
          online_clients: onlineClients,
          ctf_solves: ctfSolves,
          updated_at: new Date(nowMs).toISOString(),
          expires_at: new Date(expiresAtMs).toISOString(),
          expires_at_ms: expiresAtMs,
        };

        await repo.upsertBeacon(beacon);

        res.status(200).json({
          active: true,
          node_id: beacon.node_id,
          node_handle: beacon.node_handle,
          fuzzed_lat: beacon.fuzzed_lat,
          fuzzed_lon: beacon.fuzzed_lon,
          fuzz_radius_m: beacon.fuzz_radius_m,
          h3_cell: beacon.h3_cell,
          status_label: beacon.status_label,
          expires_at: beacon.expires_at,
        });
      } catch (err) {
        next(err);
      }
    }
  );

  app.get('/api/v2/beacons/active', async (_req, res: Response, next: NextFunction) => {
    try {
      const beacons = await repo.listActivePublicBeacons(nowProvider());
      res.setHeader('Cache-Control', 'public, max-age=30');
      res.status(200).json({
        beacons: beacons.map((b) => ({
          node_id: b.node_id,
          node_handle: b.node_handle,
          bio: b.bio,
          fuzzed_lat: b.fuzzed_lat,
          fuzzed_lon: b.fuzzed_lon,
          fuzz_radius_m: b.fuzz_radius_m,
          h3_cell: b.h3_cell,
          status_label: b.status_label,
          online_clients: b.online_clients,
          ctf_solves: b.ctf_solves,
          expires_at: b.expires_at,
        })),
      });
    } catch (err) {
      next(err);
    }
  });

  // =========================================================================
  // 5. POST /api/v2/claims/verify (Public / Firebase-Auth-Enriched Proof-of-Pwn)
  // =========================================================================
  app.post(
    '/api/v2/claims/verify',
    jsonParser,
    optionalFirebaseAuth,
    async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
      try {
        const body = req.body as Record<string, unknown>;
        const claimCode = sanitizeString(body?.claim_code, 300);
        const rawHandle = sanitizeString(body?.claimer_handle, 32);

        if (!claimCode) {
          res.status(400).json({ valid: false, error: 'claim_code is required.' });
          return;
        }
        if (rawHandle && !HANDLE_REGEX.test(rawHandle)) {
          res.status(400).json({
            valid: false,
            error: 'claimer_handle must be 3-20 characters (A-Z, a-z, 0-9, _, -).',
          });
          return;
        }

        const parsed = parseProofOfPwnCode(claimCode);
        if (!parsed) {
          res.status(400).json({
            valid: false,
            error: 'Malformed Proof-of-Pwn claim code (expected R00T-<39B32>-<103B32> v1 payload).',
          });
          return;
        }

        const node = await repo.findNodeByIdHash(parsed.node_id_hash);
        if (!node) {
          console.warn(
            `[r00tstash-api] /api/v2/claims/verify 404: node_id_hash=${parsed.node_id_hash} not registered`
          );
          res.status(404).json({
            valid: false,
            error: 'Issuing node not found in registry (operator may not have run Fn+S cloud sync yet).',
          });
          return;
        }

        const rawPub = decodeBase64Url(node.ed25519_pubkey);
        if (!rawPub || rawPub.length !== 32) {
          res.status(500).json({ valid: false, error: 'Stored node public key is invalid.' });
          return;
        }

        const sigOk = verifyEd25519Raw(rawPub, parsed.payload, parsed.signature);
        if (!sigOk) {
          console.warn(
            `[r00tstash-api] /api/v2/claims/verify 400: Ed25519 signature invalid for node=${node.node_id}`
          );
          res.status(400).json({
            valid: false,
            error: 'Cryptographic Ed25519 signature verification failed.',
          });
          return;
        }

        let resolvedHandle: string | null = rawHandle || null;
        let handleVerified = false;

        if (rawHandle) {
          handleVerified = computeHandleHash(rawHandle) === parsed.handle_hash;
        } else {
          const idxEntry = await repo.findClaimIndexEntry(
            node.node_id,
            parsed.boot_id,
            parsed.claim_seq
          );
          if (idxEntry && idxEntry.handle) {
            resolvedHandle = idxEntry.handle;
            handleVerified = computeHandleHash(idxEntry.handle) === parsed.handle_hash;
          }
        }

        const claimRecord: VerifiedClaimRecord = {
          claim_hash: parsed.claim_hash,
          node_id: node.node_id,
          node_handle: node.node_handle,
          claim_seq: parsed.claim_seq,
          boot_id: parsed.boot_id,
          stage_mask: parsed.stage_mask,
          handle_hash: parsed.handle_hash,
          claimer_handle: resolvedHandle,
          handle_verified: handleVerified,
          firebase_uid: req.firebaseUser?.uid || null,
          redeemed_at: new Date(nowProvider()).toISOString(),
        };

        const { firstRedemption, record } = await repo.recordVerifiedClaim(claimRecord);

        res.status(200).json({
          valid: true,
          node_id: node.node_id,
          node_handle: node.node_handle,
          stage_mask: record.stage_mask,
          claim_seq: record.claim_seq,
          boot_id: record.boot_id,
          claimer_handle: record.claimer_handle,
          handle_verified: record.handle_verified,
          first_redemption: firstRedemption,
          claim_hash: record.claim_hash,
          redeemed_at: record.redeemed_at,
          linked_to_account: Boolean(record.firebase_uid),
        });
      } catch (err) {
        next(err);
      }
    }
  );

  // =========================================================================
  // 6. Public Hub Queries (Nodes, Profiles, Global Leaderboard)
  // =========================================================================
  app.get('/api/v2/nodes', async (_req, res: Response, next: NextFunction) => {
    try {
      const [nodes, activeBeacons] = await Promise.all([
        repo.listPublicNodes(100),
        repo.listActivePublicBeacons(nowProvider()),
      ]);
      const beaconMap = new Map(activeBeacons.map((b) => [b.node_id, b]));
      res.json({
        nodes: nodes.map((n) => ({
          ...toPublicNodeDto(n),
          beacon_active: beaconMap.has(n.node_id),
        })),
      });
    } catch (err) {
      next(err);
    }
  });

  app.get('/api/v2/nodes/:nodeId', async (req, res: Response, next: NextFunction) => {
    try {
      const nodeId = sanitizeString(req.params.nodeId, 64);
      if (!NODE_ID_REGEX.test(nodeId)) {
        res.status(400).json({ error: 'Invalid nodeId.' });
        return;
      }
      const node = await repo.getNode(nodeId);
      if (!node) {
        res.status(404).json({ error: 'Node not found.' });
        return;
      }
      const details = await repo.getNodePublicProfileDetails(nodeId);
      res.json({
        node: toPublicNodeDto(node),
        signatures: details.signatures,
        recent_claims: details.claims.slice(0, 25).map((c) => ({
          claim_seq: c.claim_seq,
          boot_id: c.boot_id,
          stage_mask: c.stage_mask,
          claimer_handle: c.claimer_handle || `anon_${c.handle_hash.slice(0, 6)}`,
          handle_verified: c.handle_verified,
          redeemed_at: c.redeemed_at,
        })),
        active_beacon: details.beacon
          ? {
              fuzzed_lat: details.beacon.fuzzed_lat,
              fuzzed_lon: details.beacon.fuzzed_lon,
              fuzz_radius_m: details.beacon.fuzz_radius_m,
              h3_cell: details.beacon.h3_cell,
              status_label: details.beacon.status_label,
              online_clients: details.beacon.online_clients,
              expires_at: details.beacon.expires_at,
            }
          : null,
      });
    } catch (err) {
      next(err);
    }
  });

  app.get('/api/v2/leaderboard', async (_req, res: Response, next: NextFunction) => {
    try {
      const board = await repo.getLeaderboard();
      res.json(board);
    } catch (err) {
      next(err);
    }
  });

  // =========================================================================
  // 7. Authenticated Owner & Player Routes (Firebase Auth Verified Server-Side)
  // =========================================================================
  app.get(
    '/api/v2/me/claims',
    requireFirebaseAuth,
    async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
      try {
        const claims = await repo.listClaimsByFirebaseUid(req.firebaseUser!.uid);
        res.json({ claims });
      } catch (err) {
        next(err);
      }
    }
  );

  app.get(
    '/api/v2/owner/nodes',
    requireFirebaseAuth,
    async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
      try {
        const uid = req.firebaseUser!.uid;
        const [ownedNodes, activeBeacons] = await Promise.all([
          repo.listNodesByOwner(uid),
          repo.listActivePublicBeacons(nowProvider()),
        ]);
        const beaconMap = new Map(activeBeacons.map((b) => [b.node_id, b]));

        const enriched = await Promise.all(
          ownedNodes.map(async (node) => {
            const telemetry = await repo.getNodeTelemetryDetails(node.node_id);
            return {
              node,
              active_beacon: beaconMap.get(node.node_id) ?? null,
              ...telemetry,
            };
          })
        );

        res.json({
          nodes: enriched,
          drive_configured: driveStorage.isConfigured(),
        });
      } catch (err) {
        next(err);
      }
    }
  );

  app.post(
    '/api/v2/owner/nodes/link',
    jsonParser,
    requireFirebaseAuth,
    async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
      try {
        const uid = req.firebaseUser!.uid;
        const body = req.body as Record<string, unknown>;
        const nodeId = sanitizeString(body?.node_id, 64);
        const pubkeyPrefix = sanitizeString(body?.ed25519_pubkey_prefix, 64);

        if (!NODE_ID_REGEX.test(nodeId)) {
          res.status(400).json({ error: 'Valid node_id (r00t-<8 hex>) required.' });
          return;
        }

        const node = await repo.getNode(nodeId);
        if (!node) {
          res.status(404).json({
            error: 'Node ID not found. Run Fn+S cloud sync on the Cardputer first to register its public key.',
          });
          return;
        }
        if (node.owner_uid && node.owner_uid !== uid) {
          res.status(409).json({ error: 'This node is already linked to another owner account.' });
          return;
        }
        if (pubkeyPrefix.length < 8 || !node.ed25519_pubkey.startsWith(pubkeyPrefix)) {
          res.status(403).json({
            error:
              'Provide at least the first 8 characters of ed25519_pubkey from /r00tstash/config.json to verify node ownership.',
          });
          return;
        }

        const updated = await repo.updateNodeOwnerFields(nodeId, { owner_uid: uid });
        res.status(200).json({ linked: true, node: updated });
      } catch (err) {
        next(err);
      }
    }
  );

  app.patch(
    '/api/v2/owner/nodes/:nodeId',
    jsonParser,
    requireFirebaseAuth,
    async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
      try {
        const uid = req.firebaseUser!.uid;
        const nodeId = sanitizeString(req.params.nodeId, 64);
        if (!NODE_ID_REGEX.test(nodeId)) {
          res.status(400).json({ error: 'Invalid nodeId.' });
          return;
        }
        const node = await repo.getNode(nodeId);
        if (!node) {
          res.status(404).json({ error: 'Node not found.' });
          return;
        }
        if (node.owner_uid !== uid) {
          res.status(403).json({ error: 'Forbidden: you do not own this node.' });
          return;
        }

        const body = req.body as Record<string, unknown>;
        const patch: Partial<Pick<NodeRecord, 'node_handle' | 'bio' | 'status_label'>> = {};
        if (typeof body?.node_handle === 'string' && body.node_handle.trim().length >= 2) {
          patch.node_handle = sanitizeString(body.node_handle, 48);
        }
        if (typeof body?.bio === 'string') {
          patch.bio = sanitizeString(body.bio, 280);
        }
        if (typeof body?.status_label === 'string') {
          patch.status_label = sanitizeString(body.status_label, 80);
        }

        const updated = await repo.updateNodeOwnerFields(nodeId, patch);
        res.status(200).json({ updated: true, node: updated });
      } catch (err) {
        next(err);
      }
    }
  );

  // Serve built React SPA from dist/client
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const clientDistDir = deps.staticDir ?? path.resolve(__dirname, '../client');
  if (fs.existsSync(clientDistDir)) {
    app.use(express.static(clientDistDir, { index: false }));
    app.get('*', (req, res, next) => {
      if (req.path.startsWith('/api/')) {
        next();
        return;
      }
      res.sendFile(path.join(clientDistDir, 'index.html'));
    });
  }

  // Structured API error handler
  app.use((err: Error & { statusCode?: number; status?: number }, _req: AuthenticatedRequest, res: Response, _next: NextFunction) => {
    const status = err.statusCode || err.status || 500;
    if (status >= 500) {
      console.error('[r00tstash-api] internal error:', err.message);
    }
    res.status(status).json({
      error: status >= 500 ? 'Internal server error.' : err.message,
    });
  });

  return app;
}
