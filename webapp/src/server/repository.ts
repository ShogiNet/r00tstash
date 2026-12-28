import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { applicationDefault, getApps, initializeApp, type App } from 'firebase-admin/app';
import { getAuth, type Auth } from 'firebase-admin/auth';
import { getFirestore, Timestamp, type Firestore } from 'firebase-admin/firestore';
import type {
  AuditEventRecord,
  BeaconRecord,
  ClaimIndexRecord,
  ClockAnchor,
  LeaderboardHunter,
  LeaderboardNode,
  NodeRecord,
  NodeStats,
  SignatureRecord,
  SyncRunRecord,
  VaultBlobRecord,
  VerifiedClaimRecord,
  VerifiedFirebaseUser,
} from './types.js';

export interface TelemetryIngestInput {
  nodeId: string;
  syncRun: SyncRunRecord;
  clockAnchor: ClockAnchor;
  stats: NodeStats;
  auditDelta: AuditEventRecord[];
  signaturesDelta: SignatureRecord[];
  claimIndexDelta: ClaimIndexRecord[];
  lastAuditSeq: number;
  lastAuditHash: string;
}

export interface HubRepository {
  verifyFirebaseIdToken(idToken: string): Promise<VerifiedFirebaseUser | null>;
  consumeReplayNonce(nodeId: string, nonce: string, ttlSeconds: number): Promise<boolean>;

  getNode(nodeId: string): Promise<NodeRecord | null>;
  findNodeByIdHash(nodeIdHash: string): Promise<NodeRecord | null>;
  listPublicNodes(limit?: number): Promise<NodeRecord[]>;
  listNodesByOwner(ownerUid: string): Promise<NodeRecord[]>;
  upsertNodeRegistration(node: NodeRecord): Promise<void>;
  updateNodeOwnerFields(
    nodeId: string,
    patch: Partial<Pick<NodeRecord, 'owner_uid' | 'node_handle' | 'bio' | 'status_label'>>
  ): Promise<NodeRecord | null>;

  ingestTelemetry(input: TelemetryIngestInput): Promise<void>;
  getNodeTelemetryDetails(nodeId: string): Promise<{
    syncRuns: SyncRunRecord[];
    auditEvents: AuditEventRecord[];
    signatures: SignatureRecord[];
    claimIndex: ClaimIndexRecord[];
    vaultBlobs: VaultBlobRecord[];
  }>;
  getNodePublicProfileDetails(nodeId: string): Promise<{
    signatures: SignatureRecord[];
    claims: VerifiedClaimRecord[];
    beacon: BeaconRecord | null;
  }>;

  getVaultBlob(nodeId: string, origSha256: string): Promise<VaultBlobRecord | null>;
  saveVaultBlob(nodeId: string, blob: VaultBlobRecord): Promise<void>;

  upsertBeacon(beacon: BeaconRecord): Promise<void>;
  deleteBeacon(nodeId: string): Promise<void>;
  listActivePublicBeacons(nowMs?: number): Promise<BeaconRecord[]>;

  findClaimIndexEntry(
    nodeId: string,
    bootId: number,
    claimSeq: number
  ): Promise<ClaimIndexRecord | null>;
  getClaim(claimHash: string): Promise<VerifiedClaimRecord | null>;
  recordVerifiedClaim(
    claim: VerifiedClaimRecord
  ): Promise<{ firstRedemption: boolean; record: VerifiedClaimRecord }>;
  listClaimsByFirebaseUid(uid: string): Promise<VerifiedClaimRecord[]>;
  getLeaderboard(): Promise<{ hunters: LeaderboardHunter[]; nodes: LeaderboardNode[] }>;
}

function padSeq(seq: number): string {
  return String(Math.max(0, Math.floor(seq))).padStart(10, '0');
}

interface FirebaseAppletConfig {
  projectId?: string;
  firestoreDatabaseId?: string;
}

function loadAppletConfig(): FirebaseAppletConfig {
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(process.cwd(), 'firebase-applet-config.json'),
    path.resolve(__dirname, '../../firebase-applet-config.json'),
    path.resolve(__dirname, '../../../firebase-applet-config.json'),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      try {
        return JSON.parse(fs.readFileSync(candidate, 'utf8')) as FirebaseAppletConfig;
      } catch {
        // Ignore malformed fallback
      }
    }
  }
  return {};
}

export class FirestoreHubRepository implements HubRepository {
  private readonly db: Firestore;
  private readonly auth: Auth;
  private readonly memNonces = new Map<string, number>();

  constructor() {
    const cfg = loadAppletConfig();
    const projectId = process.env.FIREBASE_PROJECT_ID || process.env.GOOGLE_CLOUD_PROJECT || cfg.projectId;
    const databaseId = process.env.FIRESTORE_DATABASE_ID || cfg.firestoreDatabaseId || 'r00tstash-db';

    let app: App;
    if (getApps().length > 0) {
      app = getApps()[0];
    } else {
      app = initializeApp({
        credential: applicationDefault(),
        projectId,
      });
    }

    this.db = getFirestore(app, databaseId);
    this.auth = getAuth(app);
  }

  async verifyFirebaseIdToken(idToken: string): Promise<VerifiedFirebaseUser | null> {
    try {
      const decoded = await this.auth.verifyIdToken(idToken);
      return {
        uid: decoded.uid,
        email: decoded.email,
        name: typeof decoded.name === 'string' ? decoded.name : undefined,
      };
    } catch {
      return null;
    }
  }

  async consumeReplayNonce(nodeId: string, nonce: string, ttlSeconds: number): Promise<boolean> {
    const nowMs = Date.now();
    const key = `${nodeId}_${nonce}`;

    // Fast in-memory check before Firestore round-trip
    for (const [k, exp] of this.memNonces.entries()) {
      if (exp <= nowMs) this.memNonces.delete(k);
    }
    if (this.memNonces.has(key)) {
      return false;
    }

    const docRef = this.db.collection('replay_nonces').doc(key);
    try {
      await docRef.create({
        node_id: nodeId,
        nonce,
        created_at: Timestamp.fromMillis(nowMs),
        expires_at: Timestamp.fromMillis(nowMs + ttlSeconds * 1000),
      });
      this.memNonces.set(key, nowMs + ttlSeconds * 1000);
      return true;
    } catch (err: unknown) {
      const code = (err as { code?: number | string })?.code;
      if (code === 6 || code === 'already-exists') {
        return false;
      }
      throw err;
    }
  }

  async getNode(nodeId: string): Promise<NodeRecord | null> {
    const snap = await this.db.collection('nodes').doc(nodeId).get();
    if (!snap.exists) return null;
    return snap.data() as NodeRecord;
  }

  async findNodeByIdHash(nodeIdHash: string): Promise<NodeRecord | null> {
    const snap = await this.db
      .collection('nodes')
      .where('node_id_hash', '==', nodeIdHash)
      .limit(1)
      .get();
    if (snap.empty) return null;
    return snap.docs[0].data() as NodeRecord;
  }

  async listPublicNodes(limit = 50): Promise<NodeRecord[]> {
    const snap = await this.db.collection('nodes').limit(limit).get();
    const rows = snap.docs.map((d) => d.data() as NodeRecord);
    rows.sort((a, b) => (b.verified_claims_count || 0) - (a.verified_claims_count || 0));
    return rows;
  }

  async listNodesByOwner(ownerUid: string): Promise<NodeRecord[]> {
    const snap = await this.db
      .collection('nodes')
      .where('owner_uid', '==', ownerUid)
      .limit(25)
      .get();
    return snap.docs.map((d) => d.data() as NodeRecord);
  }

  async upsertNodeRegistration(node: NodeRecord): Promise<void> {
    await this.db.collection('nodes').doc(node.node_id).set(node, { merge: true });
  }

  async updateNodeOwnerFields(
    nodeId: string,
    patch: Partial<Pick<NodeRecord, 'owner_uid' | 'node_handle' | 'bio' | 'status_label'>>
  ): Promise<NodeRecord | null> {
    const ref = this.db.collection('nodes').doc(nodeId);
    const snap = await ref.get();
    if (!snap.exists) return null;
    await ref.set(patch, { merge: true });
    const updated = await ref.get();
    return updated.data() as NodeRecord;
  }

  async ingestTelemetry(input: TelemetryIngestInput): Promise<void> {
    const nodeRef = this.db.collection('nodes').doc(input.nodeId);
    const batch = this.db.batch();

    batch.set(
      nodeRef,
      {
        last_sync_at: new Date(input.clockAnchor.server_utc_ms).toISOString(),
        last_audit_seq: input.lastAuditSeq,
        last_audit_hash: input.lastAuditHash,
        latest_stats: input.stats,
        clock_anchor: input.clockAnchor,
      },
      { merge: true }
    );

    batch.set(nodeRef.collection('sync_runs').doc(input.syncRun.sync_run_id), input.syncRun);

    for (const ev of input.auditDelta) {
      batch.set(nodeRef.collection('audit_events').doc(padSeq(ev.seq)), ev, { merge: true });
    }

    for (const sig of input.signaturesDelta) {
      batch.set(nodeRef.collection('signatures').doc(padSeq(sig.seq)), sig, { merge: true });
    }

    for (const c of input.claimIndexDelta) {
      const key = `${c.boot_id}_${padSeq(c.claim_seq)}`;
      batch.set(nodeRef.collection('claim_index').doc(key), c, { merge: true });
    }

    await batch.commit();
  }

  async getNodeTelemetryDetails(nodeId: string) {
    const nodeRef = this.db.collection('nodes').doc(nodeId);
    const [runsSnap, auditSnap, sigsSnap, claimIdxSnap, blobsSnap] = await Promise.all([
      nodeRef.collection('sync_runs').orderBy('server_utc_ms', 'desc').limit(15).get(),
      nodeRef.collection('audit_events').orderBy('seq', 'desc').limit(40).get(),
      nodeRef.collection('signatures').orderBy('seq', 'desc').limit(30).get(),
      nodeRef.collection('claim_index').orderBy('claim_seq', 'desc').limit(50).get(),
      nodeRef.collection('vault_blobs').orderBy('uploaded_at', 'desc').limit(50).get(),
    ]);
    return {
      syncRuns: runsSnap.docs.map((d) => d.data() as SyncRunRecord),
      auditEvents: auditSnap.docs.map((d) => d.data() as AuditEventRecord),
      signatures: sigsSnap.docs.map((d) => d.data() as SignatureRecord),
      claimIndex: claimIdxSnap.docs.map((d) => d.data() as ClaimIndexRecord),
      vaultBlobs: blobsSnap.docs.map((d) => d.data() as VaultBlobRecord),
    };
  }

  async getNodePublicProfileDetails(nodeId: string) {
    const nodeRef = this.db.collection('nodes').doc(nodeId);
    const [sigsSnap, claimsSnap, beaconSnap] = await Promise.all([
      nodeRef.collection('signatures').orderBy('seq', 'desc').limit(30).get(),
      this.db.collection('claims').where('node_id', '==', nodeId).limit(50).get(),
      this.db.collection('beacons').doc(nodeId).get(),
    ]);

    const claims = claimsSnap.docs
      .map((d) => d.data() as VerifiedClaimRecord)
      .sort((a, b) => b.redeemed_at.localeCompare(a.redeemed_at));

    let beacon: BeaconRecord | null = null;
    if (beaconSnap.exists) {
      const b = beaconSnap.data() as Omit<BeaconRecord, 'expires_at'> & {
        expires_at?: Timestamp | string;
      };
      const expMs =
        typeof b.expires_at_ms === 'number'
          ? b.expires_at_ms
          : b.expires_at instanceof Timestamp
            ? b.expires_at.toMillis()
            : Date.parse(String(b.expires_at || ''));
      if (b.visibility_mode === 'public' && expMs > Date.now()) {
        beacon = {
          ...b,
          expires_at: new Date(expMs).toISOString(),
          expires_at_ms: expMs,
        };
      }
    }

    return {
      signatures: sigsSnap.docs.map((d) => d.data() as SignatureRecord),
      claims,
      beacon,
    };
  }

  async getVaultBlob(nodeId: string, origSha256: string): Promise<VaultBlobRecord | null> {
    const snap = await this.db
      .collection('nodes')
      .doc(nodeId)
      .collection('vault_blobs')
      .doc(origSha256)
      .get();
    if (!snap.exists) return null;
    return snap.data() as VaultBlobRecord;
  }

  async saveVaultBlob(nodeId: string, blob: VaultBlobRecord): Promise<void> {
    const nodeRef = this.db.collection('nodes').doc(nodeId);
    const blobRef = nodeRef.collection('vault_blobs').doc(blob.orig_sha256);
    await this.db.runTransaction(async (tx) => {
      const [nodeSnap, existingBlob] = await Promise.all([tx.get(nodeRef), tx.get(blobRef)]);
      tx.set(blobRef, blob);
      if (!existingBlob.exists && nodeSnap.exists) {
        const node = nodeSnap.data() as NodeRecord;
        tx.set(
          nodeRef,
          {
            backup_blob_count: (node.backup_blob_count || 0) + 1,
            backup_total_bytes: (node.backup_total_bytes || 0) + blob.ciphertext_bytes,
          },
          { merge: true }
        );
      }
    });
  }

  async upsertBeacon(beacon: BeaconRecord): Promise<void> {
    await this.db
      .collection('beacons')
      .doc(beacon.node_id)
      .set({
        ...beacon,
        expires_at: Timestamp.fromMillis(beacon.expires_at_ms),
      });
  }

  async deleteBeacon(nodeId: string): Promise<void> {
    await this.db.collection('beacons').doc(nodeId).delete();
  }

  async listActivePublicBeacons(nowMs = Date.now()): Promise<BeaconRecord[]> {
    const snap = await this.db
      .collection('beacons')
      .where('visibility_mode', '==', 'public')
      .limit(200)
      .get();

    const active: BeaconRecord[] = [];
    for (const doc of snap.docs) {
      const raw = doc.data() as Omit<BeaconRecord, 'expires_at'> & {
        expires_at?: Timestamp | string;
      };
      const expMs =
        typeof raw.expires_at_ms === 'number'
          ? raw.expires_at_ms
          : raw.expires_at instanceof Timestamp
            ? raw.expires_at.toMillis()
            : Date.parse(String(raw.expires_at || ''));
      if (expMs > nowMs) {
        active.push({
          ...raw,
          expires_at: new Date(expMs).toISOString(),
          expires_at_ms: expMs,
        });
      }
    }
    return active;
  }

  async findClaimIndexEntry(
    nodeId: string,
    bootId: number,
    claimSeq: number
  ): Promise<ClaimIndexRecord | null> {
    const key = `${bootId}_${padSeq(claimSeq)}`;
    const snap = await this.db
      .collection('nodes')
      .doc(nodeId)
      .collection('claim_index')
      .doc(key)
      .get();
    if (!snap.exists) return null;
    return snap.data() as ClaimIndexRecord;
  }

  async getClaim(claimHash: string): Promise<VerifiedClaimRecord | null> {
    const snap = await this.db.collection('claims').doc(claimHash).get();
    if (!snap.exists) return null;
    return snap.data() as VerifiedClaimRecord;
  }

  async recordVerifiedClaim(
    claim: VerifiedClaimRecord
  ): Promise<{ firstRedemption: boolean; record: VerifiedClaimRecord }> {
    const claimRef = this.db.collection('claims').doc(claim.claim_hash);
    const nodeRef = this.db.collection('nodes').doc(claim.node_id);

    return this.db.runTransaction(async (tx) => {
      const existingSnap = await tx.get(claimRef);
      if (existingSnap.exists) {
        const existing = existingSnap.data() as VerifiedClaimRecord;
        // Allow binding a firebase_uid once if previously redeemed anonymously
        if (!existing.firebase_uid && claim.firebase_uid) {
          const updated: VerifiedClaimRecord = {
            ...existing,
            firebase_uid: claim.firebase_uid,
            claimer_handle: existing.claimer_handle || claim.claimer_handle,
          };
          tx.set(claimRef, updated, { merge: true });
          return { firstRedemption: false, record: updated };
        }
        return { firstRedemption: false, record: existing };
      }

      const nodeSnap = await tx.get(nodeRef);
      tx.set(claimRef, claim);
      if (nodeSnap.exists) {
        const node = nodeSnap.data() as NodeRecord;
        tx.set(
          nodeRef,
          { verified_claims_count: (node.verified_claims_count || 0) + 1 },
          { merge: true }
        );
      }
      return { firstRedemption: true, record: claim };
    });
  }

  async listClaimsByFirebaseUid(uid: string): Promise<VerifiedClaimRecord[]> {
    const snap = await this.db
      .collection('claims')
      .where('firebase_uid', '==', uid)
      .limit(100)
      .get();
    return snap.docs
      .map((d) => d.data() as VerifiedClaimRecord)
      .sort((a, b) => b.redeemed_at.localeCompare(a.redeemed_at));
  }

  async getLeaderboard(): Promise<{ hunters: LeaderboardHunter[]; nodes: LeaderboardNode[] }> {
    const [claimsSnap, nodesSnap] = await Promise.all([
      this.db.collection('claims').limit(500).get(),
      this.db.collection('nodes').limit(100).get(),
    ]);

    const hunterMap = new Map<
      string,
      { handle: string; solves: number; nodes: Set<string>; latest: string }
    >();

    for (const doc of claimsSnap.docs) {
      const c = doc.data() as VerifiedClaimRecord;
      const displayHandle = c.claimer_handle || `anon_${c.handle_hash.slice(0, 6)}`;
      const key = displayHandle.toLowerCase();
      const entry = hunterMap.get(key) || {
        handle: displayHandle,
        solves: 0,
        nodes: new Set<string>(),
        latest: c.redeemed_at,
      };
      entry.solves += 1;
      entry.nodes.add(c.node_id);
      if (c.redeemed_at > entry.latest) entry.latest = c.redeemed_at;
      hunterMap.set(key, entry);
    }

    const hunters: LeaderboardHunter[] = Array.from(hunterMap.values())
      .map((h) => ({
        handle: h.handle,
        solves: h.solves,
        unique_nodes: h.nodes.size,
        latest_redeemed_at: h.latest,
      }))
      .sort((a, b) => b.solves - a.solves || b.unique_nodes - a.unique_nodes)
      .slice(0, 50);

    const nodes: LeaderboardNode[] = nodesSnap.docs
      .map((d) => d.data() as NodeRecord)
      .map((n) => ({
        node_id: n.node_id,
        node_handle: n.node_handle,
        hw_model: n.hw_model,
        verified_claims_count: n.verified_claims_count || 0,
        reported_ctf_solves: n.latest_stats?.ctf_solves || 0,
        vault_files: n.latest_stats?.vault_files || 0,
        last_sync_at: n.last_sync_at,
      }))
      .sort(
        (a, b) =>
          b.verified_claims_count - a.verified_claims_count ||
          b.reported_ctf_solves - a.reported_ctf_solves
      )
      .slice(0, 50);

    return { hunters, nodes };
  }
}

/**
 * In-memory HubRepository for fast, deterministic unit & integration tests.
 */
export class InMemoryHubRepository implements HubRepository {
  public readonly nodes = new Map<string, NodeRecord>();
  public readonly syncRuns = new Map<string, SyncRunRecord[]>();
  public readonly auditEvents = new Map<string, Map<number, AuditEventRecord>>();
  public readonly signatures = new Map<string, Map<number, SignatureRecord>>();
  public readonly claimIndexes = new Map<string, Map<string, ClaimIndexRecord>>();
  public readonly vaultBlobs = new Map<string, Map<string, VaultBlobRecord>>();
  public readonly claims = new Map<string, VerifiedClaimRecord>();
  public readonly beacons = new Map<string, BeaconRecord>();
  private readonly nonces = new Map<string, number>();
  private readonly testTokens = new Map<string, VerifiedFirebaseUser>();

  registerTestToken(token: string, user: VerifiedFirebaseUser): void {
    this.testTokens.set(token, user);
  }

  async verifyFirebaseIdToken(idToken: string): Promise<VerifiedFirebaseUser | null> {
    return this.testTokens.get(idToken) ?? null;
  }

  async consumeReplayNonce(nodeId: string, nonce: string, ttlSeconds: number): Promise<boolean> {
    const nowMs = Date.now();
    for (const [k, exp] of this.nonces.entries()) {
      if (exp <= nowMs) this.nonces.delete(k);
    }
    const key = `${nodeId}_${nonce}`;
    if (this.nonces.has(key)) return false;
    this.nonces.set(key, nowMs + ttlSeconds * 1000);
    return true;
  }

  async getNode(nodeId: string): Promise<NodeRecord | null> {
    return this.nodes.get(nodeId) ?? null;
  }

  async findNodeByIdHash(nodeIdHash: string): Promise<NodeRecord | null> {
    for (const n of this.nodes.values()) {
      if (n.node_id_hash === nodeIdHash) return n;
    }
    return null;
  }

  async listPublicNodes(limit = 50): Promise<NodeRecord[]> {
    return Array.from(this.nodes.values())
      .sort((a, b) => (b.verified_claims_count || 0) - (a.verified_claims_count || 0))
      .slice(0, limit);
  }

  async listNodesByOwner(ownerUid: string): Promise<NodeRecord[]> {
    return Array.from(this.nodes.values()).filter((n) => n.owner_uid === ownerUid);
  }

  async upsertNodeRegistration(node: NodeRecord): Promise<void> {
    const existing = this.nodes.get(node.node_id);
    this.nodes.set(node.node_id, existing ? { ...existing, ...node } : { ...node });
  }

  async updateNodeOwnerFields(
    nodeId: string,
    patch: Partial<Pick<NodeRecord, 'owner_uid' | 'node_handle' | 'bio' | 'status_label'>>
  ): Promise<NodeRecord | null> {
    const existing = this.nodes.get(nodeId);
    if (!existing) return null;
    const updated = { ...existing, ...patch };
    this.nodes.set(nodeId, updated);
    return updated;
  }

  async ingestTelemetry(input: TelemetryIngestInput): Promise<void> {
    const node = this.nodes.get(input.nodeId);
    if (node) {
      node.last_sync_at = new Date(input.clockAnchor.server_utc_ms).toISOString();
      node.last_audit_seq = input.lastAuditSeq;
      node.last_audit_hash = input.lastAuditHash;
      node.latest_stats = input.stats;
      node.clock_anchor = input.clockAnchor;
    }

    const runs = this.syncRuns.get(input.nodeId) || [];
    runs.unshift(input.syncRun);
    this.syncRuns.set(input.nodeId, runs);

    const audits = this.auditEvents.get(input.nodeId) || new Map<number, AuditEventRecord>();
    for (const ev of input.auditDelta) audits.set(ev.seq, ev);
    this.auditEvents.set(input.nodeId, audits);

    const sigs = this.signatures.get(input.nodeId) || new Map<number, SignatureRecord>();
    for (const s of input.signaturesDelta) sigs.set(s.seq, s);
    this.signatures.set(input.nodeId, sigs);

    const cidx = this.claimIndexes.get(input.nodeId) || new Map<string, ClaimIndexRecord>();
    for (const c of input.claimIndexDelta) cidx.set(`${c.boot_id}_${c.claim_seq}`, c);
    this.claimIndexes.set(input.nodeId, cidx);
  }

  async getNodeTelemetryDetails(nodeId: string) {
    return {
      syncRuns: this.syncRuns.get(nodeId) || [],
      auditEvents: Array.from(this.auditEvents.get(nodeId)?.values() || []).sort((a, b) => b.seq - a.seq),
      signatures: Array.from(this.signatures.get(nodeId)?.values() || []).sort((a, b) => b.seq - a.seq),
      claimIndex: Array.from(this.claimIndexes.get(nodeId)?.values() || []).sort(
        (a, b) => b.claim_seq - a.claim_seq
      ),
      vaultBlobs: Array.from(this.vaultBlobs.get(nodeId)?.values() || []).sort((a, b) =>
        b.uploaded_at.localeCompare(a.uploaded_at)
      ),
    };
  }

  async getNodePublicProfileDetails(nodeId: string) {
    const beacon = this.beacons.get(nodeId) ?? null;
    const activeBeacon =
      beacon && beacon.visibility_mode === 'public' && beacon.expires_at_ms > Date.now()
        ? beacon
        : null;
    return {
      signatures: Array.from(this.signatures.get(nodeId)?.values() || []).sort((a, b) => b.seq - a.seq),
      claims: Array.from(this.claims.values())
        .filter((c) => c.node_id === nodeId)
        .sort((a, b) => b.redeemed_at.localeCompare(a.redeemed_at)),
      beacon: activeBeacon,
    };
  }

  async getVaultBlob(nodeId: string, origSha256: string): Promise<VaultBlobRecord | null> {
    return this.vaultBlobs.get(nodeId)?.get(origSha256) ?? null;
  }

  async saveVaultBlob(nodeId: string, blob: VaultBlobRecord): Promise<void> {
    const map = this.vaultBlobs.get(nodeId) || new Map<string, VaultBlobRecord>();
    const existed = map.has(blob.orig_sha256);
    map.set(blob.orig_sha256, blob);
    this.vaultBlobs.set(nodeId, map);
    const node = this.nodes.get(nodeId);
    if (node && !existed) {
      node.backup_blob_count += 1;
      node.backup_total_bytes += blob.ciphertext_bytes;
    }
  }

  async upsertBeacon(beacon: BeaconRecord): Promise<void> {
    this.beacons.set(beacon.node_id, { ...beacon });
  }

  async deleteBeacon(nodeId: string): Promise<void> {
    this.beacons.delete(nodeId);
  }

  async listActivePublicBeacons(nowMs = Date.now()): Promise<BeaconRecord[]> {
    return Array.from(this.beacons.values()).filter(
      (b) => b.visibility_mode === 'public' && b.expires_at_ms > nowMs
    );
  }

  async findClaimIndexEntry(
    nodeId: string,
    bootId: number,
    claimSeq: number
  ): Promise<ClaimIndexRecord | null> {
    return this.claimIndexes.get(nodeId)?.get(`${bootId}_${claimSeq}`) ?? null;
  }

  async getClaim(claimHash: string): Promise<VerifiedClaimRecord | null> {
    return this.claims.get(claimHash) ?? null;
  }

  async recordVerifiedClaim(
    claim: VerifiedClaimRecord
  ): Promise<{ firstRedemption: boolean; record: VerifiedClaimRecord }> {
    const existing = this.claims.get(claim.claim_hash);
    if (existing) {
      if (!existing.firebase_uid && claim.firebase_uid) {
        const updated = {
          ...existing,
          firebase_uid: claim.firebase_uid,
          claimer_handle: existing.claimer_handle || claim.claimer_handle,
        };
        this.claims.set(claim.claim_hash, updated);
        return { firstRedemption: false, record: updated };
      }
      return { firstRedemption: false, record: existing };
    }
    this.claims.set(claim.claim_hash, { ...claim });
    const node = this.nodes.get(claim.node_id);
    if (node) {
      node.verified_claims_count += 1;
    }
    return { firstRedemption: true, record: { ...claim } };
  }

  async listClaimsByFirebaseUid(uid: string): Promise<VerifiedClaimRecord[]> {
    return Array.from(this.claims.values())
      .filter((c) => c.firebase_uid === uid)
      .sort((a, b) => b.redeemed_at.localeCompare(a.redeemed_at));
  }

  async getLeaderboard(): Promise<{ hunters: LeaderboardHunter[]; nodes: LeaderboardNode[] }> {
    const hunterMap = new Map<
      string,
      { handle: string; solves: number; nodes: Set<string>; latest: string }
    >();
    for (const c of this.claims.values()) {
      const displayHandle = c.claimer_handle || `anon_${c.handle_hash.slice(0, 6)}`;
      const key = displayHandle.toLowerCase();
      const entry = hunterMap.get(key) || {
        handle: displayHandle,
        solves: 0,
        nodes: new Set<string>(),
        latest: c.redeemed_at,
      };
      entry.solves += 1;
      entry.nodes.add(c.node_id);
      if (c.redeemed_at > entry.latest) entry.latest = c.redeemed_at;
      hunterMap.set(key, entry);
    }

    const hunters: LeaderboardHunter[] = Array.from(hunterMap.values())
      .map((h) => ({
        handle: h.handle,
        solves: h.solves,
        unique_nodes: h.nodes.size,
        latest_redeemed_at: h.latest,
      }))
      .sort((a, b) => b.solves - a.solves || b.unique_nodes - a.unique_nodes);

    const nodes: LeaderboardNode[] = Array.from(this.nodes.values())
      .map((n) => ({
        node_id: n.node_id,
        node_handle: n.node_handle,
        hw_model: n.hw_model,
        verified_claims_count: n.verified_claims_count,
        reported_ctf_solves: n.latest_stats.ctf_solves,
        vault_files: n.latest_stats.vault_files,
        last_sync_at: n.last_sync_at,
      }))
      .sort(
        (a, b) =>
          b.verified_claims_count - a.verified_claims_count ||
          b.reported_ctf_solves - a.reported_ctf_solves
      );

    return { hunters, nodes };
  }
}
