import crypto from 'node:crypto';
import { NODE_ID_REGEX, SHA256_HEX_REGEX } from './crypto.js';

export interface BlobUploadInitParams {
  nodeId: string;
  origSha256: string;
  filenameHash: string;
  origSize: number;
  ciphertextBytes: number;
  chunkSize: number;
  chunkCount: number;
  rawHeader: Buffer;
  headerB64: string;
}

export interface BlobUploadSessionState {
  uploadId: string;
  nodeId: string;
  origSha256: string;
  filenameHash: string;
  origSize: number;
  ciphertextBytes: number;
  chunkSize: number;
  chunkCount: number;
  headerB64: string;
  totalBytes: number;
  receivedChunks: number;
  receivedCiphertextBytes: number;
  createdAtMs: number;
}

export interface DriveStorageBackend {
  isConfigured(): boolean;
  initUpload(params: BlobUploadInitParams): Promise<{ uploadId: string }>;
  appendChunk(
    uploadId: string,
    nodeId: string,
    chunkIndex: number,
    chunkBytes: Buffer
  ): Promise<{ receivedIndex: number; nextIndex: number }>;
  completeUpload(
    uploadId: string,
    nodeId: string,
    expectedSha256: string,
    expectedChunkCount: number,
    expectedCiphertextBytes: number
  ): Promise<{ driveFileId: string; session: BlobUploadSessionState }>;
}

const DRIVE_GRANULARITY = 256 * 1024; // Google Drive resumable upload requires 256 KiB multiples for non-final chunks
const SESSION_TTL_MS = 30 * 60 * 1000;

interface InternalDriveSession {
  meta: BlobUploadSessionState;
  resumableUri: string;
  uploadedOffset: number;
  pendingBuffer: Buffer;
}

export interface DriveOAuthConfig {
  clientId: string;
  clientSecret: string;
  refreshToken: string;
  rootFolderId: string;
}

export function readDriveOAuthConfigFromEnv(): DriveOAuthConfig | null {
  const clientId = process.env.GDRIVE_CLIENT_ID?.trim() || '';
  const clientSecret = process.env.GDRIVE_CLIENT_SECRET?.trim() || '';
  const refreshToken = process.env.GDRIVE_REFRESH_TOKEN?.trim() || '';
  const rootFolderId = process.env.GDRIVE_ROOT_FOLDER_ID?.trim() || '';
  if (!clientId || !clientSecret || !refreshToken || !rootFolderId) {
    return null;
  }
  return { clientId, clientSecret, refreshToken, rootFolderId };
}

/**
 * Streams opaque client-side AES-256-GCM .r00tenc blobs directly to the centralized
 * 1 TB Google Drive backend via OAuth 2.0 refresh token & Drive v3 Resumable Uploads.
 */
export class GoogleDriveOAuthStorage implements DriveStorageBackend {
  private accessToken: string | null = null;
  private accessTokenExpiresAt = 0;
  private readonly folderCache = new Map<string, string>();
  private readonly sessions = new Map<string, InternalDriveSession>();

  isConfigured(): boolean {
    return readDriveOAuthConfigFromEnv() !== null;
  }

  private cleanupExpiredSessions(): void {
    const now = Date.now();
    for (const [id, sess] of this.sessions.entries()) {
      if (now - sess.meta.createdAtMs > SESSION_TTL_MS) {
        this.sessions.delete(id);
      }
    }
  }

  private async getAccessToken(cfg: DriveOAuthConfig): Promise<string> {
    if (this.accessToken && Date.now() < this.accessTokenExpiresAt - 60_000) {
      return this.accessToken;
    }

    const body = new URLSearchParams({
      client_id: cfg.clientId,
      client_secret: cfg.clientSecret,
      refresh_token: cfg.refreshToken,
      grant_type: 'refresh_token',
    });

    const resp = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });

    const data = (await resp.json().catch(() => ({}))) as {
      access_token?: string;
      expires_in?: number;
      error_description?: string;
      error?: string;
    };

    if (!resp.ok || !data.access_token) {
      throw new Error(
        `Google Drive OAuth token refresh failed (${resp.status}): ${data.error_description || data.error || 'unknown error'}`
      );
    }

    this.accessToken = data.access_token;
    this.accessTokenExpiresAt = Date.now() + (data.expires_in ?? 3600) * 1000;
    return this.accessToken;
  }

  private async ensureNodeFolder(cfg: DriveOAuthConfig, token: string, nodeId: string): Promise<string> {
    if (!NODE_ID_REGEX.test(nodeId)) {
      throw new Error('Invalid node_id for Google Drive folder.');
    }
    const cached = this.folderCache.get(nodeId);
    if (cached) {
      return cached;
    }

    const safeParent = cfg.rootFolderId.replace(/[^A-Za-z0-9_-]/g, '');
    const query = `name='${nodeId}' and '${safeParent}' in parents and mimeType='application/vnd.google-apps.folder' and trashed=false`;
    const listUrl = new URL('https://www.googleapis.com/drive/v3/files');
    listUrl.searchParams.set('q', query);
    listUrl.searchParams.set('fields', 'files(id,name)');
    listUrl.searchParams.set('pageSize', '1');

    const listResp = await fetch(listUrl, {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (!listResp.ok) {
      throw new Error(`Google Drive folder lookup failed (${listResp.status}).`);
    }
    const listData = (await listResp.json()) as { files?: Array<{ id: string }> };
    if (listData.files && listData.files.length > 0 && listData.files[0].id) {
      this.folderCache.set(nodeId, listData.files[0].id);
      return listData.files[0].id;
    }

    const createResp = await fetch('https://www.googleapis.com/drive/v3/files?fields=id', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        name: nodeId,
        mimeType: 'application/vnd.google-apps.folder',
        parents: [cfg.rootFolderId],
      }),
    });
    if (!createResp.ok) {
      throw new Error(`Google Drive folder creation failed (${createResp.status}).`);
    }
    const created = (await createResp.json()) as { id?: string };
    if (!created.id) {
      throw new Error('Google Drive folder creation returned no id.');
    }
    this.folderCache.set(nodeId, created.id);
    return created.id;
  }

  async initUpload(params: BlobUploadInitParams): Promise<{ uploadId: string }> {
    this.cleanupExpiredSessions();
    const cfg = readDriveOAuthConfigFromEnv();
    if (!cfg) {
      throw new Error(
        'Google Drive backup credentials are not configured (set GDRIVE_CLIENT_ID, GDRIVE_CLIENT_SECRET, GDRIVE_REFRESH_TOKEN, GDRIVE_ROOT_FOLDER_ID).'
      );
    }
    if (!SHA256_HEX_REGEX.test(params.origSha256)) {
      throw new Error('Invalid orig_sha256.');
    }

    const token = await this.getAccessToken(cfg);
    const folderId = await this.ensureNodeFolder(cfg, token, params.nodeId);
    const totalBytes = params.rawHeader.length + params.ciphertextBytes;

    const initResp = await fetch(
      'https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&fields=id',
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json; charset=UTF-8',
          'X-Upload-Content-Type': 'application/octet-stream',
          'X-Upload-Content-Length': String(totalBytes),
        },
        body: JSON.stringify({
          name: `${params.origSha256}.r00tenc`,
          parents: [folderId],
          mimeType: 'application/octet-stream',
          appProperties: {
            r00tstash_node_id: params.nodeId,
            r00tstash_orig_sha256: params.origSha256,
            r00tstash_filename_hash: params.filenameHash,
          },
        }),
      }
    );

    if (!initResp.ok) {
      throw new Error(`Google Drive resumable upload init failed (${initResp.status}).`);
    }

    const resumableUri = initResp.headers.get('location');
    if (!resumableUri) {
      throw new Error('Google Drive resumable upload init missing Location header.');
    }

    const uploadId = `upl_${crypto.randomBytes(12).toString('hex')}`;
    this.sessions.set(uploadId, {
      meta: {
        uploadId,
        nodeId: params.nodeId,
        origSha256: params.origSha256,
        filenameHash: params.filenameHash,
        origSize: params.origSize,
        ciphertextBytes: params.ciphertextBytes,
        chunkSize: params.chunkSize,
        chunkCount: params.chunkCount,
        headerB64: params.headerB64,
        totalBytes,
        receivedChunks: 0,
        receivedCiphertextBytes: 0,
        createdAtMs: Date.now(),
      },
      resumableUri,
      uploadedOffset: 0,
      // Prepend the 48-byte AEAD header so the Drive .r00tenc file is self-describing for offline recovery
      pendingBuffer: Buffer.from(params.rawHeader),
    });

    return { uploadId };
  }

  private async flushFullBlocks(sess: InternalDriveSession): Promise<void> {
    // Keep at least 1 byte for final range if we're near totalBytes; flush only full 256 KiB multiples
    // strictly before the final byte so completeUpload always gets the Drive file metadata response.
    const maxFlushable = Math.min(
      sess.pendingBuffer.length,
      Math.max(0, sess.meta.totalBytes - sess.uploadedOffset - 1)
    );
    const flushLen = Math.floor(maxFlushable / DRIVE_GRANULARITY) * DRIVE_GRANULARITY;
    if (flushLen <= 0) {
      return;
    }

    const slice = sess.pendingBuffer.subarray(0, flushLen);
    const rangeStart = sess.uploadedOffset;
    const rangeEnd = rangeStart + flushLen - 1;

    const resp = await fetch(sess.resumableUri, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/octet-stream',
        'Content-Length': String(flushLen),
        'Content-Range': `bytes ${rangeStart}-${rangeEnd}/${sess.meta.totalBytes}`,
      },
      body: new Uint8Array(slice),
    });

    if (resp.status !== 308 && !resp.ok) {
      throw new Error(`Google Drive chunk upload failed (${resp.status}).`);
    }

    sess.uploadedOffset += flushLen;
    sess.pendingBuffer = Buffer.from(sess.pendingBuffer.subarray(flushLen));
  }

  async appendChunk(
    uploadId: string,
    nodeId: string,
    chunkIndex: number,
    chunkBytes: Buffer
  ): Promise<{ receivedIndex: number; nextIndex: number }> {
    const sess = this.sessions.get(uploadId);
    if (!sess || sess.meta.nodeId !== nodeId) {
      const err = new Error('Upload session not found.');
      (err as Error & { statusCode?: number }).statusCode = 404;
      throw err;
    }
    if (chunkIndex !== sess.meta.receivedChunks) {
      const err = new Error(
        `Out-of-order chunk index ${chunkIndex}; expected ${sess.meta.receivedChunks}.`
      );
      (err as Error & { statusCode?: number }).statusCode = 409;
      throw err;
    }
    if (sess.meta.receivedChunks >= sess.meta.chunkCount) {
      const err = new Error('Chunk count exceeded expected chunk_count.');
      (err as Error & { statusCode?: number }).statusCode = 400;
      throw err;
    }

    sess.pendingBuffer = Buffer.concat([sess.pendingBuffer, chunkBytes]);
    sess.meta.receivedChunks += 1;
    sess.meta.receivedCiphertextBytes += chunkBytes.length;

    await this.flushFullBlocks(sess);

    return {
      receivedIndex: chunkIndex,
      nextIndex: sess.meta.receivedChunks,
    };
  }

  async completeUpload(
    uploadId: string,
    nodeId: string,
    expectedSha256: string,
    expectedChunkCount: number,
    expectedCiphertextBytes: number
  ): Promise<{ driveFileId: string; session: BlobUploadSessionState }> {
    const sess = this.sessions.get(uploadId);
    if (!sess || sess.meta.nodeId !== nodeId) {
      const err = new Error('Upload session not found.');
      (err as Error & { statusCode?: number }).statusCode = 404;
      throw err;
    }

    if (
      sess.meta.origSha256 !== expectedSha256 ||
      sess.meta.receivedChunks !== expectedChunkCount ||
      sess.meta.receivedCiphertextBytes !== expectedCiphertextBytes
    ) {
      const err = new Error('Blob completion metadata mismatch (chunk count or byte size).');
      (err as Error & { statusCode?: number }).statusCode = 400;
      throw err;
    }

    const remaining = sess.pendingBuffer;
    const rangeStart = sess.uploadedOffset;
    const rangeEnd = rangeStart + remaining.length - 1;
    if (rangeEnd + 1 !== sess.meta.totalBytes) {
      const err = new Error('Final byte range does not match declared blob size.');
      (err as Error & { statusCode?: number }).statusCode = 400;
      throw err;
    }

    const resp = await fetch(sess.resumableUri, {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/octet-stream',
        'Content-Length': String(remaining.length),
        'Content-Range': `bytes ${rangeStart}-${rangeEnd}/${sess.meta.totalBytes}`,
      },
      body: new Uint8Array(remaining),
    });

    if (!resp.ok) {
      throw new Error(`Google Drive finalize upload failed (${resp.status}).`);
    }

    const data = (await resp.json().catch(() => ({}))) as { id?: string };
    if (!data.id) {
      throw new Error('Google Drive finalize response missing file id.');
    }

    const sessionCopy = { ...sess.meta };
    this.sessions.delete(uploadId);
    return { driveFileId: data.id, session: sessionCopy };
  }
}

/**
 * In-memory Drive backend for deterministic unit/integration tests without live OAuth calls.
 */
export class InMemoryDriveStorage implements DriveStorageBackend {
  private readonly sessions = new Map<
    string,
    { meta: BlobUploadSessionState; chunks: Buffer[] }
  >();
  public readonly storedFiles = new Map<string, { nodeId: string; origSha256: string; bytes: Buffer }>();

  isConfigured(): boolean {
    return true;
  }

  async initUpload(params: BlobUploadInitParams): Promise<{ uploadId: string }> {
    const uploadId = `upl_test_${crypto.randomBytes(6).toString('hex')}`;
    this.sessions.set(uploadId, {
      meta: {
        uploadId,
        nodeId: params.nodeId,
        origSha256: params.origSha256,
        filenameHash: params.filenameHash,
        origSize: params.origSize,
        ciphertextBytes: params.ciphertextBytes,
        chunkSize: params.chunkSize,
        chunkCount: params.chunkCount,
        headerB64: params.headerB64,
        totalBytes: params.rawHeader.length + params.ciphertextBytes,
        receivedChunks: 0,
        receivedCiphertextBytes: 0,
        createdAtMs: Date.now(),
      },
      chunks: [Buffer.from(params.rawHeader)],
    });
    return { uploadId };
  }

  async appendChunk(
    uploadId: string,
    nodeId: string,
    chunkIndex: number,
    chunkBytes: Buffer
  ): Promise<{ receivedIndex: number; nextIndex: number }> {
    const sess = this.sessions.get(uploadId);
    if (!sess || sess.meta.nodeId !== nodeId) {
      const err = new Error('Upload session not found.');
      (err as Error & { statusCode?: number }).statusCode = 404;
      throw err;
    }
    if (chunkIndex !== sess.meta.receivedChunks) {
      const err = new Error(`Out-of-order chunk ${chunkIndex}; expected ${sess.meta.receivedChunks}.`);
      (err as Error & { statusCode?: number }).statusCode = 409;
      throw err;
    }
    sess.chunks.push(Buffer.from(chunkBytes));
    sess.meta.receivedChunks += 1;
    sess.meta.receivedCiphertextBytes += chunkBytes.length;
    return { receivedIndex: chunkIndex, nextIndex: sess.meta.receivedChunks };
  }

  async completeUpload(
    uploadId: string,
    nodeId: string,
    expectedSha256: string,
    expectedChunkCount: number,
    expectedCiphertextBytes: number
  ): Promise<{ driveFileId: string; session: BlobUploadSessionState }> {
    const sess = this.sessions.get(uploadId);
    if (!sess || sess.meta.nodeId !== nodeId) {
      const err = new Error('Upload session not found.');
      (err as Error & { statusCode?: number }).statusCode = 404;
      throw err;
    }
    if (
      sess.meta.origSha256 !== expectedSha256 ||
      sess.meta.receivedChunks !== expectedChunkCount ||
      sess.meta.receivedCiphertextBytes !== expectedCiphertextBytes
    ) {
      const err = new Error('Blob completion metadata mismatch.');
      (err as Error & { statusCode?: number }).statusCode = 400;
      throw err;
    }
    const driveFileId = `gdrive_${crypto.randomBytes(8).toString('hex')}`;
    this.storedFiles.set(driveFileId, {
      nodeId,
      origSha256: expectedSha256,
      bytes: Buffer.concat(sess.chunks),
    });
    const sessionCopy = { ...sess.meta };
    this.sessions.delete(uploadId);
    return { driveFileId, session: sessionCopy };
  }
}
