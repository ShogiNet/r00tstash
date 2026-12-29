import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

export const VAULT_AEAD_MAGIC = 'R00T';
export const VAULT_AEAD_VERSION = 0x02;
export const VAULT_AEAD_HEADER_BYTES = 48;
export const VAULT_AEAD_TAG_BYTES = 16;
export const VAULT_AEAD_NONCE_BYTES = 12;
export const VAULT_AEAD_AAD_BYTES = 52;
export const VAULT_HKDF_INFO_PREFIX = 'r00tstash-v2-blob';

const CROCKFORD_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

const CROCKFORD_DECODE_MAP: Record<string, number> = (() => {
  const map: Record<string, number> = {};
  for (let i = 0; i < CROCKFORD_ALPHABET.length; i++) {
    map[CROCKFORD_ALPHABET[i]!] = i;
  }
  // Standard Crockford ambiguity aliases
  map['O'] = 0;
  map['I'] = 1;
  map['L'] = 1;
  return map;
})();

export interface ParsedRecoveryKey {
  masterKey: Buffer;
  checksumHex: string;
  embeddedNodeId?: string;
}

export interface VaultV2Header {
  version: number;
  salt: Buffer;
  ivPrefix: Buffer;
  chunkSize: number;
  origSize: bigint;
  flags: Buffer;
  rawHeader: Buffer;
}

export interface DecryptionBufferResult {
  plaintext: Buffer;
  header: VaultV2Header;
  chunkCount: number;
  sha256: string;
}

export interface DecryptionFileResult {
  header: VaultV2Header;
  chunkCount: number;
  bytesWritten: bigint;
  sha256: string;
}

/**
 * Encodes bytes to Crockford Base32 matching firmware NvsVault::encodeCrockfordBase32().
 */
export function encodeCrockfordBase32(data: Buffer): string {
  let out = '';
  let buffer = 0;
  let bits = 0;
  for (let i = 0; i < data.length; i++) {
    buffer = (buffer << 8) | data[i]!;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += CROCKFORD_ALPHABET[(buffer >> bits) & 0x1f]!;
    }
  }
  if (bits > 0) {
    out += CROCKFORD_ALPHABET[(buffer << (5 - bits)) & 0x1f]!;
  }
  return out;
}

/**
 * Decodes Crockford Base32 matching firmware NvsVault::encodeCrockfordBase32().
 * Ignores hyphens and whitespace, accepts lowercase, normalizes O->0 and I/L->1,
 * and strictly rejects invalid characters or non-zero trailing padding bits.
 */
export function decodeCrockfordBase32(input: string): Buffer {
  const bytes: number[] = [];
  let buffer = 0;
  let bits = 0;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    if (ch === '-' || ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
      continue;
    }
    const upper = ch.toUpperCase();
    const val = CROCKFORD_DECODE_MAP[upper];
    if (val === undefined) {
      throw new Error(`Invalid Crockford Base32 character '${ch}' at index ${i}`);
    }
    buffer = (buffer << 5) | val;
    bits += 5;
    while (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >> bits) & 0xff);
    }
  }

  if (bits > 0) {
    const mask = (1 << bits) - 1;
    if ((buffer & mask) !== 0) {
      throw new Error('Invalid Crockford Base32 input: non-zero trailing padding bits');
    }
  }

  return Buffer.from(bytes);
}

/**
 * Computes the 4-character uppercase SHA-256 recovery checksum displayed by the setup wizard.
 */
export function computeRecoveryChecksum(masterKey: Buffer): string {
  return crypto.createHash('sha256').update(masterKey).digest('hex').slice(0, 4).toUpperCase();
}

/**
 * Parses either:
 *  - Full setup-wizard QR payload: R00TBK1:<node_id>:<52-char-b32>:<4-hex-chk>
 *  - Grouped or raw Crockford Base32 256-bit backup_master_key (e.g. XXXX-XXXX-...)
 */
export function parseRecoveryKey(rawInput: string, expectedChecksum?: string): ParsedRecoveryKey {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error('Recovery key must not be empty');
  }

  let b32Part = trimmed;
  let embeddedNodeId: string | undefined;
  let embeddedChecksum: string | undefined;

  if (trimmed.toUpperCase().startsWith('R00TBK1:')) {
    const parts = trimmed.split(':');
    if (parts.length !== 4) {
      throw new Error('Invalid R00TBK1 QR payload format (expected R00TBK1:<node_id>:<base32>:<checksum>)');
    }
    embeddedNodeId = parts[1]!.trim();
    b32Part = parts[2]!.trim();
    embeddedChecksum = parts[3]!.trim().toUpperCase();
    if (!embeddedNodeId) {
      throw new Error('R00TBK1 QR payload is missing node_id');
    }
    if (!/^[0-9A-F]{4}$/.test(embeddedChecksum)) {
      throw new Error(`Invalid 4-hex checksum '${embeddedChecksum}' in R00TBK1 payload`);
    }
  }

  const masterKey = decodeCrockfordBase32(b32Part);
  if (masterKey.length !== 32) {
    throw new Error(
      `Decoded backup_master_key must be exactly 32 bytes (256 bits), got ${masterKey.length} bytes`
    );
  }

  const actualChecksum = computeRecoveryChecksum(masterKey);

  if (embeddedChecksum && embeddedChecksum !== actualChecksum) {
    throw new Error(
      `Recovery key checksum mismatch in R00TBK1 payload (expected ${embeddedChecksum}, computed ${actualChecksum})`
    );
  }

  if (expectedChecksum !== undefined && expectedChecksum.trim() !== '') {
    const normExpected = expectedChecksum.trim().toUpperCase();
    if (normExpected !== actualChecksum) {
      throw new Error(
        `Recovery key checksum mismatch (expected ${normExpected}, computed ${actualChecksum})`
      );
    }
  }

  return {
    masterKey,
    checksumHex: actualChecksum,
    embeddedNodeId,
  };
}

/**
 * Parses and validates the 48-byte R00T v2 AEAD header produced by firmware sync_client.cpp:
 *   [0..3]   magic "R00T"
 *   [4]      version 0x02
 *   [5..20]  salt (16B)
 *   [21..28] iv_prefix (8B)
 *   [29..32] chunk_size (uint32 BE)
 *   [33..40] orig_size (uint64 BE)
 *   [41..47] reserved flags (7B)
 */
export function parseR00tV2Header(buf: Buffer): VaultV2Header {
  if (buf.length < VAULT_AEAD_HEADER_BYTES) {
    throw new Error(
      `Invalid .r00tenc file: expected at least ${VAULT_AEAD_HEADER_BYTES}-byte header, got ${buf.length} bytes`
    );
  }

  const rawHeader = Buffer.from(buf.subarray(0, VAULT_AEAD_HEADER_BYTES));
  const magic = rawHeader.subarray(0, 4).toString('ascii');
  if (magic !== VAULT_AEAD_MAGIC) {
    throw new Error(`Invalid .r00tenc magic: expected '${VAULT_AEAD_MAGIC}', got '${magic}'`);
  }

  const version = rawHeader[4]!;
  if (version !== VAULT_AEAD_VERSION) {
    throw new Error(`Unsupported .r00tenc version: expected 0x02, got 0x${version.toString(16)}`);
  }

  const salt = Buffer.from(rawHeader.subarray(5, 21));
  const ivPrefix = Buffer.from(rawHeader.subarray(21, 29));
  const chunkSize = rawHeader.readUInt32BE(29);
  const origSize = rawHeader.readBigUInt64BE(33);
  const flags = Buffer.from(rawHeader.subarray(41, 48));

  if (chunkSize === 0) {
    throw new Error('Invalid .r00tenc header: chunk_size must be > 0');
  }

  return {
    version,
    salt,
    ivPrefix,
    chunkSize,
    origSize,
    flags,
    rawHeader,
  };
}

/**
 * Computes chunk count matching firmware computeVaultChunkCount():
 * 0-byte files still produce 1 chunk (16-byte tag authenticating the 48-byte header).
 */
export function computeChunkCount(origSize: bigint, chunkSize: number): number {
  if (chunkSize <= 0) {
    throw new Error('chunkSize must be > 0');
  }
  if (origSize === 0n) {
    return 1;
  }
  const cs = BigInt(chunkSize);
  const count = (origSize + cs - 1n) / cs;
  if (count > 0xffffffffn) {
    throw new Error('File exceeds uint32 chunk index limit');
  }
  return Number(count);
}

/**
 * Derives the per-blob 256-bit DEK via RFC 5869 HKDF-SHA256 matching firmware vault_crypto.cpp:
 *   DEK = HKDF-SHA256(IKM=master_key[32], salt=salt[16], info="r00tstash-v2-blob" || node_id)
 */
export function deriveBlobDek(masterKey: Buffer, salt: Buffer, nodeId: string): Buffer {
  if (masterKey.length !== 32) {
    throw new Error(`masterKey must be 32 bytes, got ${masterKey.length}`);
  }
  if (salt.length !== 16) {
    throw new Error(`salt must be 16 bytes, got ${salt.length}`);
  }
  if (!nodeId || nodeId.trim().length === 0) {
    throw new Error('nodeId is required for HKDF-SHA256 domain separation');
  }
  const info = Buffer.from(VAULT_HKDF_INFO_PREFIX + nodeId, 'utf8');
  return Buffer.from(crypto.hkdfSync('sha256', masterKey, salt, info, 32));
}

export function buildChunkNonce(ivPrefix: Buffer, chunkIndex: number): Buffer {
  const nonce = Buffer.allocUnsafe(VAULT_AEAD_NONCE_BYTES);
  ivPrefix.copy(nonce, 0, 0, 8);
  nonce.writeUInt32BE(chunkIndex >>> 0, 8);
  return nonce;
}

export function buildChunkAad(rawHeader: Buffer, chunkIndex: number): Buffer {
  const aad = Buffer.allocUnsafe(VAULT_AEAD_AAD_BYTES);
  rawHeader.copy(aad, 0, 0, VAULT_AEAD_HEADER_BYTES);
  aad.writeUInt32BE(chunkIndex >>> 0, VAULT_AEAD_HEADER_BYTES);
  return aad;
}

/**
 * Decrypts a single AES-256-GCM chunk with the exact 96-bit nonce and 52-byte AAD.
 */
export function decryptChunk(
  dek: Buffer,
  header: VaultV2Header,
  chunkIndex: number,
  ciphertext: Buffer,
  tag: Buffer
): Buffer {
  if (tag.length !== VAULT_AEAD_TAG_BYTES) {
    throw new Error(`Chunk ${chunkIndex}: invalid GCM tag length ${tag.length}`);
  }
  const nonce = buildChunkNonce(header.ivPrefix, chunkIndex);
  const aad = buildChunkAad(header.rawHeader, chunkIndex);

  const decipher = crypto.createDecipheriv('aes-256-gcm', dek, nonce);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);

  try {
    const part1 = decipher.update(ciphertext);
    const part2 = decipher.final();
    return part2.length > 0 ? Buffer.concat([part1, part2]) : part1;
  } catch {
    throw new Error(
      `AES-256-GCM authentication failed at chunk ${chunkIndex} (wrong recovery key, wrong node_id, or tampered/corrupted .r00tenc file)`
    );
  }
}

/**
 * Encrypts a plaintext buffer into the exact 48-byte R00T v2 + chunked AES-256-GCM envelope.
 * Provided for round-trip testing and interoperability verification.
 */
export function encryptR00tEncBuffer(
  plaintext: Buffer,
  masterKey: Buffer,
  nodeId: string,
  opts?: { salt?: Buffer; ivPrefix?: Buffer; chunkSize?: number }
): Buffer {
  const salt = opts?.salt ?? crypto.randomBytes(16);
  const ivPrefix = opts?.ivPrefix ?? crypto.randomBytes(8);
  const chunkSize = opts?.chunkSize ?? 65536;
  if (salt.length !== 16) throw new Error('salt must be 16 bytes');
  if (ivPrefix.length !== 8) throw new Error('ivPrefix must be 8 bytes');
  if (chunkSize <= 0) throw new Error('chunkSize must be > 0');

  const origSize = BigInt(plaintext.length);
  const rawHeader = Buffer.alloc(VAULT_AEAD_HEADER_BYTES, 0);
  rawHeader.write(VAULT_AEAD_MAGIC, 0, 'ascii');
  rawHeader[4] = VAULT_AEAD_VERSION;
  salt.copy(rawHeader, 5);
  ivPrefix.copy(rawHeader, 21);
  rawHeader.writeUInt32BE(chunkSize, 29);
  rawHeader.writeBigUInt64BE(origSize, 33);

  const dek = deriveBlobDek(masterKey, salt, nodeId);
  const chunkCount = computeChunkCount(origSize, chunkSize);
  const parts: Buffer[] = [rawHeader];

  try {
    for (let i = 0; i < chunkCount; i++) {
      const start = i * chunkSize;
      const end = Math.min(start + chunkSize, plaintext.length);
      const slice = start < plaintext.length ? plaintext.subarray(start, end) : Buffer.alloc(0);

      const nonce = buildChunkNonce(ivPrefix, i);
      const aad = buildChunkAad(rawHeader, i);
      const cipher = crypto.createCipheriv('aes-256-gcm', dek, nonce);
      cipher.setAAD(aad);
      const c1 = cipher.update(slice);
      const c2 = cipher.final();
      const tag = cipher.getAuthTag();
      if (c1.length > 0) parts.push(c1);
      if (c2.length > 0) parts.push(c2);
      parts.push(tag);
    }
  } finally {
    dek.fill(0);
  }

  return Buffer.concat(parts);
}

/**
 * Decrypts an in-memory .r00tenc buffer back to the original plaintext.
 */
export function decryptR00tEncBuffer(
  blob: Buffer,
  masterKey: Buffer,
  nodeId: string
): DecryptionBufferResult {
  const header = parseR00tV2Header(blob);
  const chunkCount = computeChunkCount(header.origSize, header.chunkSize);
  const expectedSize =
    BigInt(VAULT_AEAD_HEADER_BYTES) +
    header.origSize +
    BigInt(chunkCount) * BigInt(VAULT_AEAD_TAG_BYTES);

  if (BigInt(blob.length) !== expectedSize) {
    throw new Error(
      `Truncated or corrupted .r00tenc blob: expected ${expectedSize} bytes for ${chunkCount} chunk(s), got ${blob.length} bytes`
    );
  }

  const dek = deriveBlobDek(masterKey, header.salt, nodeId);
  const sha = crypto.createHash('sha256');
  const outChunks: Buffer[] = [];

  try {
    let cursor = VAULT_AEAD_HEADER_BYTES;
    const csBig = BigInt(header.chunkSize);
    for (let i = 0; i < chunkCount; i++) {
      const ptOffset = BigInt(i) * csBig;
      const remaining = header.origSize > ptOffset ? header.origSize - ptOffset : 0n;
      const ptLen = Number(remaining > csBig ? csBig : remaining);

      const ct = blob.subarray(cursor, cursor + ptLen);
      const tag = blob.subarray(cursor + ptLen, cursor + ptLen + VAULT_AEAD_TAG_BYTES);
      cursor += ptLen + VAULT_AEAD_TAG_BYTES;

      const pt = decryptChunk(dek, header, i, ct, tag);
      sha.update(pt);
      if (pt.length > 0) {
        outChunks.push(pt);
      }
    }
  } finally {
    dek.fill(0);
  }

  return {
    plaintext: Buffer.concat(outChunks),
    header,
    chunkCount,
    sha256: sha.digest('hex'),
  };
}

/**
 * Streams a .r00tenc file chunk-by-chunk from disk, verifies every chunk's AES-256-GCM tag,
 * writes to a temporary sibling file, and atomically renames to outputPath ONLY on full verification.
 */
export async function decryptR00tEncFile(
  inputPath: string,
  outputPath: string,
  masterKey: Buffer,
  nodeId: string
): Promise<DecryptionFileResult> {
  const inHandle = await fs.open(inputPath, 'r');
  let dek: Buffer | undefined;
  const tmpPath = `${outputPath}.tmp-${process.pid}-${Date.now()}`;
  let outHandle: fs.FileHandle | undefined;

  try {
    const stat = await inHandle.stat();
    const fileSize = BigInt(stat.size);
    if (fileSize < BigInt(VAULT_AEAD_HEADER_BYTES)) {
      throw new Error(
        `Invalid .r00tenc file: expected at least ${VAULT_AEAD_HEADER_BYTES} bytes, got ${fileSize}`
      );
    }

    const headerBuf = Buffer.allocUnsafe(VAULT_AEAD_HEADER_BYTES);
    const hdrRead = await inHandle.read(headerBuf, 0, VAULT_AEAD_HEADER_BYTES, 0);
    if (hdrRead.bytesRead !== VAULT_AEAD_HEADER_BYTES) {
      throw new Error('Failed to read 48-byte R00T v2 header');
    }

    const header = parseR00tV2Header(headerBuf);
    const chunkCount = computeChunkCount(header.origSize, header.chunkSize);
    const expectedSize =
      BigInt(VAULT_AEAD_HEADER_BYTES) +
      header.origSize +
      BigInt(chunkCount) * BigInt(VAULT_AEAD_TAG_BYTES);

    if (fileSize !== expectedSize) {
      throw new Error(
        `Truncated or corrupted .r00tenc file: expected ${expectedSize} bytes for ${chunkCount} chunk(s), got ${fileSize} bytes`
      );
    }

    dek = deriveBlobDek(masterKey, header.salt, nodeId);

    await fs.mkdir(path.dirname(path.resolve(outputPath)), { recursive: true });
    outHandle = await fs.open(tmpPath, 'w', 0o600);

    const sha = crypto.createHash('sha256');
    const chunkBuf = Buffer.allocUnsafe(header.chunkSize + VAULT_AEAD_TAG_BYTES);
    const csBig = BigInt(header.chunkSize);
    let filePos = VAULT_AEAD_HEADER_BYTES;
    let bytesWritten = 0n;

    for (let i = 0; i < chunkCount; i++) {
      const ptOffset = BigInt(i) * csBig;
      const remaining = header.origSize > ptOffset ? header.origSize - ptOffset : 0n;
      const ptLen = Number(remaining > csBig ? csBig : remaining);
      const wireLen = ptLen + VAULT_AEAD_TAG_BYTES;

      let totalRead = 0;
      while (totalRead < wireLen) {
        const res = await inHandle.read(chunkBuf, totalRead, wireLen - totalRead, filePos + totalRead);
        if (res.bytesRead === 0) {
          throw new Error(`Unexpected EOF while reading chunk ${i}`);
        }
        totalRead += res.bytesRead;
      }
      filePos += wireLen;

      const ct = chunkBuf.subarray(0, ptLen);
      const tag = chunkBuf.subarray(ptLen, wireLen);
      const pt = decryptChunk(dek, header, i, ct, tag);

      sha.update(pt);
      if (pt.length > 0) {
        await outHandle.write(pt, 0, pt.length);
        bytesWritten += BigInt(pt.length);
      }
    }

    await outHandle.close();
    outHandle = undefined;
    await fs.rename(tmpPath, outputPath);

    return {
      header,
      chunkCount,
      bytesWritten,
      sha256: sha.digest('hex'),
    };
  } catch (err) {
    if (outHandle) {
      await outHandle.close().catch(() => {});
    }
    await fs.rm(tmpPath, { force: true }).catch(() => {});
    throw err;
  } finally {
    if (dek) {
      dek.fill(0);
    }
    await inHandle.close().catch(() => {});
  }
}
