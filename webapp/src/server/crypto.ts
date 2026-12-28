import crypto from 'node:crypto';

// RFC 8410 ASN.1 DER prefixes for raw 32-byte Ed25519 keys
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

// Exact alphabet from firmware/src/nvs_vault.cpp::encodeCrockfordBase32
const CROCKFORD_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const CROCKFORD_DECODE_MAP: Record<string, number> = {};
for (let i = 0; i < CROCKFORD_ALPHABET.length; i += 1) {
  CROCKFORD_DECODE_MAP[CROCKFORD_ALPHABET[i]] = i;
}
// Crockford Base32 standard ambiguity mappings
CROCKFORD_DECODE_MAP['O'] = 0;
CROCKFORD_DECODE_MAP['I'] = 1;
CROCKFORD_DECODE_MAP['L'] = 1;

export const NODE_ID_REGEX = /^r00t-[a-f0-9]{8}$/;
export const SHA256_HEX_REGEX = /^[a-f0-9]{64}$/;
export const NONCE_REGEX = /^[A-Za-z0-9_-]{8,64}$/;
export const HANDLE_REGEX = /^[A-Za-z0-9_-]{3,20}$/;

export function sha256Bytes(data: Buffer | Uint8Array | string): Buffer {
  return crypto.createHash('sha256').update(data).digest();
}

export function sha256Hex(data: Buffer | Uint8Array | string): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

export function encodeBase64Url(data: Buffer | Uint8Array): string {
  return Buffer.from(data)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

export function decodeBase64Url(input: string): Buffer | null {
  if (typeof input !== 'string' || input.length === 0) {
    return null;
  }
  if (!/^[A-Za-z0-9_-]+$/.test(input)) {
    return null;
  }
  const padded = input + '='.repeat((4 - (input.length % 4)) % 4);
  const std = padded.replace(/-/g, '+').replace(/_/g, '/');
  try {
    return Buffer.from(std, 'base64');
  } catch {
    return null;
  }
}

export function deriveNodeIdFromPubkey(rawPubKey32: Buffer): string {
  const pubHash = sha256Hex(rawPubKey32);
  return `r00t-${pubHash.slice(0, 8)}`;
}

export function computeNodeIdHash(nodeId: string): string {
  return sha256Bytes(Buffer.from(nodeId, 'utf8')).subarray(0, 8).toString('hex');
}

export function computeHandleHash(handle: string): string {
  return sha256Bytes(Buffer.from(handle.toLowerCase(), 'utf8')).subarray(0, 8).toString('hex');
}

/**
 * Builds the exact canonical Ed25519 signing string from firmware/src/sync_client.cpp:
 *   METHOD + "\n" + PATH + "\n" + TIMESTAMP + "\n" + NONCE + "\n" + SHA256(BODY)
 * Note: PATH includes query parameters when present (e.g. /api/v2/sync/blobs/<id>/chunk?index=0).
 */
export function buildCanonicalSigningString(
  method: string,
  pathWithQuery: string,
  timestamp: string,
  nonce: string,
  rawBody: Buffer | Uint8Array | string
): string {
  const bodyHash = sha256Hex(rawBody);
  return `${method.toUpperCase()}\n${pathWithQuery}\n${timestamp}\n${nonce}\n${bodyHash}`;
}

export function createEd25519PublicKeyFromRaw(rawPubKey32: Buffer): crypto.KeyObject {
  if (rawPubKey32.length !== 32) {
    throw new Error('Ed25519 raw public key must be exactly 32 bytes.');
  }
  return crypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, rawPubKey32]),
    format: 'der',
    type: 'spki',
  });
}

export function createEd25519PrivateKeyFromRaw(rawPrivKey32: Buffer): crypto.KeyObject {
  if (rawPrivKey32.length !== 32) {
    throw new Error('Ed25519 raw private key must be exactly 32 bytes.');
  }
  return crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, rawPrivKey32]),
    format: 'der',
    type: 'pkcs8',
  });
}

export function signEd25519Raw(rawPrivKey32: Buffer, message: Buffer | Uint8Array | string): Buffer {
  const privKey = createEd25519PrivateKeyFromRaw(rawPrivKey32);
  const msgBuf = typeof message === 'string' ? Buffer.from(message, 'utf8') : Buffer.from(message);
  return crypto.sign(null, msgBuf, privKey);
}

export function verifyEd25519Raw(
  rawPubKey32: Buffer,
  message: Buffer | Uint8Array | string,
  signature64: Buffer
): boolean {
  if (rawPubKey32.length !== 32 || signature64.length !== 64) {
    return false;
  }
  try {
    const pubKey = createEd25519PublicKeyFromRaw(rawPubKey32);
    const msgBuf = typeof message === 'string' ? Buffer.from(message, 'utf8') : Buffer.from(message);
    return crypto.verify(null, msgBuf, pubKey, signature64);
  } catch {
    return false;
  }
}

export function verifySignedRequest(params: {
  pubkeyB64Url: string;
  method: string;
  pathWithQuery: string;
  timestamp: string;
  nonce: string;
  rawBody: Buffer;
  signatureB64Url: string;
}): boolean {
  const rawPub = decodeBase64Url(params.pubkeyB64Url);
  const rawSig = decodeBase64Url(params.signatureB64Url);
  if (!rawPub || rawPub.length !== 32 || !rawSig || rawSig.length !== 64) {
    return false;
  }
  const canonical = buildCanonicalSigningString(
    params.method,
    params.pathWithQuery,
    params.timestamp,
    params.nonce,
    params.rawBody
  );
  return verifyEd25519Raw(rawPub, canonical, rawSig);
}

/**
 * Exact Crockford Base32 encoder matching firmware/src/nvs_vault.cpp::encodeCrockfordBase32.
 */
export function encodeCrockfordBase32(data: Buffer | Uint8Array): string {
  let out = '';
  let buffer = 0;
  let bits = 0;
  for (let i = 0; i < data.length; i += 1) {
    buffer = (buffer << 8) | data[i];
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += CROCKFORD_ALPHABET[(buffer >> bits) & 0x1f];
    }
  }
  if (bits > 0) {
    out += CROCKFORD_ALPHABET[(buffer << (5 - bits)) & 0x1f];
  }
  return out;
}

/**
 * Strict Crockford Base32 decoder verifying exact expected byte length and zero trailing padding bits.
 */
export function decodeCrockfordBase32(input: string, expectedBytes?: number): Buffer | null {
  const cleaned = input.trim().toUpperCase().replace(/-/g, '');
  if (cleaned.length === 0) {
    return null;
  }
  const bytes: number[] = [];
  let buffer = 0;
  let bits = 0;

  for (let i = 0; i < cleaned.length; i += 1) {
    const val = CROCKFORD_DECODE_MAP[cleaned[i]];
    if (val === undefined) {
      return null;
    }
    buffer = (buffer << 5) | val;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >> bits) & 0xff);
      buffer &= (1 << bits) - 1;
    }
  }

  // Remaining trailing bits (if < 5) must be zero per encoder padding
  if (bits >= 5 || (bits > 0 && buffer !== 0)) {
    return null;
  }

  const result = Buffer.from(bytes);
  if (expectedBytes !== undefined && result.length !== expectedBytes) {
    return null;
  }
  return result;
}

export interface ParsedProofOfPwn {
  version: number;
  node_id_hash: string;
  handle_hash: string;
  stage_mask: number;
  claim_seq: number;
  boot_id: number;
  claim_hash: string;
  payload: Buffer;
  signature: Buffer;
}

/**
 * Parses the exact 24-byte + 64-byte Crockford Base32 Proof-of-Pwn claim code
 * generated by firmware/src/auth_manager.cpp::buildProofOfPwn:
 *   Binary Payload (24B):
 *     [ 0x01 (1B) | node_id_hash (8B) | handle_hash (8B) | stage_mask (1B) | claim_seq (4B BE) | boot_id (2B BE) ]
 *   Signature (64B):
 *     Ed25519(privkey, Binary_Payload)
 *   Encoded Claim Code:
 *     R00T-<BASE32(Payload, 39 chars)>-<BASE32(Signature, 103 chars)>
 */
export function parseProofOfPwnCode(claimCode: string): ParsedProofOfPwn | null {
  if (typeof claimCode !== 'string') {
    return null;
  }
  const trimmed = claimCode.trim().toUpperCase();
  if (!trimmed.startsWith('R00T-')) {
    return null;
  }

  const rest = trimmed.slice(5);
  let payloadB32: string;
  let sigB32: string;

  const parts = rest.split('-');
  if (parts.length === 2) {
    [payloadB32, sigB32] = parts;
  } else {
    // Allow hyphen-grouped copy/paste as long as total Crockford Base32 length is 39 + 103 = 142
    const compact = rest.replace(/-/g, '');
    if (compact.length !== 142) {
      return null;
    }
    payloadB32 = compact.slice(0, 39);
    sigB32 = compact.slice(39);
  }

  if (payloadB32.length !== 39 || sigB32.length !== 103) {
    return null;
  }

  const payload = decodeCrockfordBase32(payloadB32, 24);
  const signature = decodeCrockfordBase32(sigB32, 64);
  if (!payload || !signature) {
    return null;
  }

  const version = payload[0];
  if (version !== 0x01) {
    return null;
  }

  const node_id_hash = payload.subarray(1, 9).toString('hex');
  const handle_hash = payload.subarray(9, 17).toString('hex');
  const stage_mask = payload[17];
  const claim_seq = payload.readUInt32BE(18);
  const boot_id = payload.readUInt16BE(22);
  const claim_hash = sha256Hex(Buffer.concat([payload, signature]));

  return {
    version,
    node_id_hash,
    handle_hash,
    stage_mask,
    claim_seq,
    boot_id,
    claim_hash,
    payload,
    signature,
  };
}

/**
 * Generates an exact firmware-compatible R00T-... Proof-of-Pwn claim code
 * matching firmware/src/auth_manager.cpp::buildProofOfPwn verbatim.
 */
export function buildProofOfPwnCode(params: {
  nodeId: string;
  handle: string;
  stageMask: number;
  claimSeq: number;
  bootId: number;
  rawPrivKey32: Buffer;
}): { claimCode: string; payload: Buffer; signature: Buffer } {
  const nodeDigest = sha256Bytes(Buffer.from(params.nodeId, 'utf8'));
  const handleDigest = sha256Bytes(Buffer.from(params.handle.toLowerCase(), 'utf8'));

  const payload = Buffer.alloc(24);
  payload[0] = 0x01;
  nodeDigest.copy(payload, 1, 0, 8);
  handleDigest.copy(payload, 9, 0, 8);
  payload[17] = params.stageMask & 0xff;
  payload.writeUInt32BE(params.claimSeq >>> 0, 18);
  payload.writeUInt16BE(params.bootId & 0xffff, 22);

  const signature = signEd25519Raw(params.rawPrivKey32, payload);
  const claimCode = `R00T-${encodeCrockfordBase32(payload)}-${encodeCrockfordBase32(signature)}`;
  return { claimCode, payload, signature };
}

export interface ParsedAeadHeader {
  rawHeader: Buffer;
  version: number;
  salt: Buffer;
  ivPrefix: Buffer;
  chunkSize: number;
  origSize: number;
}

/**
 * Validates the 48-byte AEAD header produced by firmware/src/sync_client.cpp:
 *   magic("R00T") | ver(0x02) | salt(16B) | iv_prefix(8B) | chunk_size(4B BE) | orig_size(8B BE) | flags(7B)
 */
export function parseAeadHeaderB64(headerB64: string): ParsedAeadHeader | null {
  if (typeof headerB64 !== 'string' || headerB64.length === 0) {
    return null;
  }
  const buf = Buffer.from(headerB64, 'base64');
  if (buf.length !== 48) {
    return null;
  }
  if (buf.subarray(0, 4).toString('ascii') !== 'R00T') {
    return null;
  }
  const version = buf[4];
  if (version !== 0x02) {
    return null;
  }
  const salt = buf.subarray(5, 21);
  const ivPrefix = buf.subarray(21, 29);
  const chunkSize = buf.readUInt32BE(29);
  const origSizeBig = buf.readBigUInt64BE(33);
  if (origSizeBig > BigInt(Number.MAX_SAFE_INTEGER)) {
    return null;
  }
  return {
    rawHeader: buf,
    version,
    salt,
    ivPrefix,
    chunkSize,
    origSize: Number(origSizeBig),
  };
}
