import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  buildCanonicalSigningString,
  buildProofOfPwnCode,
  computeHandleHash,
  computeNodeIdHash,
  decodeCrockfordBase32,
  deriveNodeIdFromPubkey,
  encodeBase64Url,
  encodeCrockfordBase32,
  parseAeadHeaderB64,
  parseProofOfPwnCode,
  sha256Hex,
  signEd25519Raw,
  verifyEd25519Raw,
  verifySignedRequest,
} from '../src/server/crypto.js';
import { fuzzCoordinates, haversineDistanceMeters } from '../src/server/fuzz.js';

function generateFirmwareEd25519Keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const pkcs8 = privateKey.export({ format: 'der', type: 'pkcs8' });
  const rawPub = spki.subarray(spki.length - 32);
  const rawPriv = pkcs8.subarray(pkcs8.length - 32);
  return {
    rawPub: Buffer.from(rawPub),
    rawPriv: Buffer.from(rawPriv),
    pubkeyB64Url: encodeBase64Url(rawPub),
    nodeId: deriveNodeIdFromPubkey(Buffer.from(rawPub)),
  };
}

describe('Firmware Ed25519 & Proof-of-Pwn wire format compatibility', () => {
  it('verifies canonical Ed25519 request signature matching firmware/src/sync_client.cpp verbatim', () => {
    const kp = generateFirmwareEd25519Keypair();
    const method = 'PUT';
    const pathWithQuery = '/api/v2/sync/blobs/upl_abc123/chunk?index=2';
    const timestamp = '1798482600';
    const nonce = '8f2c1b9e4a7d6031';
    const rawBody = Buffer.from('opaque-aead-ciphertext-and-16b-gcm-tag');

    // Construct exact canonical string as in sync_client.cpp lines 574-584
    const expectedCanonical =
      `${method}\n${pathWithQuery}\n${timestamp}\n${nonce}\n${sha256Hex(rawBody)}`;
    expect(buildCanonicalSigningString(method, pathWithQuery, timestamp, nonce, rawBody)).toBe(
      expectedCanonical
    );

    const sigBytes = signEd25519Raw(kp.rawPriv, expectedCanonical);
    const sigB64Url = encodeBase64Url(sigBytes);

    expect(
      verifySignedRequest({
        pubkeyB64Url: kp.pubkeyB64Url,
        method,
        pathWithQuery,
        timestamp,
        nonce,
        rawBody,
        signatureB64Url: sigB64Url,
      })
    ).toBe(true);

    // Tampered query index or body MUST fail verification
    expect(
      verifySignedRequest({
        pubkeyB64Url: kp.pubkeyB64Url,
        method,
        pathWithQuery: '/api/v2/sync/blobs/upl_abc123/chunk?index=3',
        timestamp,
        nonce,
        rawBody,
        signatureB64Url: sigB64Url,
      })
    ).toBe(false);

    expect(
      verifySignedRequest({
        pubkeyB64Url: kp.pubkeyB64Url,
        method,
        pathWithQuery,
        timestamp,
        nonce,
        rawBody: Buffer.from('tampered-body'),
        signatureB64Url: sigB64Url,
      })
    ).toBe(false);
  });

  it('round-trips Crockford Base32 matching firmware/src/nvs_vault.cpp', () => {
    const sample24 = crypto.randomBytes(24);
    const enc24 = encodeCrockfordBase32(sample24);
    expect(enc24).toHaveLength(39);
    expect(decodeCrockfordBase32(enc24, 24)).toEqual(sample24);

    const sample64 = crypto.randomBytes(64);
    const enc64 = encodeCrockfordBase32(sample64);
    expect(enc64).toHaveLength(103);
    expect(decodeCrockfordBase32(enc64, 64)).toEqual(sample64);

    // Crockford ambiguity normalization (lowercase, O->0, I/L->1)
    expect(decodeCrockfordBase32(enc24.toLowerCase().replace(/0/g, 'o').replace(/1/g, 'l'), 24)).toEqual(
      sample24
    );
  });

  it('parses and verifies exact 24B + 64B Ed25519 Proof-of-Pwn claim payload from auth_manager.cpp', () => {
    const kp = generateFirmwareEd25519Keypair();
    const { claimCode, payload } = buildProofOfPwnCode({
      nodeId: kp.nodeId,
      handle: 'N0mad_42',
      stageMask: 0x07,
      claimSeq: 42,
      bootId: 7,
      rawPrivKey32: kp.rawPriv,
    });

    expect(claimCode.startsWith('R00T-')).toBe(true);
    expect(payload).toHaveLength(24);
    expect(payload[0]).toBe(0x01);

    const parsed = parseProofOfPwnCode(claimCode);
    expect(parsed).not.toBeNull();
    expect(parsed!.version).toBe(1);
    expect(parsed!.node_id_hash).toBe(computeNodeIdHash(kp.nodeId));
    expect(parsed!.handle_hash).toBe(computeHandleHash('n0mad_42'));
    expect(parsed!.stage_mask).toBe(0x07);
    expect(parsed!.claim_seq).toBe(42);
    expect(parsed!.boot_id).toBe(7);
    expect(verifyEd25519Raw(kp.rawPub, parsed!.payload, parsed!.signature)).toBe(true);
  });

  it('validates 48-byte AEAD v2 blob header matching sync_client.cpp', () => {
    const hdr = Buffer.alloc(48);
    hdr.write('R00T', 0, 'ascii');
    hdr[4] = 0x02;
    crypto.randomBytes(16).copy(hdr, 5);
    crypto.randomBytes(8).copy(hdr, 21);
    hdr.writeUInt32BE(65536, 29);
    hdr.writeBigUInt64BE(123456n, 33);

    const parsed = parseAeadHeaderB64(hdr.toString('base64'));
    expect(parsed).not.toBeNull();
    expect(parsed!.version).toBe(2);
    expect(parsed!.chunkSize).toBe(65536);
    expect(parsed!.origSize).toBe(123456);
  });

  it('fuzzes beacon coordinates to H3 res-8 + 300-500m privacy radius', () => {
    const rawLat = 37.774929;
    const rawLon = -122.419416;
    const fuzzed = fuzzCoordinates(rawLat, rawLon);

    expect(fuzzed.fuzz_radius_m).toBeGreaterThanOrEqual(300);
    expect(fuzzed.fuzz_radius_m).toBeLessThanOrEqual(500);
    expect(fuzzed.h3_cell).toMatch(/^[0-9a-f]{15}$/);
    expect(fuzzed.fuzzed_lat).not.toBe(rawLat);
    expect(fuzzed.fuzzed_lon).not.toBe(rawLon);

    const dist = haversineDistanceMeters(rawLat, rawLon, fuzzed.fuzzed_lat, fuzzed.fuzzed_lon);
    // H3 res-8 snap (<= ~500m) + 300-500m offset should keep fuzzed center within ~1.2km of raw point
    expect(dist).toBeGreaterThan(20);
    expect(dist).toBeLessThan(1200);
  });
});
