import crypto from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '../src/server/app.js';
import {
  buildCanonicalSigningString,
  buildProofOfPwnCode,
  deriveNodeIdFromPubkey,
  encodeBase64Url,
  sha256Hex,
  signEd25519Raw,
} from '../src/server/crypto.js';
import { InMemoryDriveStorage } from '../src/server/driveStorage.js';
import { InMemoryHubRepository } from '../src/server/repository.js';

function createDeviceIdentity() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const pkcs8 = privateKey.export({ format: 'der', type: 'pkcs8' });
  const rawPub = Buffer.from(spki.subarray(spki.length - 32));
  const rawPriv = Buffer.from(pkcs8.subarray(pkcs8.length - 32));
  const pubkeyB64Url = encodeBase64Url(rawPub);
  const nodeId = deriveNodeIdFromPubkey(rawPub);
  return { rawPub, rawPriv, pubkeyB64Url, nodeId };
}

function buildSignedHeaders(params: {
  device: ReturnType<typeof createDeviceIdentity>;
  method: string;
  pathWithQuery: string;
  body: Buffer;
  timestampSec?: number;
  nonce?: string;
}) {
  const ts = String(params.timestampSec ?? Math.floor(Date.now() / 1000));
  const nonce = params.nonce ?? crypto.randomBytes(8).toString('hex');
  const canonical = buildCanonicalSigningString(
    params.method,
    params.pathWithQuery,
    ts,
    nonce,
    params.body
  );
  const sig = signEd25519Raw(params.device.rawPriv, canonical);
  return {
    'X-Node-Id': params.device.nodeId,
    'X-Timestamp': ts,
    'X-Nonce': nonce,
    'X-Signature': encodeBase64Url(sig),
  };
}

describe('r00tstash /api/v2 integration flows', () => {
  const repo = new InMemoryHubRepository();
  const drive = new InMemoryDriveStorage();
  const device = createDeviceIdentity();
  let baseUrl = '';
  let server: ReturnType<ReturnType<typeof createApp>['listen']>;

  beforeAll(async () => {
    repo.registerTestToken('owner-token-1', {
      uid: 'uid_sysop_1',
      email: 'sysop@r00tstash.test',
    });
    repo.registerTestToken('player-token-1', {
      uid: 'uid_hunter_1',
      email: 'hunter@r00tstash.test',
    });

    const app = createApp({ repo, driveStorage: drive });
    await new Promise<void>((resolve) => {
      server = app.listen(0, '127.0.0.1', () => {
        const addr = server.address() as AddressInfo;
        baseUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    });
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  it('registers a node via Ed25519 self-signed PoP and rejects replayed nonces & stale timestamps', async () => {
    const payload = JSON.stringify({
      node_id: device.nodeId,
      node_handle: 'BUS_42_STASH',
      ed25519_pubkey: device.pubkeyB64Url,
      hw_model: 'cardputer_adv',
      fw_version: '1.0.0',
    });
    const bodyBuf = Buffer.from(payload, 'utf8');
    const fixedNonce = 'deadbeefcafebabe';
    const headers = buildSignedHeaders({
      device,
      method: 'POST',
      pathWithQuery: '/api/v2/nodes/register',
      body: bodyBuf,
      nonce: fixedNonce,
    });

    const res = await fetch(`${baseUrl}/api/v2/nodes/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: bodyBuf,
    });
    expect(res.status).toBe(201);
    const json = (await res.json()) as { registered: boolean; node_id: string; server_utc_ms: number };
    expect(json.registered).toBe(true);
    expect(json.node_id).toBe(device.nodeId);
    expect(typeof json.server_utc_ms).toBe('number');

    // Replay same nonce MUST be rejected with 401
    const replayRes = await fetch(`${baseUrl}/api/v2/nodes/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: bodyBuf,
    });
    expect(replayRes.status).toBe(401);

    // Stale timestamp outside 300s window MUST be rejected with 401
    const staleHeaders = buildSignedHeaders({
      device,
      method: 'POST',
      pathWithQuery: '/api/v2/nodes/register',
      body: bodyBuf,
      timestampSec: Math.floor(Date.now() / 1000) - 600,
    });
    const staleRes = await fetch(`${baseUrl}/api/v2/nodes/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...staleHeaders },
      body: bodyBuf,
    });
    expect(staleRes.status).toBe(401);
  });

  it('ingests telemetry with clock anchor, audit_delta, signatures_delta, and claim_index', async () => {
    const nowMs = Date.now();
    const telBody = Buffer.from(
      JSON.stringify({
        boot_id: 7,
        uptime_ms: 2150400,
        device_utc_ms: nowMs,
        boot_epoch_ms: nowMs - 2150400,
        stats: {
          unique_macs: 24,
          ctf_solves: 12,
          registered_members: 9,
          vault_files: 3,
          vault_bytes: 102400,
          sd_free_bytes: 30_000_000_000,
        },
        audit_delta: [
          {
            seq: 1,
            boot_id: 7,
            uptime_ms: 1849201,
            evt: 'VAULT_UPLOAD',
            role: 'Member',
            actor: 'n0mad',
            mac_hash: '7b3a9f10c2e4810a',
            path: 'bus_zine.pdf',
            bytes: 482910,
            status: 201,
            prev_hash: '0'.repeat(64),
          },
        ],
        signatures_delta: [
          {
            seq: 1,
            handle: 'n0mad',
            claim_prefix: 'R00T-7X9K',
            message: 'spotted on bus 42!',
          },
        ],
        claim_index: [
          {
            claim_seq: 1,
            boot_id: 7,
            handle: 'n0mad',
            stage_mask: 7,
            created_uptime_ms: 1500000,
          },
        ],
      })
    );

    const headers = buildSignedHeaders({
      device,
      method: 'POST',
      pathWithQuery: '/api/v2/sync/telemetry',
      body: telBody,
    });

    const res = await fetch(`${baseUrl}/api/v2/sync/telemetry`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: telBody,
    });
    expect(res.status).toBe(200);
    const json = (await res.json()) as {
      sync_run_id: string;
      ack_audit_seq: number;
      chain_valid: boolean;
    };
    expect(json.sync_run_id.startsWith('run_')).toBe(true);
    expect(json.ack_audit_seq).toBe(1);
    expect(json.chain_valid).toBe(true);
  });

  it('streams chunked encrypted .r00tenc blobs (init -> chunk?index=<i> -> complete) and deduplicates repeats', async () => {
    const origSha256 = sha256Hex('bus-zine-plaintext');
    const filenameHash = sha256Hex(`${device.nodeId}:bus_zine.pdf`);
    const chunk0 = Buffer.concat([Buffer.from('ciphertext-chunk-0'), crypto.randomBytes(16)]);
    const chunk1 = Buffer.concat([Buffer.from('ciphertext-chunk-1'), crypto.randomBytes(16)]);
    const ciphertextBytes = chunk0.length + chunk1.length;

    const header = Buffer.alloc(48);
    header.write('R00T', 0, 'ascii');
    header[4] = 0x02;
    header.writeUInt32BE(65536, 29);
    header.writeBigUInt64BE(BigInt(ciphertextBytes - 32), 33);

    const initBody = Buffer.from(
      JSON.stringify({
        filename_hash: filenameHash,
        orig_sha256: origSha256,
        orig_size: ciphertextBytes - 32,
        ciphertext_bytes: ciphertextBytes,
        chunk_size: 65536,
        chunk_count: 2,
        header_b64: header.toString('base64'),
      })
    );

    const initRes = await fetch(`${baseUrl}/api/v2/sync/blobs/init`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...buildSignedHeaders({
          device,
          method: 'POST',
          pathWithQuery: '/api/v2/sync/blobs/init',
          body: initBody,
        }),
      },
      body: initBody,
    });
    expect(initRes.status).toBe(201);
    const initJson = (await initRes.json()) as { upload_id: string; already_exists: boolean };
    expect(initJson.already_exists).toBe(false);

    // Chunk 0 & Chunk 1 signed over exact path including ?index=<i>
    for (const [idx, chunk] of [
      [0, chunk0],
      [1, chunk1],
    ] as const) {
      const chunkPath = `/api/v2/sync/blobs/${initJson.upload_id}/chunk?index=${idx}`;
      const chunkRes = await fetch(`${baseUrl}${chunkPath}`, {
        method: 'PUT',
        headers: {
          'Content-Type': 'application/octet-stream',
          ...buildSignedHeaders({
            device,
            method: 'PUT',
            pathWithQuery: chunkPath,
            body: chunk,
          }),
        },
        body: chunk,
      });
      expect(chunkRes.status).toBe(200);
      const cj = (await chunkRes.json()) as { received_index: number; next_index: number };
      expect(cj.received_index).toBe(idx);
      expect(cj.next_index).toBe(idx + 1);
    }

    // Complete
    const compPath = `/api/v2/sync/blobs/${initJson.upload_id}/complete`;
    const compBody = Buffer.from(
      JSON.stringify({
        orig_sha256: origSha256,
        chunk_count: 2,
        ciphertext_bytes: ciphertextBytes,
      })
    );
    const compRes = await fetch(`${baseUrl}${compPath}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...buildSignedHeaders({
          device,
          method: 'POST',
          pathWithQuery: compPath,
          body: compBody,
        }),
      },
      body: compBody,
    });
    expect(compRes.status).toBe(200);
    const compJson = (await compRes.json()) as { stored: boolean; drive_file_id: string };
    expect(compJson.stored).toBe(true);
    expect(drive.storedFiles.get(compJson.drive_file_id)?.bytes.length).toBe(48 + ciphertextBytes);

    // Second init for same orig_sha256 deduplicates immediately
    const dedupRes = await fetch(`${baseUrl}/api/v2/sync/blobs/init`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...buildSignedHeaders({
          device,
          method: 'POST',
          pathWithQuery: '/api/v2/sync/blobs/init',
          body: initBody,
        }),
      },
      body: initBody,
    });
    expect(dedupRes.status).toBe(200);
    const dedupJson = (await dedupRes.json()) as { already_exists: boolean; drive_file_id: string };
    expect(dedupJson.already_exists).toBe(true);
    expect(dedupJson.drive_file_id).toBe(compJson.drive_file_id);
  });

  it('fuzzes public beacons, discards raw coordinates, and deletes beacon on Ghost Mode ping', async () => {
    const rawLat = 37.774929;
    const rawLon = -122.419416;
    const pingBody = Buffer.from(
      JSON.stringify({
        visibility_mode: 'public',
        lat: rawLat,
        lon: rawLon,
        ttl_minutes: 45,
        status_label: 'DEF CON Lobby',
        online_clients: 5,
        ctf_solves: 12,
      })
    );

    const pingRes = await fetch(`${baseUrl}/api/v2/beacons/ping`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...buildSignedHeaders({
          device,
          method: 'POST',
          pathWithQuery: '/api/v2/beacons/ping',
          body: pingBody,
        }),
      },
      body: pingBody,
    });
    expect(pingRes.status).toBe(200);

    const activeRes = await fetch(`${baseUrl}/api/v2/beacons/active`);
    expect(activeRes.status).toBe(200);
    const activeJson = (await activeRes.json()) as {
      beacons: Array<{
        node_id: string;
        fuzzed_lat: number;
        fuzzed_lon: number;
        fuzz_radius_m: number;
        h3_cell: string;
      }>;
    };
    expect(activeJson.beacons).toHaveLength(1);
    expect(activeJson.beacons[0].node_id).toBe(device.nodeId);
    expect(activeJson.beacons[0].fuzzed_lat).not.toBe(rawLat);
    expect(activeJson.beacons[0].fuzzed_lon).not.toBe(rawLon);
    expect(activeJson.beacons[0].fuzz_radius_m).toBeGreaterThanOrEqual(300);
    expect(activeJson.beacons[0].fuzz_radius_m).toBeLessThanOrEqual(500);

    // Stored record in repository MUST NOT contain raw lat/lon fields
    const storedBeacon = repo.beacons.get(device.nodeId) as unknown as Record<string, unknown>;
    expect(storedBeacon.lat).toBeUndefined();
    expect(storedBeacon.lon).toBeUndefined();

    // Ghost mode ping deletes active beacon
    const ghostBody = Buffer.from(JSON.stringify({ visibility_mode: 'ghost' }));
    const ghostRes = await fetch(`${baseUrl}/api/v2/beacons/ping`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...buildSignedHeaders({
          device,
          method: 'POST',
          pathWithQuery: '/api/v2/beacons/ping',
          body: ghostBody,
        }),
      },
      body: ghostBody,
    });
    expect(ghostRes.status).toBe(200);
    const afterGhost = (await (await fetch(`${baseUrl}/api/v2/beacons/active`)).json()) as {
      beacons: unknown[];
    };
    expect(afterGhost.beacons).toHaveLength(0);
  });

  it('verifies firmware-format Proof-of-Pwn claim codes and links owner for manual GPS beacon pings', async () => {
    const { claimCode } = buildProofOfPwnCode({
      nodeId: device.nodeId,
      handle: 'n0mad',
      stageMask: 0x07,
      claimSeq: 1,
      bootId: 7,
      rawPrivKey32: device.rawPriv,
    });

    // First redemption with player Firebase token
    const firstRes = await fetch(`${baseUrl}/api/v2/claims/verify`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer player-token-1',
      },
      body: JSON.stringify({ claim_code: claimCode, claimer_handle: 'n0mad' }),
    });
    expect(firstRes.status).toBe(200);
    const firstJson = (await firstRes.json()) as {
      valid: boolean;
      node_id: string;
      stage_mask: number;
      handle_verified: boolean;
      first_redemption: boolean;
    };
    expect(firstJson.valid).toBe(true);
    expect(firstJson.node_id).toBe(device.nodeId);
    expect(firstJson.stage_mask).toBe(7);
    expect(firstJson.handle_verified).toBe(true);
    expect(firstJson.first_redemption).toBe(true);

    // Repeat redemption returns valid: true, first_redemption: false
    const secondRes = await fetch(`${baseUrl}/api/v2/claims/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ claim_code: claimCode, claimer_handle: 'n0mad' }),
    });
    expect(secondRes.status).toBe(200);
    const secondJson = (await secondRes.json()) as { valid: boolean; first_redemption: boolean };
    expect(secondJson.valid).toBe(true);
    expect(secondJson.first_redemption).toBe(false);

    // Owner links node using pubkey prefix, then triggers a manual phone GPS beacon ping
    const linkRes = await fetch(`${baseUrl}/api/v2/owner/nodes/link`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer owner-token-1',
      },
      body: JSON.stringify({
        node_id: device.nodeId,
        ed25519_pubkey_prefix: device.pubkeyB64Url.slice(0, 10),
      }),
    });
    expect(linkRes.status).toBe(200);

    // Non-owner cannot trigger manual beacon ping (403)
    const forbiddenPing = await fetch(`${baseUrl}/api/v2/beacons/ping`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer player-token-1',
      },
      body: JSON.stringify({
        node_id: device.nodeId,
        visibility_mode: 'public',
        lat: 37.78,
        lon: -122.41,
      }),
    });
    expect(forbiddenPing.status).toBe(403);

    // Linked owner succeeds
    const ownerPing = await fetch(`${baseUrl}/api/v2/beacons/ping`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer owner-token-1',
      },
      body: JSON.stringify({
        node_id: device.nodeId,
        visibility_mode: 'public',
        lat: 37.78,
        lon: -122.41,
        ttl_minutes: 30,
        status_label: 'Phone Beacon Test',
      }),
    });
    expect(ownerPing.status).toBe(200);
  });

  it('returns 501 DRIVE_NOT_CONFIGURED (not retryable 503) on blobs/init when Drive OAuth env vars are unset', async () => {
    const unconfiguredDrive = new InMemoryDriveStorage();
    unconfiguredDrive.isConfigured = () => false;

    const localApp = createApp({ repo, driveStorage: unconfiguredDrive });
    let localUrl = '';
    const localServer = await new Promise<ReturnType<typeof localApp.listen>>((resolve) => {
      const s = localApp.listen(0, '127.0.0.1', () => {
        const addr = s.address() as AddressInfo;
        localUrl = `http://127.0.0.1:${addr.port}`;
        resolve(s);
      });
    });

    try {
      const header = Buffer.alloc(48);
      header.write('R00T', 0, 'ascii');
      header[4] = 0x02;
      header.writeUInt32BE(65536, 29);
      header.writeBigUInt64BE(44884n, 33);

      const initBody = Buffer.from(
        JSON.stringify({
          filename_hash: sha256Hex(`${device.nodeId}:unbacked.bin`),
          orig_sha256: sha256Hex('unbacked-file-content'),
          orig_size: 44884,
          ciphertext_bytes: 44900,
          chunk_size: 65536,
          chunk_count: 1,
          header_b64: header.toString('base64'),
        })
      );

      const res = await fetch(`${localUrl}/api/v2/sync/blobs/init`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...buildSignedHeaders({
            device,
            method: 'POST',
            pathWithQuery: '/api/v2/sync/blobs/init',
            body: initBody,
          }),
        },
        body: initBody,
      });

      expect(res.status).toBe(501);
      const json = (await res.json()) as { code?: string; error?: string };
      expect(json.code).toBe('DRIVE_NOT_CONFIGURED');
    } finally {
      await new Promise<void>((resolve) => localServer.close(() => resolve()));
    }
  });

  it('returns 404 before node registration and 200 after registration for a physical-format Proof-of-Pwn claim', async () => {
    const freshDevice = createDeviceIdentity();
    const { claimCode } = buildProofOfPwnCode({
      nodeId: freshDevice.nodeId,
      handle: 'Shogi',
      stageMask: 0x07,
      claimSeq: 1,
      bootId: 4,
      rawPrivKey32: freshDevice.rawPriv,
    });

    // Before Fn+S registration -> 404
    const beforeRes = await fetch(`${baseUrl}/api/v2/claims/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ claim_code: claimCode, claimer_handle: 'Shogi' }),
    });
    expect(beforeRes.status).toBe(404);

    // Register node via Ed25519 PoP
    const regBody = Buffer.from(
      JSON.stringify({
        node_id: freshDevice.nodeId,
        node_handle: 'r00tstash Node',
        ed25519_pubkey: freshDevice.pubkeyB64Url,
        hw_model: 'cardputer_v1_1',
        fw_version: '0.1.0',
      })
    );
    const regRes = await fetch(`${baseUrl}/api/v2/nodes/register`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...buildSignedHeaders({
          device: freshDevice,
          method: 'POST',
          pathWithQuery: '/api/v2/nodes/register',
          body: regBody,
        }),
      },
      body: regBody,
    });
    expect(regRes.status).toBe(201);

    // After registration -> 200 valid + handle_verified + first_redemption
    const afterRes = await fetch(`${baseUrl}/api/v2/claims/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ claim_code: claimCode, claimer_handle: 'Shogi' }),
    });
    expect(afterRes.status).toBe(200);
    const afterJson = (await afterRes.json()) as {
      valid: boolean;
      node_id: string;
      handle_verified: boolean;
      first_redemption: boolean;
      stage_mask: number;
    };
    expect(afterJson.valid).toBe(true);
    expect(afterJson.node_id).toBe(freshDevice.nodeId);
    expect(afterJson.handle_verified).toBe(true);
    expect(afterJson.first_redemption).toBe(true);
    expect(afterJson.stage_mask).toBe(7);
  });
});
