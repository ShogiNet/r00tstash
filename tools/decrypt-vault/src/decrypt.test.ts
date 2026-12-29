import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

import {
  VAULT_AEAD_HEADER_BYTES,
  computeRecoveryChecksum,
  decodeCrockfordBase32,
  decryptR00tEncBuffer,
  decryptR00tEncFile,
  encodeCrockfordBase32,
  encryptR00tEncBuffer,
  parseR00tV2Header,
  parseRecoveryKey,
} from './crypto.js';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const TOOL_ROOT = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(TOOL_ROOT, '../..');
const CLI_JS = path.join(TOOL_ROOT, 'dist', 'cli.js');

test('Crockford Base32 round-trip, normalization, and strict validation', () => {
  const key = crypto.randomBytes(32);
  const b32 = encodeCrockfordBase32(key);
  assert.equal(b32.length, 52);

  // Raw decode
  assert.deepEqual(decodeCrockfordBase32(b32), key);

  // Hyphen-grouped lowercase + O/I/L ambiguity normalization
  const grouped = b32
    .match(/.{1,4}/g)!
    .join('-')
    .toLowerCase()
    .replaceAll('0', 'o')
    .replaceAll('1', 'l');
  assert.deepEqual(decodeCrockfordBase32(grouped), key);

  // Invalid character rejected
  assert.throws(() => decodeCrockfordBase32('ABCD-EFGU'), /Invalid Crockford Base32 character/);

  // Non-zero trailing padding bits rejected (52nd char for 32 bytes only uses MSB bit 4; 0x01 has bit 0 set)
  const badPad = b32.slice(0, 51) + '1';
  assert.throws(() => decodeCrockfordBase32(badPad), /non-zero trailing padding bits/);
});

test('parseRecoveryKey supports grouped Base32, R00TBK1 QR payload, and checksum validation', () => {
  const masterKey = Buffer.from(
    '00112233445566778899aabbccddeeff0123456789abcdef1032547698badcfe',
    'hex'
  );
  const rawB32 = encodeCrockfordBase32(masterKey);
  const grouped = rawB32.match(/.{1,4}/g)!.join('-');
  const chk = computeRecoveryChecksum(masterKey);
  const qr = `R00TBK1:r00t-deadbeef:${rawB32}:${chk}`;

  const p1 = parseRecoveryKey(grouped, chk);
  assert.deepEqual(p1.masterKey, masterKey);
  assert.equal(p1.checksumHex, chk);
  assert.equal(p1.embeddedNodeId, undefined);

  const p2 = parseRecoveryKey(qr);
  assert.deepEqual(p2.masterKey, masterKey);
  assert.equal(p2.checksumHex, chk);
  assert.equal(p2.embeddedNodeId, 'r00t-deadbeef');

  assert.throws(() => parseRecoveryKey(grouped, 'FFFF'), /checksum mismatch/);
  assert.throws(
    () => parseRecoveryKey(`R00TBK1:r00t-deadbeef:${rawB32}:0000`),
    /checksum mismatch/
  );
});

test('TypeScript R00T v2 encrypt/decrypt round-trip & tamper detection', () => {
  const masterKey = crypto.randomBytes(32);
  const nodeId = 'r00t-a9f3c210';

  const cases: { name: string; data: Buffer }[] = [
    { name: 'empty', data: Buffer.alloc(0) },
    { name: 'small', data: Buffer.from('hello piratebox dead drop\n', 'utf8') },
    { name: 'exact64k', data: crypto.randomBytes(65536) },
    { name: 'multi150k', data: crypto.randomBytes(150000) },
  ];

  for (const tc of cases) {
    const enc = encryptR00tEncBuffer(tc.data, masterKey, nodeId);
    const dec = decryptR00tEncBuffer(enc, masterKey, nodeId);
    assert.deepEqual(dec.plaintext, tc.data, `round-trip mismatch for ${tc.name}`);
    assert.equal(dec.header.origSize, BigInt(tc.data.length));
  }

  // Tamper tests on multi-chunk blob
  const pt = crypto.randomBytes(150000);
  const enc = encryptR00tEncBuffer(pt, masterKey, nodeId);

  // Flip ciphertext byte
  const badCt = Buffer.from(enc);
  badCt[VAULT_AEAD_HEADER_BYTES + 10]! ^= 0x01;
  assert.throws(() => decryptR00tEncBuffer(badCt, masterKey, nodeId), /authentication failed/);

  // Flip tag byte
  const badTag = Buffer.from(enc);
  badTag[VAULT_AEAD_HEADER_BYTES + 65536 + 3]! ^= 0x80;
  assert.throws(() => decryptR00tEncBuffer(badTag, masterKey, nodeId), /authentication failed/);

  // Flip header reserved flag byte (authenticated by 52-byte AAD)
  const badHdr = Buffer.from(enc);
  badHdr[47]! ^= 0x01;
  assert.throws(() => decryptR00tEncBuffer(badHdr, masterKey, nodeId), /authentication failed/);

  // Swap chunk 0 and chunk 1 -> chunk index in nonce & AAD must reject
  const swapped = Buffer.from(enc);
  const wireChunkLen = 65536 + 16;
  const c0 = Buffer.from(swapped.subarray(VAULT_AEAD_HEADER_BYTES, VAULT_AEAD_HEADER_BYTES + wireChunkLen));
  const c1 = Buffer.from(
    swapped.subarray(VAULT_AEAD_HEADER_BYTES + wireChunkLen, VAULT_AEAD_HEADER_BYTES + 2 * wireChunkLen)
  );
  c1.copy(swapped, VAULT_AEAD_HEADER_BYTES);
  c0.copy(swapped, VAULT_AEAD_HEADER_BYTES + wireChunkLen);
  assert.throws(() => decryptR00tEncBuffer(swapped, masterKey, nodeId), /authentication failed/);

  // Wrong nodeId / wrong masterKey
  assert.throws(() => decryptR00tEncBuffer(enc, masterKey, 'r00t-00000000'), /authentication failed/);
  const wrongKey = Buffer.from(masterKey);
  wrongKey[0]! ^= 0xff;
  assert.throws(() => decryptR00tEncBuffer(enc, wrongKey, nodeId), /authentication failed/);

  // Truncated blob
  assert.throws(
    () => decryptR00tEncBuffer(enc.subarray(0, enc.length - 1), masterKey, nodeId),
    /Truncated or corrupted/
  );
});

test('Cross-language byte-for-byte CLI decryption of real C++ firmware-encrypted .r00tenc blobs', async () => {
  const hostExe = path.join(
    REPO_ROOT,
    'firmware',
    '.pio',
    'host_tests',
    process.platform === 'win32' ? 'r00t_host_tests.exe' : 'r00t_host_tests'
  );

  // Verify C++ host test binary exists
  await fs.access(hostExe);

  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'r00t-decrypt-xlang-'));
  try {
    // Ask the compiled C++ firmware test binary to emit real firmware-encrypted .r00tenc files
    await execFileAsync(hostExe, ['--emit-vectors', tmpDir]);

    const manifest = JSON.parse(await fs.readFile(path.join(tmpDir, 'manifest.json'), 'utf8')) as {
      node_id: string;
      recovery_grouped_b32: string;
      recovery_checksum: string;
      recovery_qr: string;
      small_sha256: string;
      multi_sha256: string;
      exact64k_sha256: string;
      empty_sha256: string;
    };

    const fixtures = [
      { name: 'small.txt', sha: manifest.small_sha256, mode: 'grouped' as const },
      { name: 'multi.bin', sha: manifest.multi_sha256, mode: 'qr' as const },
      { name: 'exact64k.bin', sha: manifest.exact64k_sha256, mode: 'env' as const },
      { name: 'empty.bin', sha: manifest.empty_sha256, mode: 'grouped' as const },
    ];

    for (const fx of fixtures) {
      const origPath = path.join(tmpDir, fx.name);
      const encPath = path.join(tmpDir, `${fx.name}.r00tenc`);
      const outPath = path.join(tmpDir, `decrypted_${fx.name}`);

      // Verify --inspect succeeds and parses header cleanly
      const inspectRes = await execFileAsync(process.execPath, [
        CLI_JS,
        '--inspect',
        '--input',
        encPath,
      ]);
      const inspectJson = JSON.parse(inspectRes.stdout) as { magic: string; version: number };
      assert.equal(inspectJson.magic, 'R00T');
      assert.equal(inspectJson.version, 2);

      // Run CLI decrypt in each supported key-input mode
      const args = [CLI_JS, '--input', encPath, '--output', outPath, '--verify-sha256', fx.sha];
      const env = { ...process.env };
      delete env['R00T_BACKUP_KEY'];

      if (fx.mode === 'grouped') {
        args.push(
          '--key',
          manifest.recovery_grouped_b32,
          '--node-id',
          manifest.node_id,
          '--checksum',
          manifest.recovery_checksum
        );
      } else if (fx.mode === 'qr') {
        args.push('--key', manifest.recovery_qr);
      } else {
        args.push('--node-id', manifest.node_id);
        env['R00T_BACKUP_KEY'] = manifest.recovery_grouped_b32;
      }

      const cliRes = await execFileAsync(process.execPath, args, { env });
      assert.match(cliRes.stdout, /\[OK\] Decrypted/);
      assert.match(cliRes.stdout, /\(VERIFIED\)/);

      // Exact byte-for-byte comparison with C++ original plaintext
      const expectedBytes = await fs.readFile(origPath);
      const actualBytes = await fs.readFile(outPath);
      assert.deepEqual(
        actualBytes,
        expectedBytes,
        `Byte-for-byte mismatch decrypting C++ firmware vector ${fx.name}`
      );
    }

    // Also verify streaming file decryptor rejects tampered file without leaving output file behind
    const tamperedPath = path.join(tmpDir, 'tampered.r00tenc');
    const tamperedBytes = await fs.readFile(path.join(tmpDir, 'multi.bin.r00tenc'));
    tamperedBytes[VAULT_AEAD_HEADER_BYTES + 70000]! ^= 0x42;
    await fs.writeFile(tamperedPath, tamperedBytes);

    const parsed = parseRecoveryKey(manifest.recovery_qr);
    const badOut = path.join(tmpDir, 'should_not_exist.bin');
    await assert.rejects(
      () => decryptR00tEncFile(tamperedPath, badOut, parsed.masterKey, manifest.node_id),
      /AES-256-GCM authentication failed/
    );
    await assert.rejects(() => fs.access(badOut));

    // Confirm header parser matches exact byte layout
    const hdr = parseR00tV2Header(tamperedBytes);
    assert.equal(hdr.chunkSize, 65536);
    assert.equal(hdr.origSize, 150000n);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
