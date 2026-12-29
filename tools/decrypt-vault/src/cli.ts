#!/usr/bin/env node
import fs from 'node:fs/promises';
import path from 'node:path';
import { parseArgs } from 'node:util';
import {
  VAULT_AEAD_HEADER_BYTES,
  computeChunkCount,
  decryptR00tEncFile,
  parseR00tV2Header,
  parseRecoveryKey,
} from './crypto.js';

function printUsage(): void {
  console.log(`r00tstash Offline Vault Decryptor (R00T v2 AEAD)

Usage:
  r00tstash-decrypt --input <blob.r00tenc> --output <out-file> --key <RECOVERY_KEY> [--node-id <r00t-xxxxxxxx>]
  r00tstash-decrypt --inspect --input <blob.r00tenc>

Options:
  -i, --input <path>          Path to downloaded .r00tenc blob from Google Drive
  -o, --output <path>         Destination path for decrypted plaintext file
  -k, --key <recovery-key>    Crockford Base32 recovery key (raw, hyphen-grouped, or R00TBK1:... QR payload)
                              Can also be supplied via R00T_BACKUP_KEY env var or --key-file
      --key-file <path>       Read recovery key from a local file (trimmed)
  -n, --node-id <node-id>     Node ID (e.g. r00t-a9f3c210). Required unless using R00TBK1:... QR payload
  -c, --checksum <4-hex>      Optional 4-char SHA-256 checksum from setup wizard to pre-verify key
      --verify-sha256 <hex>   Verify decrypted output SHA-256 matches expected 64-char hex digest
      --inspect               Inspect the 48-byte R00T v2 header without decrypting
  -h, --help                  Show this help message
`);
}

async function run(): Promise<void> {
  const { values } = parseArgs({
    options: {
      input: { type: 'string', short: 'i' },
      output: { type: 'string', short: 'o' },
      key: { type: 'string', short: 'k' },
      'key-file': { type: 'string' },
      'node-id': { type: 'string', short: 'n' },
      checksum: { type: 'string', short: 'c' },
      'verify-sha256': { type: 'string' },
      inspect: { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
    strict: true,
    allowPositionals: false,
  });

  if (values.help) {
    printUsage();
    return;
  }

  if (!values.input) {
    console.error('Error: --input <blob.r00tenc> is required.\n');
    printUsage();
    process.exitCode = 1;
    return;
  }

  const inputPath = path.resolve(values.input);

  if (values.inspect) {
    const fh = await fs.open(inputPath, 'r');
    try {
      const stat = await fh.stat();
      const hdrBuf = Buffer.allocUnsafe(VAULT_AEAD_HEADER_BYTES);
      const rd = await fh.read(hdrBuf, 0, VAULT_AEAD_HEADER_BYTES, 0);
      if (rd.bytesRead < VAULT_AEAD_HEADER_BYTES) {
        throw new Error(`File too small (${rd.bytesRead} bytes)`);
      }
      const hdr = parseR00tV2Header(hdrBuf);
      const chunks = computeChunkCount(hdr.origSize, hdr.chunkSize);
      console.log(
        JSON.stringify(
          {
            file: inputPath,
            file_bytes: stat.size,
            magic: 'R00T',
            version: hdr.version,
            salt_hex: hdr.salt.toString('hex'),
            iv_prefix_hex: hdr.ivPrefix.toString('hex'),
            chunk_size: hdr.chunkSize,
            orig_size: hdr.origSize.toString(),
            chunk_count: chunks,
            flags_hex: hdr.flags.toString('hex'),
          },
          null,
          2
        )
      );
    } finally {
      await fh.close();
    }
    return;
  }

  if (!values.output) {
    throw new Error('--output <out-file> is required unless --inspect is set.');
  }

  let rawKey = values.key ?? process.env['R00T_BACKUP_KEY'];
  if (!rawKey && values['key-file']) {
    rawKey = (await fs.readFile(path.resolve(values['key-file']), 'utf8')).trim();
  }
  if (!rawKey) {
    throw new Error(
      'Recovery key is required via --key, --key-file, or R00T_BACKUP_KEY environment variable.'
    );
  }

  const parsedKey = parseRecoveryKey(rawKey, values.checksum);
  const cliNodeId = values['node-id']?.trim();

  let nodeId = cliNodeId;
  if (parsedKey.embeddedNodeId) {
    if (cliNodeId && cliNodeId !== parsedKey.embeddedNodeId) {
      throw new Error(
        `Node ID mismatch: --node-id '${cliNodeId}' does not match R00TBK1 payload node '${parsedKey.embeddedNodeId}'`
      );
    }
    nodeId = parsedKey.embeddedNodeId;
  }
  if (!nodeId) {
    throw new Error('--node-id <r00t-xxxxxxxx> is required when using a raw/grouped Base32 key.');
  }

  const outputPath = path.resolve(values.output);
  try {
    const result = await decryptR00tEncFile(inputPath, outputPath, parsedKey.masterKey, nodeId);

    // Check explicit --verify-sha256 or infer if input filename is <64-hex>.r00tenc
    let expectedSha = values['verify-sha256']?.trim().toLowerCase();
    const baseName = path.basename(inputPath);
    const driveNameMatch = /^([0-9a-fA-F]{64})\.r00tenc$/.exec(baseName);
    if (!expectedSha && driveNameMatch) {
      expectedSha = driveNameMatch[1]!.toLowerCase();
    }

    if (expectedSha) {
      if (!/^[0-9a-f]{64}$/.test(expectedSha)) {
        throw new Error(`Invalid --verify-sha256 value '${expectedSha}' (expected 64 hex chars)`);
      }
      if (result.sha256 !== expectedSha) {
        await fs.rm(outputPath, { force: true }).catch(() => {});
        throw new Error(
          `SHA-256 mismatch after decryption! expected=${expectedSha}, actual=${result.sha256}`
        );
      }
    }

    console.log(
      `[OK] Decrypted ${result.bytesWritten} bytes (${result.chunkCount} chunk(s), chunk_size=${result.header.chunkSize}) -> ${outputPath}`
    );
    console.log(`     node_id:  ${nodeId}`);
    console.log(`     key_chk:  ${parsedKey.checksumHex}`);
    console.log(`     sha256:   ${result.sha256}${expectedSha ? ' (VERIFIED)' : ''}`);
  } finally {
    parsedKey.masterKey.fill(0);
  }
}

run().catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  console.error(`[ERROR] ${message}`);
  process.exitCode = 1;
});
