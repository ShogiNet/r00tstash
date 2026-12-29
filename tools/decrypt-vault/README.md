# `@r00tstash/decrypt-vault`

Offline CLI tool for decrypting client-side AES-256-GCM encrypted `.r00tenc` Vault backups downloaded from Google Drive, using the owner's one-time Crockford Base32 `backup_master_key` recovery key from the Cardputer First-Boot Setup Wizard.

## Envelope Format (R00T v2)
- **Header (48 bytes):** `magic("R00T")[4] | ver(0x02)[1] | salt[16] | iv_prefix[8] | chunk_size_be32[4] | orig_size_be64[8] | flags(0x00)[7]`
- **DEK Derivation:** `HKDF-SHA256(IKM=backup_master_key, salt=salt, info="r00tstash-v2-blob" || node_id)`
- **Per-Chunk `i`:** `AES-256-GCM(key=DEK, nonce=iv_prefix || uint32_be(i), aad=header || uint32_be(i))` → `ciphertext_i || tag_16B`

## Setup & Tests

```bash
cd tools/decrypt-vault
npm install
npm run typecheck
npm test
```

## Usage

### Decrypt using grouped Base32 key + Node ID
```bash
node dist/cli.js \
  --input ./e3b0c442....r00tenc \
  --output ./recovered_file.pdf \
  --node-id r00t-a9f3c210 \
  --key "ABCD-EFGH-JKLM-NPQR-..." \
  --checksum 9F2A
```

### Decrypt using the Setup Wizard QR payload (`R00TBK1:...`)
```bash
node dist/cli.js \
  --input ./e3b0c442....r00tenc \
  --output ./recovered_file.pdf \
  --key "R00TBK1:r00t-a9f3c210:ABCDEFGH...:9F2A"
```

### Inspect header metadata without decrypting
```bash
node dist/cli.js --inspect --input ./e3b0c442....r00tenc
```
