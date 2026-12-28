export interface NodeStats {
  unique_macs: number;
  ctf_solves: number;
  registered_members: number;
  vault_files: number;
  vault_bytes: number;
  sd_free_bytes: number;
}

export interface ClockAnchor {
  boot_id: number;
  uptime_ms: number;
  device_utc_ms: number;
  boot_epoch_ms: number;
  server_utc_ms: number;
}

export interface NodeRecord {
  node_id: string;
  node_id_hash: string;
  node_handle: string;
  bio: string;
  ed25519_pubkey: string;
  hw_model: string;
  fw_version: string;
  owner_uid: string | null;
  status_label: string;
  created_at: string;
  last_sync_at: string | null;
  last_audit_seq: number;
  last_audit_hash: string;
  verified_claims_count: number;
  backup_blob_count: number;
  backup_total_bytes: number;
  latest_stats: NodeStats;
  clock_anchor: ClockAnchor | null;
}

export interface AuditEventRecord {
  seq: number;
  boot_id: number;
  uptime_ms: number;
  evt: string;
  role: string;
  actor: string;
  mac_hash: string;
  path: string;
  bytes: number;
  status: number;
  prev_hash: string;
  projected_utc_ms?: number | null;
}

export interface SignatureRecord {
  seq: number;
  handle: string;
  claim_prefix: string;
  message: string;
  synced_at: string;
}

export interface ClaimIndexRecord {
  claim_seq: number;
  boot_id: number;
  handle: string;
  stage_mask: number;
  created_uptime_ms: number;
  projected_utc_ms?: number | null;
  synced_at: string;
}

export interface SyncRunRecord {
  sync_run_id: string;
  boot_id: number;
  uptime_ms: number;
  device_utc_ms: number;
  boot_epoch_ms: number;
  server_utc_ms: number;
  ack_audit_seq: number;
  chain_valid: boolean;
  audit_count: number;
  signatures_count: number;
  claims_count: number;
  created_at: string;
}

export interface VaultBlobRecord {
  blob_id: string;
  filename_hash: string;
  orig_sha256: string;
  orig_size: number;
  ciphertext_bytes: number;
  chunk_size: number;
  chunk_count: number;
  drive_file_id: string;
  aead_header_b64: string;
  uploaded_at: string;
}

export interface VerifiedClaimRecord {
  claim_hash: string;
  node_id: string;
  node_handle: string;
  claim_seq: number;
  boot_id: number;
  stage_mask: number;
  handle_hash: string;
  claimer_handle: string | null;
  handle_verified: boolean;
  firebase_uid: string | null;
  redeemed_at: string;
}

export interface BeaconRecord {
  node_id: string;
  node_handle: string;
  bio: string;
  visibility_mode: 'public' | 'ghost';
  fuzzed_lat: number;
  fuzzed_lon: number;
  fuzz_radius_m: number;
  h3_cell: string;
  status_label: string;
  online_clients: number;
  ctf_solves: number;
  updated_at: string;
  expires_at: string;
  expires_at_ms: number;
}

export interface VerifiedFirebaseUser {
  uid: string;
  email?: string;
  name?: string;
}

export interface LeaderboardHunter {
  handle: string;
  solves: number;
  unique_nodes: number;
  latest_redeemed_at: string;
}

export interface LeaderboardNode {
  node_id: string;
  node_handle: string;
  hw_model: string;
  verified_claims_count: number;
  reported_ctf_solves: number;
  vault_files: number;
  last_sync_at: string | null;
}
