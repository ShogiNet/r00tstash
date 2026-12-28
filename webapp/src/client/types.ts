export interface ActiveBeacon {
  node_id: string;
  node_handle: string;
  bio: string;
  fuzzed_lat: number;
  fuzzed_lon: number;
  fuzz_radius_m: number;
  h3_cell: string;
  status_label: string;
  online_clients: number;
  ctf_solves: number;
  expires_at: string;
}

export interface NodeStatsDto {
  unique_macs: number;
  ctf_solves: number;
  registered_members: number;
  vault_files: number;
  vault_bytes: number;
  sd_free_bytes: number;
}

export interface PublicNodeDto {
  node_id: string;
  node_handle: string;
  bio: string;
  hw_model: string;
  fw_version: string;
  status_label: string;
  created_at: string;
  last_sync_at: string | null;
  verified_claims_count: number;
  latest_stats: NodeStatsDto;
  claimed_by_owner: boolean;
  beacon_active?: boolean;
}

export interface SignatureDto {
  seq: number;
  handle: string;
  claim_prefix: string;
  message: string;
  synced_at: string;
}

export interface PublicClaimDto {
  claim_seq: number;
  boot_id: number;
  stage_mask: number;
  claimer_handle: string;
  handle_verified: boolean;
  redeemed_at: string;
}

export interface NodeProfileResponse {
  node: PublicNodeDto;
  signatures: SignatureDto[];
  recent_claims: PublicClaimDto[];
  active_beacon: {
    fuzzed_lat: number;
    fuzzed_lon: number;
    fuzz_radius_m: number;
    h3_cell: string;
    status_label: string;
    online_clients: number;
    expires_at: string;
  } | null;
}

export interface ClaimVerifyResponse {
  valid: boolean;
  error?: string;
  node_id?: string;
  node_handle?: string;
  stage_mask?: number;
  claim_seq?: number;
  boot_id?: number;
  claimer_handle?: string | null;
  handle_verified?: boolean;
  first_redemption?: boolean;
  claim_hash?: string;
  redeemed_at?: string;
  linked_to_account?: boolean;
}

export interface LeaderboardResponse {
  hunters: Array<{
    handle: string;
    solves: number;
    unique_nodes: number;
    latest_redeemed_at: string;
  }>;
  nodes: Array<{
    node_id: string;
    node_handle: string;
    hw_model: string;
    verified_claims_count: number;
    reported_ctf_solves: number;
    vault_files: number;
    last_sync_at: string | null;
  }>;
}

export interface OwnerNodeBundle {
  node: PublicNodeDto & {
    owner_uid: string | null;
    ed25519_pubkey: string;
    last_audit_seq: number;
    backup_blob_count: number;
    backup_total_bytes: number;
    clock_anchor: {
      boot_id: number;
      uptime_ms: number;
      device_utc_ms: number;
      boot_epoch_ms: number;
      server_utc_ms: number;
    } | null;
  };
  active_beacon: ActiveBeacon | null;
  syncRuns: Array<{
    sync_run_id: string;
    boot_id: number;
    uptime_ms: number;
    server_utc_ms: number;
    ack_audit_seq: number;
    chain_valid: boolean;
    audit_count: number;
    signatures_count: number;
    claims_count: number;
    created_at: string;
  }>;
  auditEvents: Array<{
    seq: number;
    boot_id: number;
    uptime_ms: number;
    evt: string;
    role: string;
    actor: string;
    path: string;
    bytes: number;
    status: number;
    projected_utc_ms?: number | null;
  }>;
  vaultBlobs: Array<{
    blob_id: string;
    filename_hash: string;
    orig_sha256: string;
    orig_size: number;
    ciphertext_bytes: number;
    chunk_count: number;
    drive_file_id: string;
    uploaded_at: string;
  }>;
}
