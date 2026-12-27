use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: String,
    pub username: String,
    pub password_hash: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    pub user_id: String,
    pub refresh_token: String,
    pub expires_at: DateTime<Utc>,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityRecord {
    pub id: String,
    pub username: String,
    pub name: String,
    pub root_public_key: Vec<u8>,
    pub revocation_authority_pk: Option<Vec<u8>>,
    pub recovery_authority_pk: Option<Vec<u8>>,
    pub sss_recovery_pk: Option<Vec<u8>>,
    pub revocation_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    pub id: String,
    pub user_id: String,
    pub public_key: Vec<u8>,
    pub kem_public_key: Vec<u8>,
    pub name: Option<String>,
    pub last_active: DateTime<Utc>,
    pub protocol_version: u32,
    pub node_id: Option<String>,
    pub status: String,
    pub wipe_stage: u32,
    pub added_at: String,
    pub revoked_at: Option<String>,
    pub wipe_acked_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceResponse {
    pub id: String,
    pub public_key: String,     // hex
    pub kem_public_key: String, // hex
    pub name: Option<String>,
    pub last_active: String,
    pub protocol_version: u32,
    pub node_id: Option<String>,
    pub status: String,
    pub wipe_stage: u32,
    pub added_at: String,
    pub revoked_at: Option<String>,
    pub wipe_acked_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub id: String,
    pub event_type: String,
    pub metadata: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FriendResponse {
    pub username: String,
    pub name: String,
    pub status: String,
    pub last_active: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailboxMessage {
    pub id: String,
    pub payload: Vec<u8>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectionInviteResponse {
    pub id: String,
    pub collection_id: String,
    pub inviter_username: String,
    pub inviter_name: String,
    pub status: String,
    pub mode: String,
    pub expires_at: String,
    pub created_at: String,
    pub role: String,
    pub invite_ticket_blob: Vec<u8>,
    pub acceptance_blob: Option<Vec<u8>>,
    pub invitee_identity_id: Option<String>,
    pub invitee_username: Option<String>,
    pub invitee_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectionMemberResponse {
    pub identity_id: String,
    pub username: String,
    pub name: String,
    pub role: String,
    pub status: String,
    pub revocation_authority_pk: Vec<u8>,
    pub recovery_authority_pk: Vec<u8>,
    pub sss_recovery_pk: Option<Vec<u8>>,
    pub revocation_epoch: u64,
    pub joined_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectionSnapshotRecord {
    pub collection_id: String,
    pub epoch: u64,
    pub parent_epoch: u64,
    pub parent_through_seq: u64,
    pub rotation_generation: u64,
    pub epoch_key_fingerprint: Vec<u8>,
    pub through_seq: u64,
    pub allow_offline_access: bool,
    pub rotation_pending: bool,
    pub signer_identity_id: String,
    pub signer_device_id: String,
    pub signer_verifying_key: Vec<u8>,
    pub snapshot_blob: Vec<u8>,
    pub signature: Vec<u8>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectionKeyEnvelopeRecord {
    pub collection_id: String,
    pub epoch: u64,
    pub epoch_key_fingerprint: Vec<u8>,
    pub identity_id: String,
    pub device_id: String,
    pub sender_device_id: String,
    pub sender_verifying_key: Vec<u8>,
    pub wrapped_collection_key: Vec<u8>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectionOpRecord {
    pub collection_id: String,
    pub epoch: u64,
    pub seq: u64,
    pub op_id: String,
    pub signer_identity_id: String,
    pub signer_device_id: String,
    pub epoch_key_fingerprint: Vec<u8>,
    pub encrypted_op: Vec<u8>,
    pub signature: Vec<u8>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectionTombstoneRecord {
    pub collection_id: String,
    pub deleted_by_identity_id: String,
    pub deleted_by_device_id: String,
    pub tombstone_blob: Vec<u8>,
    pub signature: Vec<u8>,
    pub deleted_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationRotationRecord {
    pub identity_id: String,
    pub old_epoch: u64,
    pub new_epoch: u64,
    pub rotation_blob: Vec<u8>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectionAttachmentRecord {
    pub attachment_id: String,
    pub collection_id: String,
    pub item_id: String,
    pub epoch: u64,
    pub epoch_key_fingerprint: Vec<u8>,
    pub wrapped_attachment_key: Vec<u8>,
    pub encrypted_metadata: Vec<u8>,
    pub total_bytes: u64,
    pub chunk_size: u32,
    pub total_chunks: u32,
    pub committed_chunks: u32,
    pub status: String,
    pub uploader_identity_id: String,
    pub expires_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}
