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
pub struct Device {
    pub id: String,
    pub user_id: String,
    pub public_key: Vec<u8>,
    pub name: Option<String>,
    pub last_active: DateTime<Utc>,
    pub protocol_version: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceResponse {
    pub id: String,
    pub public_key: String, // hex
    pub name: Option<String>,
    pub last_active: String,
    pub protocol_version: u32,
    pub node_id: Option<String>,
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
    pub created_at: String,
    pub role: String,
    pub invite_ticket_blob: Vec<u8>,
    pub acceptance_blob: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectionMemberResponse {
    pub user_id: String,
    pub username: String,
    pub name: String,
    pub role: String,
    pub joined_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectionSnapshotRecord {
    pub collection_id: String,
    pub epoch: u64,
    pub allow_offline_access: bool,
    pub signer_device_id: String,
    pub signer_verifying_key: Vec<u8>,
    pub snapshot_blob: Vec<u8>,
    pub signature: Vec<u8>,
    pub created_at: String,
}
