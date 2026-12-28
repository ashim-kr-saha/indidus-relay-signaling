use crate::{
    Error, Result,
    models::user::{
        AuditLogEntry, CollectionAttachmentRecord, CollectionInviteResponse,
        CollectionKeyEnvelopeRecord, CollectionMemberResponse, CollectionOpRecord,
        CollectionSnapshotRecord, CollectionTombstoneRecord, Device, DeviceResponse,
        FriendResponse, IdentityRecord, MailboxMessage, RevocationRotationRecord,
    },
};
use chrono::{DateTime, Utc};
use mini_moka::sync::Cache;
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::{OptionalExtension, TransactionBehavior};
use std::collections::HashSet;
use std::path::Path;
use tracing::info;

pub const RELAY_SCHEMA_VERSION: u32 = 3;

pub type DbPool = Pool<SqliteConnectionManager>;

type IdentityAuthorityRow = (Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>, i64);
type ExistingCollectionOpRow = (u64, u64, String, String, Vec<u8>, Vec<u8>, Vec<u8>, String);

pub struct NewCollectionInvite<'a> {
    pub collection_id: &'a str,
    pub inviter_identity_id: &'a str,
    pub invitee_username: Option<&'a str>,
    pub role: &'a str,
    pub mode: &'a str,
    pub expires_at: Option<&'a str>,
    pub invite_ticket_blob: &'a [u8],
}

#[derive(Debug)]
struct SqliteConnectionCustomizer;

impl r2d2::CustomizeConnection<rusqlite::Connection, rusqlite::Error>
    for SqliteConnectionCustomizer
{
    fn on_acquire(
        &self,
        conn: &mut rusqlite::Connection,
    ) -> std::result::Result<(), rusqlite::Error> {
        conn.execute_batch(
            "
            PRAGMA busy_timeout = 5000;
            PRAGMA foreign_keys = ON;
            PRAGMA synchronous = NORMAL;
            PRAGMA temp_store = MEMORY;
            ",
        )
    }
}

#[derive(Clone)]
pub struct ShareData {
    pub payload: Vec<u8>,
    pub owner_identity_id: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub max_views: Option<i32>,
    pub view_count: i32,
}

#[derive(Clone, Debug)]
pub struct IdentityInfo {
    pub id: String,
    pub username: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityRegistrationResult {
    Created {
        identity_id: String,
        device_id: String,
    },
    UsernameConflict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceRegistrationResult {
    Created,
    AlreadyExistsSameIdentity,
    ConflictDifferentIdentity,
    ConflictRevoked,
    MaxDevicesExceeded,
}

#[derive(Clone)]
pub struct Db {
    pool: DbPool,
    identity_cache: Cache<Vec<u8>, Option<IdentityInfo>>,
    authorization_cache: Cache<(String, String), bool>,
}

impl Db {
    pub fn open<P: AsRef<Path>>(path: P) -> anyhow::Result<Self> {
        let manager = SqliteConnectionManager::file(path);
        let pool = Pool::builder()
            .max_size(50) // High-concurrency support
            .connection_customizer(Box::new(SqliteConnectionCustomizer))
            .build(manager)?;
        let identity_cache = Cache::builder()
            .max_capacity(1000)
            .time_to_idle(std::time::Duration::from_secs(300))
            .build();
        let authorization_cache = Cache::builder()
            .max_capacity(10000)
            .time_to_live(std::time::Duration::from_secs(60))
            .build();
        let db = Self {
            pool,
            identity_cache,
            authorization_cache,
        };
        db.init_schema()?;
        Ok(db)
    }

    fn init_schema(&self) -> anyhow::Result<()> {
        info!("Initializing database schema...");
        let conn = self.pool.get()?;

        // Performance optimizations for SQLite
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA temp_store = MEMORY;
            PRAGMA cache_size = -64000; -- 64MB
            PRAGMA mmap_size = 268435456; -- 256MB
            PRAGMA threads = 4;
        ",
        )?;

        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS identities (
                id TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                root_public_key BLOB NOT NULL,
                revocation_authority_pk BLOB,
                recovery_authority_pk BLOB,
                sss_recovery_pk BLOB,
                revocation_epoch INTEGER NOT NULL DEFAULT 1,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS revocation_rotations (
                identity_id TEXT NOT NULL,
                old_epoch INTEGER NOT NULL,
                new_epoch INTEGER NOT NULL,
                rotation_blob BLOB NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (identity_id, new_epoch),
                FOREIGN KEY(identity_id) REFERENCES identities(id)
            );

            CREATE TABLE IF NOT EXISTS devices (
                id TEXT PRIMARY KEY,
                identity_id TEXT NOT NULL,
                public_key BLOB NOT NULL,
                kem_public_key BLOB NOT NULL DEFAULT X'',
                name TEXT,
                last_active DATETIME DEFAULT CURRENT_TIMESTAMP,
                protocol_version INTEGER DEFAULT 1,
                node_id TEXT,
                status TEXT NOT NULL DEFAULT 'active',
                wipe_stage INTEGER NOT NULL DEFAULT 0,
                added_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                revoked_at DATETIME,
                wipe_acked_at DATETIME,
                revocation_proof BLOB,
                wipe_ack_blob BLOB,
                registration_proof BLOB,
                registration_timestamp TEXT,
                FOREIGN KEY(identity_id) REFERENCES identities(id)
            );

            CREATE TABLE IF NOT EXISTS friends (
                identity_id_1 TEXT NOT NULL,
                identity_id_2 TEXT NOT NULL,
                status TEXT NOT NULL, -- 'pending', 'confirmed', 'blocked'
                initiator_id TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY(identity_id_1, identity_id_2),
                FOREIGN KEY(identity_id_1) REFERENCES identities(id),
                FOREIGN KEY(identity_id_2) REFERENCES identities(id)
            );

            CREATE TABLE IF NOT EXISTS mailbox (
                id TEXT PRIMARY KEY,
                target_device_id TEXT NOT NULL,
                payload BLOB NOT NULL,
                is_wipe INTEGER NOT NULL DEFAULT 0,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(target_device_id) REFERENCES devices(id)
            );

            CREATE TABLE IF NOT EXISTS shares (
                id TEXT PRIMARY KEY,
                payload BLOB NOT NULL,
                owner_identity_id TEXT, -- For revocation
                expires_at DATETIME,
                max_views INTEGER,
                view_count INTEGER DEFAULT 0,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(owner_identity_id) REFERENCES identities(id)
            );

            CREATE TABLE IF NOT EXISTS collections (
                collection_id TEXT PRIMARY KEY,
                created_by_identity_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                pending_rotation_generation INTEGER NOT NULL DEFAULT 0,
                pending_rotation INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY(created_by_identity_id) REFERENCES identities(id)
            );

            CREATE TABLE IF NOT EXISTS collection_members (
                collection_id TEXT NOT NULL,
                identity_id TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('owner','admin','editor','viewer')),
                status TEXT NOT NULL CHECK(status IN ('active','revoked')),
                revocation_authority_pk BLOB NOT NULL,
                recovery_authority_pk BLOB NOT NULL,
                sss_recovery_pk BLOB NULL,
                revocation_epoch INTEGER NOT NULL DEFAULT 1,
                joined_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (collection_id, identity_id),
                FOREIGN KEY(collection_id) REFERENCES collections(collection_id) ON DELETE CASCADE,
                FOREIGN KEY(identity_id) REFERENCES identities(id)
            );

            CREATE TABLE IF NOT EXISTS collection_key_envelopes (
                collection_id TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                epoch_key_fingerprint BLOB NOT NULL,
                identity_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                sender_device_id TEXT NOT NULL,
                sender_verifying_key BLOB NOT NULL,
                wrapped_collection_key BLOB NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (collection_id, epoch, device_id),
                FOREIGN KEY(collection_id) REFERENCES collections(collection_id) ON DELETE CASCADE,
                FOREIGN KEY(identity_id) REFERENCES identities(id)
            );

            CREATE TABLE IF NOT EXISTS collection_attachments (
                collection_id TEXT NOT NULL,
                attachment_id TEXT NOT NULL,
                item_id TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                epoch_key_fingerprint BLOB NOT NULL,
                wrapped_attachment_key BLOB NOT NULL,
                encrypted_metadata BLOB NOT NULL,
                total_bytes INTEGER NOT NULL,
                chunk_size INTEGER NOT NULL,
                total_chunks INTEGER NOT NULL,
                committed_chunks INTEGER NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('uploading','complete','deleted')),
                uploader_identity_id TEXT NOT NULL,
                expires_at TEXT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (collection_id, attachment_id),
                FOREIGN KEY(collection_id) REFERENCES collections(collection_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS collection_invites (
                id TEXT PRIMARY KEY,
                collection_id TEXT NOT NULL,
                inviter_identity_id TEXT NOT NULL,
                invitee_identity_id TEXT NULL,
                role TEXT NOT NULL CHECK(role IN ('owner','admin','editor','viewer')),
                mode TEXT NOT NULL CHECK(mode IN ('qr_single_use','direct_trusted')),
                status TEXT NOT NULL CHECK(status IN ('pending','awaiting_approval','accepted','declined','cancelled','expired')),
                invite_ticket_blob BLOB NOT NULL,
                acceptance_blob BLOB NULL,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(collection_id) REFERENCES collections(collection_id) ON DELETE CASCADE,
                FOREIGN KEY(inviter_identity_id) REFERENCES identities(id),
                FOREIGN KEY(invitee_identity_id) REFERENCES identities(id)
            );

            CREATE TABLE IF NOT EXISTS collection_ops (
                collection_id TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                seq INTEGER NOT NULL,
                op_id TEXT NOT NULL,
                signer_identity_id TEXT NOT NULL,
                signer_device_id TEXT NOT NULL,
                epoch_key_fingerprint BLOB NOT NULL,
                encrypted_op BLOB NOT NULL,
                signature BLOB NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (collection_id, epoch, seq),
                UNIQUE (collection_id, op_id),
                FOREIGN KEY(collection_id) REFERENCES collections(collection_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS collection_snapshots (
                collection_id TEXT PRIMARY KEY,
                epoch INTEGER NOT NULL,
                parent_epoch INTEGER NOT NULL,
                parent_through_seq INTEGER NOT NULL,
                rotation_generation INTEGER NOT NULL DEFAULT 0,
                epoch_key_fingerprint BLOB NOT NULL,
                through_seq INTEGER NOT NULL,
                allow_offline_access INTEGER NOT NULL,
                rotation_pending INTEGER NOT NULL,
                signer_identity_id TEXT NOT NULL,
                signer_device_id TEXT NOT NULL,
                signer_verifying_key BLOB NOT NULL,
                snapshot_blob BLOB NOT NULL,
                signature BLOB NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS collection_tombstones (
                collection_id TEXT PRIMARY KEY,
                deleted_by_identity_id TEXT NOT NULL,
                deleted_by_device_id TEXT NOT NULL,
                tombstone_blob BLOB NOT NULL,
                signature BLOB NOT NULL,
                deleted_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS collection_tombstone_members (
                collection_id TEXT NOT NULL,
                identity_id TEXT NOT NULL,
                PRIMARY KEY (collection_id, identity_id)
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id TEXT PRIMARY KEY,
                identity_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                metadata TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(identity_id) REFERENCES identities(id)
            );

            CREATE INDEX IF NOT EXISTS idx_mailbox_target ON mailbox(target_device_id);
            CREATE INDEX IF NOT EXISTS idx_audit_logs_identity ON audit_logs(identity_id);
            CREATE INDEX IF NOT EXISTS idx_collection_members_collection ON collection_members(collection_id);
            CREATE INDEX IF NOT EXISTS idx_collection_members_identity ON collection_members(identity_id, status);
            CREATE INDEX IF NOT EXISTS idx_collection_invites_invitee ON collection_invites(invitee_identity_id, status);
            CREATE INDEX IF NOT EXISTS idx_collection_invites_collection ON collection_invites(collection_id, status);
            CREATE INDEX IF NOT EXISTS idx_collection_envelopes_device ON collection_key_envelopes(device_id, collection_id);
            CREATE INDEX IF NOT EXISTS idx_collection_attachments_collection ON collection_attachments(collection_id, status);
            CREATE INDEX IF NOT EXISTS idx_devices_identity ON devices(identity_id);
            CREATE INDEX IF NOT EXISTS idx_devices_identity_status ON devices(identity_id, status);
            CREATE INDEX IF NOT EXISTS idx_devices_public_key ON devices(public_key);
        ",
        )?;

        conn.pragma_update(None, "user_version", RELAY_SCHEMA_VERSION as i32)?;

        // Backfill device registration proof columns on pre-existing dev databases.
        let _ = conn.execute("ALTER TABLE devices ADD COLUMN registration_proof BLOB", []);
        let _ = conn.execute(
            "ALTER TABLE devices ADD COLUMN registration_timestamp TEXT",
            [],
        );

        info!("Database schema initialized successfully.");
        Ok(())
    }

    pub fn checkpoint(&self) -> anyhow::Result<()> {
        let conn = self.pool.get()?;
        conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);")?;
        Ok(())
    }

    // --- Identity Operations ---

    pub fn create_identity_with_primary_device(
        &self,
        username: &str,
        name: &str,
        root_public_key: &[u8],
    ) -> anyhow::Result<String> {
        let device_id = uuid::Uuid::new_v4().to_string();
        match self.create_identity_with_device(
            username,
            name,
            root_public_key,
            &device_id,
            root_public_key,
            &[],
            Some("This Device"),
            None,
            root_public_key,
            root_public_key,
            None,
            1,
        )? {
            IdentityRegistrationResult::Created { identity_id, .. } => Ok(identity_id),
            IdentityRegistrationResult::UsernameConflict => {
                Err(anyhow::anyhow!("Username already registered"))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_identity_with_device(
        &self,
        username: &str,
        name: &str,
        root_public_key: &[u8],
        device_id: &str,
        device_public_key: &[u8],
        device_kem_public_key: &[u8],
        device_name: Option<&str>,
        node_id: Option<&str>,
        revocation_authority_pk: &[u8],
        recovery_authority_pk: &[u8],
        sss_recovery_pk: Option<&[u8]>,
        revocation_epoch: u64,
    ) -> anyhow::Result<IdentityRegistrationResult> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;

        let exists: i64 = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM identities WHERE username = ?1)",
            [username],
            |row| row.get(0),
        )?;
        if exists == 1 {
            return Ok(IdentityRegistrationResult::UsernameConflict);
        }

        let identity_id = uuid::Uuid::new_v4().to_string();
        let epoch_i64 = i64::try_from(revocation_epoch).unwrap_or(1).max(1);
        tx.execute(
            "INSERT INTO identities \
             (id, username, name, root_public_key, revocation_authority_pk, recovery_authority_pk, sss_recovery_pk, revocation_epoch) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            (
                &identity_id,
                username,
                name,
                root_public_key,
                revocation_authority_pk,
                recovery_authority_pk,
                sss_recovery_pk,
                epoch_i64,
            ),
        )?;

        let normalized_device_id = if device_id.trim().is_empty() {
            uuid::Uuid::new_v4().to_string()
        } else {
            device_id.trim().to_string()
        };
        let dev_name = device_name.unwrap_or("This Device");
        tx.execute(
            "INSERT INTO devices \
             (id, identity_id, public_key, kem_public_key, name, protocol_version, node_id, status, wipe_stage) \
             VALUES (?1, ?2, ?3, ?4, ?5, 2, ?6, 'active', 0)",
            (
                &normalized_device_id,
                &identity_id,
                device_public_key,
                device_kem_public_key,
                dev_name,
                node_id,
            ),
        )?;

        tx.commit()?;
        self.identity_cache.invalidate(&root_public_key.to_vec());
        self.identity_cache.invalidate(&device_public_key.to_vec());
        Ok(IdentityRegistrationResult::Created {
            identity_id,
            device_id: normalized_device_id,
        })
    }

    pub fn get_identity_record_by_username(
        &self,
        username: &str,
    ) -> anyhow::Result<Option<IdentityRecord>> {
        let conn = self.pool.get()?;
        conn.query_row(
            "SELECT id, username, name, root_public_key, revocation_authority_pk, recovery_authority_pk, sss_recovery_pk, revocation_epoch \
             FROM identities WHERE username = ?1",
            [username],
            |row| {
                let epoch: i64 = row.get(7)?;
                Ok(IdentityRecord {
                    id: row.get(0)?,
                    username: row.get(1)?,
                    name: row.get(2)?,
                    root_public_key: row.get(3)?,
                    revocation_authority_pk: row.get(4)?,
                    recovery_authority_pk: row.get(5)?,
                    sss_recovery_pk: row.get(6)?,
                    revocation_epoch: u64::try_from(epoch).unwrap_or(1),
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn get_identity_record_by_id(
        &self,
        identity_id: &str,
    ) -> anyhow::Result<Option<IdentityRecord>> {
        let conn = self.pool.get()?;
        conn.query_row(
            "SELECT id, username, name, root_public_key, revocation_authority_pk, recovery_authority_pk, sss_recovery_pk, revocation_epoch \
             FROM identities WHERE id = ?1",
            [identity_id],
            |row| {
                let epoch: i64 = row.get(7)?;
                Ok(IdentityRecord {
                    id: row.get(0)?,
                    username: row.get(1)?,
                    name: row.get(2)?,
                    root_public_key: row.get(3)?,
                    revocation_authority_pk: row.get(4)?,
                    recovery_authority_pk: row.get(5)?,
                    sss_recovery_pk: row.get(6)?,
                    revocation_epoch: u64::try_from(epoch).unwrap_or(1),
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn update_identity_name(&self, identity_id: &str, new_name: &str) -> anyhow::Result<bool> {
        let conn = self.pool.get()?;
        let updated = conn.execute(
            "UPDATE identities SET name = ?1 WHERE id = ?2",
            [new_name, identity_id],
        )?;
        Ok(updated > 0)
    }

    pub fn get_identity_by_username(
        &self,
        username: &str,
    ) -> anyhow::Result<Option<(String, Vec<u8>)>> {
        let conn = self.pool.get()?;
        let mut stmt =
            conn.prepare("SELECT id, root_public_key FROM identities WHERE username = ?1")?;
        let mut rows = stmt.query([username])?;
        if let Some(row) = rows.next()? {
            Ok(Some((row.get(0)?, row.get(1)?)))
        } else {
            Ok(None)
        }
    }

    pub fn get_identity_id_by_username(&self, username: &str) -> anyhow::Result<Option<String>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare("SELECT id FROM identities WHERE username = ?1")?;
        let mut rows = stmt.query([username])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row.get(0)?))
        } else {
            Ok(None)
        }
    }

    // Session operations removed in v4.0 (Stateless Identity)

    // --- Device Operations ---

    pub fn create_device(
        &self,
        identity_id: &str,
        public_key: &[u8],
        name: Option<&str>,
        protocol_version: u32,
        node_id: Option<&str>,
    ) -> anyhow::Result<String> {
        let id = uuid::Uuid::new_v4().to_string();
        let _ = self.create_device_with_id(
            &id,
            identity_id,
            public_key,
            &[],
            name,
            protocol_version,
            node_id,
            None,
            None,
        )?;
        Ok(id)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_device_with_id(
        &self,
        device_id: &str,
        identity_id: &str,
        public_key: &[u8],
        kem_public_key: &[u8],
        name: Option<&str>,
        protocol_version: u32,
        node_id: Option<&str>,
        registration_proof: Option<&[u8]>,
        registration_timestamp: Option<&str>,
    ) -> anyhow::Result<DeviceRegistrationResult> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;

        let existing: Option<(String, String, Vec<u8>)> = tx
            .query_row(
                "SELECT identity_id, status, public_key FROM devices WHERE id = ?1",
                [device_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;

        if let Some((existing_identity, existing_status, existing_pk)) = existing {
            if existing_identity != identity_id {
                return Ok(DeviceRegistrationResult::ConflictDifferentIdentity);
            }
            if existing_status == "revoked" {
                return Ok(DeviceRegistrationResult::ConflictRevoked);
            }
            if existing_pk != public_key {
                return Ok(DeviceRegistrationResult::ConflictDifferentIdentity);
            }
            tx.execute(
                "UPDATE devices SET name = COALESCE(?1, name), node_id = COALESCE(?2, node_id), \
                 kem_public_key = CASE WHEN length(?3) > 0 THEN ?3 ELSE kem_public_key END, \
                 registration_proof = COALESCE(?4, registration_proof), \
                 registration_timestamp = COALESCE(?5, registration_timestamp), \
                 last_active = CURRENT_TIMESTAMP WHERE id = ?6",
                (
                    name,
                    node_id,
                    kem_public_key,
                    registration_proof,
                    registration_timestamp,
                    device_id,
                ),
            )?;
            tx.commit()?;
            return Ok(DeviceRegistrationResult::AlreadyExistsSameIdentity);
        }

        let active_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM devices WHERE identity_id = ?1 AND status = 'active'",
            [identity_id],
            |row| row.get(0),
        )?;
        if active_count >= 20 {
            return Ok(DeviceRegistrationResult::MaxDevicesExceeded);
        }

        tx.execute(
            "INSERT INTO devices (id, identity_id, public_key, kem_public_key, name, protocol_version, node_id, status, wipe_stage, registration_proof, registration_timestamp) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'active', 0, ?8, ?9)",
            (
                device_id,
                identity_id,
                public_key,
                kem_public_key,
                name,
                protocol_version,
                node_id,
                registration_proof,
                registration_timestamp,
            ),
        )?;
        tx.commit()?;
        self.identity_cache.invalidate(&public_key.to_vec());
        self.authorization_cache.invalidate_all();
        Ok(DeviceRegistrationResult::Created)
    }

    pub fn get_devices_by_identity(
        &self,
        identity_id: &str,
    ) -> anyhow::Result<Vec<DeviceResponse>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT id, public_key, kem_public_key, name, last_active, protocol_version, node_id, \
             status, wipe_stage, COALESCE(added_at, last_active), revoked_at, wipe_acked_at \
             FROM devices WHERE identity_id = ?1 ORDER BY COALESCE(added_at, last_active) ASC",
        )?;
        let rows = stmt.query_map([identity_id], |row| {
            let public_key: Vec<u8> = row.get(1)?;
            let kem_public_key: Vec<u8> = row.get(2)?;
            let wipe_stage: i64 = row.get(8)?;
            Ok(DeviceResponse {
                id: row.get(0)?,
                public_key: hex::encode(public_key),
                kem_public_key: hex::encode(kem_public_key),
                name: row.get(3)?,
                last_active: row.get(4)?,
                protocol_version: row.get(5)?,
                node_id: row.get(6)?,
                status: row.get(7)?,
                wipe_stage: u32::try_from(wipe_stage).unwrap_or(0),
                added_at: row.get(9)?,
                revoked_at: row.get(10)?,
                wipe_acked_at: row.get(11)?,
            })
        })?;

        let mut devices = Vec::new();
        for device in rows {
            devices.push(device?);
        }
        Ok(devices)
    }

    pub fn get_device_by_id(&self, device_id: &str) -> anyhow::Result<Option<Device>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT id, identity_id, public_key, kem_public_key, name, last_active, protocol_version, \
             node_id, status, wipe_stage, COALESCE(added_at, last_active), revoked_at, wipe_acked_at \
             FROM devices WHERE id = ?1",
        )?;
        let mut rows = stmt.query([device_id])?;
        if let Some(row) = rows.next()? {
            let wipe_stage: i64 = row.get(9)?;
            Ok(Some(Device {
                id: row.get(0)?,
                user_id: row.get(1)?,
                public_key: row.get(2)?,
                kem_public_key: row.get(3)?,
                name: row.get(4)?,
                last_active: row.get(5)?,
                protocol_version: row.get(6)?,
                node_id: row.get(7)?,
                status: row.get(8)?,
                wipe_stage: u32::try_from(wipe_stage).unwrap_or(0),
                added_at: row.get(10)?,
                revoked_at: row.get(11)?,
                wipe_acked_at: row.get(12)?,
            }))
        } else {
            Ok(None)
        }
    }

    pub fn get_device_auth_info(
        &self,
        device_id: &str,
    ) -> anyhow::Result<Option<(Device, IdentityRecord)>> {
        let conn = self.pool.get()?;
        conn.query_row(
            "SELECT d.id, d.identity_id, d.public_key, d.kem_public_key, d.name, d.last_active, d.protocol_version, \
             d.node_id, d.status, d.wipe_stage, COALESCE(d.added_at, d.last_active), d.revoked_at, d.wipe_acked_at, \
             i.id, i.username, i.name, i.root_public_key, i.revocation_authority_pk, i.recovery_authority_pk, \
             i.sss_recovery_pk, i.revocation_epoch \
             FROM devices d JOIN identities i ON d.identity_id = i.id WHERE d.id = ?1",
            [device_id],
            |row| {
                let wipe_stage: i64 = row.get(9)?;
                let epoch: i64 = row.get(20)?;
                let device = Device {
                    id: row.get(0)?,
                    user_id: row.get(1)?,
                    public_key: row.get(2)?,
                    kem_public_key: row.get(3)?,
                    name: row.get(4)?,
                    last_active: row.get(5)?,
                    protocol_version: row.get(6)?,
                    node_id: row.get(7)?,
                    status: row.get(8)?,
                    wipe_stage: u32::try_from(wipe_stage).unwrap_or(0),
                    added_at: row.get(10)?,
                    revoked_at: row.get(11)?,
                    wipe_acked_at: row.get(12)?,
                };
                let identity = IdentityRecord {
                    id: row.get(13)?,
                    username: row.get(14)?,
                    name: row.get(15)?,
                    root_public_key: row.get(16)?,
                    revocation_authority_pk: row.get(17)?,
                    recovery_authority_pk: row.get(18)?,
                    sss_recovery_pk: row.get(19)?,
                    revocation_epoch: u64::try_from(epoch).unwrap_or(1),
                };
                Ok((device, identity))
            },
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn get_active_device_ids_by_identity(
        &self,
        identity_id: &str,
    ) -> anyhow::Result<Vec<String>> {
        let conn = self.pool.get()?;
        let mut stmt =
            conn.prepare("SELECT id FROM devices WHERE identity_id = ?1 AND status = 'active'")?;
        let rows = stmt.query_map([identity_id], |row| row.get(0))?;
        let mut ids = Vec::new();
        for id in rows {
            ids.push(id?);
        }
        Ok(ids)
    }

    pub fn touch_device_last_active(&self, device_id: &str) -> anyhow::Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "UPDATE devices SET last_active = CURRENT_TIMESTAMP WHERE id = ?1",
            [device_id],
        )?;
        Ok(())
    }

    pub fn revoke_device_with_mailbox(
        &self,
        identity_id: &str,
        target_device_id: &str,
        remote_wipe_payload: &[u8],
        rotation_chain: Option<&[u8]>,
    ) -> anyhow::Result<bool> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;

        let updated = tx.execute(
            "UPDATE devices SET status = 'revoked', wipe_stage = 2, \
             revoked_at = COALESCE(revoked_at, CURRENT_TIMESTAMP), revocation_proof = ?3 \
             WHERE id = ?1 AND identity_id = ?2 AND status = 'active'",
            (target_device_id, identity_id, remote_wipe_payload),
        )?;
        if updated == 0 {
            return Ok(false);
        }

        let extra_len = rotation_chain.map_or(0, <[u8]>::len);
        let (count, total_size): (i64, i64) = tx.query_row(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(payload)), 0) FROM mailbox WHERE target_device_id = ?1",
            [target_device_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if count >= 64
            || total_size + (remote_wipe_payload.len() as i64) + (extra_len as i64)
                > 4 * 1024 * 1024
        {
            tx.execute(
                "DELETE FROM mailbox WHERE target_device_id = ?1 AND is_wipe = 0",
                [target_device_id],
            )?;
        }

        if let Some(chain) = rotation_chain
            && !chain.is_empty()
        {
            let chain_msg_id = uuid::Uuid::new_v4().to_string();
            tx.execute(
                "INSERT INTO mailbox (id, target_device_id, payload, is_wipe) VALUES (?1, ?2, ?3, 1)",
                (&chain_msg_id, target_device_id, chain),
            )?;
        }

        let msg_id = uuid::Uuid::new_v4().to_string();
        tx.execute(
            "INSERT INTO mailbox (id, target_device_id, payload, is_wipe) VALUES (?1, ?2, ?3, 1)",
            (&msg_id, target_device_id, remote_wipe_payload),
        )?;

        // Delete revoked device's collection key envelopes and flag affected collections for rotation
        tx.execute(
            "DELETE FROM collection_key_envelopes WHERE device_id = ?1",
            [target_device_id],
        )?;
        tx.execute(
            "UPDATE collection_snapshots \
             SET rotation_generation = rotation_generation + 1, rotation_pending = 1 \
             WHERE collection_id IN ( \
                 SELECT collection_id FROM collection_members \
                 WHERE identity_id = ?1 AND status = 'active' \
             )",
            [identity_id],
        )?;

        tx.commit()?;
        self.identity_cache.invalidate_all();
        self.authorization_cache.invalidate_all();
        Ok(true)
    }

    pub fn record_wipe_ack(
        &self,
        device_id: &str,
        identity_id: &str,
        wipe_ack_blob: &[u8],
    ) -> anyhow::Result<bool> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;

        let updated = tx.execute(
            "UPDATE devices SET wipe_stage = 4, wipe_acked_at = CURRENT_TIMESTAMP, wipe_ack_blob = ?3 \
             WHERE id = ?1 AND identity_id = ?2 AND status = 'revoked' AND wipe_acked_at IS NULL",
            (device_id, identity_id, wipe_ack_blob),
        )?;
        if updated == 0 {
            return Ok(false);
        }

        tx.execute(
            "DELETE FROM mailbox WHERE target_device_id = ?1",
            [device_id],
        )?;

        tx.commit()?;
        self.identity_cache.invalidate_all();
        self.authorization_cache.invalidate_all();
        Ok(true)
    }

    pub fn rotate_revocation_key(
        &self,
        identity_id: &str,
        old_epoch: u64,
        new_epoch: u64,
        new_rev_pk: &[u8],
        rotation_blob: &[u8],
    ) -> anyhow::Result<bool> {
        if new_epoch != old_epoch.saturating_add(1) {
            return Ok(false);
        }
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let old_i64 = i64::try_from(old_epoch)?;
        let new_i64 = i64::try_from(new_epoch)?;
        let updated = tx.execute(
            "UPDATE identities SET revocation_authority_pk = ?1, revocation_epoch = ?2 \
             WHERE id = ?3 AND revocation_epoch = ?4",
            (new_rev_pk, new_i64, identity_id, old_i64),
        )?;
        if updated != 1 {
            return Ok(false);
        }
        let now = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO revocation_rotations (identity_id, old_epoch, new_epoch, rotation_blob, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![identity_id, old_i64, new_i64, rotation_blob, now],
        )?;
        tx.commit()?;
        Ok(true)
    }

    pub fn get_revocation_rotations_after_epoch(
        &self,
        identity_id: &str,
        after_epoch: u64,
    ) -> anyhow::Result<Vec<RevocationRotationRecord>> {
        let conn = self.pool.get()?;
        let after_i64 = i64::try_from(after_epoch).unwrap_or(0);
        let mut stmt = conn.prepare(
            "SELECT identity_id, old_epoch, new_epoch, rotation_blob, created_at \
             FROM revocation_rotations \
             WHERE identity_id = ?1 AND new_epoch > ?2 \
             ORDER BY new_epoch ASC",
        )?;
        let rows = stmt.query_map(rusqlite::params![identity_id, after_i64], |r| {
            Ok(RevocationRotationRecord {
                identity_id: r.get(0)?,
                old_epoch: r.get::<_, i64>(1)?.max(0) as u64,
                new_epoch: r.get::<_, i64>(2)?.max(0) as u64,
                rotation_blob: r.get(3)?,
                created_at: r.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn set_sss_recovery_pk(&self, identity_id: &str, sss_pk: &[u8]) -> anyhow::Result<bool> {
        let conn = self.pool.get()?;
        let updated = conn.execute(
            "UPDATE identities SET sss_recovery_pk = ?1 WHERE id = ?2",
            (sss_pk, identity_id),
        )?;
        Ok(updated == 1)
    }

    pub fn verify_active_device_for_username(
        &self,
        username: &str,
        device_id: &str,
    ) -> anyhow::Result<bool> {
        let conn = self.pool.get()?;
        let exists: i64 = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM devices d JOIN identities i ON d.identity_id = i.id \
             WHERE i.username = ?1 AND d.id = ?2 AND d.status = 'active')",
            [username, device_id],
            |row| row.get(0),
        )?;
        Ok(exists == 1)
    }

    pub fn is_device_revoked_or_conflicting(
        &self,
        identity_id: &str,
        device_id: &str,
    ) -> anyhow::Result<bool> {
        let conn = self.pool.get()?;
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT identity_id, status FROM devices WHERE id = ?1",
                [device_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok(match row {
            Some((existing_id, status)) => existing_id != identity_id || status == "revoked",
            None => false,
        })
    }

    /// Resolves an identity strictly from an **active** device signing key (`devices.public_key`).
    /// Never falls back to `identities.root_public_key`.
    pub fn get_active_device_public_key(
        &self,
        device_id: &str,
        identity_id: &str,
    ) -> anyhow::Result<Option<Vec<u8>>> {
        let conn = self.pool.get()?;
        let pk: Option<Vec<u8>> = conn
            .query_row(
                "SELECT public_key FROM devices WHERE id = ?1 AND identity_id = ?2 AND status = 'active'",
                [device_id, identity_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(pk)
    }

    pub fn can_read_revocation_rotations(
        &self,
        caller_identity_id: &str,
        target_identity_id: &str,
    ) -> anyhow::Result<bool> {
        let conn = self.pool.get()?;
        let shared_collection: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM collection_members a \
                 JOIN collection_members b ON a.collection_id = b.collection_id \
                 WHERE a.identity_id = ?1 AND b.identity_id = ?2 \
                   AND a.status = 'active' AND b.status = 'active' LIMIT 1",
                [caller_identity_id, target_identity_id],
                |r| r.get(0),
            )
            .optional()?;
        if shared_collection.is_some() {
            return Ok(true);
        }
        let is_friend: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM friends \
                 WHERE ((identity_id_1 = ?1 AND identity_id_2 = ?2) \
                     OR (identity_id_1 = ?2 AND identity_id_2 = ?1)) \
                   AND status = 'confirmed' LIMIT 1",
                [caller_identity_id, target_identity_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(is_friend.is_some())
    }

    pub fn get_identity_by_active_device_key(
        &self,
        public_key: &[u8],
    ) -> anyhow::Result<Option<IdentityInfo>> {
        let conn = self.pool.get()?;
        conn.query_row(
            "SELECT i.id, i.username FROM devices d \
             JOIN identities i ON d.identity_id = i.id \
             WHERE d.public_key = ?1 AND d.status = 'active'",
            [public_key],
            |row| {
                Ok(IdentityInfo {
                    id: row.get(0)?,
                    username: row.get(1)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn get_identity_by_public_key(
        &self,
        public_key: &[u8],
    ) -> anyhow::Result<Option<IdentityInfo>> {
        let key = public_key.to_vec();
        // Check cache first
        if let Some(cached) = self.identity_cache.get(&key) {
            return Ok(cached);
        }

        let info = self.get_identity_by_public_key_db(public_key)?;

        // Cache the result (even if None, to prevent repetitive negative lookups)
        self.identity_cache.insert(key, info.clone());

        Ok(info)
    }

    fn get_identity_by_public_key_db(
        &self,
        public_key: &[u8],
    ) -> anyhow::Result<Option<IdentityInfo>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "
            SELECT i.id, i.username FROM devices d
            JOIN identities i ON d.identity_id = i.id
            WHERE d.public_key = ?1 AND d.status = 'active'
        ",
        )?;
        let mut rows = stmt.query_map([public_key], |row| {
            Ok(IdentityInfo {
                id: row.get(0)?,
                username: row.get(1)?,
            })
        })?;

        if let Some(res) = rows.next() {
            return Ok(Some(res?));
        }

        // Also check identities table (Root Key)
        let mut stmt =
            conn.prepare("SELECT id, username FROM identities WHERE root_public_key = ?1")?;
        let mut rows = stmt.query_map([public_key], |row| {
            Ok(IdentityInfo {
                id: row.get(0)?,
                username: row.get(1)?,
            })
        })?;

        if let Some(res) = rows.next() {
            Ok(Some(res?))
        } else {
            Ok(None)
        }
    }

    pub fn delete_device(&self, device_id: &str, identity_id: &str) -> anyhow::Result<()> {
        let conn = self.pool.get()?;

        // We don't know the public key here without querying,
        // so for security we clear the whole identity cache or
        // just let it expire. Since device deletion is rare,
        // clearing is safest.
        conn.execute(
            "DELETE FROM devices WHERE id = ?1 AND identity_id = ?2",
            [device_id, identity_id],
        )?;
        self.identity_cache.invalidate_all();
        self.authorization_cache.invalidate_all();
        Ok(())
    }

    // --- Friend Operations ---

    pub fn create_friend_request(
        &self,
        identity_id: &str,
        friend_identity_id: &str,
    ) -> anyhow::Result<()> {
        let conn = self.pool.get()?;
        let (u1, u2) = if identity_id < friend_identity_id {
            (identity_id, friend_identity_id)
        } else {
            (friend_identity_id, identity_id)
        };
        conn.execute(
            "INSERT OR IGNORE INTO friends (identity_id_1, identity_id_2, status, initiator_id) VALUES (?1, ?2, 'pending', ?3)",
            [u1, u2, identity_id],
        )?;
        Ok(())
    }

    pub fn get_friends(&self, identity_id: &str) -> anyhow::Result<Vec<FriendResponse>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare("
            SELECT i.username, i.name, f.status, 
                   (SELECT MAX(last_active) FROM devices d WHERE d.identity_id = i.id) as last_active
            FROM friends f
            JOIN identities i ON (i.id = f.identity_id_2 AND f.identity_id_1 = ?1) OR (i.id = f.identity_id_1 AND f.identity_id_2 = ?1)
        ")?;
        let rows = stmt.query_map([identity_id], |row| {
            Ok(FriendResponse {
                username: row.get(0)?,
                name: row.get(1)?,
                status: row.get(2)?,
                last_active: row.get(3)?,
            })
        })?;

        let mut friends = Vec::new();
        for friend in rows {
            friends.push(friend?);
        }
        Ok(friends)
    }

    pub fn confirm_friendship(
        &self,
        friend_identity_id: &str,
        acceptor_identity_id: &str,
    ) -> anyhow::Result<()> {
        let conn = self.pool.get()?;
        let (u1, u2) = if friend_identity_id < acceptor_identity_id {
            (friend_identity_id, acceptor_identity_id)
        } else {
            (acceptor_identity_id, friend_identity_id)
        };
        let updated = conn.execute(
            "UPDATE friends SET status = 'confirmed' WHERE identity_id_1 = ?1 AND identity_id_2 = ?2 AND status = 'pending' AND (initiator_id IS NULL OR initiator_id != ?3)",
            [u1, u2, acceptor_identity_id],
        )?;
        if updated == 0 {
            return Err(anyhow::anyhow!(
                "No pending incoming friend request to accept"
            ));
        }
        self.authorization_cache.invalidate_all();
        Ok(())
    }

    pub fn delete_friend(&self, identity_id_1: &str, identity_id_2: &str) -> anyhow::Result<()> {
        let conn = self.pool.get()?;
        let (u1, u2) = if identity_id_1 < identity_id_2 {
            (identity_id_1, identity_id_2)
        } else {
            (identity_id_2, identity_id_1)
        };
        conn.execute(
            "DELETE FROM friends WHERE identity_id_1 = ?1 AND identity_id_2 = ?2",
            [u1, u2],
        )?;
        self.authorization_cache.invalidate_all();
        Ok(())
    }

    pub fn is_authorized_to_message(
        &self,
        from_device_id: &str,
        target_device_id: &str,
    ) -> anyhow::Result<bool> {
        let key = (from_device_id.to_string(), target_device_id.to_string());
        if let Some(authorized) = self.authorization_cache.get(&key) {
            return Ok(authorized);
        }

        let conn = self.pool.get()?;

        // 1. Get identity IDs for both ACTIVE devices
        let from_identity: String = conn
            .query_row(
                "SELECT identity_id FROM devices WHERE id = ?1 AND status = 'active'",
                [from_device_id],
                |row| row.get(0),
            )
            .map_err(|e| {
                tracing::error!(
                    "Auth check failed: active source device {} not found: {}",
                    from_device_id,
                    e
                );
                anyhow::anyhow!("Active source device not found")
            })?;

        let target_identity: String = conn
            .query_row(
                "SELECT identity_id FROM devices WHERE id = ?1 AND status = 'active'",
                [target_device_id],
                |row| row.get(0),
            )
            .map_err(|e| {
                tracing::warn!(
                    "Auth check: active target device {} not found: {}",
                    target_device_id,
                    e
                );
                anyhow::anyhow!("Active target device not found")
            })?;

        // 2. If same identity, allowed (multi-device)
        if from_identity == target_identity {
            self.authorization_cache.insert(key, true);
            return Ok(true);
        }

        // 3. Check if confirmed friends
        let (u1, u2) = if from_identity < target_identity {
            (&from_identity, &target_identity)
        } else {
            (&target_identity, &from_identity)
        };

        let status: Option<String> = conn
            .query_row(
                "SELECT status FROM friends WHERE identity_id_1 = ?1 AND identity_id_2 = ?2",
                [u1, u2],
                |row| row.get(0),
            )
            .optional()?;

        let authorized = status == Some("confirmed".to_string());
        self.authorization_cache.insert(key, authorized);
        Ok(authorized)
    }

    pub fn is_identity_authorized_to_message_device(
        &self,
        from_identity_id: &str,
        target_device_id: &str,
    ) -> anyhow::Result<bool> {
        let conn = self.pool.get()?;
        let target_identity: Option<String> = conn
            .query_row(
                "SELECT identity_id FROM devices WHERE id = ?1 AND status = 'active'",
                [target_device_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(target_identity) = target_identity else {
            return Ok(false);
        };
        if from_identity_id == target_identity {
            return Ok(true);
        }
        let (u1, u2) = if from_identity_id < target_identity.as_str() {
            (from_identity_id, target_identity.as_str())
        } else {
            (target_identity.as_str(), from_identity_id)
        };
        let status: Option<String> = conn
            .query_row(
                "SELECT status FROM friends WHERE identity_id_1 = ?1 AND identity_id_2 = ?2",
                [u1, u2],
                |row| row.get(0),
            )
            .optional()?;
        Ok(status.as_deref() == Some("confirmed"))
    }

    pub fn block_friend(&self, identity_id: &str, blocked_identity_id: &str) -> anyhow::Result<()> {
        let conn = self.pool.get()?;
        let (u1, u2) = if identity_id < blocked_identity_id {
            (identity_id, blocked_identity_id)
        } else {
            (blocked_identity_id, identity_id)
        };
        conn.execute(
            "UPDATE friends SET status = 'blocked', initiator_id = ?3 WHERE identity_id_1 = ?1 AND identity_id_2 = ?2",
            [u1, u2, identity_id],
        )?;
        self.authorization_cache.invalidate_all();
        Ok(())
    }

    // --- Mailbox Operations ---

    pub fn enqueue_mailbox_message(&self, device_id: &str, payload: &[u8]) -> anyhow::Result<()> {
        let conn = self.pool.get()?;

        // Check mailbox quota (max 100 messages or 10MB total per device)
        let (count, total_size): (i64, i64) = conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(payload)), 0) FROM mailbox WHERE target_device_id = ?1",
            [device_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;

        if count >= 100 {
            return Err(anyhow::anyhow!(
                "Mailbox message count quota exceeded (max 100)"
            ));
        }
        if total_size + (payload.len() as i64) > 10 * 1024 * 1024 {
            return Err(anyhow::anyhow!("Mailbox size quota exceeded (max 10MB)"));
        }

        let id = uuid::Uuid::new_v4().to_string();
        conn.execute(
            "INSERT INTO mailbox (id, target_device_id, payload, is_wipe) VALUES (?1, ?2, ?3, 0)",
            (&id, device_id, payload),
        )?;
        Ok(())
    }

    pub fn peek_mailbox_messages(&self, device_id: &str) -> anyhow::Result<Vec<MailboxMessage>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT id, payload, created_at FROM mailbox WHERE target_device_id = ?1 ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map([device_id], |row| {
            Ok(MailboxMessage {
                id: row.get(0)?,
                payload: row.get(1)?,
                created_at: row.get(2)?,
            })
        })?;

        let mut msgs = Vec::new();
        for msg in rows {
            msgs.push(msg?);
        }
        Ok(msgs)
    }

    pub fn delete_non_wipe_mailbox_messages(
        &self,
        device_id: &str,
        ids: &[String],
    ) -> anyhow::Result<usize> {
        if ids.is_empty() {
            return Ok(0);
        }
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;
        let mut deleted = 0usize;
        {
            let mut stmt = tx.prepare(
                "DELETE FROM mailbox WHERE target_device_id = ?1 AND id = ?2 AND is_wipe = 0",
            )?;
            for id in ids {
                deleted += stmt.execute([device_id, id.as_str()])?;
            }
        }
        tx.commit()?;
        Ok(deleted)
    }

    pub fn delete_mailbox_messages(
        &self,
        device_id: &str,
        ids: &[String],
    ) -> anyhow::Result<usize> {
        if ids.is_empty() {
            return Ok(0);
        }
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;
        let mut deleted = 0usize;
        {
            let mut stmt =
                tx.prepare("DELETE FROM mailbox WHERE target_device_id = ?1 AND id = ?2")?;
            for id in ids {
                deleted += stmt.execute([device_id, id.as_str()])?;
            }
        }
        tx.commit()?;
        Ok(deleted)
    }

    // --- Shared Collection Operations ---

    pub fn is_collection_member(
        &self,
        collection_id: &str,
        identity_id: &str,
    ) -> anyhow::Result<bool> {
        let conn = self.pool.get()?;
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM collection_members \
                 WHERE collection_id = ?1 AND identity_id = ?2 AND status = 'active'",
                [collection_id, identity_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(exists.is_some())
    }

    pub fn is_collection_tombstoned(&self, collection_id: &str) -> anyhow::Result<bool> {
        let conn = self.pool.get()?;
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM collection_tombstones WHERE collection_id = ?1",
                [collection_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(exists.is_some())
    }

    pub fn get_collection_active_device_ids(
        &self,
        collection_id: &str,
    ) -> anyhow::Result<Vec<String>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT d.id FROM devices d \
             JOIN collection_members m ON m.identity_id = d.identity_id \
             WHERE m.collection_id = ?1 AND m.status = 'active' AND d.status = 'active'",
        )?;
        let rows = stmt.query_map([collection_id], |r| r.get(0))?;
        let mut ids = Vec::new();
        for id in rows {
            ids.push(id?);
        }
        Ok(ids)
    }

    pub fn get_affected_collections_for_identity(
        &self,
        identity_id: &str,
    ) -> anyhow::Result<Vec<(String, u64, u64)>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT m.collection_id, COALESCE(s.epoch, 0), COALESCE(s.rotation_generation, 0) \
             FROM collection_members m \
             LEFT JOIN collection_snapshots s ON s.collection_id = m.collection_id \
             WHERE m.identity_id = ?1 AND m.status = 'active'",
        )?;
        let rows = stmt.query_map([identity_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?.max(0) as u64,
                r.get::<_, i64>(2)?.max(0) as u64,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Explicitly creates a collection record and enrolls the creator as active `owner`
    /// with their current recovery tuple pinned from `identities`. Rejects tombstoned or
    /// already-existing `collection_id` values.
    pub fn create_collection(&self, collection_id: &str, creator_identity_id: &str) -> Result<()> {
        let mut conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let tombstoned: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM collection_tombstones WHERE collection_id = ?1",
                [collection_id],
                |r| r.get(0),
            )
            .optional()?;
        if tombstoned.is_some() {
            return Err(Error::Conflict(
                "Collection ID has been permanently deleted".to_string(),
            ));
        }

        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM collections WHERE collection_id = ?1",
                [collection_id],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_some() {
            return Err(Error::Conflict("Collection already exists".to_string()));
        }

        let (rev_pk, rec_pk, sss_pk, rev_epoch): IdentityAuthorityRow = tx
            .query_row(
                "SELECT revocation_authority_pk, recovery_authority_pk, sss_recovery_pk, revocation_epoch \
                 FROM identities WHERE id = ?1",
                [creator_identity_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?
            .ok_or(Error::NotFound)?;

        let rev_pk = rev_pk.ok_or_else(|| {
            Error::BadRequest("Creator identity missing revocation_authority_pk".to_string())
        })?;
        let rec_pk = rec_pk.ok_or_else(|| {
            Error::BadRequest("Creator identity missing recovery_authority_pk".to_string())
        })?;

        let now = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO collections (collection_id, created_by_identity_id, created_at) \
             VALUES (?1, ?2, ?3)",
            rusqlite::params![collection_id, creator_identity_id, now],
        )?;
        tx.execute(
            "INSERT INTO collection_members \
             (collection_id, identity_id, role, status, revocation_authority_pk, recovery_authority_pk, sss_recovery_pk, revocation_epoch, joined_at, updated_at) \
             VALUES (?1, ?2, 'owner', 'active', ?3, ?4, ?5, ?6, ?7, ?7)",
            rusqlite::params![
                collection_id,
                creator_identity_id,
                rev_pk,
                rec_pk,
                sss_pk,
                rev_epoch.max(1),
                now,
            ],
        )?;

        tx.commit()?;
        Ok(())
    }

    pub fn create_collection_invite(
        &self,
        params: &NewCollectionInvite<'_>,
    ) -> Result<CollectionInviteResponse> {
        let collection_id = params.collection_id;
        let inviter_identity_id = params.inviter_identity_id;
        let invitee_username = params.invitee_username;
        let role = params.role;
        let mode = params.mode;
        let expires_at = params.expires_at;
        let invite_ticket_blob = params.invite_ticket_blob;
        let normalized_role = role.trim().to_ascii_lowercase();
        if !matches!(
            normalized_role.as_str(),
            "owner" | "admin" | "editor" | "viewer"
        ) {
            return Err(Error::BadRequest(format!(
                "Invalid collection role: {role}"
            )));
        }
        let normalized_mode = if mode.trim().is_empty() {
            if invitee_username.is_some_and(|u| !u.trim().is_empty()) {
                "direct_trusted"
            } else {
                "qr_single_use"
            }
        } else {
            mode.trim()
        };
        if !matches!(normalized_mode, "qr_single_use" | "direct_trusted") {
            return Err(Error::BadRequest(format!(
                "Invalid invite mode: {normalized_mode}"
            )));
        }

        let mut conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let tombstoned: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM collection_tombstones WHERE collection_id = ?1",
                [collection_id],
                |r| r.get(0),
            )
            .optional()?;
        if tombstoned.is_some() {
            return Err(Error::NotFound);
        }

        let inviter_role: Option<String> = tx
            .query_row(
                "SELECT role FROM collection_members \
                 WHERE collection_id = ?1 AND identity_id = ?2 AND status = 'active'",
                [collection_id, inviter_identity_id],
                |row| row.get(0),
            )
            .optional()?;

        match inviter_role.as_deref() {
            Some("owner") => {}
            Some("admin") if matches!(normalized_role.as_str(), "editor" | "viewer") => {}
            _ => {
                return Err(Error::Auth(format!(
                    "Not authorized to invite role '{normalized_role}' into collection"
                )));
            }
        }

        let (invitee_identity_id, invitee_uname, invitee_name) =
            if normalized_mode == "direct_trusted" {
                let target_username = invitee_username
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        Error::BadRequest(
                            "invitee_username is required for direct_trusted invites".to_string(),
                        )
                    })?;
                let row: (String, String, String) = tx
                    .query_row(
                        "SELECT id, username, name FROM identities WHERE username = ?1",
                        [target_username],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?
                    .ok_or(Error::NotFound)?;
                (Some(row.0), Some(row.1), Some(row.2))
            } else if let Some(target_username) =
                invitee_username.map(str::trim).filter(|s| !s.is_empty())
            {
                let row: (String, String, String) = tx
                    .query_row(
                        "SELECT id, username, name FROM identities WHERE username = ?1",
                        [target_username],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?
                    .ok_or(Error::NotFound)?;
                (Some(row.0), Some(row.1), Some(row.2))
            } else {
                (None, None, None)
            };

        let (inviter_username, inviter_name): (String, String) = tx.query_row(
            "SELECT username, name FROM identities WHERE id = ?1",
            [inviter_identity_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;

        let created_at = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let now_utc = Utc::now();
        let resolved_expires_at = match expires_at.map(str::trim).filter(|s| !s.is_empty()) {
            Some(ts) => {
                let parsed = DateTime::parse_from_rfc3339(ts)
                    .map_err(|e| {
                        Error::BadRequest(format!("Invalid RFC3339 expires_at timestamp: {e}"))
                    })?
                    .with_timezone(&Utc);
                if parsed <= now_utc || parsed > now_utc + chrono::Duration::days(30) {
                    return Err(Error::BadRequest(
                        "Invite expires_at must be in the future and at most 30 days ahead"
                            .to_string(),
                    ));
                }
                parsed.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            }
            None => (now_utc + chrono::Duration::hours(24))
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        };

        let id = uuid::Uuid::new_v4().to_string();
        tx.execute(
            "INSERT INTO collection_invites \
             (id, collection_id, inviter_identity_id, invitee_identity_id, role, mode, status, invite_ticket_blob, expires_at, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', ?7, ?8, ?9)",
            rusqlite::params![
                &id,
                collection_id,
                inviter_identity_id,
                invitee_identity_id,
                normalized_role,
                normalized_mode,
                invite_ticket_blob,
                resolved_expires_at,
                created_at,
            ],
        )?;

        tx.commit()?;
        Ok(CollectionInviteResponse {
            id,
            collection_id: collection_id.to_string(),
            inviter_username,
            inviter_name,
            status: "pending".to_string(),
            mode: normalized_mode.to_string(),
            expires_at: resolved_expires_at,
            created_at,
            role: normalized_role,
            invite_ticket_blob: invite_ticket_blob.to_vec(),
            acceptance_blob: None,
            invitee_identity_id,
            invitee_username: invitee_uname,
            invitee_name,
        })
    }

    pub fn get_collection_invite_by_id(
        &self,
        invite_id: &str,
        caller_identity_id: &str,
    ) -> Result<Option<CollectionInviteResponse>> {
        let conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        let row: Option<(
            CollectionInviteResponse,
            String,
            Option<String>,
        )> = conn
            .query_row(
                "SELECT i.id, i.collection_id, inv.username, inv.name, i.status, i.mode, i.expires_at, i.created_at, \
                        i.role, i.invite_ticket_blob, i.acceptance_blob, i.invitee_identity_id, ee.username, ee.name, \
                        i.inviter_identity_id, \
                        (SELECT role FROM collection_members m WHERE m.collection_id = i.collection_id AND m.identity_id = ?2 AND m.status = 'active') \
                 FROM collection_invites i \
                 JOIN identities inv ON inv.id = i.inviter_identity_id \
                 LEFT JOIN identities ee ON ee.id = i.invitee_identity_id \
                 WHERE i.id = ?1",
                rusqlite::params![invite_id, caller_identity_id],
                |row| {
                    Ok((
                        CollectionInviteResponse {
                            id: row.get(0)?,
                            collection_id: row.get(1)?,
                            inviter_username: row.get(2)?,
                            inviter_name: row.get(3)?,
                            status: row.get(4)?,
                            mode: row.get(5)?,
                            expires_at: row.get(6)?,
                            created_at: row.get(7)?,
                            role: row.get(8)?,
                            invite_ticket_blob: row.get(9)?,
                            acceptance_blob: row.get(10)?,
                            invitee_identity_id: row.get(11)?,
                            invitee_username: row.get(12)?,
                            invitee_name: row.get(13)?,
                        },
                        row.get::<_, String>(14)?,
                        row.get::<_, Option<String>>(15)?,
                    ))
                },
            )
            .optional()?;
        let Some((invite, inviter_id, caller_role)) = row else {
            return Ok(None);
        };
        let is_authorized = inviter_id == caller_identity_id
            || invite.invitee_identity_id.as_deref() == Some(caller_identity_id)
            || matches!(caller_role.as_deref(), Some("owner" | "admin"));
        if !is_authorized {
            return Err(Error::Forbidden(
                "Not authorized to view this collection invite".to_string(),
            ));
        }
        Ok(Some(invite))
    }

    pub fn list_collection_invites(
        &self,
        identity_id: &str,
        scope: &str,
        collection_id: Option<&str>,
    ) -> Result<Vec<CollectionInviteResponse>> {
        let conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        let normalized_scope = if scope.trim().is_empty() {
            "inbox"
        } else {
            scope.trim()
        };

        let map_row = |row: &rusqlite::Row<'_>| {
            Ok(CollectionInviteResponse {
                id: row.get(0)?,
                collection_id: row.get(1)?,
                inviter_username: row.get(2)?,
                inviter_name: row.get(3)?,
                status: row.get(4)?,
                mode: row.get(5)?,
                expires_at: row.get(6)?,
                created_at: row.get(7)?,
                role: row.get(8)?,
                invite_ticket_blob: row.get(9)?,
                acceptance_blob: row.get(10)?,
                invitee_identity_id: row.get(11)?,
                invitee_username: row.get(12)?,
                invitee_name: row.get(13)?,
            })
        };

        let mut invites = Vec::new();
        match normalized_scope {
            "inbox" => {
                let mut stmt = conn.prepare(
                    "SELECT i.id, i.collection_id, inv.username, inv.name, i.status, i.mode, i.expires_at, i.created_at, \
                            i.role, i.invite_ticket_blob, i.acceptance_blob, i.invitee_identity_id, ee.username, ee.name \
                     FROM collection_invites i \
                     JOIN identities inv ON inv.id = i.inviter_identity_id \
                     LEFT JOIN identities ee ON ee.id = i.invitee_identity_id \
                     WHERE i.invitee_identity_id = ?1 \
                       AND ( \
                         (i.status IN ('pending', 'awaiting_approval') AND datetime(i.expires_at) > datetime('now')) \
                         OR i.status = 'accepted' \
                       ) \
                       AND (?2 IS NULL OR i.collection_id = ?2) \
                     ORDER BY CASE WHEN i.status = 'accepted' THEN 1 ELSE 0 END, i.created_at DESC \
                     LIMIT 200",
                )?;
                let rows =
                    stmt.query_map(rusqlite::params![identity_id, collection_id], map_row)?;
                for r in rows {
                    invites.push(r?);
                }
            }
            "managed" => {
                let mut stmt = conn.prepare(
                    "SELECT i.id, i.collection_id, inv.username, inv.name, i.status, i.mode, i.expires_at, i.created_at, \
                            i.role, i.invite_ticket_blob, i.acceptance_blob, i.invitee_identity_id, ee.username, ee.name \
                     FROM collection_invites i \
                     JOIN collection_members m ON m.collection_id = i.collection_id \
                     JOIN identities inv ON inv.id = i.inviter_identity_id \
                     LEFT JOIN identities ee ON ee.id = i.invitee_identity_id \
                     WHERE m.identity_id = ?1 AND m.status = 'active' AND m.role IN ('owner','admin') \
                       AND i.status IN ('pending','awaiting_approval') \
                       AND datetime(i.expires_at) > datetime('now') \
                       AND (?2 IS NULL OR i.collection_id = ?2) \
                     ORDER BY CASE WHEN i.status = 'accepted' THEN 1 ELSE 0 END, i.created_at DESC \
                     LIMIT 200",
                )?;
                let rows =
                    stmt.query_map(rusqlite::params![identity_id, collection_id], map_row)?;
                for r in rows {
                    invites.push(r?);
                }
            }
            other => {
                return Err(Error::BadRequest(format!(
                    "Invalid invite scope '{other}' (expected 'inbox' or 'managed')"
                )));
            }
        }

        Ok(invites)
    }

    /// Single-use invite acceptance: atomically transitions `pending -> awaiting_approval`.
    /// Never inserts into `collection_members`.
    pub fn accept_collection_invite(
        &self,
        invite_id: &str,
        invitee_identity_id: &str,
        acceptance_blob: &[u8],
    ) -> Result<String> {
        if acceptance_blob.is_empty() {
            return Err(Error::BadRequest(
                "acceptance_blob must not be empty".to_string(),
            ));
        }
        let mut conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let row: Option<(String, String)> = tx
            .query_row(
                "SELECT collection_id, inviter_identity_id FROM collection_invites \
                 WHERE id = ?1 AND (invitee_identity_id IS NULL OR invitee_identity_id = ?2)",
                [invite_id, invitee_identity_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((collection_id, inviter_identity_id)) = row else {
            return Err(Error::NotFound);
        };
        if inviter_identity_id == invitee_identity_id {
            return Err(Error::BadRequest(
                "Inviter cannot accept their own collection invite".to_string(),
            ));
        }
        let already_active: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM collection_members \
                 WHERE collection_id = ?1 AND identity_id = ?2 AND status = 'active'",
                [&collection_id, invitee_identity_id],
                |r| r.get(0),
            )
            .optional()?;
        if already_active.is_some() {
            return Err(Error::Conflict(
                "Identity is already an active member of this collection".to_string(),
            ));
        }

        let updated = tx.execute(
            "UPDATE collection_invites \
             SET status = 'awaiting_approval', invitee_identity_id = ?1, acceptance_blob = ?2 \
             WHERE id = ?3 AND status = 'pending' AND datetime(expires_at) > datetime('now') \
               AND (invitee_identity_id IS NULL OR invitee_identity_id = ?1)",
            rusqlite::params![invitee_identity_id, acceptance_blob, invite_id],
        )?;
        if updated == 0 {
            return Err(Error::Conflict(
                "Collection invite is already used, declined, cancelled, or expired".to_string(),
            ));
        }

        tx.commit()?;
        Ok(collection_id)
    }

    /// Returns active devices `(device_id, public_key, kem_public_key, registration_proof, registration_timestamp)`
    /// for the invitee of an `awaiting_approval` invite. Strictly authorized for active collection Owners/Admins.
    #[allow(clippy::type_complexity)]
    pub fn get_invitee_active_devices_for_invite(
        &self,
        invite_id: &str,
        caller_identity_id: &str,
    ) -> Result<Vec<(String, Vec<u8>, Vec<u8>, Option<Vec<u8>>, Option<String>)>> {
        let conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        let invite_row: Option<(String, Option<String>, String, String)> = conn
            .query_row(
                "SELECT collection_id, invitee_identity_id, role, status \
                 FROM collection_invites WHERE id = ?1",
                [invite_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((collection_id, invitee_identity_opt, role, status)) = invite_row else {
            return Err(Error::NotFound);
        };
        if status != "awaiting_approval" {
            return Err(Error::Conflict(format!(
                "Cannot list invitee devices when invite status is '{status}'"
            )));
        }
        let caller_role: Option<String> = conn
            .query_row(
                "SELECT role FROM collection_members \
                 WHERE collection_id = ?1 AND identity_id = ?2 AND status = 'active'",
                [&collection_id, caller_identity_id],
                |r| r.get(0),
            )
            .optional()?;
        match caller_role.as_deref() {
            Some("owner") => {}
            Some("admin") if matches!(role.as_str(), "editor" | "viewer") => {}
            _ => {
                return Err(Error::Auth(
                    "Not authorized to view invitee devices for this collection invite".to_string(),
                ));
            }
        }
        let invitee_identity_id = invitee_identity_opt.ok_or_else(|| {
            Error::BadRequest("Invite has no accepting invitee_identity_id".to_string())
        })?;
        let mut stmt = conn.prepare(
            "SELECT id, public_key, kem_public_key, registration_proof, registration_timestamp FROM devices \
             WHERE identity_id = ?1 AND status = 'active' \
             ORDER BY COALESCE(added_at, last_active) ASC",
        )?;
        let rows = stmt.query_map([&invitee_identity_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, Option<Vec<u8>>>(3)?,
                r.get::<_, Option<String>>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Atomically approves an `awaiting_approval` invite, inserts `collection_members` with the
    /// invitee's pinned recovery tuple, stores supplied `collection_key_envelopes`, and marks `accepted`.
    pub fn approve_collection_invite(
        &self,
        invite_id: &str,
        caller_identity_id: &str,
        caller_device_id: &str,
        envelopes: &[CollectionKeyEnvelopeRecord],
    ) -> Result<(String, String)> {
        let mut conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let invite_row: Option<(String, Option<String>, String, String, String)> = tx
            .query_row(
                "SELECT collection_id, invitee_identity_id, role, status, expires_at \
                 FROM collection_invites WHERE id = ?1",
                [invite_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let Some((collection_id, invitee_identity_opt, role, status, expires_at)) = invite_row
        else {
            return Err(Error::NotFound);
        };
        if status != "awaiting_approval" {
            return Err(Error::Conflict(format!(
                "Invite cannot be approved from status '{status}'"
            )));
        }
        let exp_dt = DateTime::parse_from_rfc3339(expires_at.trim())
            .map(|d| d.with_timezone(&Utc))
            .map_err(|_| Error::Conflict("Invite has invalid expiration timestamp".to_string()))?;
        if exp_dt <= Utc::now() {
            return Err(Error::Conflict("Invite has expired".to_string()));
        }
        let invitee_identity_id = invitee_identity_opt.ok_or_else(|| {
            Error::BadRequest("Invite has no accepting invitee_identity_id".to_string())
        })?;

        let existing_member_status: Option<(String, String)> = tx
            .query_row(
                "SELECT role, status FROM collection_members \
                 WHERE collection_id = ?1 AND identity_id = ?2",
                [&collection_id, &invitee_identity_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((existing_role, existing_status)) = existing_member_status
            && existing_status == "active"
        {
            return Err(Error::Conflict(format!(
                "Invitee is already an active member (role={existing_role}); use role update instead"
            )));
        }

        let caller_role: Option<String> = tx
            .query_row(
                "SELECT role FROM collection_members \
                 WHERE collection_id = ?1 AND identity_id = ?2 AND status = 'active'",
                [&collection_id, caller_identity_id],
                |r| r.get(0),
            )
            .optional()?;
        match caller_role.as_deref() {
            Some("owner") => {}
            Some("admin") if matches!(role.as_str(), "editor" | "viewer") => {}
            _ => {
                return Err(Error::Auth(
                    "Not authorized to approve this collection invite".to_string(),
                ));
            }
        }

        let (rev_pk, rec_pk, sss_pk, rev_epoch): IdentityAuthorityRow = tx
            .query_row(
                "SELECT revocation_authority_pk, recovery_authority_pk, sss_recovery_pk, revocation_epoch \
                 FROM identities WHERE id = ?1",
                [&invitee_identity_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?
            .ok_or(Error::NotFound)?;
        let rev_pk = rev_pk.ok_or_else(|| {
            Error::BadRequest("Invitee identity missing revocation_authority_pk".to_string())
        })?;
        let rec_pk = rec_pk.ok_or_else(|| {
            Error::BadRequest("Invitee identity missing recovery_authority_pk".to_string())
        })?;

        let now = Utc::now().to_rfc3339();
        tx.execute(
            "INSERT INTO collection_members \
             (collection_id, identity_id, role, status, revocation_authority_pk, recovery_authority_pk, sss_recovery_pk, revocation_epoch, joined_at, updated_at) \
             VALUES (?1, ?2, ?3, 'active', ?4, ?5, ?6, ?7, ?8, ?8) \
             ON CONFLICT(collection_id, identity_id) DO UPDATE SET \
                role = excluded.role, \
                status = 'active', \
                revocation_authority_pk = excluded.revocation_authority_pk, \
                recovery_authority_pk = excluded.recovery_authority_pk, \
                sss_recovery_pk = excluded.sss_recovery_pk, \
                revocation_epoch = excluded.revocation_epoch, \
                updated_at = excluded.updated_at",
            rusqlite::params![
                &collection_id,
                &invitee_identity_id,
                &role,
                rev_pk,
                rec_pk,
                sss_pk,
                rev_epoch.max(1),
                &now,
            ],
        )?;

        let caller_dev_pk: Vec<u8> = tx
            .query_row(
                "SELECT public_key FROM devices WHERE id = ?1 AND identity_id = ?2 AND status = 'active'",
                [caller_device_id, caller_identity_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| Error::Auth("Caller device is not active".to_string()))?;

        for env in envelopes {
            if env.collection_id != collection_id {
                return Err(Error::BadRequest(
                    "Envelope collection_id does not match invite collection_id".to_string(),
                ));
            }
            if env.identity_id != invitee_identity_id {
                return Err(Error::BadRequest(
                    "Envelope identity_id does not match invitee_identity_id".to_string(),
                ));
            }
            if env.epoch == 0 {
                return Err(Error::BadRequest("Envelope epoch must be >= 1".to_string()));
            }
            let epoch_i64 = i64::try_from(env.epoch)
                .map_err(|_| Error::BadRequest("Envelope epoch exceeds i64::MAX".to_string()))?;
            if env.sender_verifying_key != caller_dev_pk {
                return Err(Error::Auth(
                    "Envelope sender_verifying_key does not match caller device key".to_string(),
                ));
            }
            let dev_active: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM devices WHERE id = ?1 AND identity_id = ?2 AND status = 'active'",
                    [&env.device_id, &env.identity_id],
                    |r| r.get(0),
                )
                .optional()?;
            if dev_active.is_none() {
                return Err(Error::BadRequest(format!(
                    "Envelope target device '{}' is not an active device of invitee",
                    env.device_id
                )));
            }
            tx.execute(
                "INSERT INTO collection_key_envelopes \
                 (collection_id, epoch, epoch_key_fingerprint, identity_id, device_id, sender_device_id, sender_verifying_key, wrapped_collection_key, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
                 ON CONFLICT(collection_id, epoch, device_id) DO UPDATE SET \
                    epoch_key_fingerprint = excluded.epoch_key_fingerprint, \
                    sender_device_id = excluded.sender_device_id, \
                    sender_verifying_key = excluded.sender_verifying_key, \
                    wrapped_collection_key = excluded.wrapped_collection_key, \
                    created_at = excluded.created_at",
                rusqlite::params![
                    &env.collection_id,
                    epoch_i64,
                    &env.epoch_key_fingerprint,
                    &env.identity_id,
                    &env.device_id,
                    caller_device_id,
                    &env.sender_verifying_key,
                    &env.wrapped_collection_key,
                    if env.created_at.is_empty() {
                        &now
                    } else {
                        &env.created_at
                    },
                ],
            )?;
        }

        tx.execute(
            "UPDATE collection_invites SET status = 'accepted' WHERE id = ?1",
            [invite_id],
        )?;

        tx.commit()?;
        Ok((collection_id, invitee_identity_id))
    }

    pub fn decline_collection_invite(
        &self,
        invite_id: &str,
        caller_identity_id: &str,
    ) -> Result<()> {
        let mut conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let row: Option<(String, Option<String>, String)> = tx
            .query_row(
                "SELECT collection_id, invitee_identity_id, status FROM collection_invites WHERE id = ?1",
                [invite_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((collection_id, invitee_opt, status)) = row else {
            return Err(Error::NotFound);
        };
        if !matches!(status.as_str(), "pending" | "awaiting_approval") {
            return Err(Error::Conflict(format!(
                "Invite cannot be declined from status '{status}'"
            )));
        }

        let is_invitee = invitee_opt.as_deref() == Some(caller_identity_id);
        let is_manager = tx
            .query_row(
                "SELECT 1 FROM collection_members \
                 WHERE collection_id = ?1 AND identity_id = ?2 AND status = 'active' AND role IN ('owner','admin')",
                [&collection_id, caller_identity_id],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .is_some();
        if !is_invitee && !is_manager {
            return Err(Error::Auth(
                "Not authorized to decline this invite".to_string(),
            ));
        }

        tx.execute(
            "UPDATE collection_invites SET status = 'declined' WHERE id = ?1",
            [invite_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn cancel_collection_invite(
        &self,
        invite_id: &str,
        caller_identity_id: &str,
    ) -> Result<bool> {
        let mut conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let row: Option<(String, String, String)> = tx
            .query_row(
                "SELECT collection_id, inviter_identity_id, status FROM collection_invites WHERE id = ?1",
                [invite_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((collection_id, inviter_id, status)) = row else {
            return Ok(false);
        };
        if !matches!(status.as_str(), "pending" | "awaiting_approval") {
            return Err(Error::Conflict(format!(
                "Invite cannot be cancelled from status '{status}'"
            )));
        }
        let is_manager = tx
            .query_row(
                "SELECT 1 FROM collection_members \
                 WHERE collection_id = ?1 AND identity_id = ?2 AND status = 'active' AND role IN ('owner','admin')",
                [&collection_id, caller_identity_id],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .is_some();
        if inviter_id != caller_identity_id && !is_manager {
            return Err(Error::Auth(
                "Not authorized to cancel this invite".to_string(),
            ));
        }

        let updated = tx.execute(
            "UPDATE collection_invites SET status = 'cancelled' WHERE id = ?1",
            [invite_id],
        )?;
        tx.commit()?;
        Ok(updated > 0)
    }

    pub fn get_collection_members(
        &self,
        collection_id: &str,
    ) -> anyhow::Result<Vec<CollectionMemberResponse>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT m.identity_id, iden.username, iden.name, m.role, m.status, \
                    m.revocation_authority_pk, m.recovery_authority_pk, m.sss_recovery_pk, \
                    m.revocation_epoch, m.joined_at, m.updated_at \
             FROM collection_members m \
             JOIN identities iden ON iden.id = m.identity_id \
             WHERE m.collection_id = ?1 AND m.status = 'active'",
        )?;

        let rows = stmt.query_map([collection_id], |row| {
            Ok(CollectionMemberResponse {
                identity_id: row.get(0)?,
                username: row.get(1)?,
                name: row.get(2)?,
                role: row.get(3)?,
                status: row.get(4)?,
                revocation_authority_pk: row.get(5)?,
                recovery_authority_pk: row.get(6)?,
                sss_recovery_pk: row.get(7)?,
                revocation_epoch: row.get::<_, i64>(8)?.max(1) as u64,
                joined_at: row.get(9)?,
                updated_at: row.get(10)?,
            })
        })?;

        let mut members = Vec::new();
        for member in rows {
            members.push(member?);
        }
        Ok(members)
    }

    pub fn remove_collection_member(
        &self,
        collection_id: &str,
        caller_identity_id: &str,
        target_member: &str,
    ) -> Result<bool> {
        let mut conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let caller_role: Option<String> = tx
            .query_row(
                "SELECT role FROM collection_members \
                 WHERE collection_id = ?1 AND identity_id = ?2 AND status = 'active'",
                [collection_id, caller_identity_id],
                |r| r.get(0),
            )
            .optional()?;

        let resolved_target_id: Option<String> = tx
            .query_row(
                "SELECT id FROM identities WHERE id = ?1 OR username = ?1",
                [target_member],
                |r| r.get(0),
            )
            .optional()?;
        let Some(target_identity_id) = resolved_target_id else {
            return Ok(false);
        };

        let target_role: Option<String> = tx
            .query_row(
                "SELECT role FROM collection_members \
                 WHERE collection_id = ?1 AND identity_id = ?2 AND status = 'active'",
                [collection_id, &target_identity_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(target_role) = target_role else {
            return Ok(false);
        };

        match (caller_role.as_deref(), target_role.as_str()) {
            (Some("owner"), _) => {}
            (Some("admin"), "editor" | "viewer") => {}
            _ if caller_identity_id == target_identity_id && target_role != "owner" => {}
            _ => {
                return Err(Error::Auth(format!(
                    "Not authorized to remove member with role '{target_role}'"
                )));
            }
        }

        if target_role == "owner" {
            let owner_count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM collection_members \
                 WHERE collection_id = ?1 AND role = 'owner' AND status = 'active'",
                [collection_id],
                |r| r.get(0),
            )?;
            if owner_count <= 1 {
                return Err(Error::Conflict(format!(
                    "Cannot remove the last owner of collection {collection_id}"
                )));
            }
        }

        let now = Utc::now().to_rfc3339();
        let updated = tx.execute(
            "UPDATE collection_members SET status = 'revoked', updated_at = ?3 \
             WHERE collection_id = ?1 AND identity_id = ?2",
            rusqlite::params![collection_id, &target_identity_id, now],
        )?;
        tx.execute(
            "DELETE FROM collection_key_envelopes WHERE collection_id = ?1 AND identity_id = ?2",
            [collection_id, &target_identity_id],
        )?;
        tx.execute(
            "UPDATE collection_invites SET status = 'cancelled' \
             WHERE collection_id = ?1 AND (invitee_identity_id = ?2 OR inviter_identity_id = ?2) \
               AND status IN ('pending','awaiting_approval')",
            [collection_id, &target_identity_id],
        )?;
        let snap_updated = tx.execute(
            "UPDATE collection_snapshots \
             SET rotation_generation = rotation_generation + 1, rotation_pending = 1 \
             WHERE collection_id = ?1",
            [collection_id],
        )?;
        if snap_updated == 0 {
            tx.execute(
                "UPDATE collections \
                 SET pending_rotation_generation = pending_rotation_generation + 1, pending_rotation = 1 \
                 WHERE collection_id = ?1",
                [collection_id],
            )?;
        }

        tx.commit()?;
        Ok(updated > 0)
    }

    pub fn update_collection_member_role(
        &self,
        collection_id: &str,
        caller_identity_id: &str,
        target_member: &str,
        new_role: &str,
    ) -> Result<bool> {
        let normalized_role = new_role.trim().to_ascii_lowercase();
        if !matches!(
            normalized_role.as_str(),
            "owner" | "admin" | "editor" | "viewer"
        ) {
            return Err(Error::BadRequest(format!(
                "Invalid collection role: {new_role}"
            )));
        }

        let mut conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let caller_role: Option<String> = tx
            .query_row(
                "SELECT role FROM collection_members \
                 WHERE collection_id = ?1 AND identity_id = ?2 AND status = 'active'",
                [collection_id, caller_identity_id],
                |r| r.get(0),
            )
            .optional()?;
        if caller_role.as_deref() != Some("owner") {
            return Err(Error::Auth(
                "Only collection owners may change member roles".to_string(),
            ));
        }

        let target_identity_id: String = tx
            .query_row(
                "SELECT id FROM identities WHERE id = ?1 OR username = ?1",
                [target_member],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(Error::NotFound)?;

        let current_role: String = tx
            .query_row(
                "SELECT role FROM collection_members \
                 WHERE collection_id = ?1 AND identity_id = ?2 AND status = 'active'",
                [collection_id, &target_identity_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(Error::NotFound)?;

        if current_role == "owner" && normalized_role != "owner" {
            let owner_count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM collection_members \
                 WHERE collection_id = ?1 AND role = 'owner' AND status = 'active'",
                [collection_id],
                |r| r.get(0),
            )?;
            if owner_count <= 1 {
                return Err(Error::Conflict(
                    "Collection must retain at least one owner".to_string(),
                ));
            }
        }

        let now = Utc::now().to_rfc3339();
        tx.execute(
            "UPDATE collection_members SET role = ?1, updated_at = ?4 \
             WHERE collection_id = ?2 AND identity_id = ?3",
            rusqlite::params![&normalized_role, collection_id, &target_identity_id, now],
        )?;

        // Demoting Editor/Admin/Owner -> Viewer triggers key rotation and cancels dangling invites
        let demoted_to_viewer = current_role != "viewer" && normalized_role == "viewer";
        if matches!(current_role.as_str(), "owner" | "admin")
            && !matches!(normalized_role.as_str(), "owner" | "admin")
        {
            tx.execute(
                "UPDATE collection_invites SET status = 'cancelled' \
                 WHERE collection_id = ?1 AND inviter_identity_id = ?2 \
                   AND status IN ('pending','awaiting_approval')",
                [collection_id, &target_identity_id],
            )?;
        }
        if demoted_to_viewer {
            let snap_updated = tx.execute(
                "UPDATE collection_snapshots \
                 SET rotation_generation = rotation_generation + 1, rotation_pending = 1 \
                 WHERE collection_id = ?1",
                [collection_id],
            )?;
            if snap_updated == 0 {
                tx.execute(
                    "UPDATE collections \
                     SET pending_rotation_generation = pending_rotation_generation + 1, pending_rotation = 1 \
                     WHERE collection_id = ?1",
                    [collection_id],
                )?;
            }
        }

        tx.commit()?;
        Ok(demoted_to_viewer)
    }

    pub fn get_collection_envelopes_for_device(
        &self,
        collection_id: &str,
        identity_id: &str,
        device_id: &str,
    ) -> Result<Vec<CollectionKeyEnvelopeRecord>> {
        let conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        let is_member: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM collection_members \
                 WHERE collection_id = ?1 AND identity_id = ?2 AND status = 'active'",
                [collection_id, identity_id],
                |r| r.get(0),
            )
            .optional()?;
        if is_member.is_none() {
            return Err(Error::Auth(
                "Caller is not an active member of this collection".to_string(),
            ));
        }

        let mut stmt = conn.prepare(
            "SELECT collection_id, epoch, epoch_key_fingerprint, identity_id, device_id, \
                    sender_device_id, sender_verifying_key, wrapped_collection_key, created_at \
             FROM collection_key_envelopes \
             WHERE collection_id = ?1 AND identity_id = ?2 AND device_id = ?3 \
             ORDER BY epoch ASC",
        )?;
        let rows = stmt.query_map([collection_id, identity_id, device_id], |r| {
            Ok(CollectionKeyEnvelopeRecord {
                collection_id: r.get(0)?,
                epoch: r.get::<_, i64>(1)?.max(0) as u64,
                epoch_key_fingerprint: r.get(2)?,
                identity_id: r.get(3)?,
                device_id: r.get(4)?,
                sender_device_id: r.get(5)?,
                sender_verifying_key: r.get(6)?,
                wrapped_collection_key: r.get(7)?,
                created_at: r.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn put_collection_envelopes(
        &self,
        collection_id: &str,
        caller_identity_id: &str,
        caller_device_id: &str,
        envelopes: &[CollectionKeyEnvelopeRecord],
    ) -> Result<()> {
        if envelopes.is_empty() {
            return Err(Error::BadRequest(
                "At least one envelope is required".to_string(),
            ));
        }
        let mut conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let caller_role: Option<String> = tx
            .query_row(
                "SELECT role FROM collection_members \
                 WHERE collection_id = ?1 AND identity_id = ?2 AND status = 'active'",
                [collection_id, caller_identity_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(caller_role) = caller_role else {
            return Err(Error::Auth(
                "Caller is not an active member of this collection".to_string(),
            ));
        };

        let col_exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM collections WHERE collection_id = ?1",
                [collection_id],
                |r| r.get(0),
            )
            .optional()?;
        if col_exists.is_none() {
            return Err(Error::NotFound);
        }
        let tombstoned: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM collection_tombstones WHERE collection_id = ?1",
                [collection_id],
                |r| r.get(0),
            )
            .optional()?;
        if tombstoned.is_some() {
            return Err(Error::Conflict("Collection has been deleted".to_string()));
        }
        let caller_dev_pk: Vec<u8> = tx
            .query_row(
                "SELECT public_key FROM devices WHERE id = ?1 AND identity_id = ?2 AND status = 'active'",
                [caller_device_id, caller_identity_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| Error::Auth("Caller device is not active".to_string()))?;

        let is_manager = matches!(caller_role.as_str(), "owner" | "admin");
        if !is_manager && envelopes.len() != 1 {
            return Err(Error::Auth(
                "Non-manager devices may only upload a single self-device envelope".to_string(),
            ));
        }

        let now = Utc::now().to_rfc3339();
        for env in envelopes {
            if env.collection_id != collection_id {
                return Err(Error::BadRequest(
                    "Envelope collection_id does not match URL path".to_string(),
                ));
            }
            if env.epoch == 0 {
                return Err(Error::BadRequest("Envelope epoch must be >= 1".to_string()));
            }
            let epoch_i64 = i64::try_from(env.epoch)
                .map_err(|_| Error::BadRequest("Envelope epoch exceeds i64::MAX".to_string()))?;
            if env.sender_verifying_key != caller_dev_pk {
                return Err(Error::Auth(
                    "Envelope sender_verifying_key does not match caller device key".to_string(),
                ));
            }
            if !is_manager
                && (env.identity_id != caller_identity_id || env.device_id != caller_device_id)
            {
                return Err(Error::Auth(
                    "Non-manager devices may only wrap keys for their own device".to_string(),
                ));
            }
            let target_active_member: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM collection_members \
                     WHERE collection_id = ?1 AND identity_id = ?2 AND status = 'active'",
                    [collection_id, &env.identity_id],
                    |r| r.get(0),
                )
                .optional()?;
            if target_active_member.is_none() {
                return Err(Error::BadRequest(
                    "Target identity is not an active member of this collection".to_string(),
                ));
            }
            let target_active_dev: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM devices WHERE id = ?1 AND identity_id = ?2 AND status = 'active'",
                    [&env.device_id, &env.identity_id],
                    |r| r.get(0),
                )
                .optional()?;
            if target_active_dev.is_none() {
                return Err(Error::BadRequest(format!(
                    "Target device '{}' is not active for identity '{}'",
                    env.device_id, env.identity_id
                )));
            }
            tx.execute(
                "INSERT INTO collection_key_envelopes \
                 (collection_id, epoch, epoch_key_fingerprint, identity_id, device_id, sender_device_id, sender_verifying_key, wrapped_collection_key, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
                 ON CONFLICT(collection_id, epoch, device_id) DO UPDATE SET \
                    epoch_key_fingerprint = excluded.epoch_key_fingerprint, \
                    sender_device_id = excluded.sender_device_id, \
                    sender_verifying_key = excluded.sender_verifying_key, \
                    wrapped_collection_key = excluded.wrapped_collection_key, \
                    created_at = excluded.created_at",
                rusqlite::params![
                    &env.collection_id,
                    epoch_i64,
                    &env.epoch_key_fingerprint,
                    &env.identity_id,
                    &env.device_id,
                    caller_device_id,
                    &env.sender_verifying_key,
                    &env.wrapped_collection_key,
                    if env.created_at.is_empty() {
                        &now
                    } else {
                        &env.created_at
                    },
                ],
            )?;
        }

        tx.commit()?;
        Ok(())
    }

    pub fn append_collection_ops_batch(
        &self,
        collection_id: &str,
        caller_identity_id: &str,
        caller_device_id: &str,
        ops: &[CollectionOpRecord],
    ) -> Result<(Vec<CollectionOpRecord>, u64, u64)> {
        if ops.is_empty() {
            return Err(Error::BadRequest(
                "CollectionOpsBatch must contain at least one op".to_string(),
            ));
        }

        let mut conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let tombstoned: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM collection_tombstones WHERE collection_id = ?1",
                [collection_id],
                |r| r.get(0),
            )
            .optional()?;
        if tombstoned.is_some() {
            return Err(Error::NotFound);
        }

        let caller_role: Option<String> = tx
            .query_row(
                "SELECT role FROM collection_members \
                 WHERE collection_id = ?1 AND identity_id = ?2 AND status = 'active'",
                [collection_id, caller_identity_id],
                |r| r.get(0),
            )
            .optional()?;
        match caller_role.as_deref() {
            Some("owner" | "admin" | "editor") => {}
            Some("viewer") => {
                return Err(Error::Forbidden(
                    "Viewers may not submit collection ops".to_string(),
                ));
            }
            _ => {
                return Err(Error::Auth(
                    "Caller is not an active member of this collection".to_string(),
                ));
            }
        }

        let snap_state: Option<(u64, u64, u64, Vec<u8>)> = tx
            .query_row(
                "SELECT epoch, through_seq, rotation_generation, epoch_key_fingerprint \
                 FROM collection_snapshots WHERE collection_id = ?1",
                [collection_id],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?.max(0) as u64,
                        r.get::<_, i64>(1)?.max(0) as u64,
                        r.get::<_, i64>(2)?.max(0) as u64,
                        r.get::<_, Vec<u8>>(3)?,
                    ))
                },
            )
            .optional()?;
        let (current_epoch, current_through_seq, rotation_generation, current_fp) = snap_state
            .ok_or_else(|| {
                Error::BadRequest("Collection has no initial snapshot yet".to_string())
            })?;

        let max_seq: u64 = tx.query_row(
            "SELECT COALESCE(MAX(seq), 0) FROM collection_ops WHERE collection_id = ?1 AND epoch = ?2",
            rusqlite::params![collection_id, current_epoch as i64],
            |r| Ok(r.get::<_, i64>(0)?.max(0) as u64),
        )?;
        let mut next_seq = max_seq.max(current_through_seq);
        let mut stored = Vec::with_capacity(ops.len());
        let now = Utc::now().to_rfc3339();

        for op in ops {
            if op.collection_id != collection_id {
                return Err(Error::BadRequest(
                    "Op collection_id does not match URL path".to_string(),
                ));
            }
            if op.epoch < current_epoch {
                return Err(Error::EpochStale {
                    message: format!(
                        "Op epoch {} is behind current epoch {}",
                        op.epoch, current_epoch
                    ),
                    current_epoch,
                    current_through_seq: max_seq.max(current_through_seq),
                    rotation_generation,
                });
            }
            if op.epoch > current_epoch {
                return Err(Error::BadRequest(format!(
                    "Op epoch {} exceeds current epoch {}",
                    op.epoch, current_epoch
                )));
            }
            if !crypto::constant_time_eq(&op.epoch_key_fingerprint, &current_fp) {
                return Err(Error::EpochStale {
                    message: "Op epoch_key_fingerprint does not match current epoch key"
                        .to_string(),
                    current_epoch,
                    current_through_seq: max_seq.max(current_through_seq),
                    rotation_generation,
                });
            }
            if op.op_id.trim().is_empty() {
                return Err(Error::BadRequest("Op op_id must be non-empty".to_string()));
            }

            // Idempotent replay ACK when an identical (collection_id, op_id) already exists.
            let existing: Option<ExistingCollectionOpRow> = tx
                .query_row(
                    "SELECT epoch, seq, signer_identity_id, signer_device_id, epoch_key_fingerprint, encrypted_op, signature, created_at \
                     FROM collection_ops WHERE collection_id = ?1 AND op_id = ?2",
                    rusqlite::params![collection_id, &op.op_id],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?.max(0) as u64,
                            r.get::<_, i64>(1)?.max(0) as u64,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                            r.get(7)?,
                        ))
                    },
                )
                .optional()?;
            if let Some((ex_epoch, ex_seq, ex_iid, ex_did, ex_fp, ex_ct, ex_sig, ex_created)) =
                existing
            {
                if ex_epoch == current_epoch
                    && ex_iid == caller_identity_id
                    && ex_did == caller_device_id
                    && crypto::constant_time_eq(&ex_fp, &op.epoch_key_fingerprint)
                    && ex_ct == op.encrypted_op
                    && ex_sig == op.signature
                {
                    stored.push(CollectionOpRecord {
                        collection_id: collection_id.to_string(),
                        epoch: ex_epoch,
                        seq: ex_seq,
                        op_id: op.op_id.clone(),
                        signer_identity_id: ex_iid,
                        signer_device_id: ex_did,
                        epoch_key_fingerprint: ex_fp,
                        encrypted_op: ex_ct,
                        signature: ex_sig,
                        created_at: ex_created,
                    });
                    continue;
                }
                return Err(Error::Conflict(format!(
                    "Duplicate op_id '{}' with mismatched payload",
                    op.op_id
                )));
            }

            next_seq = next_seq.saturating_add(1);
            let created_at = if op.created_at.trim().is_empty() {
                now.clone()
            } else {
                op.created_at.clone()
            };

            tx.execute(
                "INSERT INTO collection_ops \
                 (collection_id, epoch, seq, op_id, signer_identity_id, signer_device_id, epoch_key_fingerprint, encrypted_op, signature, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                rusqlite::params![
                    collection_id,
                    current_epoch as i64,
                    next_seq as i64,
                    &op.op_id,
                    caller_identity_id,
                    caller_device_id,
                    &op.epoch_key_fingerprint,
                    &op.encrypted_op,
                    &op.signature,
                    &created_at,
                ],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _)
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    Error::Conflict(format!("Duplicate op_id '{}'", op.op_id))
                }
                other => Error::Db(other),
            })?;

            stored.push(CollectionOpRecord {
                collection_id: collection_id.to_string(),
                epoch: current_epoch,
                seq: next_seq,
                op_id: op.op_id.clone(),
                signer_identity_id: caller_identity_id.to_string(),
                signer_device_id: caller_device_id.to_string(),
                epoch_key_fingerprint: op.epoch_key_fingerprint.clone(),
                encrypted_op: op.encrypted_op.clone(),
                signature: op.signature.clone(),
                created_at,
            });
        }

        tx.commit()?;
        Ok((stored, current_epoch, next_seq))
    }

    pub fn get_collection_ops(
        &self,
        collection_id: &str,
        caller_identity_id: &str,
        epoch: u64,
        after_seq: u64,
        limit: u32,
    ) -> Result<(Vec<CollectionOpRecord>, u64, u64, bool)> {
        let conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        let is_member: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM collection_members \
                 WHERE collection_id = ?1 AND identity_id = ?2 AND status = 'active'",
                [collection_id, caller_identity_id],
                |r| r.get(0),
            )
            .optional()?;
        if is_member.is_none() {
            return Err(Error::Auth(
                "Caller is not an active member of this collection".to_string(),
            ));
        }

        let snap_info: Option<(u64, u64)> = conn
            .query_row(
                "SELECT epoch, through_seq FROM collection_snapshots WHERE collection_id = ?1",
                [collection_id],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?.max(0) as u64,
                        r.get::<_, i64>(1)?.max(0) as u64,
                    ))
                },
            )
            .optional()?;
        let (current_epoch, through_seq) = snap_info.unwrap_or((0, 0));

        let capped_limit = limit.clamp(1, 500) as usize;
        let fetch_limit = (capped_limit + 1) as i64;
        let mut stmt = conn.prepare(
            "SELECT collection_id, epoch, seq, op_id, signer_identity_id, signer_device_id, \
                    epoch_key_fingerprint, encrypted_op, signature, created_at \
             FROM collection_ops \
             WHERE collection_id = ?1 AND epoch = ?2 AND seq > ?3 \
             ORDER BY seq ASC \
             LIMIT ?4",
        )?;
        let rows = stmt.query_map(
            rusqlite::params![collection_id, epoch as i64, after_seq as i64, fetch_limit],
            |r| {
                Ok(CollectionOpRecord {
                    collection_id: r.get(0)?,
                    epoch: r.get::<_, i64>(1)?.max(0) as u64,
                    seq: r.get::<_, i64>(2)?.max(0) as u64,
                    op_id: r.get(3)?,
                    signer_identity_id: r.get(4)?,
                    signer_device_id: r.get(5)?,
                    epoch_key_fingerprint: r.get(6)?,
                    encrypted_op: r.get(7)?,
                    signature: r.get(8)?,
                    created_at: r.get(9)?,
                })
            },
        )?;
        let mut ops = Vec::new();
        for row in rows {
            ops.push(row?);
        }
        let has_more = ops.len() > capped_limit;
        if has_more {
            ops.truncate(capped_limit);
        }

        let max_seq: u64 = conn.query_row(
            "SELECT COALESCE(MAX(seq), 0) FROM collection_ops WHERE collection_id = ?1 AND epoch = ?2",
            rusqlite::params![collection_id, current_epoch as i64],
            |r| Ok(r.get::<_, i64>(0)?.max(0) as u64),
        )?;
        let latest_seq = max_seq.max(through_seq);

        Ok((ops, current_epoch, latest_seq, has_more))
    }

    pub fn upsert_collection_snapshot(
        &self,
        caller_identity_id: &str,
        record: &CollectionSnapshotRecord,
    ) -> Result<()> {
        if record.epoch == 0 {
            return Err(Error::BadRequest(
                "Collection epoch must be >= 1".to_string(),
            ));
        }

        let mut conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let tombstoned: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM collection_tombstones WHERE collection_id = ?1",
                [&record.collection_id],
                |r| r.get(0),
            )
            .optional()?;
        if tombstoned.is_some() {
            return Err(Error::NotFound);
        }

        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM collections WHERE collection_id = ?1",
                [&record.collection_id],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_none() {
            return Err(Error::NotFound);
        }

        let caller_role: Option<String> = tx
            .query_row(
                "SELECT role FROM collection_members \
                 WHERE collection_id = ?1 AND identity_id = ?2 AND status = 'active'",
                [&record.collection_id, caller_identity_id],
                |r| r.get(0),
            )
            .optional()?;
        if !matches!(caller_role.as_deref(), Some("owner" | "admin")) {
            return Err(Error::Auth(
                "Only active collection owners or admins may push epoch snapshots".to_string(),
            ));
        }

        let existing: Option<(u64, u64, u64, bool, Vec<u8>)> = tx
            .query_row(
                "SELECT epoch, through_seq, rotation_generation, rotation_pending, epoch_key_fingerprint \
                 FROM collection_snapshots WHERE collection_id = ?1",
                [&record.collection_id],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?.max(0) as u64,
                        r.get::<_, i64>(1)?.max(0) as u64,
                        r.get::<_, i64>(2)?.max(0) as u64,
                        r.get::<_, i32>(3)? != 0,
                        r.get::<_, Vec<u8>>(4)?,
                    ))
                },
            )
            .optional()?;

        let resolved_rotation_pending;
        let resolved_rotation_generation;
        if let Some((prev_epoch, prev_through_seq, prev_rot_gen, prev_rot_pending, prev_fp)) =
            existing
        {
            let prev_epoch_i64 = i64::try_from(prev_epoch)
                .map_err(|_| Error::BadRequest("epoch exceeds i64::MAX".to_string()))?;
            let prev_max_seq: u64 = tx.query_row(
                "SELECT COALESCE(MAX(seq), 0) FROM collection_ops \
                 WHERE collection_id = ?1 AND epoch = ?2",
                rusqlite::params![&record.collection_id, prev_epoch_i64],
                |r| Ok(r.get::<_, i64>(0)?.max(0) as u64),
            )?;
            let authoritative_through_seq = prev_max_seq.max(prev_through_seq);

            if record.epoch < prev_epoch {
                return Err(Error::EpochStale {
                    message: format!(
                        "Epoch regression rejected: stored epoch {prev_epoch}, got {}",
                        record.epoch
                    ),
                    current_epoch: prev_epoch,
                    current_through_seq: authoritative_through_seq,
                    rotation_generation: prev_rot_gen,
                });
            }

            if record.epoch == prev_epoch {
                // Same-epoch compaction CAS: forbid fingerprint swaps and jumping past max seq
                if record.epoch_key_fingerprint != prev_fp {
                    return Err(Error::Conflict(
                        "Cannot change epoch_key_fingerprint without bumping epoch".to_string(),
                    ));
                }
                if record.through_seq > authoritative_through_seq {
                    return Err(Error::CasConflict {
                        message: format!(
                            "Compaction through_seq {} exceeds authoritative max seq {}",
                            record.through_seq, authoritative_through_seq
                        ),
                        current_epoch: prev_epoch,
                        current_through_seq: authoritative_through_seq,
                        rotation_generation: prev_rot_gen,
                    });
                }
                if record.through_seq <= prev_through_seq {
                    return Err(Error::CasConflict {
                        message: format!(
                            "Compaction through_seq {} must advance past {}",
                            record.through_seq, prev_through_seq
                        ),
                        current_epoch: prev_epoch,
                        current_through_seq: authoritative_through_seq,
                        rotation_generation: prev_rot_gen,
                    });
                }
                resolved_rotation_generation = prev_rot_gen.max(record.rotation_generation);
                resolved_rotation_pending = if record.rotation_generation < prev_rot_gen {
                    true
                } else {
                    prev_rot_pending || record.rotation_pending
                };
                tx.execute(
                    "DELETE FROM collection_ops WHERE collection_id = ?1 AND epoch = ?2 AND seq <= ?3",
                    rusqlite::params![
                        &record.collection_id,
                        record.epoch as i64,
                        record.through_seq as i64,
                    ],
                )?;
            } else {
                // Epoch-bump CAS: parent_epoch == prev_epoch, epoch == prev_epoch + 1,
                // parent_through_seq == COALESCE(MAX(seq), 0) (or prev_through_seq if ops were compacted)
                if record.parent_epoch != prev_epoch
                    || record.epoch != prev_epoch.saturating_add(1)
                    || record.parent_through_seq != authoritative_through_seq
                {
                    return Err(Error::CasConflict {
                        message: format!(
                            "Epoch bump CAS mismatch: expected parent_epoch={prev_epoch}, epoch={}, parent_through_seq={authoritative_through_seq}",
                            prev_epoch.saturating_add(1)
                        ),
                        current_epoch: prev_epoch,
                        current_through_seq: authoritative_through_seq,
                        rotation_generation: prev_rot_gen,
                    });
                }
                resolved_rotation_generation = prev_rot_gen.max(record.rotation_generation);
                resolved_rotation_pending = if record.rotation_generation < prev_rot_gen {
                    true
                } else {
                    record.rotation_pending
                };
            }
        } else {
            if record.epoch != 1
                || record.parent_epoch != 0
                || record.parent_through_seq != 0
                || record.through_seq != 0
            {
                return Err(Error::BadRequest(format!(
                    "Initial collection snapshot must start at epoch 1 with parent_epoch=0, parent_through_seq=0, through_seq=0 (got epoch={}, parent_epoch={}, parent_through_seq={}, through_seq={})",
                    record.epoch,
                    record.parent_epoch,
                    record.parent_through_seq,
                    record.through_seq
                )));
            }
            let (pending_rot_gen, pending_rot): (u64, bool) = tx.query_row(
                "SELECT pending_rotation_generation, pending_rotation FROM collections WHERE collection_id = ?1",
                [&record.collection_id],
                |r| Ok((r.get::<_, i64>(0)?.max(0) as u64, r.get::<_, i32>(1)? != 0)),
            )?;
            resolved_rotation_generation = record.rotation_generation.max(pending_rot_gen);
            resolved_rotation_pending = record.rotation_pending || pending_rot;
            if pending_rot || pending_rot_gen > 0 {
                tx.execute(
                    "UPDATE collections SET pending_rotation_generation = 0, pending_rotation = 0 \
                     WHERE collection_id = ?1",
                    [&record.collection_id],
                )?;
            }
        }

        tx.execute(
            "INSERT INTO collection_snapshots (
                collection_id, epoch, parent_epoch, parent_through_seq, rotation_generation,
                epoch_key_fingerprint, through_seq, allow_offline_access, rotation_pending,
                signer_identity_id, signer_device_id, signer_verifying_key, snapshot_blob,
                signature, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, CURRENT_TIMESTAMP)
             ON CONFLICT(collection_id) DO UPDATE SET
                epoch = excluded.epoch,
                parent_epoch = excluded.parent_epoch,
                parent_through_seq = excluded.parent_through_seq,
                rotation_generation = excluded.rotation_generation,
                epoch_key_fingerprint = excluded.epoch_key_fingerprint,
                through_seq = excluded.through_seq,
                allow_offline_access = excluded.allow_offline_access,
                rotation_pending = excluded.rotation_pending,
                signer_identity_id = excluded.signer_identity_id,
                signer_device_id = excluded.signer_device_id,
                signer_verifying_key = excluded.signer_verifying_key,
                snapshot_blob = excluded.snapshot_blob,
                signature = excluded.signature,
                created_at = excluded.created_at,
                updated_at = CURRENT_TIMESTAMP",
            rusqlite::params![
                record.collection_id,
                record.epoch as i64,
                record.parent_epoch as i64,
                record.parent_through_seq as i64,
                resolved_rotation_generation as i64,
                record.epoch_key_fingerprint,
                record.through_seq as i64,
                i32::from(record.allow_offline_access),
                i32::from(resolved_rotation_pending),
                caller_identity_id,
                record.signer_device_id,
                record.signer_verifying_key,
                record.snapshot_blob,
                record.signature,
                record.created_at,
            ],
        )?;

        tx.commit()?;
        Ok(())
    }

    pub fn get_collection_snapshot(
        &self,
        caller_identity_id: &str,
        collection_id: &str,
    ) -> Result<Option<CollectionSnapshotRecord>> {
        let conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        let is_member: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM collection_members \
                 WHERE collection_id = ?1 AND identity_id = ?2 AND status = 'active'",
                [collection_id, caller_identity_id],
                |r| r.get(0),
            )
            .optional()?;
        if is_member.is_none() {
            return Err(Error::Auth(format!(
                "Caller is not a member of collection {collection_id}"
            )));
        }

        conn.query_row(
            "SELECT collection_id, epoch, parent_epoch, parent_through_seq, rotation_generation, \
                    epoch_key_fingerprint, through_seq, allow_offline_access, rotation_pending, \
                    signer_identity_id, signer_device_id, signer_verifying_key, snapshot_blob, \
                    signature, created_at \
             FROM collection_snapshots WHERE collection_id = ?1",
            [collection_id],
            |r| {
                Ok(CollectionSnapshotRecord {
                    collection_id: r.get(0)?,
                    epoch: r.get::<_, i64>(1)?.max(0) as u64,
                    parent_epoch: r.get::<_, i64>(2)?.max(0) as u64,
                    parent_through_seq: r.get::<_, i64>(3)?.max(0) as u64,
                    rotation_generation: r.get::<_, i64>(4)?.max(0) as u64,
                    epoch_key_fingerprint: r.get(5)?,
                    through_seq: r.get::<_, i64>(6)?.max(0) as u64,
                    allow_offline_access: r.get::<_, i32>(7)? != 0,
                    rotation_pending: r.get::<_, i32>(8)? != 0,
                    signer_identity_id: r.get(9)?,
                    signer_device_id: r.get(10)?,
                    signer_verifying_key: r.get(11)?,
                    snapshot_blob: r.get(12)?,
                    signature: r.get(13)?,
                    created_at: r.get(14)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    /// Returns a collection tombstone ONLY if `caller_identity_id` was an active member when deleted
    /// (prevents arbitrary UUID probing and metadata disclosure to non-members).
    pub fn get_collection_tombstone(
        &self,
        collection_id: &str,
        caller_identity_id: &str,
    ) -> Result<Option<CollectionTombstoneRecord>> {
        let conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        conn.query_row(
            "SELECT t.collection_id, t.deleted_by_identity_id, t.deleted_by_device_id, \
                    t.tombstone_blob, t.signature, t.deleted_at \
             FROM collection_tombstones t \
             JOIN collection_tombstone_members m ON m.collection_id = t.collection_id \
             WHERE t.collection_id = ?1 AND m.identity_id = ?2",
            [collection_id, caller_identity_id],
            |r| {
                Ok(CollectionTombstoneRecord {
                    collection_id: r.get(0)?,
                    deleted_by_identity_id: r.get(1)?,
                    deleted_by_device_id: r.get(2)?,
                    tombstone_blob: r.get(3)?,
                    signature: r.get(4)?,
                    deleted_at: r.get(5)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    /// Publishes an Owner-signed tombstone and deletes all collection metadata rows from `relay.db`.
    /// Returns active member device IDs so caller can broadcast `CollectionChangedPush(TOMBSTONE)`
    /// and delete matching chunks from `relay_attachments.db`.
    pub fn tombstone_collection(
        &self,
        caller_identity_id: &str,
        record: &CollectionTombstoneRecord,
    ) -> Result<Vec<String>> {
        let mut conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let role: Option<String> = tx
            .query_row(
                "SELECT role FROM collection_members \
                 WHERE collection_id = ?1 AND identity_id = ?2 AND status = 'active'",
                [&record.collection_id, caller_identity_id],
                |r| r.get(0),
            )
            .optional()?;
        if role.as_deref() != Some("owner") {
            return Err(Error::Auth(
                "Only collection owners may delete a collection".to_string(),
            ));
        }

        let notify_devices: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT d.id FROM devices d \
                 JOIN collection_members m ON m.identity_id = d.identity_id \
                 WHERE m.collection_id = ?1 AND m.status = 'active' AND d.status = 'active'",
            )?;
            let rows = stmt.query_map([&record.collection_id], |r| r.get(0))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            out
        };

        tx.execute(
            "INSERT OR IGNORE INTO collection_tombstone_members (collection_id, identity_id) \
             SELECT collection_id, identity_id FROM collection_members \
             WHERE collection_id = ?1 AND status = 'active'",
            [&record.collection_id],
        )?;
        tx.execute(
            "INSERT INTO collection_tombstones \
             (collection_id, deleted_by_identity_id, deleted_by_device_id, tombstone_blob, signature, deleted_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![
                &record.collection_id,
                caller_identity_id,
                &record.deleted_by_device_id,
                &record.tombstone_blob,
                &record.signature,
                &record.deleted_at,
            ],
        )?;

        for sql in [
            "DELETE FROM collection_ops WHERE collection_id = ?1",
            "DELETE FROM collection_snapshots WHERE collection_id = ?1",
            "DELETE FROM collection_key_envelopes WHERE collection_id = ?1",
            "DELETE FROM collection_invites WHERE collection_id = ?1",
            "DELETE FROM collection_attachments WHERE collection_id = ?1",
            "DELETE FROM collection_members WHERE collection_id = ?1",
            "DELETE FROM collections WHERE collection_id = ?1",
        ] {
            tx.execute(sql, [&record.collection_id])?;
        }

        tx.commit()?;
        Ok(notify_devices)
    }

    // --- Collection Attachment Metadata Operations (relay.db) ---

    #[allow(clippy::too_many_arguments)]
    pub fn init_collection_attachment(
        &self,
        collection_id: &str,
        caller_identity_id: &str,
        attachment_id: &str,
        item_id: &str,
        epoch: u64,
        epoch_key_fingerprint: &[u8],
        wrapped_attachment_key: &[u8],
        encrypted_metadata: &[u8],
        total_bytes: u64,
        chunk_size: u32,
        total_chunks: u32,
        max_attachment_bytes: usize,
        max_collection_attachment_bytes: usize,
    ) -> Result<String> {
        if total_bytes == 0 || total_bytes as usize > max_attachment_bytes {
            return Err(Error::BadRequest(format!(
                "Attachment total_bytes ({total_bytes}) exceeds limit ({max_attachment_bytes})"
            )));
        }
        let expected_chunks = total_bytes.div_ceil(u64::from(chunk_size.max(1)));
        if u64::from(total_chunks) != expected_chunks {
            return Err(Error::BadRequest(format!(
                "Invalid total_chunks {total_chunks}; expected {expected_chunks}"
            )));
        }

        let mut conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let col_exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM collections WHERE collection_id = ?1",
                [collection_id],
                |r| r.get(0),
            )
            .optional()?;
        if col_exists.is_none() {
            return Err(Error::NotFound);
        }
        let is_tombstoned: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM collection_tombstones WHERE collection_id = ?1",
                [collection_id],
                |r| r.get(0),
            )
            .optional()?;
        if is_tombstoned.is_some() {
            return Err(Error::Conflict("Collection has been deleted".to_string()));
        }

        let caller_role: Option<String> = tx
            .query_row(
                "SELECT role FROM collection_members \
                 WHERE collection_id = ?1 AND identity_id = ?2 AND status = 'active'",
                [collection_id, caller_identity_id],
                |r| r.get(0),
            )
            .optional()?;
        match caller_role.as_deref() {
            Some("owner" | "admin" | "editor") => {}
            Some("viewer") => {
                return Err(Error::Forbidden(
                    "Viewers may not upload attachments".to_string(),
                ));
            }
            _ => {
                return Err(Error::Auth(
                    "Caller is not an active member of this collection".to_string(),
                ));
            }
        }

        let snap: Option<(u64, u64, u64, Vec<u8>)> = tx
            .query_row(
                "SELECT epoch, through_seq, rotation_generation, epoch_key_fingerprint \
                 FROM collection_snapshots WHERE collection_id = ?1",
                [collection_id],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?.max(0) as u64,
                        r.get::<_, i64>(1)?.max(0) as u64,
                        r.get::<_, i64>(2)?.max(0) as u64,
                        r.get::<_, Vec<u8>>(3)?,
                    ))
                },
            )
            .optional()?;
        if let Some((cur_epoch, cur_seq, rot_gen, cur_fp)) = snap {
            if epoch < cur_epoch {
                return Err(Error::EpochStale {
                    message: format!("Attachment epoch {epoch} is behind current {cur_epoch}"),
                    current_epoch: cur_epoch,
                    current_through_seq: cur_seq,
                    rotation_generation: rot_gen,
                });
            }
            if epoch > cur_epoch {
                return Err(Error::BadRequest(format!(
                    "Attachment epoch {epoch} exceeds current {cur_epoch}"
                )));
            }
            if !crypto::constant_time_eq(epoch_key_fingerprint, &cur_fp) {
                return Err(Error::EpochStale {
                    message: "Attachment epoch_key_fingerprint mismatch".to_string(),
                    current_epoch: cur_epoch,
                    current_through_seq: cur_seq,
                    rotation_generation: rot_gen,
                });
            }
        } else if epoch != 1 {
            return Err(Error::BadRequest(
                "Initial attachment epoch must be 1".to_string(),
            ));
        }

        let used_bytes: i64 = tx.query_row(
            "SELECT COALESCE(SUM(total_bytes), 0) FROM collection_attachments \
             WHERE collection_id = ?1 AND status IN ('uploading','complete')",
            [collection_id],
            |r| r.get(0),
        )?;
        if (used_bytes.max(0) as u64).saturating_add(total_bytes)
            > max_collection_attachment_bytes as u64
        {
            return Err(Error::Conflict(format!(
                "Collection attachment quota exceeded ({max_collection_attachment_bytes} bytes)"
            )));
        }

        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let expires_at = (Utc::now() + chrono::Duration::hours(24))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        tx.execute(
            "INSERT INTO collection_attachments \
             (attachment_id, collection_id, item_id, epoch, epoch_key_fingerprint, wrapped_attachment_key, \
              encrypted_metadata, total_bytes, chunk_size, total_chunks, committed_chunks, status, \
              uploader_identity_id, expires_at, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0, 'uploading', ?11, ?12, ?13, ?13)",
            rusqlite::params![
                attachment_id,
                collection_id,
                item_id,
                epoch as i64,
                epoch_key_fingerprint,
                wrapped_attachment_key,
                encrypted_metadata,
                total_bytes as i64,
                i64::from(chunk_size),
                i64::from(total_chunks),
                caller_identity_id,
                expires_at,
                now,
            ],
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(err, _)
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Error::Conflict(format!("Attachment '{attachment_id}' already exists"))
            }
            other => Error::Db(other),
        })?;

        tx.commit()?;
        Ok(expires_at)
    }

    pub fn get_collection_attachment(
        &self,
        collection_id: &str,
        attachment_id: &str,
        caller_identity_id: &str,
    ) -> Result<CollectionAttachmentRecord> {
        let conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        let is_member: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM collection_members \
                 WHERE collection_id = ?1 AND identity_id = ?2 AND status = 'active'",
                [collection_id, caller_identity_id],
                |r| r.get(0),
            )
            .optional()?;
        if is_member.is_none() {
            return Err(Error::Auth(
                "Caller is not an active member of this collection".to_string(),
            ));
        }
        conn.query_row(
            "SELECT attachment_id, collection_id, item_id, epoch, epoch_key_fingerprint, \
                    wrapped_attachment_key, encrypted_metadata, total_bytes, chunk_size, \
                    total_chunks, committed_chunks, status, uploader_identity_id, expires_at, \
                    created_at, updated_at \
             FROM collection_attachments \
             WHERE attachment_id = ?1 AND collection_id = ?2 AND status != 'deleted'",
            [attachment_id, collection_id],
            |r| {
                Ok(CollectionAttachmentRecord {
                    attachment_id: r.get(0)?,
                    collection_id: r.get(1)?,
                    item_id: r.get(2)?,
                    epoch: r.get::<_, i64>(3)?.max(0) as u64,
                    epoch_key_fingerprint: r.get(4)?,
                    wrapped_attachment_key: r.get(5)?,
                    encrypted_metadata: r.get(6)?,
                    total_bytes: r.get::<_, i64>(7)?.max(0) as u64,
                    chunk_size: r.get::<_, i64>(8)?.max(0) as u32,
                    total_chunks: r.get::<_, i64>(9)?.max(0) as u32,
                    committed_chunks: r.get::<_, i64>(10)?.max(0) as u32,
                    status: r.get(11)?,
                    uploader_identity_id: r.get(12)?,
                    expires_at: r.get(13)?,
                    created_at: r.get(14)?,
                    updated_at: r.get(15)?,
                })
            },
        )
        .optional()?
        .ok_or(Error::NotFound)
    }

    pub fn require_attachment_uploader(
        &self,
        collection_id: &str,
        attachment_id: &str,
        caller_identity_id: &str,
    ) -> Result<CollectionAttachmentRecord> {
        let rec =
            self.get_collection_attachment(collection_id, attachment_id, caller_identity_id)?;
        let conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        let role: Option<String> = conn
            .query_row(
                "SELECT role FROM collection_members \
                 WHERE collection_id = ?1 AND identity_id = ?2 AND status = 'active'",
                [collection_id, caller_identity_id],
                |r| r.get(0),
            )
            .optional()?;
        match role.as_deref() {
            Some("owner" | "admin") => Ok(rec),
            Some("editor") if rec.uploader_identity_id == caller_identity_id => Ok(rec),
            Some("viewer") => Err(Error::Forbidden(
                "Viewers may not modify attachments".to_string(),
            )),
            _ => Err(Error::Auth(
                "Not authorized to modify this attachment".to_string(),
            )),
        }
    }

    pub fn set_attachment_committed_chunks(
        &self,
        collection_id: &str,
        attachment_id: &str,
        committed_chunks: u32,
    ) -> Result<()> {
        let conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        let now = Utc::now().to_rfc3339();
        let updated = conn.execute(
            "UPDATE collection_attachments SET committed_chunks = ?1, updated_at = ?2 \
             WHERE collection_id = ?3 AND attachment_id = ?4 AND status = 'uploading'",
            rusqlite::params![
                i64::from(committed_chunks),
                now,
                collection_id,
                attachment_id
            ],
        )?;
        if updated == 0 {
            return Err(Error::Conflict(
                "Attachment is no longer accepting chunks".to_string(),
            ));
        }
        Ok(())
    }

    pub fn mark_attachment_complete(
        &self,
        collection_id: &str,
        attachment_id: &str,
        committed_chunks: u32,
    ) -> Result<()> {
        let conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        let now = Utc::now().to_rfc3339();
        let updated = conn.execute(
            "UPDATE collection_attachments \
             SET status = 'complete', committed_chunks = ?1, expires_at = NULL, updated_at = ?2 \
             WHERE attachment_id = ?3 AND collection_id = ?4 AND status = 'uploading' AND total_chunks = ?1",
            rusqlite::params![i64::from(committed_chunks), now, attachment_id, collection_id],
        )?;
        if updated == 0 {
            return Err(Error::Conflict(
                "Attachment is not ready to complete (missing chunks or invalid state)".to_string(),
            ));
        }
        Ok(())
    }

    /// Removes attachment row from `relay.db` first; caller then deletes chunks from `relay_attachments.db`.
    pub fn delete_collection_attachment(
        &self,
        collection_id: &str,
        attachment_id: &str,
        caller_identity_id: &str,
    ) -> Result<()> {
        let _ =
            self.require_attachment_uploader(collection_id, attachment_id, caller_identity_id)?;
        let conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        conn.execute(
            "DELETE FROM collection_attachments WHERE attachment_id = ?1 AND collection_id = ?2",
            [attachment_id, collection_id],
        )?;
        Ok(())
    }

    /// Deletes expired `uploading` attachments from `relay.db` and returns all active `(collection_id, attachment_id)` pairs
    /// so `attachments_db` maintenance can sweep both expired and orphaned chunk rows.
    pub fn sweep_expired_uploading_and_list_live_attachments(
        &self,
    ) -> Result<HashSet<(String, String)>> {
        let mut conn = self
            .pool
            .get()
            .map_err(|e| Error::Internal(e.to_string()))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        tx.execute(
            "DELETE FROM collection_attachments \
             WHERE status = 'uploading' AND expires_at IS NOT NULL AND datetime(expires_at) <= datetime(?1)",
            [&now],
        )?;
        let mut stmt = tx.prepare(
            "SELECT collection_id, attachment_id FROM collection_attachments WHERE status IN ('uploading','complete')",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut live = HashSet::new();
        for row in rows {
            live.insert(row?);
        }
        drop(stmt);
        tx.commit()?;
        Ok(live)
    }

    // --- Audit Log ---

    pub fn log_event(
        &self,
        identity_id: &str,
        event_type: &str,
        metadata: Option<&str>,
    ) -> anyhow::Result<()> {
        let conn = self.pool.get()?;
        let id = uuid::Uuid::new_v4().to_string();
        conn.execute(
            "INSERT INTO audit_logs (id, identity_id, event_type, metadata) VALUES (?1, ?2, ?3, ?4)",
            (id, identity_id, event_type, metadata),
        )?;
        Ok(())
    }

    pub fn get_audit_logs(&self, identity_id: &str) -> anyhow::Result<Vec<AuditLogEntry>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare("SELECT id, event_type, metadata, created_at FROM audit_logs WHERE identity_id = ?1 ORDER BY created_at DESC")?;
        let rows = stmt.query_map([identity_id], |row| {
            Ok(AuditLogEntry {
                id: row.get(0)?,
                event_type: row.get(1)?,
                metadata: row.get(2)?,
                created_at: row.get(3)?,
            })
        })?;

        let mut logs = Vec::new();
        for log in rows {
            logs.push(log?);
        }
        Ok(logs)
    }

    // --- Share Operations ---

    pub fn create_share(
        &self,
        payload: &[u8],
        owner_identity_id: Option<&str>,
        expires_at: Option<chrono::DateTime<chrono::Utc>>,
        max_views: Option<i32>,
    ) -> anyhow::Result<String> {
        let conn = self.pool.get()?;
        let id = uuid::Uuid::new_v4().to_string();
        conn.execute(
            "INSERT INTO shares (id, payload, owner_identity_id, expires_at, max_views) VALUES (?1, ?2, ?3, ?4, ?5)",
            (&id, payload, owner_identity_id, expires_at.map(|e| e.to_rfc3339()), max_views),
        )?;
        Ok(id)
    }

    pub fn get_share(&self, id: &str) -> anyhow::Result<Option<ShareData>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT payload, expires_at, max_views, view_count, owner_identity_id FROM shares WHERE id = ?1",
        )?;
        let mut rows = stmt.query([id])?;
        if let Some(row) = rows.next()? {
            let payload: Vec<u8> = row.get(0)?;
            let expires_at_str: Option<String> = row.get(1)?;
            let expires_at = expires_at_str
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(&s).ok())
                .map(|e| e.with_timezone(&chrono::Utc));
            let max_views: Option<i32> = row.get(2)?;
            let view_count: i32 = row.get(3)?;
            let owner_identity_id: Option<String> = row.get(4)?;
            Ok(Some(ShareData {
                payload,
                owner_identity_id,
                expires_at,
                max_views,
                view_count,
            }))
        } else {
            Ok(None)
        }
    }

    /// Atomically fetches a share, enforces expiration and `max_views`, increments `view_count`,
    /// and deletes the share immediately if expired or once `max_views` is reached.
    pub fn get_and_consume_share(&self, id: &str) -> anyhow::Result<Option<Vec<u8>>> {
        type ShareConsumeRow = (Vec<u8>, Option<String>, Option<i32>, i32);
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;
        let row: Option<ShareConsumeRow> = tx
            .query_row(
                "SELECT payload, expires_at, max_views, view_count FROM shares WHERE id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;

        let Some((payload, expires_at_str, max_views, view_count)) = row else {
            tx.commit()?;
            return Ok(None);
        };

        let expired = expires_at_str
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(&s).ok())
            .map(|dt| Utc::now() > dt.with_timezone(&Utc))
            .unwrap_or(false);
        if expired || max_views.is_some_and(|max| view_count >= max) {
            tx.execute("DELETE FROM shares WHERE id = ?1", [id])?;
            tx.commit()?;
            return Ok(None);
        }

        let next_views = view_count + 1;
        if max_views.is_some_and(|max| next_views >= max) {
            tx.execute("DELETE FROM shares WHERE id = ?1", [id])?;
        } else {
            tx.execute(
                "UPDATE shares SET view_count = ?1 WHERE id = ?2",
                (next_views, id),
            )?;
        }
        tx.commit()?;
        Ok(Some(payload))
    }

    pub fn increment_share_view_count(&self, id: &str) -> anyhow::Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "UPDATE shares SET view_count = view_count + 1 WHERE id = ?1",
            [id],
        )?;
        Ok(())
    }

    pub fn delete_share(&self, id: &str) -> anyhow::Result<()> {
        let conn = self.pool.get()?;
        conn.execute("DELETE FROM shares WHERE id = ?1", [id])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pool_customizer_applies_pragmas_to_all_connections() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let db = Db::open(tmp.path()).unwrap();

        let c1 = db.pool.get().unwrap();
        let c2 = db.pool.get().unwrap();
        for conn in [&c1, &c2] {
            let fk: i64 = conn
                .query_row("PRAGMA foreign_keys;", [], |r| r.get(0))
                .unwrap();
            let timeout: i64 = conn
                .query_row("PRAGMA busy_timeout;", [], |r| r.get(0))
                .unwrap();
            assert_eq!(fk, 1);
            assert_eq!(timeout, 5000);
        }
    }

    #[test]
    fn test_peek_mailbox_preserves_until_explicit_delete() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let db = Db::open(tmp.path()).unwrap();
        db.create_identity_with_primary_device("alice", "Alice", b"pk_alice")
            .unwrap();
        let devices = db
            .pool
            .get()
            .unwrap()
            .query_row("SELECT id FROM devices LIMIT 1", [], |r| {
                r.get::<_, String>(0)
            })
            .unwrap();

        db.enqueue_mailbox_message(&devices, b"msg-1").unwrap();
        db.enqueue_mailbox_message(&devices, b"msg-2").unwrap();

        let peeked = db.peek_mailbox_messages(&devices).unwrap();
        assert_eq!(peeked.len(), 2);

        // Peeking again without delete must preserve both messages
        assert_eq!(db.peek_mailbox_messages(&devices).unwrap().len(), 2);

        // Delete only the first message
        db.delete_mailbox_messages(&devices, &[peeked[0].id.clone()])
            .unwrap();
        let remaining = db.peek_mailbox_messages(&devices).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].payload, b"msg-2");
    }
}
