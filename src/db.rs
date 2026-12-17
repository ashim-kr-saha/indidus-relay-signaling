use crate::models::user::{
    AuditLogEntry, CollectionInviteResponse, CollectionMemberResponse, CollectionSnapshotRecord,
    Device, DeviceResponse, FriendResponse, IdentityRecord, MailboxMessage,
};
use chrono::{DateTime, Utc};
use mini_moka::sync::Cache;
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::OptionalExtension;
use std::path::Path;
use tracing::info;

pub type DbPool = Pool<SqliteConnectionManager>;

#[derive(Debug)]
struct SqliteConnectionCustomizer;

impl r2d2::CustomizeConnection<rusqlite::Connection, rusqlite::Error>
    for SqliteConnectionCustomizer
{
    fn on_acquire(&self, conn: &mut rusqlite::Connection) -> Result<(), rusqlite::Error> {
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
        let mut conn = self.pool.get()?;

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

            CREATE TABLE IF NOT EXISTS devices (
                id TEXT PRIMARY KEY,
                identity_id TEXT NOT NULL,
                public_key BLOB NOT NULL,
                name TEXT,
                last_active DATETIME DEFAULT CURRENT_TIMESTAMP,
                protocol_version INTEGER DEFAULT 1,
                node_id TEXT,
                status TEXT NOT NULL DEFAULT 'active',
                wipe_stage INTEGER NOT NULL DEFAULT 0,
                added_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                revoked_at DATETIME,
                wipe_acked_at DATETIME,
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

            CREATE TABLE IF NOT EXISTS collection_members (
                collection_id TEXT NOT NULL,
                identity_id TEXT NOT NULL,
                role TEXT NOT NULL, -- 'owner', 'custodian', 'member'
                joined_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY(collection_id, identity_id),
                FOREIGN KEY(identity_id) REFERENCES identities(id)
            );

            CREATE TABLE IF NOT EXISTS collection_invites (
                id TEXT PRIMARY KEY,
                collection_id TEXT NOT NULL,
                inviter_identity_id TEXT NOT NULL,
                invitee_identity_id TEXT NOT NULL,
                role TEXT NOT NULL,
                status TEXT NOT NULL, -- 'pending', 'accepted', 'rejected'
                invite_ticket_blob BLOB NOT NULL,
                acceptance_blob BLOB,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(inviter_identity_id) REFERENCES identities(id),
                FOREIGN KEY(invitee_identity_id) REFERENCES identities(id)
            );

            CREATE TABLE IF NOT EXISTS collection_snapshots (
                collection_id TEXT PRIMARY KEY,
                epoch INTEGER NOT NULL,
                allow_offline_access INTEGER NOT NULL,
                signer_device_id TEXT NOT NULL,
                signer_verifying_key BLOB NOT NULL,
                snapshot_blob BLOB NOT NULL,
                signature BLOB NOT NULL,
                created_at TEXT NOT NULL,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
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
            CREATE INDEX IF NOT EXISTS idx_devices_identity ON devices(identity_id);
        ",
        )?;

        const LATEST_RELAY_SCHEMA_VERSION: i32 = 2;
        let current_version: i32 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if current_version < LATEST_RELAY_SCHEMA_VERSION {
            if let Some(db_path) = conn.path()
                && !db_path.is_empty()
                && Path::new(db_path).exists()
                && std::fs::metadata(db_path).map(|m| m.len()).unwrap_or(0) > 0
            {
                let bak_path = format!("{db_path}.schema_v{current_version}.bak");
                let _ = std::fs::remove_file(&bak_path);
                conn.execute("VACUUM INTO ?1", [&bak_path])?;
            }

            let tx = conn.transaction()?;
            for (table_name, col_name, alter_stmt) in [
                (
                    "identities",
                    "revocation_authority_pk",
                    "ALTER TABLE identities ADD COLUMN revocation_authority_pk BLOB",
                ),
                (
                    "identities",
                    "recovery_authority_pk",
                    "ALTER TABLE identities ADD COLUMN recovery_authority_pk BLOB",
                ),
                (
                    "identities",
                    "sss_recovery_pk",
                    "ALTER TABLE identities ADD COLUMN sss_recovery_pk BLOB",
                ),
                (
                    "identities",
                    "revocation_epoch",
                    "ALTER TABLE identities ADD COLUMN revocation_epoch INTEGER NOT NULL DEFAULT 1",
                ),
                (
                    "devices",
                    "node_id",
                    "ALTER TABLE devices ADD COLUMN node_id TEXT",
                ),
                (
                    "devices",
                    "status",
                    "ALTER TABLE devices ADD COLUMN status TEXT NOT NULL DEFAULT 'active'",
                ),
                (
                    "devices",
                    "wipe_stage",
                    "ALTER TABLE devices ADD COLUMN wipe_stage INTEGER NOT NULL DEFAULT 0",
                ),
                (
                    "devices",
                    "added_at",
                    "ALTER TABLE devices ADD COLUMN added_at DATETIME",
                ),
                (
                    "devices",
                    "revoked_at",
                    "ALTER TABLE devices ADD COLUMN revoked_at DATETIME",
                ),
                (
                    "devices",
                    "wipe_acked_at",
                    "ALTER TABLE devices ADD COLUMN wipe_acked_at DATETIME",
                ),
                (
                    "devices",
                    "revocation_proof",
                    "ALTER TABLE devices ADD COLUMN revocation_proof BLOB",
                ),
                (
                    "devices",
                    "wipe_ack_blob",
                    "ALTER TABLE devices ADD COLUMN wipe_ack_blob BLOB",
                ),
                (
                    "friends",
                    "initiator_id",
                    "ALTER TABLE friends ADD COLUMN initiator_id TEXT",
                ),
                (
                    "mailbox",
                    "is_wipe",
                    "ALTER TABLE mailbox ADD COLUMN is_wipe INTEGER NOT NULL DEFAULT 0",
                ),
            ] {
                let exists: i64 = tx.query_row(
                    &format!(
                        "SELECT count(*) FROM pragma_table_info('{table_name}') WHERE name = ?1"
                    ),
                    [col_name],
                    |row| row.get(0),
                )?;
                if exists == 0 {
                    tx.execute(alter_stmt, [])?;
                }
            }
            tx.execute_batch(
                "UPDATE devices SET added_at = COALESCE(added_at, last_active, CURRENT_TIMESTAMP);
                 CREATE INDEX IF NOT EXISTS idx_devices_identity_status ON devices(identity_id, status);
                 CREATE INDEX IF NOT EXISTS idx_devices_public_key ON devices(public_key);",
            )?;
            tx.pragma_update(None, "user_version", LATEST_RELAY_SCHEMA_VERSION)?;
            tx.commit()?;
        }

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
             (id, identity_id, public_key, name, protocol_version, node_id, status, wipe_stage) \
             VALUES (?1, ?2, ?3, ?4, 2, ?5, 'active', 0)",
            (
                &normalized_device_id,
                &identity_id,
                device_public_key,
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
            name,
            protocol_version,
            node_id,
        )?;
        Ok(id)
    }

    pub fn create_device_with_id(
        &self,
        device_id: &str,
        identity_id: &str,
        public_key: &[u8],
        name: Option<&str>,
        protocol_version: u32,
        node_id: Option<&str>,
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
                "UPDATE devices SET name = COALESCE(?1, name), node_id = COALESCE(?2, node_id), last_active = CURRENT_TIMESTAMP WHERE id = ?3",
                (name, node_id, device_id),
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
            "INSERT INTO devices (id, identity_id, public_key, name, protocol_version, node_id, status, wipe_stage) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'active', 0)",
            (device_id, identity_id, public_key, name, protocol_version, node_id),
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
            "SELECT id, public_key, name, last_active, protocol_version, node_id, \
             status, wipe_stage, COALESCE(added_at, last_active), revoked_at, wipe_acked_at \
             FROM devices WHERE identity_id = ?1 ORDER BY COALESCE(added_at, last_active) ASC",
        )?;
        let rows = stmt.query_map([identity_id], |row| {
            let public_key: Vec<u8> = row.get(1)?;
            let wipe_stage: i64 = row.get(7)?;
            Ok(DeviceResponse {
                id: row.get(0)?,
                public_key: hex::encode(public_key),
                name: row.get(2)?,
                last_active: row.get(3)?,
                protocol_version: row.get(4)?,
                node_id: row.get(5)?,
                status: row.get(6)?,
                wipe_stage: u32::try_from(wipe_stage).unwrap_or(0),
                added_at: row.get(8)?,
                revoked_at: row.get(9)?,
                wipe_acked_at: row.get(10)?,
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
            "SELECT id, identity_id, public_key, name, last_active, protocol_version, \
             node_id, status, wipe_stage, COALESCE(added_at, last_active), revoked_at, wipe_acked_at \
             FROM devices WHERE id = ?1",
        )?;
        let mut rows = stmt.query([device_id])?;
        if let Some(row) = rows.next()? {
            let wipe_stage: i64 = row.get(8)?;
            Ok(Some(Device {
                id: row.get(0)?,
                user_id: row.get(1)?,
                public_key: row.get(2)?,
                name: row.get(3)?,
                last_active: row.get(4)?,
                protocol_version: row.get(5)?,
                node_id: row.get(6)?,
                status: row.get(7)?,
                wipe_stage: u32::try_from(wipe_stage).unwrap_or(0),
                added_at: row.get(9)?,
                revoked_at: row.get(10)?,
                wipe_acked_at: row.get(11)?,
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
            "SELECT d.id, d.identity_id, d.public_key, d.name, d.last_active, d.protocol_version, \
             d.node_id, d.status, d.wipe_stage, COALESCE(d.added_at, d.last_active), d.revoked_at, d.wipe_acked_at, \
             i.id, i.username, i.name, i.root_public_key, i.revocation_authority_pk, i.recovery_authority_pk, \
             i.sss_recovery_pk, i.revocation_epoch \
             FROM devices d JOIN identities i ON d.identity_id = i.id WHERE d.id = ?1",
            [device_id],
            |row| {
                let wipe_stage: i64 = row.get(8)?;
                let epoch: i64 = row.get(19)?;
                let device = Device {
                    id: row.get(0)?,
                    user_id: row.get(1)?,
                    public_key: row.get(2)?,
                    name: row.get(3)?,
                    last_active: row.get(4)?,
                    protocol_version: row.get(5)?,
                    node_id: row.get(6)?,
                    status: row.get(7)?,
                    wipe_stage: u32::try_from(wipe_stage).unwrap_or(0),
                    added_at: row.get(9)?,
                    revoked_at: row.get(10)?,
                    wipe_acked_at: row.get(11)?,
                };
                let identity = IdentityRecord {
                    id: row.get(12)?,
                    username: row.get(13)?,
                    name: row.get(14)?,
                    root_public_key: row.get(15)?,
                    revocation_authority_pk: row.get(16)?,
                    recovery_authority_pk: row.get(17)?,
                    sss_recovery_pk: row.get(18)?,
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
             WHERE id = ?1 AND identity_id = ?2",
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
    ) -> anyhow::Result<bool> {
        if new_epoch != old_epoch.saturating_add(1) {
            return Ok(false);
        }
        let conn = self.pool.get()?;
        let old_i64 = i64::try_from(old_epoch)?;
        let new_i64 = i64::try_from(new_epoch)?;
        let updated = conn.execute(
            "UPDATE identities SET revocation_authority_pk = ?1, revocation_epoch = ?2 \
             WHERE id = ?3 AND revocation_epoch = ?4",
            (new_rev_pk, new_i64, identity_id, old_i64),
        )?;
        Ok(updated == 1)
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
                "SELECT 1 FROM collection_members WHERE collection_id = ?1 AND identity_id = ?2",
                [collection_id, identity_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(exists.is_some())
    }

    pub fn create_collection_invite(
        &self,
        collection_id: &str,
        inviter_identity_id: &str,
        invitee_username: &str,
        role: &str,
        invite_ticket_blob: &[u8],
    ) -> anyhow::Result<String> {
        let normalized_role = role.trim().to_ascii_lowercase();
        if !matches!(normalized_role.as_str(), "owner" | "custodian" | "member") {
            return Err(anyhow::anyhow!("Invalid collection role: {}", role));
        }

        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;

        let member_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM collection_members WHERE collection_id = ?1",
            [collection_id],
            |row| row.get(0),
        )?;
        if member_count == 0 {
            tx.execute(
                "INSERT INTO collection_members (collection_id, identity_id, role) VALUES (?1, ?2, 'owner')",
                [collection_id, inviter_identity_id],
            )?;
        } else {
            let inviter_role: Option<String> = tx
                .query_row(
                    "SELECT role FROM collection_members WHERE collection_id = ?1 AND identity_id = ?2",
                    [collection_id, inviter_identity_id],
                    |row| row.get(0),
                )
                .optional()?;
            match inviter_role.as_deref() {
                Some("owner") => {}
                Some("custodian") if normalized_role == "member" => {}
                _ => {
                    return Err(anyhow::anyhow!(
                        "Not authorized to invite role '{}' into collection",
                        normalized_role
                    ));
                }
            }
        }

        let invitee_identity_id: String = tx.query_row(
            "SELECT id FROM identities WHERE username = ?1",
            [invitee_username],
            |row| row.get(0),
        )?;

        let id = uuid::Uuid::new_v4().to_string();
        tx.execute(
            "INSERT INTO collection_invites (id, collection_id, inviter_identity_id, invitee_identity_id, role, status, invite_ticket_blob)
             VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6)",
            rusqlite::params![
                &id,
                collection_id,
                inviter_identity_id,
                &invitee_identity_id,
                normalized_role,
                invite_ticket_blob
            ],
        )?;

        tx.commit()?;
        Ok(id)
    }

    pub fn get_pending_collection_invites(
        &self,
        identity_id: &str,
    ) -> anyhow::Result<Vec<CollectionInviteResponse>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "
            SELECT i.id, i.collection_id, iden.username, iden.name, i.status, i.created_at, i.role, i.invite_ticket_blob, i.acceptance_blob
            FROM collection_invites i
            JOIN identities iden ON iden.id = i.inviter_identity_id
            WHERE i.invitee_identity_id = ?1 AND i.status = 'pending'
        ",
        )?;

        let rows = stmt.query_map([identity_id], |row| {
            Ok(CollectionInviteResponse {
                id: row.get(0)?,
                collection_id: row.get(1)?,
                inviter_username: row.get(2)?,
                inviter_name: row.get(3)?,
                status: row.get(4)?,
                created_at: row.get(5)?,
                role: row.get(6)?,
                invite_ticket_blob: row.get(7)?,
                acceptance_blob: row.get(8)?,
            })
        })?;

        let mut invites = Vec::new();
        for invite in rows {
            invites.push(invite?);
        }
        Ok(invites)
    }

    pub fn respond_to_collection_invite(
        &self,
        invite_id: &str,
        identity_id: &str,
        status: &str,
        acceptance_blob: &[u8],
    ) -> anyhow::Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;

        let updated = tx.execute(
            "UPDATE collection_invites SET status = ?1, acceptance_blob = ?2
             WHERE id = ?3 AND invitee_identity_id = ?4 AND status = 'pending'",
            rusqlite::params![status, acceptance_blob, invite_id, identity_id],
        )?;
        if updated == 0 {
            return Err(anyhow::anyhow!(
                "Collection invite not found, already processed, or not addressed to caller"
            ));
        }

        if status == "accepted" {
            let (collection_id, role): (String, String) = tx.query_row(
                "SELECT collection_id, role FROM collection_invites WHERE id = ?1 AND invitee_identity_id = ?2",
                [invite_id, identity_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;

            tx.execute(
                "INSERT OR IGNORE INTO collection_members (collection_id, identity_id, role) VALUES (?1, ?2, ?3)",
                [collection_id, identity_id.to_string(), role],
            )?;
        }

        tx.commit()?;
        Ok(())
    }

    pub fn get_collection_members(
        &self,
        collection_id: &str,
    ) -> anyhow::Result<Vec<CollectionMemberResponse>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "
            SELECT m.identity_id, iden.username, iden.name, m.role, m.joined_at
            FROM collection_members m
            JOIN identities iden ON iden.id = m.identity_id
            WHERE m.collection_id = ?1
        ",
        )?;

        let rows = stmt.query_map([collection_id], |row| {
            Ok(CollectionMemberResponse {
                user_id: row.get(0)?,
                username: row.get(1)?,
                name: row.get(2)?,
                role: row.get(3)?,
                joined_at: row.get(4)?,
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
    ) -> anyhow::Result<bool> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;

        let caller_role: Option<String> = tx
            .query_row(
                "SELECT role FROM collection_members WHERE collection_id = ?1 AND identity_id = ?2",
                [collection_id, caller_identity_id],
                |r| r.get(0),
            )
            .optional()?;

        // Allow targeting either identity_id or username for convenience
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
                "SELECT role FROM collection_members WHERE collection_id = ?1 AND identity_id = ?2",
                [collection_id, &target_identity_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(target_role) = target_role else {
            return Ok(false);
        };

        match (caller_role.as_deref(), target_role.as_str()) {
            (Some("owner"), _) => {}
            (Some("custodian"), "member") => {}
            _ => {
                return Err(anyhow::anyhow!(
                    "Not authorized to remove member with role '{}'",
                    target_role
                ));
            }
        }

        if target_role == "owner" {
            let owner_count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM collection_members WHERE collection_id = ?1 AND role = 'owner'",
                [collection_id],
                |r| r.get(0),
            )?;
            if owner_count <= 1 {
                return Err(anyhow::anyhow!(
                    "Cannot remove the last owner of collection {}",
                    collection_id
                ));
            }
        }

        let deleted = tx.execute(
            "DELETE FROM collection_members WHERE collection_id = ?1 AND identity_id = ?2",
            [collection_id, &target_identity_id],
        )?;
        // Cancel any pending invites for the removed user to prevent self-re-enrollment
        tx.execute(
            "UPDATE collection_invites SET status = 'rejected'
             WHERE collection_id = ?1 AND invitee_identity_id = ?2 AND status = 'pending'",
            [collection_id, &target_identity_id],
        )?;

        tx.commit()?;
        Ok(deleted > 0)
    }

    pub fn update_collection_member_role(
        &self,
        collection_id: &str,
        caller_identity_id: &str,
        target_member: &str,
        new_role: &str,
    ) -> anyhow::Result<()> {
        let normalized_role = new_role.trim().to_ascii_lowercase();
        if !matches!(normalized_role.as_str(), "owner" | "custodian" | "member") {
            return Err(anyhow::anyhow!("Invalid collection role: {}", new_role));
        }

        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;

        let caller_role: Option<String> = tx
            .query_row(
                "SELECT role FROM collection_members WHERE collection_id = ?1 AND identity_id = ?2",
                [collection_id, caller_identity_id],
                |r| r.get(0),
            )
            .optional()?;
        if caller_role.as_deref() != Some("owner") {
            return Err(anyhow::anyhow!(
                "Only collection owners may change member roles"
            ));
        }

        let target_identity_id: String = tx
            .query_row(
                "SELECT id FROM identities WHERE id = ?1 OR username = ?1",
                [target_member],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| anyhow::anyhow!("Target member not found"))?;

        let current_role: String = tx
            .query_row(
                "SELECT role FROM collection_members WHERE collection_id = ?1 AND identity_id = ?2",
                [collection_id, &target_identity_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| anyhow::anyhow!("Target user is not a member of this collection"))?;

        if current_role == "owner" && normalized_role != "owner" {
            let owner_count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM collection_members WHERE collection_id = ?1 AND role = 'owner'",
                [collection_id],
                |r| r.get(0),
            )?;
            if owner_count <= 1 {
                return Err(anyhow::anyhow!("Collection must retain at least one owner"));
            }
        }

        tx.execute(
            "UPDATE collection_members SET role = ?1 WHERE collection_id = ?2 AND identity_id = ?3",
            [&normalized_role, collection_id, &target_identity_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn upsert_collection_snapshot(
        &self,
        caller_identity_id: &str,
        record: &CollectionSnapshotRecord,
    ) -> anyhow::Result<()> {
        if record.epoch == 0 {
            return Err(anyhow::anyhow!("Collection epoch must be >= 1"));
        }

        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;

        let member_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM collection_members WHERE collection_id = ?1",
            [&record.collection_id],
            |r| r.get(0),
        )?;
        if member_count == 0 {
            if record.epoch != 1 {
                return Err(anyhow::anyhow!(
                    "Initial collection snapshot registration must start at epoch 1 (got {})",
                    record.epoch
                ));
            }
            tx.execute(
                "INSERT INTO collection_members (collection_id, identity_id, role) VALUES (?1, ?2, 'owner')",
                [&record.collection_id, caller_identity_id],
            )?;
        } else {
            let caller_role: Option<String> = tx
                .query_row(
                    "SELECT role FROM collection_members WHERE collection_id = ?1 AND identity_id = ?2",
                    [&record.collection_id, caller_identity_id],
                    |r| r.get(0),
                )
                .optional()?;
            if !matches!(caller_role.as_deref(), Some("owner" | "custodian")) {
                return Err(anyhow::anyhow!(
                    "Only active collection owners or custodians may push epoch snapshots"
                ));
            }
        }

        let existing_epoch: Option<u64> = tx
            .query_row(
                "SELECT epoch FROM collection_snapshots WHERE collection_id = ?1",
                [&record.collection_id],
                |r| Ok(r.get::<_, i64>(0)?.max(0) as u64),
            )
            .optional()?;
        if let Some(prev) = existing_epoch
            && record.epoch < prev
        {
            return Err(anyhow::anyhow!(
                "Epoch regression rejected: stored epoch {}, got {}",
                prev,
                record.epoch
            ));
        }

        // Atomic overwrite purges prior epoch snapshot bytes for this collection
        tx.execute(
            "INSERT INTO collection_snapshots (
                collection_id, epoch, allow_offline_access, signer_device_id,
                signer_verifying_key, snapshot_blob, signature, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, CURRENT_TIMESTAMP)
             ON CONFLICT(collection_id) DO UPDATE SET
                epoch = excluded.epoch,
                allow_offline_access = excluded.allow_offline_access,
                signer_device_id = excluded.signer_device_id,
                signer_verifying_key = excluded.signer_verifying_key,
                snapshot_blob = excluded.snapshot_blob,
                signature = excluded.signature,
                created_at = excluded.created_at,
                updated_at = CURRENT_TIMESTAMP",
            rusqlite::params![
                record.collection_id,
                record.epoch as i64,
                i32::from(record.allow_offline_access),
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
    ) -> anyhow::Result<Option<CollectionSnapshotRecord>> {
        let conn = self.pool.get()?;
        let is_member: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM collection_members WHERE collection_id = ?1 AND identity_id = ?2",
                [collection_id, caller_identity_id],
                |r| r.get(0),
            )
            .optional()?;
        if is_member.is_none() {
            return Err(anyhow::anyhow!(
                "Caller is not a member of collection {}",
                collection_id
            ));
        }

        conn.query_row(
            "SELECT collection_id, epoch, allow_offline_access, signer_device_id,
                    signer_verifying_key, snapshot_blob, signature, created_at
             FROM collection_snapshots WHERE collection_id = ?1",
            [collection_id],
            |r| {
                Ok(CollectionSnapshotRecord {
                    collection_id: r.get(0)?,
                    epoch: r.get::<_, i64>(1)?.max(0) as u64,
                    allow_offline_access: r.get::<_, i32>(2)? != 0,
                    signer_device_id: r.get(3)?,
                    signer_verifying_key: r.get(4)?,
                    snapshot_blob: r.get(5)?,
                    signature: r.get(6)?,
                    created_at: r.get(7)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn delete_collection_snapshot(
        &self,
        caller_identity_id: &str,
        collection_id: &str,
    ) -> anyhow::Result<bool> {
        let conn = self.pool.get()?;
        let role: Option<String> = conn
            .query_row(
                "SELECT role FROM collection_members WHERE collection_id = ?1 AND identity_id = ?2",
                [collection_id, caller_identity_id],
                |r| r.get(0),
            )
            .optional()?;
        if !matches!(role.as_deref(), Some("owner" | "custodian")) {
            return Err(anyhow::anyhow!(
                "Only collection owner or custodian may purge relay snapshots"
            ));
        }

        let deleted = conn.execute(
            "DELETE FROM collection_snapshots WHERE collection_id = ?1",
            [collection_id],
        )?;
        Ok(deleted > 0)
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
