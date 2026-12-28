use crate::{Error, Result};
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::{OptionalExtension, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::path::Path;
use tracing::info;

pub type AttachmentsDbPool = Pool<SqliteConnectionManager>;

#[derive(Debug)]
struct AttachmentsConnectionCustomizer;

impl r2d2::CustomizeConnection<rusqlite::Connection, rusqlite::Error>
    for AttachmentsConnectionCustomizer
{
    fn on_acquire(&self, conn: &mut rusqlite::Connection) -> std::result::Result<(), rusqlite::Error> {
        conn.execute_batch(
            "
            PRAGMA busy_timeout = 5000;
            PRAGMA synchronous = NORMAL;
            PRAGMA temp_store = MEMORY;
            ",
        )
    }
}

#[derive(Debug, Clone)]
pub struct AttachmentMaintenanceStats {
    pub freelist_pages_before: i64,
    pub ran_vacuum: bool,
    pub orphan_chunks_deleted: usize,
}

#[derive(Clone)]
pub struct AttachmentsDb {
    pool: AttachmentsDbPool,
}

impl AttachmentsDb {
    pub fn open<P: AsRef<Path>>(path: P, pool_max_size: u32) -> anyhow::Result<Self> {
        if let Some(parent) = path.as_ref().parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let manager = SqliteConnectionManager::file(path);
        let pool = Pool::builder()
            .max_size(pool_max_size.max(1))
            .connection_customizer(Box::new(AttachmentsConnectionCustomizer))
            .build(manager)?;
        let db = Self { pool };
        db.init_schema()?;
        Ok(db)
    }

    fn init_schema(&self) -> anyhow::Result<()> {
        info!("Initializing relay_attachments.db schema...");
        let conn = self.pool.get()?;
        conn.execute_batch(
            "
            PRAGMA auto_vacuum = INCREMENTAL;
            PRAGMA journal_mode = WAL;
            PRAGMA busy_timeout = 5000;
            PRAGMA synchronous = NORMAL;
            PRAGMA temp_store = MEMORY;

            CREATE TABLE IF NOT EXISTS attachment_chunks (
                collection_id TEXT NOT NULL,
                attachment_id TEXT NOT NULL,
                chunk_index INTEGER NOT NULL,
                ciphertext BLOB NOT NULL,
                sha256 BLOB NOT NULL,
                PRIMARY KEY (collection_id, attachment_id, chunk_index)
            );

            CREATE INDEX IF NOT EXISTS idx_attachment_chunks_collection
                ON attachment_chunks(collection_id);
            ",
        )?;
        Ok(())
    }

    /// Stores an immutable ciphertext chunk scoped by `(collection_id, attachment_id, chunk_index)`.
    /// Returns `Ok(true)` when newly inserted, or `Ok(false)` on idempotent replay.
    /// Returns `Error::Conflict` on hash mismatch against an existing stored chunk.
    pub fn put_chunk(
        &self,
        attachment_id: &str,
        collection_id: &str,
        chunk_index: u32,
        ciphertext: &[u8],
        expected_sha256: &[u8],
    ) -> Result<bool> {
        if expected_sha256.len() != 32 {
            return Err(Error::BadRequest(
                "Chunk sha256 must be exactly 32 bytes".to_string(),
            ));
        }
        let computed = Sha256::digest(ciphertext);
        if !crypto::constant_time_eq(computed.as_slice(), expected_sha256) {
            return Err(Error::BadRequest(
                "Chunk ciphertext sha256 mismatch".to_string(),
            ));
        }

        let mut conn = self.pool.get().map_err(|e| Error::Internal(e.to_string()))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<Vec<u8>> = tx
            .query_row(
                "SELECT sha256 FROM attachment_chunks WHERE collection_id = ?1 AND attachment_id = ?2 AND chunk_index = ?3",
                rusqlite::params![collection_id, attachment_id, i64::from(chunk_index)],
                |r| r.get(0),
            )
            .optional()?;

        if let Some(existing_hash) = existing {
            if crypto::constant_time_eq(&existing_hash, computed.as_slice()) {
                return Ok(false);
            }
            return Err(Error::Conflict(
                "Chunk already committed with a different sha256 hash".to_string(),
            ));
        }

        tx.execute(
            "INSERT INTO attachment_chunks (collection_id, attachment_id, chunk_index, ciphertext, sha256) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                collection_id,
                attachment_id,
                i64::from(chunk_index),
                ciphertext,
                computed.as_slice(),
            ],
        )?;
        tx.commit()?;
        Ok(true)
    }

    pub fn get_chunk(
        &self,
        attachment_id: &str,
        collection_id: &str,
        chunk_index: u32,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let conn = self.pool.get().map_err(|e| Error::Internal(e.to_string()))?;
        conn.query_row(
            "SELECT ciphertext, sha256 FROM attachment_chunks \
             WHERE attachment_id = ?1 AND collection_id = ?2 AND chunk_index = ?3",
            rusqlite::params![attachment_id, collection_id, i64::from(chunk_index)],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn committed_chunk_indices(
        &self,
        collection_id: &str,
        attachment_id: &str,
    ) -> Result<Vec<u32>> {
        let conn = self.pool.get().map_err(|e| Error::Internal(e.to_string()))?;
        let mut stmt = conn.prepare(
            "SELECT chunk_index FROM attachment_chunks WHERE collection_id = ?1 AND attachment_id = ?2 ORDER BY chunk_index ASC",
        )?;
        let rows = stmt.query_map([collection_id, attachment_id], |r| {
            let idx: i64 = r.get(0)?;
            Ok(u32::try_from(idx).unwrap_or(0))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn count_committed_chunks(&self, collection_id: &str, attachment_id: &str) -> Result<u32> {
        let conn = self.pool.get().map_err(|e| Error::Internal(e.to_string()))?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM attachment_chunks WHERE collection_id = ?1 AND attachment_id = ?2",
            [collection_id, attachment_id],
            |r| r.get(0),
        )?;
        Ok(u32::try_from(count).unwrap_or(0))
    }

    pub fn delete_single_chunk(
        &self,
        collection_id: &str,
        attachment_id: &str,
        chunk_index: u32,
    ) -> Result<usize> {
        let conn = self.pool.get().map_err(|e| Error::Internal(e.to_string()))?;
        let deleted = conn.execute(
            "DELETE FROM attachment_chunks WHERE collection_id = ?1 AND attachment_id = ?2 AND chunk_index = ?3",
            rusqlite::params![collection_id, attachment_id, i64::from(chunk_index)],
        )?;
        Ok(deleted)
    }

    pub fn delete_attachment_chunks(
        &self,
        collection_id: &str,
        attachment_id: &str,
    ) -> Result<usize> {
        let conn = self.pool.get().map_err(|e| Error::Internal(e.to_string()))?;
        let deleted = conn.execute(
            "DELETE FROM attachment_chunks WHERE collection_id = ?1 AND attachment_id = ?2",
            [collection_id, attachment_id],
        )?;
        Ok(deleted)
    }

    pub fn delete_collection_chunks(&self, collection_id: &str) -> Result<usize> {
        let conn = self.pool.get().map_err(|e| Error::Internal(e.to_string()))?;
        let deleted = conn.execute(
            "DELETE FROM attachment_chunks WHERE collection_id = ?1",
            [collection_id],
        )?;
        Ok(deleted)
    }

    pub fn distinct_attachment_keys(&self) -> Result<Vec<(String, String)>> {
        let conn = self.pool.get().map_err(|e| Error::Internal(e.to_string()))?;
        let mut stmt = conn.prepare("SELECT DISTINCT collection_id, attachment_id FROM attachment_chunks")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(row?);
        }
        Ok(ids)
    }

    pub fn freelist_count(&self) -> Result<i64> {
        let conn = self.pool.get().map_err(|e| Error::Internal(e.to_string()))?;
        conn.query_row("PRAGMA freelist_count;", [], |r| r.get(0))
            .map_err(Into::into)
    }

    pub fn db_size_bytes(&self) -> Result<u64> {
        let conn = self.pool.get().map_err(|e| Error::Internal(e.to_string()))?;
        let page_count: i64 = conn.query_row("PRAGMA page_count;", [], |r| r.get(0))?;
        let page_size: i64 = conn.query_row("PRAGMA page_size;", [], |r| r.get(0))?;
        Ok((page_count.max(0) as u64).saturating_mul(page_size.max(0) as u64))
    }

    /// Runs `PRAGMA incremental_vacuum(64)` when `freelist_count >= 128`, and deletes any
    /// orphaned attachment IDs absent from `relay.db`.
    pub fn run_maintenance(
        &self,
        orphan_keys: &[(String, String)],
    ) -> Result<AttachmentMaintenanceStats> {
        let mut orphan_chunks_deleted = 0usize;
        for (cid, att_id) in orphan_keys {
            orphan_chunks_deleted += self.delete_attachment_chunks(cid, att_id)?;
        }

        let conn = self.pool.get().map_err(|e| Error::Internal(e.to_string()))?;
        let freelist_pages_before: i64 =
            conn.query_row("PRAGMA freelist_count;", [], |r| r.get(0))?;
        let ran_vacuum = if freelist_pages_before >= 128 {
            conn.execute_batch("PRAGMA incremental_vacuum(64);")?;
            true
        } else {
            false
        };
        conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);")?;

        Ok(AttachmentMaintenanceStats {
            freelist_pages_before,
            ran_vacuum,
            orphan_chunks_deleted,
        })
    }

    /// Forces incremental vacuum regardless of threshold (used by maintenance tests).
    pub fn force_incremental_vacuum(&self, pages: i64) -> Result<i64> {
        let conn = self.pool.get().map_err(|e| Error::Internal(e.to_string()))?;
        conn.execute_batch(&format!("PRAGMA incremental_vacuum({pages});"))?;
        conn.query_row("PRAGMA freelist_count;", [], |r| r.get(0))
            .map_err(Into::into)
    }

    pub fn auto_vacuum_mode(&self) -> Result<i64> {
        let conn = self.pool.get().map_err(|e| Error::Internal(e.to_string()))?;
        conn.query_row("PRAGMA auto_vacuum;", [], |r| r.get(0))
            .map_err(Into::into)
    }
}
