//! Encrypted SQLite secret vault, RBAC token store, and append-only audit log.
//! Plaintext secret values are never written to audit_log or returned by metadata queries.

use crate::crypto::{self, MasterKey};
use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fmt,
    path::Path,
    sync::{Arc, Mutex},
};
use uuid::Uuid;

#[derive(Debug)]
pub enum StoreError {
    InvalidInput(&'static str),
    NotFound(&'static str),
    Conflict(&'static str),
    Crypto(crypto::CryptoError),
    Db(rusqlite::Error),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(msg) => f.write_str(msg),
            Self::NotFound(msg) => f.write_str(msg),
            Self::Conflict(msg) => f.write_str(msg),
            Self::Crypto(err) => write!(f, "Cryptography error: {err}"),
            Self::Db(_) => f.write_str("Vault database error"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<rusqlite::Error> for StoreError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Db(err)
    }
}

impl From<crypto::CryptoError> for StoreError {
    fn from(err: crypto::CryptoError) -> Self {
        Self::Crypto(err)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenRole {
    AgentWrite,
    ServiceRead,
    Admin,
}

impl TokenRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AgentWrite => "agent_write",
            Self::ServiceRead => "service_read",
            Self::Admin => "admin",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "agent_write" => Some(Self::AgentWrite),
            "service_read" => Some(Self::ServiceRead),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }

    pub fn token_prefix(self) -> &'static str {
        match self {
            Self::AgentWrite => "psec_agt_",
            Self::ServiceRead => "psec_svc_",
            Self::Admin => "psec_adm_",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceRecord {
    pub name: String,
    pub description: String,
    pub pg_role: Option<String>,
    pub pg_database: Option<String>,
    pub pg_url_key: Option<String>,
    pub key_count: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyMetadata {
    pub service: String,
    pub key: String,
    pub version: i64,
    pub updated_at: String,
    pub updated_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenRecord {
    pub id: String,
    pub name: String,
    pub role: TokenRole,
    pub scope_services: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AuthenticatedToken {
    pub id: String,
    pub name: String,
    pub role: TokenRole,
    pub scope_services: String,
}

impl AuthenticatedToken {
    pub fn allows_service(&self, service: &str) -> bool {
        let scope = self.scope_services.trim();
        if scope == "*" {
            return true;
        }
        scope
            .split(',')
            .map(str::trim)
            .any(|allowed| allowed == service)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: i64,
    pub ts: String,
    pub actor: String,
    pub actor_role: String,
    pub action: String,
    pub service: Option<String>,
    pub key: Option<String>,
    pub detail: String,
}

#[derive(Clone)]
pub struct SecretStore {
    conn: Arc<Mutex<Connection>>,
    master_key: Arc<MasterKey>,
}

impl SecretStore {
    pub fn open(path: &Path, master_key: MasterKey) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(crypto::CryptoError::Io)?;
        }
        let conn = Connection::open(path)?;
        Self::init(conn, master_key)
    }

    pub fn open_in_memory(master_key: MasterKey) -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn, master_key)
    }

    fn init(conn: Connection, master_key: MasterKey) -> Result<Self, StoreError> {
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS services (
                name TEXT PRIMARY KEY,
                description TEXT NOT NULL DEFAULT '',
                pg_role TEXT,
                pg_database TEXT,
                pg_url_key TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS secrets (
                service TEXT NOT NULL REFERENCES services(name) ON DELETE CASCADE,
                key TEXT NOT NULL,
                version INTEGER NOT NULL,
                ciphertext BLOB NOT NULL,
                nonce BLOB NOT NULL,
                updated_at TEXT NOT NULL,
                updated_by TEXT NOT NULL,
                is_current INTEGER NOT NULL DEFAULT 1,
                PRIMARY KEY (service, key, version)
            );

            CREATE INDEX IF NOT EXISTS idx_secrets_current
                ON secrets(service, is_current);

            CREATE TABLE IF NOT EXISTS tokens (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                role TEXT NOT NULL CHECK (role IN ('agent_write','service_read','admin')),
                scope_services TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_used_at TEXT,
                revoked_at TEXT
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                actor TEXT NOT NULL,
                actor_role TEXT NOT NULL,
                action TEXT NOT NULL,
                service TEXT,
                key TEXT,
                detail TEXT NOT NULL DEFAULT ''
            );
            "#,
        )?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            master_key: Arc::new(master_key),
        })
    }

    pub fn master_key(&self) -> &MasterKey {
        &self.master_key
    }

    pub fn list_services(&self) -> Result<Vec<ServiceRecord>, StoreError> {
        let conn = self.conn.lock().expect("vault mutex poisoned");
        let mut stmt = conn.prepare(
            r#"
            SELECT s.name, s.description, s.pg_role, s.pg_database, s.pg_url_key, s.created_at,
                   (SELECT COUNT(*) FROM secrets sec WHERE sec.service = s.name AND sec.is_current = 1)
            FROM services s
            ORDER BY s.name ASC
            "#,
        )?;
        let rows = stmt
            .query_map([], |row| {
                Ok(ServiceRecord {
                    name: row.get(0)?,
                    description: row.get(1)?,
                    pg_role: row.get(2)?,
                    pg_database: row.get(3)?,
                    pg_url_key: row.get(4)?,
                    created_at: row.get(5)?,
                    key_count: row.get(6)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn get_service(&self, name: &str) -> Result<ServiceRecord, StoreError> {
        validate_service_name(name)?;
        let conn = self.conn.lock().expect("vault mutex poisoned");
        conn.query_row(
            r#"
            SELECT s.name, s.description, s.pg_role, s.pg_database, s.pg_url_key, s.created_at,
                   (SELECT COUNT(*) FROM secrets sec WHERE sec.service = s.name AND sec.is_current = 1)
            FROM services s
            WHERE s.name = ?1
            "#,
            params![name],
            |row| {
                Ok(ServiceRecord {
                    name: row.get(0)?,
                    description: row.get(1)?,
                    pg_role: row.get(2)?,
                    pg_database: row.get(3)?,
                    pg_url_key: row.get(4)?,
                    created_at: row.get(5)?,
                    key_count: row.get(6)?,
                })
            },
        )
        .optional()?
        .ok_or(StoreError::NotFound("Service not found"))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_service(
        &self,
        name: &str,
        description: &str,
        pg_role: Option<&str>,
        pg_database: Option<&str>,
        pg_url_key: Option<&str>,
        actor: &str,
        actor_role: &str,
    ) -> Result<ServiceRecord, StoreError> {
        validate_service_name(name)?;
        let pg_role = pg_role.map(str::trim).filter(|v| !v.is_empty());
        let pg_database = pg_database.map(str::trim).filter(|v| !v.is_empty());
        let pg_url_key = pg_url_key.map(str::trim).filter(|v| !v.is_empty());
        if let Some(role) = pg_role {
            validate_pg_ident(role)?;
        }
        if let Some(db) = pg_database {
            validate_pg_db_name(db)?;
        }
        if let Some(url_key) = pg_url_key {
            validate_secret_key(url_key)?;
        }
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("vault mutex poisoned");
        let inserted = conn.execute(
            r#"INSERT OR IGNORE INTO services (name, description, pg_role, pg_database, pg_url_key, created_at)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6)"#,
            params![name, description.trim(), pg_role, pg_database, pg_url_key, now],
        )?;
        if inserted == 0 {
            return Err(StoreError::Conflict("Service already exists"));
        }
        record_audit(
            &conn,
            actor,
            actor_role,
            "create_service",
            Some(name),
            None,
            &format!("pg_role={}", pg_role.unwrap_or("none")),
        )?;
        Ok(ServiceRecord {
            name: name.to_owned(),
            description: description.trim().to_owned(),
            pg_role: pg_role.map(str::to_owned),
            pg_database: pg_database.map(str::to_owned),
            pg_url_key: pg_url_key.map(str::to_owned),
            key_count: 0,
            created_at: now,
        })
    }

    pub fn delete_service(
        &self,
        name: &str,
        actor: &str,
        actor_role: &str,
    ) -> Result<(), StoreError> {
        validate_service_name(name)?;
        let conn = self.conn.lock().expect("vault mutex poisoned");
        let deleted = conn.execute("DELETE FROM services WHERE name = ?1", params![name])?;
        if deleted == 0 {
            return Err(StoreError::NotFound("Service not found"));
        }
        record_audit(
            &conn,
            actor,
            actor_role,
            "delete_service",
            Some(name),
            None,
            "",
        )?;
        Ok(())
    }

    pub fn list_key_metadata(&self, service: &str) -> Result<Vec<KeyMetadata>, StoreError> {
        validate_service_name(service)?;
        let conn = self.conn.lock().expect("vault mutex poisoned");
        ensure_service_exists(&conn, service)?;
        let mut stmt = conn.prepare(
            r#"
            SELECT service, key, version, updated_at, updated_by
            FROM secrets
            WHERE service = ?1 AND is_current = 1
            ORDER BY key ASC
            "#,
        )?;
        let rows = stmt
            .query_map(params![service], |row| {
                Ok(KeyMetadata {
                    service: row.get(0)?,
                    key: row.get(1)?,
                    version: row.get(2)?,
                    updated_at: row.get(3)?,
                    updated_by: row.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn set_secret(
        &self,
        service: &str,
        key: &str,
        plaintext: &str,
        actor: &str,
        actor_role: &str,
    ) -> Result<KeyMetadata, StoreError> {
        validate_service_name(service)?;
        validate_secret_key(key)?;
        if plaintext.len() > 64 * 1024 {
            return Err(StoreError::InvalidInput(
                "Secret value exceeds 64 KiB limit",
            ));
        }
        let mut conn = self.conn.lock().expect("vault mutex poisoned");
        ensure_service_exists(&conn, service)?;
        let tx = conn.transaction()?;
        let max_version: i64 = tx.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM secrets WHERE service = ?1 AND key = ?2",
            params![service, key],
            |row| row.get(0),
        )?;
        let next_version = max_version + 1;
        let (ciphertext, nonce) =
            crypto::encrypt_secret(&self.master_key, service, key, next_version, plaintext)?;
        let now = Utc::now().to_rfc3339();
        tx.execute(
            "UPDATE secrets SET is_current = 0 WHERE service = ?1 AND key = ?2 AND is_current = 1",
            params![service, key],
        )?;
        tx.execute(
            r#"
            INSERT INTO secrets (service, key, version, ciphertext, nonce, updated_at, updated_by, is_current)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1)
            "#,
            params![
                service,
                key,
                next_version,
                ciphertext,
                nonce.as_slice(),
                now,
                actor
            ],
        )?;
        record_audit(
            &tx,
            actor,
            actor_role,
            "set_secret",
            Some(service),
            Some(key),
            &format!("v{next_version}"),
        )?;
        tx.commit()?;
        Ok(KeyMetadata {
            service: service.to_owned(),
            key: key.to_owned(),
            version: next_version,
            updated_at: now,
            updated_by: actor.to_owned(),
        })
    }

    pub fn reveal_secret(
        &self,
        service: &str,
        key: &str,
        actor: &str,
        actor_role: &str,
    ) -> Result<(String, i64), StoreError> {
        validate_service_name(service)?;
        validate_secret_key(key)?;
        let conn = self.conn.lock().expect("vault mutex poisoned");
        let row: Option<(i64, Vec<u8>, Vec<u8>)> = conn
            .query_row(
                r#"
                SELECT version, ciphertext, nonce
                FROM secrets
                WHERE service = ?1 AND key = ?2 AND is_current = 1
                "#,
                params![service, key],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((version, ciphertext, nonce)) = row else {
            return Err(StoreError::NotFound("Secret not found"));
        };
        let plaintext =
            crypto::decrypt_secret(&self.master_key, service, key, version, &nonce, &ciphertext)?;
        record_audit(
            &conn,
            actor,
            actor_role,
            "reveal_secret",
            Some(service),
            Some(key),
            &format!("v{version}"),
        )?;
        Ok((plaintext, version))
    }

    /// Internal lookup without writing a human reveal audit entry (used by pg_sync admin bootstrap).
    pub fn read_secret_internal(
        &self,
        service: &str,
        key: &str,
    ) -> Result<Option<String>, StoreError> {
        validate_service_name(service)?;
        validate_secret_key(key)?;
        let conn = self.conn.lock().expect("vault mutex poisoned");
        let row: Option<(i64, Vec<u8>, Vec<u8>)> = conn
            .query_row(
                r#"
                SELECT version, ciphertext, nonce
                FROM secrets
                WHERE service = ?1 AND key = ?2 AND is_current = 1
                "#,
                params![service, key],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((version, ciphertext, nonce)) = row else {
            return Ok(None);
        };
        let plaintext =
            crypto::decrypt_secret(&self.master_key, service, key, version, &nonce, &ciphertext)?;
        Ok(Some(plaintext))
    }

    pub fn rollback_secret(
        &self,
        service: &str,
        key: &str,
        target_version: i64,
        actor: &str,
        actor_role: &str,
    ) -> Result<KeyMetadata, StoreError> {
        validate_service_name(service)?;
        validate_secret_key(key)?;
        let plaintext = {
            let conn = self.conn.lock().expect("vault mutex poisoned");
            let row: Option<(Vec<u8>, Vec<u8>)> = conn
                .query_row(
                    r#"
                    SELECT ciphertext, nonce
                    FROM secrets
                    WHERE service = ?1 AND key = ?2 AND version = ?3
                    "#,
                    params![service, key, target_version],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let Some((ciphertext, nonce)) = row else {
                return Err(StoreError::NotFound("Target secret version not found"));
            };
            crypto::decrypt_secret(
                &self.master_key,
                service,
                key,
                target_version,
                &nonce,
                &ciphertext,
            )?
        };
        self.set_secret(service, key, &plaintext, actor, actor_role)
    }

    pub fn delete_secret(
        &self,
        service: &str,
        key: &str,
        actor: &str,
        actor_role: &str,
    ) -> Result<(), StoreError> {
        validate_service_name(service)?;
        validate_secret_key(key)?;
        let conn = self.conn.lock().expect("vault mutex poisoned");
        let deleted = conn.execute(
            "DELETE FROM secrets WHERE service = ?1 AND key = ?2",
            params![service, key],
        )?;
        if deleted == 0 {
            return Err(StoreError::NotFound("Secret not found"));
        }
        record_audit(
            &conn,
            actor,
            actor_role,
            "delete_secret",
            Some(service),
            Some(key),
            "",
        )?;
        Ok(())
    }

    pub fn get_service_bundle(
        &self,
        service: &str,
        actor: &str,
        actor_role: &str,
    ) -> Result<BTreeMap<String, String>, StoreError> {
        validate_service_name(service)?;
        let conn = self.conn.lock().expect("vault mutex poisoned");
        ensure_service_exists(&conn, service)?;
        let mut stmt = conn.prepare(
            r#"
            SELECT key, version, ciphertext, nonce
            FROM secrets
            WHERE service = ?1 AND is_current = 1
            ORDER BY key ASC
            "#,
        )?;
        let rows = stmt
            .query_map(params![service], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut bundle = BTreeMap::new();
        for (key, version, ciphertext, nonce) in rows {
            let value = crypto::decrypt_secret(
                &self.master_key,
                service,
                &key,
                version,
                &nonce,
                &ciphertext,
            )?;
            bundle.insert(key, value);
        }
        record_audit(
            &conn,
            actor,
            actor_role,
            "fetch_bundle",
            Some(service),
            None,
            &format!("keys={}", bundle.len()),
        )?;
        Ok(bundle)
    }

    pub fn create_token(
        &self,
        name: &str,
        role: TokenRole,
        scope_services: &str,
        actor: &str,
        actor_role: &str,
    ) -> Result<(TokenRecord, String), StoreError> {
        let name = name.trim();
        if name.is_empty() || name.len() > 100 {
            return Err(StoreError::InvalidInput("Token name must be 1..=100 chars"));
        }
        let scope = normalize_scope(role, scope_services)?;
        let raw_token = crypto::generate_token(role.token_prefix())?;
        let token_hash = crypto::sha256_hex(&raw_token);
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("vault mutex poisoned");
        conn.execute(
            r#"
            INSERT INTO tokens (id, name, token_hash, role, scope_services, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            "#,
            params![id, name, token_hash, role.as_str(), scope, now],
        )?;
        record_audit(
            &conn,
            actor,
            actor_role,
            "create_token",
            None,
            None,
            &format!("name={name} role={} scope={scope}", role.as_str()),
        )?;
        Ok((
            TokenRecord {
                id,
                name: name.to_owned(),
                role,
                scope_services: scope,
                created_at: now,
                last_used_at: None,
                revoked_at: None,
            },
            raw_token,
        ))
    }

    pub fn list_tokens(&self) -> Result<Vec<TokenRecord>, StoreError> {
        let conn = self.conn.lock().expect("vault mutex poisoned");
        let mut stmt = conn.prepare(
            r#"
            SELECT id, name, role, scope_services, created_at, last_used_at, revoked_at
            FROM tokens
            ORDER BY created_at DESC
            "#,
        )?;
        let rows = stmt
            .query_map([], |row| {
                let role_str: String = row.get(2)?;
                Ok(TokenRecord {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    role: TokenRole::parse(&role_str).unwrap_or(TokenRole::ServiceRead),
                    scope_services: row.get(3)?,
                    created_at: row.get(4)?,
                    last_used_at: row.get(5)?,
                    revoked_at: row.get(6)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn revoke_token(&self, id: &str, actor: &str, actor_role: &str) -> Result<(), StoreError> {
        let now = Utc::now().to_rfc3339();
        let conn = self.conn.lock().expect("vault mutex poisoned");
        let updated = conn.execute(
            "UPDATE tokens SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
            params![now, id],
        )?;
        if updated == 0 {
            return Err(StoreError::NotFound("Active token not found"));
        }
        record_audit(&conn, actor, actor_role, "revoke_token", None, None, id)?;
        Ok(())
    }

    pub fn authenticate_token(
        &self,
        raw_token: &str,
    ) -> Result<Option<AuthenticatedToken>, StoreError> {
        let trimmed = raw_token.trim();
        if trimmed.len() < 16 || trimmed.len() > 256 {
            return Ok(None);
        }
        let hash = crypto::sha256_hex(trimmed);
        let conn = self.conn.lock().expect("vault mutex poisoned");
        let row: Option<(String, String, String, String, String)> = conn
            .query_row(
                r#"
                SELECT id, name, token_hash, role, scope_services
                FROM tokens
                WHERE token_hash = ?1 AND revoked_at IS NULL
                "#,
                params![hash],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((id, name, stored_hash, role_str, scope_services)) = row else {
            return Ok(None);
        };
        if !crypto::ct_eq(&stored_hash, &hash) {
            return Ok(None);
        }
        let Some(role) = TokenRole::parse(&role_str) else {
            return Ok(None);
        };
        let now = Utc::now().to_rfc3339();
        let _ = conn.execute(
            "UPDATE tokens SET last_used_at = ?1 WHERE id = ?2",
            params![now, id],
        );
        Ok(Some(AuthenticatedToken {
            id,
            name,
            role,
            scope_services,
        }))
    }

    pub fn list_audit(&self, limit: usize) -> Result<Vec<AuditEntry>, StoreError> {
        let capped = i64::try_from(limit.clamp(1, 500)).unwrap_or(100);
        let conn = self.conn.lock().expect("vault mutex poisoned");
        let mut stmt = conn.prepare(
            r#"
            SELECT id, ts, actor, actor_role, action, service, key, detail
            FROM audit_log
            ORDER BY id DESC
            LIMIT ?1
            "#,
        )?;
        let rows = stmt
            .query_map(params![capped], |row| {
                Ok(AuditEntry {
                    id: row.get(0)?,
                    ts: row.get(1)?,
                    actor: row.get(2)?,
                    actor_role: row.get(3)?,
                    action: row.get(4)?,
                    service: row.get(5)?,
                    key: row.get(6)?,
                    detail: row.get(7)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn record_custom_audit(
        &self,
        actor: &str,
        actor_role: &str,
        action: &str,
        service: Option<&str>,
        key: Option<&str>,
        detail: &str,
    ) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("vault mutex poisoned");
        record_audit(&conn, actor, actor_role, action, service, key, detail)
    }
}

fn ensure_service_exists(conn: &Connection, service: &str) -> Result<(), StoreError> {
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM services WHERE name = ?1)",
        params![service],
        |row| row.get(0),
    )?;
    if !exists {
        return Err(StoreError::NotFound("Service not found"));
    }
    Ok(())
}

fn record_audit(
    conn: &Connection,
    actor: &str,
    actor_role: &str,
    action: &str,
    service: Option<&str>,
    key: Option<&str>,
    detail: &str,
) -> Result<(), StoreError> {
    let now = Utc::now().to_rfc3339();
    conn.execute(
        r#"
        INSERT INTO audit_log (ts, actor, actor_role, action, service, key, detail)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
        "#,
        params![now, actor, actor_role, action, service, key, detail],
    )?;
    Ok(())
}

pub fn validate_service_name(name: &str) -> Result<(), StoreError> {
    let bytes = name.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 63
        || !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
    {
        return Err(StoreError::InvalidInput(
            "Service name must match ^[a-z0-9][a-z0-9_-]{0,62}$",
        ));
    }
    Ok(())
}

pub fn validate_secret_key(key: &str) -> Result<(), StoreError> {
    let bytes = key.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 128
        || !bytes[0].is_ascii_uppercase()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
    {
        return Err(StoreError::InvalidInput(
            "Secret key must match ^[A-Z][A-Z0-9_]{0,127}$",
        ));
    }
    Ok(())
}

pub fn validate_pg_ident(ident: &str) -> Result<(), StoreError> {
    let bytes = ident.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 63
        || !(bytes[0].is_ascii_lowercase() || bytes[0] == b'_')
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
    {
        return Err(StoreError::InvalidInput(
            "PostgreSQL role must match ^[a-z_][a-z0-9_]{0,62}$",
        ));
    }
    Ok(())
}

pub fn validate_pg_db_name(db: &str) -> Result<(), StoreError> {
    let bytes = db.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 63
        || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(StoreError::InvalidInput("Invalid PostgreSQL database name"));
    }
    Ok(())
}

fn normalize_scope(role: TokenRole, raw_scope: &str) -> Result<String, StoreError> {
    let trimmed = raw_scope.trim();
    if trimmed == "*" {
        if role == TokenRole::ServiceRead {
            return Err(StoreError::InvalidInput(
                "service_read tokens must be scoped to explicit service name(s), not '*'",
            ));
        }
        return Ok("*".to_owned());
    }
    let mut services = Vec::new();
    for part in trimmed.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        validate_service_name(part)?;
        if !services.contains(&part) {
            services.push(part);
        }
    }
    if services.is_empty() {
        return Err(StoreError::InvalidInput("Token scope cannot be empty"));
    }
    if role == TokenRole::ServiceRead && services.len() != 1 {
        return Err(StoreError::InvalidInput(
            "service_read tokens must be scoped to exactly one service",
        ));
    }
    Ok(services.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_crud_versioning_rollback_and_audit_never_logs_plaintext() {
        let store = SecretStore::open_in_memory(MasterKey::generate().unwrap()).unwrap();
        store
            .create_service(
                "passi-rust",
                "Core API",
                Some("passi_api"),
                Some("Passi"),
                Some("PASSI_POSTGRES_URL"),
                "admin",
                "admin",
            )
            .unwrap();

        let v1 = store
            .set_secret(
                "passi-rust",
                "OAUTH_SECRET",
                "super-secret-v1",
                "agent-1",
                "agent_write",
            )
            .unwrap();
        assert_eq!(v1.version, 1);

        let v2 = store
            .set_secret(
                "passi-rust",
                "OAUTH_SECRET",
                "super-secret-v2",
                "agent-1",
                "agent_write",
            )
            .unwrap();
        assert_eq!(v2.version, 2);

        let (val, ver) = store
            .reveal_secret("passi-rust", "OAUTH_SECRET", "admin", "admin")
            .unwrap();
        assert_eq!(val, "super-secret-v2");
        assert_eq!(ver, 2);

        let v3 = store
            .rollback_secret("passi-rust", "OAUTH_SECRET", 1, "admin", "admin")
            .unwrap();
        assert_eq!(v3.version, 3);
        let (val3, _) = store
            .reveal_secret("passi-rust", "OAUTH_SECRET", "admin", "admin")
            .unwrap();
        assert_eq!(val3, "super-secret-v1");

        let audit = store.list_audit(50).unwrap();
        assert!(!audit.is_empty());
        for entry in &audit {
            assert!(!entry.detail.contains("super-secret-v1"));
            assert!(!entry.detail.contains("super-secret-v2"));
        }
    }

    #[test]
    fn service_read_token_requires_single_service_scope() {
        let store = SecretStore::open_in_memory(MasterKey::generate().unwrap()).unwrap();
        assert!(
            store
                .create_token("bad-wild", TokenRole::ServiceRead, "*", "admin", "admin")
                .is_err()
        );
        assert!(
            store
                .create_token("bad-multi", TokenRole::ServiceRead, "a,b", "admin", "admin")
                .is_err()
        );
        let (rec, raw) = store
            .create_token(
                "git-reader",
                TokenRole::ServiceRead,
                "passi-git",
                "admin",
                "admin",
            )
            .unwrap();
        assert!(raw.starts_with("psec_svc_"));
        let auth = store.authenticate_token(&raw).unwrap().unwrap();
        assert!(auth.allows_service("passi-git"));
        assert!(!auth.allows_service("finance"));
        store.revoke_token(&rec.id, "admin", "admin").unwrap();
        assert!(store.authenticate_token(&raw).unwrap().is_none());
    }
}
