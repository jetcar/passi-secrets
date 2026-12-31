//! PostgreSQL role password synchronization & rotation.
//!
//! Ensures PostgreSQL uses the exact password assigned by passi-secrets:
//! - Reads the current superuser password from vault (`postgres/POSTGRES_PASSWORD`) or
//!   bootstrap file (`PASSI_SECRETS_PG_BOOTSTRAP_PASSWORD_FILE`).
//! - Generates a cryptographically strong alphanumeric password on the server.
//! - Executes `CREATE ROLE` / `ALTER ROLE` directly on PostgreSQL FIRST, and only
//!   persists the new version into the encrypted vault if PostgreSQL accepts it.

use crate::{
    crypto::{self, Charset},
    store::{SecretStore, StoreError, validate_pg_db_name, validate_pg_ident},
};
use serde::Serialize;
use std::{fmt, path::PathBuf};
use tokio_postgres::NoTls;

#[derive(Debug, Clone)]
pub struct PgSyncConfig {
    pub host: String,
    pub port: u16,
    pub admin_user: String,
    pub bootstrap_password_file: Option<PathBuf>,
}

impl PgSyncConfig {
    pub fn from_environment() -> Self {
        let host = std::env::var("PASSI_SECRETS_PG_HOST")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "postgres".to_owned());
        let port = std::env::var("PASSI_SECRETS_PG_PORT")
            .ok()
            .and_then(|v| v.trim().parse::<u16>().ok())
            .unwrap_or(5432);
        let admin_user = std::env::var("PASSI_SECRETS_PG_ADMIN_USER")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "postgres".to_owned());
        let bootstrap_password_file = std::env::var("PASSI_SECRETS_PG_BOOTSTRAP_PASSWORD_FILE")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        Self {
            host,
            port,
            admin_user,
            bootstrap_password_file,
        }
    }
}

#[derive(Debug)]
pub enum PgSyncError {
    NotConfigured(&'static str),
    Store(StoreError),
    Postgres(String),
}

impl fmt::Display for PgSyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotConfigured(msg) => f.write_str(msg),
            Self::Store(err) => write!(f, "{err}"),
            Self::Postgres(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for PgSyncError {}

impl From<StoreError> for PgSyncError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PgRotationResult {
    pub service: String,
    pub pg_role: String,
    pub pg_database: Option<String>,
    pub version: i64,
    pub keys_updated: Vec<String>,
    pub synced: bool,
}

fn escape_pg_literal(value: &str) -> String {
    value.replace('\'', "''")
}

fn resolve_admin_password(store: &SecretStore, cfg: &PgSyncConfig) -> Result<String, PgSyncError> {
    if let Some(pwd) = store.read_secret_internal("postgres", "POSTGRES_PASSWORD")? {
        return Ok(pwd);
    }
    if let Some(path) = cfg.bootstrap_password_file.as_ref() {
        let raw = std::fs::read_to_string(path).map_err(|_| {
            PgSyncError::NotConfigured("Unable to read PostgreSQL bootstrap password file")
        })?;
        let trimmed = raw.trim().to_owned();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    Err(PgSyncError::NotConfigured(
        "PostgreSQL admin password not found in vault (postgres/POSTGRES_PASSWORD) or bootstrap file",
    ))
}

pub async fn rotate_service_pg_password(
    store: &SecretStore,
    cfg: &PgSyncConfig,
    service_name: &str,
    actor: &str,
    actor_role: &str,
) -> Result<PgRotationResult, PgSyncError> {
    let service = store.get_service(service_name)?;
    let Some(pg_role) = service.pg_role.as_deref() else {
        return Err(PgSyncError::NotConfigured(
            "Service has no pg_role configured",
        ));
    };
    validate_pg_ident(pg_role)?;
    if let Some(db) = service.pg_database.as_deref() {
        validate_pg_db_name(db)?;
    }

    let admin_password = resolve_admin_password(store, cfg)?;
    let new_password =
        crypto::generate_random_secret(36, Charset::Alphanumeric).map_err(StoreError::from)?;

    let mut pg_config = tokio_postgres::Config::new();
    pg_config
        .host(&cfg.host)
        .port(cfg.port)
        .user(&cfg.admin_user)
        .password(&admin_password)
        .dbname("postgres");

    let (client, connection) = pg_config.connect(NoTls).await.map_err(|_| {
        PgSyncError::Postgres("Failed to connect to PostgreSQL as admin role".into())
    })?;
    tokio::spawn(async move {
        let _ = connection.await;
    });

    let escaped_pw = escape_pg_literal(&new_password);
    let role_exists: bool = client
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname = $1)",
            &[&pg_role],
        )
        .await
        .map_err(|_| PgSyncError::Postgres("Failed to inspect pg_roles".into()))?
        .get(0);

    let sql = if role_exists {
        format!(r#"ALTER ROLE "{pg_role}" WITH LOGIN PASSWORD '{escaped_pw}'"#)
    } else {
        format!(r#"CREATE ROLE "{pg_role}" WITH LOGIN PASSWORD '{escaped_pw}'"#)
    };
    client
        .batch_execute(&sql)
        .await
        .map_err(|_| PgSyncError::Postgres("PostgreSQL role password update failed".into()))?;

    if !role_exists && let Some(db) = service.pg_database.as_deref() {
        let grant_sql = format!(r#"GRANT CONNECT ON DATABASE "{db}" TO "{pg_role}""#);
        let _ = client.batch_execute(&grant_sql).await;
    }

    let primary_key = if service_name == "postgres" && pg_role == "postgres" {
        "POSTGRES_PASSWORD"
    } else {
        "DB_PASSWORD"
    };
    let meta = store.set_secret(service_name, primary_key, &new_password, actor, actor_role)?;
    let mut keys_updated = vec![primary_key.to_owned()];

    if let Some(db) = service.pg_database.as_deref()
        && primary_key != "POSTGRES_PASSWORD"
    {
        let url_key = service.pg_url_key.as_deref().unwrap_or("DATABASE_URL");
        let conn_url = format!(
            "postgres://{pg_role}:{new_password}@{}:{}/{db}",
            cfg.host, cfg.port
        );
        store.set_secret(service_name, url_key, &conn_url, actor, actor_role)?;
        keys_updated.push(url_key.to_owned());
    }

    store.record_custom_audit(
        actor,
        actor_role,
        "rotate_pg_password",
        Some(service_name),
        Some(primary_key),
        &format!("role={pg_role} v{}", meta.version),
    )?;

    Ok(PgRotationResult {
        service: service_name.to_owned(),
        pg_role: pg_role.to_owned(),
        pg_database: service.pg_database,
        version: meta.version,
        keys_updated,
        synced: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_pg_literal_doubles_single_quotes() {
        assert_eq!(escape_pg_literal("abc'def'"), "abc''def''");
    }
}
