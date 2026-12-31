//! Host-side `tmpfs` secret renderer (`passi-secrets render`).
//!
//! Fetches a single service's decrypted bundle via its scoped `psec_svc_` token and
//! atomically writes individual key files (`<out_dir>/<KEY>`) plus an optional `.env` file
//! into RAM-backed `tmpfs` (`/run/passi-secrets/<service>/`), pruning removed keys.

use crate::store::validate_secret_key;
use serde::Deserialize;
use std::{collections::BTreeMap, fs, io::Write, path::Path, time::Duration};

#[derive(Deserialize)]
struct BundleResponse {
    service: String,
    secrets: BTreeMap<String, String>,
}

pub async fn fetch_and_render(
    base_url: &str,
    service: &str,
    token_file: &Path,
    out_dir: &Path,
    env_file: Option<&Path>,
) -> Result<usize, Box<dyn std::error::Error>> {
    let token = fs::read_to_string(token_file)?.trim().to_owned();
    if token.is_empty() {
        return Err("Service token file is empty".into());
    }
    let url = format!(
        "{}/internal/v1/services/{service}/bundle",
        base_url.trim_end_matches('/')
    );
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()?;
    let response = client.get(&url).bearer_auth(&token).send().await?;
    if !response.status().is_success() {
        return Err(format!("Vault returned HTTP {}", response.status()).into());
    }
    let bundle: BundleResponse = response.json().await?;
    if bundle.service != service {
        return Err("Vault service name mismatch".into());
    }
    render_bundle_to_dir(&bundle.secrets, out_dir, env_file)?;
    Ok(bundle.secrets.len())
}

pub fn render_bundle_to_dir(
    secrets: &BTreeMap<String, String>,
    out_dir: &Path,
    env_file: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(out_dir)?;
    set_dir_mode_0700(out_dir)?;

    // Write each secret atomically via temp file + rename
    for (key, value) in secrets {
        validate_secret_key(key)?;
        let dest = out_dir.join(key);
        write_atomic_secret(&dest, value.as_bytes())?;
    }

    // Remove stale key files that are no longer present in the vault bundle
    for entry in fs::read_dir(out_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with(".tmp-") {
            continue;
        }
        if !secrets.contains_key(name) {
            let _ = fs::remove_file(&path);
        }
    }

    if let Some(env_path) = env_file {
        if let Some(parent) = env_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut buf = String::new();
        for (key, value) in secrets {
            validate_secret_key(key)?;
            buf.push_str(key);
            buf.push('=');
            buf.push_str(&format_env_value(value));
            buf.push('\n');
        }
        write_atomic_secret(env_path, buf.as_bytes())?;
    }
    Ok(())
}

fn format_env_value(value: &str) -> String {
    if value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':' | b'@'))
    {
        return value.to_owned();
    }
    let escaped = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r");
    format!("\"{escaped}\"")
}

fn write_atomic_secret(dest: &Path, content: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let parent = dest.parent().ok_or("Missing destination parent")?;
    let tmp = parent.join(format!(".tmp-{}", uuid::Uuid::new_v4().simple()));
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        set_file_mode_0600(&tmp)?;
        file.write_all(content)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, dest)?;
    Ok(())
}

#[cfg(unix)]
fn set_dir_mode_0700(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn set_dir_mode_0700(_path: &Path) -> Result<(), std::io::Error> {
    Ok(())
}

#[cfg(unix)]
fn set_file_mode_0600(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_file_mode_0600(_path: &Path) -> Result<(), std::io::Error> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn render_writes_updates_prunes_and_formats_env_file() {
        let dir = TempDir::new().unwrap();
        let secrets_dir = dir.path().join("passi-rust");
        let env_path = dir.path().join("passi-rust.env");

        let mut initial = BTreeMap::new();
        initial.insert("DB_PASSWORD".into(), "alpha123".into());
        initial.insert("OLD_KEY".into(), "remove-me".into());
        initial.insert("QUOTED_KEY".into(), "hello world".into());

        render_bundle_to_dir(&initial, &secrets_dir, Some(&env_path)).unwrap();
        assert_eq!(
            fs::read_to_string(secrets_dir.join("DB_PASSWORD")).unwrap(),
            "alpha123"
        );
        assert_eq!(
            fs::read_to_string(secrets_dir.join("OLD_KEY")).unwrap(),
            "remove-me"
        );
        let env_text = fs::read_to_string(&env_path).unwrap();
        assert!(env_text.contains("DB_PASSWORD=alpha123\n"));
        assert!(env_text.contains("QUOTED_KEY=\"hello world\"\n"));

        // Second render removes OLD_KEY and updates DB_PASSWORD
        let mut updated = BTreeMap::new();
        updated.insert("DB_PASSWORD".into(), "beta456".into());
        render_bundle_to_dir(&updated, &secrets_dir, Some(&env_path)).unwrap();
        assert_eq!(
            fs::read_to_string(secrets_dir.join("DB_PASSWORD")).unwrap(),
            "beta456"
        );
        assert!(!secrets_dir.join("OLD_KEY").exists());
    }
}
