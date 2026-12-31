#![forbid(unsafe_code)]

use passi_secrets::{
    api::{AppState, build_router},
    crypto::MasterKey,
    oidc::OidcConfig,
    pg_sync::PgSyncConfig,
    render,
    store::{SecretStore, TokenRole},
};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("serve") => run_server().await,
        Some("init-key") => run_init_key(&args[1..]),
        Some("create-token") => run_create_token(&args[1..]),
        Some("render") => run_render(&args[1..]).await,
        Some(other) => Err(format!(
            "Unknown subcommand '{other}'. Supported: serve, init-key, create-token, render"
        )
        .into()),
    }
}

async fn run_server() -> Result<(), Box<dyn std::error::Error>> {
    let listen: SocketAddr = std::env::var("PASSI_SECRETS_LISTEN")
        .unwrap_or_else(|_| "127.0.0.1:5095".into())
        .parse()?;
    let db_path = PathBuf::from(
        std::env::var("PASSI_SECRETS_DB_PATH").unwrap_or_else(|_| "./secrets.db".into()),
    );
    let key_path = PathBuf::from(
        std::env::var("PASSI_SECRETS_MASTER_KEY_FILE")
            .map_err(|_| "PASSI_SECRETS_MASTER_KEY_FILE is required")?,
    );
    let master_key = MasterKey::from_file(&key_path)?;
    let store = SecretStore::open(&db_path, master_key)?;
    let oidc = OidcConfig::from_environment().map(Arc::new);
    let pg_config = PgSyncConfig::from_environment();
    let wwwroot = std::env::var("PASSI_SECRETS_WWWROOT")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);

    let app = build_router(AppState {
        store,
        oidc,
        pg_config,
        wwwroot,
    });
    let listener = tokio::net::TcpListener::bind(listen).await?;
    eprintln!("passi-secrets listening on {}", listener.local_addr()?);
    axum::serve(listener, app).await?;
    Ok(())
}

fn run_init_key(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let Some(path_str) = args.first() else {
        return Err("Usage: passi-secrets init-key <path>".into());
    };
    let path = Path::new(path_str);
    if path.exists() {
        return Err("Refusing to overwrite existing master key file".into());
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let key = MasterKey::generate()?;
    std::fs::write(path, format!("{}\n", key.to_hex()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    println!("Initialized master key at {}", path.display());
    Ok(())
}

fn run_create_token(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let db = flag_value(args, "--db").ok_or("Missing --db")?;
    let key_file = flag_value(args, "--master-key-file").ok_or("Missing --master-key-file")?;
    let name = flag_value(args, "--name").ok_or("Missing --name")?;
    let role_str = flag_value(args, "--role").ok_or("Missing --role")?;
    let scope = flag_value(args, "--scope").ok_or("Missing --scope")?;
    let role = TokenRole::parse(role_str)
        .ok_or("Invalid --role (expected agent_write, service_read, or admin)")?;
    let master_key = MasterKey::from_file(Path::new(key_file))?;
    let store = SecretStore::open(Path::new(db), master_key)?;
    let (record, plaintext) = store.create_token(name, role, scope, "cli:bootstrap", "admin")?;
    println!(
        "id={} role={} scope={}",
        record.id,
        record.role.as_str(),
        record.scope_services
    );
    println!("{plaintext}");
    Ok(())
}

async fn run_render(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let url = flag_value(args, "--url").ok_or("Missing --url")?;
    let service = flag_value(args, "--service").ok_or("Missing --service")?;
    let token_file = flag_value(args, "--token-file").ok_or("Missing --token-file")?;
    let out_dir = flag_value(args, "--out-dir").ok_or("Missing --out-dir")?;
    let env_file = flag_value(args, "--env-file").map(Path::new);
    let count = render::fetch_and_render(
        url,
        service,
        Path::new(token_file),
        Path::new(out_dir),
        env_file,
    )
    .await?;
    println!("Rendered {count} secret(s) for service '{service}' into {out_dir}");
    Ok(())
}

fn flag_value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].as_str())
}
