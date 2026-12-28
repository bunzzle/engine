use std::fs::{File, Metadata, symlink_metadata};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use tls::{Certs, Connector};

use crate::{Config, parse, socket_path};

const MAX_FILE: u64 = 1 << 20;

pub fn check(path: &Path) -> Result<Config, String> {
    load(path).map(|(config, _, _)| config)
}

pub fn read_config(path: &Path) -> Result<Config, String> {
    if sys::process::euid() == 0 {
        return Err(String::from("must not run as root"));
    }
    parsed(path)
}

pub(crate) fn parsed(path: &Path) -> Result<Config, String> {
    let text = read(path)?;
    let text = String::from_utf8(text).map_err(|_| format!("{}: not UTF-8", path.display()))?;
    parse(&text).map_err(|e| format!("{}: {e}", path.display()))
}

pub fn load(path: &Path) -> Result<(Config, Certs, Option<Vec<u8>>), String> {
    let mut config = read_config(path)?;
    let euid = sys::process::euid();
    if let Some(admin) = &mut config.admin {
        admin.socket = socket_path(&admin.socket, euid)?;
    }
    let key = key_file(&config.tls.key, euid)?;
    let chain = read(&config.tls.chain)?;
    let certs = Certs::new(&chain, &key).map_err(|e| {
        format!(
            "{} and {}: {e}",
            config.tls.chain.display(),
            config.tls.key.display()
        )
    })?;
    let roots = match &config.tls.roots {
        Some(path) => {
            let pem = read(path)?;
            Connector::new(tls::provider(), Some(&pem))
                .map_err(|e| format!("{}: {e}", path.display()))?;
            Some(pem)
        }
        None => None,
    };
    Ok((config, certs, roots))
}

pub fn private_dir(dir: &Path, owner: u32) -> Result<(), String> {
    let meta = symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !meta.is_dir() {
        return Err(format!("{} is not a directory", dir.display()));
    }
    if meta.uid() != owner {
        return Err(format!("{} belongs to another user", dir.display()));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(format!("{} must have mode 0700", dir.display()));
    }
    Ok(())
}

pub fn key_file(path: &Path, owner: u32) -> Result<Vec<u8>, String> {
    let (mut file, meta) = open(path)?;
    if meta.uid() != owner {
        return Err(format!("{}: belongs to another user", path.display()));
    }
    if meta.mode() & 0o777 & !0o600 != 0 {
        return Err(format!("{}: must have mode 0600 or 0400", path.display()));
    }
    limited(&mut file, meta.len()).map_err(|e| format!("{}: {e}", path.display()))
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    let (mut file, meta) = open(path)?;
    limited(&mut file, meta.len()).map_err(|e| format!("{}: {e}", path.display()))
}

fn open(path: &Path) -> Result<(File, Metadata), String> {
    let fail = |message: String| format!("{}: {message}", path.display());
    let file = File::open(path).map_err(|e| fail(e.to_string()))?;
    let meta = file.metadata().map_err(|e| fail(e.to_string()))?;
    if !meta.is_file() {
        return Err(fail(String::from("is not a file")));
    }
    Ok((file, meta))
}

fn limited(file: &mut File, len: u64) -> Result<Vec<u8>, String> {
    if len > MAX_FILE {
        return Err(String::from("is too large"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_FILE {
        return Err(String::from("is too large"));
    }
    Ok(bytes)
}
