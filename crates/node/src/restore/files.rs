use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek};
use std::os::unix::fs::{MetadataExt, fchown, lchown};
use std::path::{Path, PathBuf};

use crypto::{Code, Lock};
use keys::{Restored, Vault, set_recovery};
use store::{Options, Setup};

use super::{Contents, Settled, build, living_keys};
use crate::check::{parsed, private_dir};
use crate::create::{SHARDS, layout};

const DAY_MS: u64 = 86_400_000;

pub struct Target {
    path: PathBuf,
    next: PathBuf,
    keys: PathBuf,
    node: u32,
    setup: Setup,
    options: Options,
    owners: Option<[(u32, u32); 2]>,
}

fn failed(path: &Path, error: &dyn std::fmt::Display) -> String {
    format!("{}: {error}", path.display())
}

fn owner(dir: &Path) -> Result<(u32, u32), String> {
    let meta = fs::metadata(dir).map_err(|e| failed(dir, &e))?;
    if !meta.is_dir() {
        return Err(failed(dir, &"not a directory"));
    }
    Ok((meta.uid(), meta.gid()))
}

fn present(path: &Path) -> Result<Option<(u64, u64)>, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(Some((meta.dev(), meta.ino()))),
        Ok(_) => Err(failed(path, &"not a plain file")),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(failed(path, &e)),
    }
}

impl Target {
    pub fn new(config: &Path, size: &str, keys: &Path) -> Result<Self, String> {
        let size = config::size(size)
            .ok_or_else(|| format!("`{size}` must be a size such as 100GiB or 4096MiB"))?;
        let config = parsed(config)?;
        let setup = Setup {
            cores: config.cores,
            credits: config.store.credits,
            reserve: config.store.reserve,
            flush: config.store.flush,
        };
        let options = layout(&setup, size)?;
        let path = config.store.path;
        let data = path.parent().ok_or("the data file needs a directory")?;
        let user = sys::process::euid();
        let owners = if user == 0 {
            let (data_owner, keys_owner) = (owner(data)?, owner(keys)?);
            let server = config.keys.server;
            if data_owner.0 == 0 || data_owner.0 == server {
                return Err(failed(data, &"must belong to the user of the engine"));
            }
            if keys_owner.0 != server {
                return Err(failed(keys, &"must belong to the user of the key server"));
            }
            private_dir(keys, server)?;
            Some([data_owner, keys_owner])
        } else {
            private_dir(keys, user)?;
            None
        };
        let mut next = OsString::from(&path);
        next.push(".restore");
        let target = Self {
            next: next.into(),
            path,
            keys: keys.to_path_buf(),
            node: config.id,
            setup,
            options,
            owners,
        };
        target.unfinished()?;
        target.key_files()?;
        Ok(target)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn hand_over(&self, lock: &File) -> Result<(), String> {
        let Some([_, (user, group)]) = self.owners else {
            return Ok(());
        };
        fchown(lock, Some(user), Some(group)).map_err(|e| failed(&self.keys, &e))
    }

    pub fn fits<R>(&self, contents: &Contents<R>) -> Result<(), String> {
        let head = contents.head();
        if head.node != self.node {
            return Err(format!(
                "the backup is of node {}, but the config has `id = {}`",
                head.node, self.node
            ));
        }
        if head.shards != SHARDS {
            return Err(format!("the backup has {} shards", head.shards));
        }
        Ok(())
    }

    fn unfinished(&self) -> Result<bool, String> {
        let (made, next) = (present(&self.path)?, present(&self.next)?);
        if made.is_some() && made != next {
            return Err(failed(
                &self.path,
                &"already exists and was not changed; a restore always makes a new data file, so \
                  move this one away",
            ));
        }
        Ok(made.is_some())
    }

    fn key_files(&self) -> Result<Vec<PathBuf>, String> {
        let entries = fs::read_dir(&self.keys).map_err(|e| failed(&self.keys, &e))?;
        let mut files = Vec::new();
        for entry in entries {
            let path = entry.map_err(|e| failed(&self.keys, &e))?.path();
            present(&path)?;
            files.push(path);
        }
        Ok(files)
    }

    pub async fn restore<R: Read + Seek>(
        &self,
        mut contents: Contents<R>,
        code: &Code,
        settled: &Settled,
    ) -> Result<u64, String> {
        self.fits(&contents)?;
        let lock = code.lock().map_err(|e| e.to_string())?;
        let linked = self.unfinished()?;
        let day = u32::try_from(rt::wall_ms() / DAY_MS).unwrap_or(u32::MAX);
        let restored = Vault::restore(&self.keys, day, living_keys(&contents, settled))
            .await
            .map_err(|e| match e {
                keys::Error::Exists => failed(
                    &self.keys,
                    &"already has keys and was not changed; a restore always makes new key files, \
                      so move the old ones away",
                ),
                e => failed(&self.keys, &e),
            })?;
        if linked {
            fs::remove_file(&self.path).map_err(|e| failed(&self.path, &e))?;
        }
        if present(&self.next)?.is_some() {
            fs::remove_file(&self.next).map_err(|e| failed(&self.next, &e))?;
        }
        let from = (&mut contents, code);
        let bytes = build(&self.next, &self.options, self.setup, from, settled).await?;
        self.finish(restored, &lock).await?;
        Ok(bytes)
    }

    async fn finish(&self, restored: Restored, lock: &Lock) -> Result<(), String> {
        let keys = |e: keys::Error| failed(&self.keys, &e);
        set_recovery(&self.keys, lock).await.map_err(keys)?;
        if let Some([data, keys]) = self.owners {
            give(&self.next, data)?;
            for path in self.key_files()? {
                give(&path, keys)?;
            }
        }
        let dir = self.path.parent().unwrap_or(Path::new("/"));
        let synced = async || rt::sync_dir(dir).await.map_err(|e| failed(dir, &e));
        fs::hard_link(&self.next, &self.path).map_err(|e| failed(&self.path, &e))?;
        synced().await?;
        fs::remove_file(&self.next).map_err(|e| failed(&self.next, &e))?;
        synced().await?;
        restored.finish().await.map_err(keys)
    }
}

fn give(path: &Path, (user, group): (u32, u32)) -> Result<(), String> {
    lchown(path, Some(user), Some(group))
        .and_then(|()| File::open(path)?.sync_all())
        .map_err(|e| failed(path, &e))
}
