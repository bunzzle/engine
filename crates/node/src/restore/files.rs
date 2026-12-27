use std::ffi::OsString;
use std::fs::{self, File, Metadata};
use std::io::{ErrorKind, Read, Seek};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, fchown, lchown};
use std::path::{Path, PathBuf};

use crypto::{Code, Lock};
use keys::{Restored, Vault, restoring, set_recovery};
use store::{Options, Setup};

use super::{Contents, Settled, build, living_keys};
use crate::check::{parsed, private_dir};
use crate::create::{SHARDS, layout};

const DAY_MS: u64 = 86_400_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Code,
    Owners,
    Link,
    Unlink,
    Keys,
}

const STEPS: [Step; 5] = [
    Step::Code,
    Step::Owners,
    Step::Link,
    Step::Unlink,
    Step::Keys,
];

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
        target.key_files()?;
        target.unfinished()?;
        Ok(target)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn hand_over(&self, lock: &File) -> Result<(), String> {
        let Some([_, (user, group)]) = self.owners else {
            return Ok(());
        };
        let meta = lock.metadata().map_err(|e| failed(&self.keys, &e))?;
        alone(&self.keys.join("lock"), &meta)?;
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
        let restoring = restoring(&self.keys).map_err(|e| failed(&self.keys, &e))?;
        let (made, next) = (present(&self.path)?, present(&self.next)?);
        if next.is_some() && !restoring {
            let why = "is not from an unfinished restore of these keys, so move it away";
            return Err(failed(&self.next, &why));
        }
        if made.is_some() && made != next {
            let why = if restoring {
                "a restore stopped in its last step; move this file away and run the same \
                 command again"
            } else {
                "already exists and was not changed; if a restore made it, that restore is \
                 complete, so start the services; for a new restore move it away"
            };
            return Err(failed(&self.path, &why));
        }
        Ok(made.is_some())
    }

    fn key_files(&self) -> Result<Vec<PathBuf>, String> {
        let entries = fs::read_dir(&self.keys).map_err(|e| failed(&self.keys, &e))?;
        let mut files = Vec::new();
        for entry in entries {
            let path = entry.map_err(|e| failed(&self.keys, &e))?.path();
            let meta = fs::symlink_metadata(&path).map_err(|e| failed(&path, &e))?;
            if !meta.is_dir() {
                alone(&path, &meta)?;
                files.push(path);
            }
        }
        Ok(files)
    }

    pub async fn restore<R: Read + Seek>(
        &self,
        contents: Contents<R>,
        code: &Code,
        settled: &Settled,
    ) -> Result<u64, String> {
        self.through(contents, code, settled, &STEPS).await
    }

    async fn through<R: Read + Seek>(
        &self,
        mut contents: Contents<R>,
        code: &Code,
        settled: &Settled,
        steps: &[Step],
    ) -> Result<u64, String> {
        self.fits(&contents)?;
        settled.clock(rt::wall_ms())?;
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
        let mut restored = Some(restored);
        for &step in steps {
            self.step(step, &mut restored, &lock).await?;
        }
        Ok(bytes)
    }

    async fn step(
        &self,
        step: Step,
        restored: &mut Option<Restored>,
        lock: &Lock,
    ) -> Result<(), String> {
        let keys = |e: keys::Error| failed(&self.keys, &e);
        let dir = self.path.parent().unwrap_or(Path::new("/"));
        let synced = async || rt::sync_dir(dir).await.map_err(|e| failed(dir, &e));
        match step {
            Step::Code => set_recovery(&self.keys, lock).await.map_err(keys),
            Step::Owners => {
                let Some([data, keys]) = self.owners else {
                    return Ok(());
                };
                give(&self.next, data)?;
                for path in self.key_files()? {
                    give(&path, keys)?;
                }
                Ok(())
            }
            Step::Link => {
                let linked = fs::hard_link(&self.next, &self.path);
                linked.map_err(|e| failed(&self.path, &e))?;
                synced().await
            }
            Step::Unlink => {
                fs::remove_file(&self.next).map_err(|e| failed(&self.next, &e))?;
                synced().await
            }
            Step::Keys => match restored.take() {
                Some(restored) => restored.finish().await.map_err(keys),
                None => Ok(()),
            },
        }
    }
}

fn alone(path: &Path, meta: &Metadata) -> Result<(), String> {
    if meta.is_file() && meta.nlink() == 1 {
        return Ok(());
    }
    Err(failed(path, &"not a plain file of its own"))
}

fn give(path: &Path, (user, group): (u32, u32)) -> Result<(), String> {
    let sync = || {
        let mut options = File::options();
        options.read(true).custom_flags(sys::fs::NO_FOLLOW);
        options.open(path)?.sync_all()
    };
    lchown(path, Some(user), Some(group))
        .and_then(|()| sync())
        .map_err(|e| failed(path, &e))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Cursor;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::rc::Rc;

    use control::{Limits, Object, State, Tenant, naming_check};
    use crypto::Code;
    use keys::Vault;
    use rt::{Native, Runtime};
    use store::{DataFile, Options, SLOT_SIZE, Setup};

    use super::{STEPS, Step, Target};
    use crate::backup::{Head, Kind, Numbers, Part, Sealer, encode_objects};
    use crate::create::SHARDS;
    use crate::restore::{Contents, Settled, settle};

    struct Place {
        dir: PathBuf,
        code: Code,
        backup: Vec<u8>,
    }

    impl Drop for Place {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn run<T: 'static>(work: impl Future<Output = T> + 'static) -> T {
        Runtime::new(Rc::new(Native::new().expect("native"))).block_on(work)
    }

    fn exported(dir: PathBuf, code: &Code) -> (u64, Vec<u8>) {
        let lock = code.lock().expect("lock");
        run(async move {
            let mut vault = Vault::init(&dir, 20_000).await.expect("init");
            vault.create(1, 1, 30).expect("create");
            vault.flush().await.expect("flush");
            let page = vault.export(&lock, 0).expect("export");
            (naming_check(vault.naming().expose()), page.sealed)
        })
    }

    impl Place {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("bunzzle-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            for part in ["old", "data", "keys"] {
                fs::create_dir_all(dir.join(part)).expect("directory");
            }
            let code = Code::random().expect("code");
            let (installation, keys) = exported(dir.join("old"), &code);
            let lock = code.lock().expect("lock");
            let head = Head {
                kind: Kind::Backup,
                installation,
                lock: lock.id(),
                time: 1_000,
                node: 7,
                shards: SHARDS,
            };
            let mut sealer = Sealer::new(&head, lock);
            sealer.sealed(Part::Keys, &keys).expect("keys");
            let tenant = Object::Tenant(Tenant {
                id: 1,
                generation: 1,
                state: State::Active,
                default_pool: 1,
                pools: vec![1],
                limits: Limits::default(),
            });
            for chunk in encode_objects(vec![tenant]) {
                sealer.part(Part::Objects, &chunk).expect("objects");
            }
            let numbers = Numbers {
                sequence: 1,
                boot: 1,
                dkim_next: 1,
                access_next: 1,
                domain_next: 1,
                hook_next: 1,
            };
            sealer
                .part(Part::Numbers, &numbers.encode())
                .expect("numbers");
            Self {
                dir,
                code,
                backup: sealer.finish(),
            }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.join(name)
        }

        fn target(&self) -> Target {
            Target {
                path: self.path("data/store"),
                next: self.path("data/store.restore"),
                keys: self.path("keys"),
                node: 7,
                setup: Setup {
                    cores: 1,
                    credits: 4,
                    reserve: 4,
                    flush: 1,
                },
                options: Options {
                    journal_size: 8 * SLOT_SIZE,
                    region_size: 8 * SLOT_SIZE,
                    region_count: 32,
                    shards: 4,
                },
                owners: None,
            }
        }

        fn contents(&self) -> Contents<Cursor<Vec<u8>>> {
            let len = self.backup.len() as u64;
            let read = Cursor::new(self.backup.clone());
            Contents::read(read, len, &self.code).expect("contents")
        }

        fn restore(&self, steps: &'static [Step]) -> Result<u64, String> {
            self.with(settle(&self.contents(), None, false, 1_000), steps)
        }

        fn with(&self, settled: Settled, steps: &'static [Step]) -> Result<u64, String> {
            let (contents, target) = (self.contents(), self.target());
            let text = String::from_utf8(self.code.text().to_vec()).expect("text");
            let code = Code::parse(&text).expect("code");
            run(async move { target.through(contents, &code, &settled, steps).await })
        }

        fn starts(&self) -> bool {
            let keys = self.path("keys");
            run(async move { Vault::open(&keys).await.is_ok() })
        }
    }

    #[test]
    fn a_restore_that_stops_after_any_step_never_starts_and_can_be_repeated() {
        for stop in 0..=STEPS.len() {
            let place = Place::new(&format!("steps-{stop}"));
            place.restore(&STEPS[..stop]).expect("restore");
            let (store, next) = (place.path("data/store"), place.path("data/store.restore"));
            let whole = stop == STEPS.len();
            assert_eq!(place.starts(), whole, "after {stop} steps");
            let again = place.target().unfinished();
            if whole {
                assert!(store.exists() && !next.exists());
                assert!(again.expect_err("whole").contains("is complete"));
                continue;
            }
            if store.exists() && !next.exists() {
                assert!(again.expect_err("last step").contains("last step"));
                assert!(place.restore(&STEPS).is_err());
                assert!(store.exists());
                fs::remove_file(&store).expect("move away");
            }
            place.restore(&STEPS).expect("restored again");
            assert!(place.starts() && store.exists() && !next.exists());
            run(async move { DataFile::open(&store).await.map(drop) }).expect("data file");
        }
    }

    #[test]
    fn a_file_that_no_restore_made_is_kept() {
        let place = Place::new("foreign");
        let next = place.path("data/store.restore");
        fs::write(&next, "mine").expect("file");
        let refused = place.restore(&STEPS).expect_err("foreign");
        assert!(
            refused.contains("not from an unfinished restore"),
            "{refused}"
        );
        assert_eq!(fs::read(&next).expect("file"), b"mine");
        assert_eq!(fs::read_dir(place.path("keys")).expect("keys").count(), 0);
    }

    #[test]
    fn links_in_the_key_directory_are_never_followed() {
        for name in ["phase", "master.0", "keys.1", "recovery.next"] {
            let place = Place::new(&format!("links-{name}"));
            let foreign = place.path("foreign");
            let mut kept = "";
            if name != "phase" {
                fs::write(place.path("keys/phase"), [2]).expect("phase");
                kept = "foreign";
            }
            fs::write(&foreign, kept).expect("file");
            let link = place.path("keys").join(name);
            symlink(&foreign, &link).expect("link");
            assert!(place.restore(&STEPS).is_err(), "{name}");
            assert_eq!(fs::read(&foreign).expect("file"), kept.as_bytes(), "{name}");
            assert!(place.target().key_files().is_err(), "{name}");
            fs::remove_file(&link).expect("unlink");
            fs::hard_link(&foreign, &link).expect("hard link");
            assert!(place.target().key_files().is_err(), "{name}");
        }
    }

    #[test]
    fn a_directory_among_the_keys_is_left_alone() {
        let place = Place::new("found");
        let found = place.path("keys/lost+found");
        fs::create_dir(&found).expect("directory");
        assert_eq!(place.target().key_files(), Ok(Vec::new()));
        place.restore(&STEPS).expect("restored");
        assert!(place.starts() && found.exists());
        assert!(!place.target().key_files().expect("files").contains(&found));
    }

    #[test]
    fn a_clock_behind_the_backup_stops_the_restore() {
        let place = Place::new("clock");
        let mut settled = settle(&place.contents(), None, false, 5);
        assert!(settled.report.contains("clock of this server 1970-01-01T"));
        let early = settled.clock(999).expect_err("early");
        assert!(early.contains("set the clock"), "{early}");
        assert_eq!(settled.clock(1_000), Ok(()));
        settled.newest = u64::MAX / 2;
        assert!(place.with(settled, &STEPS).is_err());
        assert_eq!(fs::read_dir(place.path("keys")).expect("keys").count(), 0);
    }
}
