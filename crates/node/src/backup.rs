use std::cell::Cell;
use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use control::{Object, naming_check};
use crypto::Lock;
use rt::{Buf, File, OpenOptions};
use sched::{Copied, Gate, Keyring, Node, Transport};

mod format;

use format::RAW_PAGE;
pub use format::{
    HEAD, Head, Kind, Numbers, Part, Parts, Records, Sealer, Unusable, decode_objects,
    decode_suppressions, encode_objects, encode_suppressions,
};

const MODE: u32 = 0o600;
const FLUSH: usize = 256 * 1024;

pub type Private = fn(&Path, u32) -> Result<(), String>;

pub(crate) enum Failed {
    Busy(&'static str),
    Refused(String),
    Other(String),
}

impl fmt::Display for Failed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy(what) => f.write_str(what),
            Self::Refused(what) | Self::Other(what) => f.write_str(what),
        }
    }
}

impl From<keys::Error> for Failed {
    fn from(error: keys::Error) -> Self {
        match error {
            keys::Error::Recovery => Self::Refused(error.to_string()),
            error => Self::Other(format!("keys: {error}")),
        }
    }
}

impl From<sched::Error> for Failed {
    fn from(error: sched::Error) -> Self {
        match error {
            sched::Error::Control(control::Error::Busy) => {
                Self::Busy("another change is being written")
            }
            error => Self::Other(error.to_string()),
        }
    }
}

impl From<crypto::Error> for Failed {
    fn from(error: crypto::Error) -> Self {
        Self::Other(error.to_string())
    }
}

pub(crate) struct Backup {
    dir: PathBuf,
    owner: u32,
    private: Private,
    keys: Rc<Keyring>,
    running: Cell<bool>,
    records: Gate<()>,
}

struct Running<'a>(&'a Cell<bool>);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

pub(crate) struct Written {
    pub(crate) time: u64,
    pub(crate) bytes: u64,
    pub(crate) suppressions: u64,
    pub(crate) lost: u64,
}

impl Backup {
    pub(crate) fn new(dir: PathBuf, owner: u32, private: Private, keys: Rc<Keyring>) -> Self {
        Self {
            dir,
            owner,
            private,
            keys,
            running: Cell::new(false),
            records: Gate::default(),
        }
    }

    pub(crate) async fn run<T: Transport + 'static>(
        &self,
        node: &Node<T>,
        cores: u16,
    ) -> Result<Written, Failed> {
        if self.running.replace(true) {
            return Err(Failed::Busy("another backup is running"));
        }
        let _running = Running(&self.running);
        let ring = self.keys.ring();
        let lock = ring.recovery().await?;
        let time = rt::wall_ms();
        let copied = node.copy_settings().await?;
        let lost = copied.lost;
        let mut writing = self.create(node, Kind::Backup, time, &lock).await?;
        let written = async {
            let filled = self.fill((node, cores), copied, &lock, &mut writing).await;
            let suppressions = filled?;
            let whole = writing.finish().await?;
            if ring.recovery().await?.id() != lock.id() {
                return Err(Failed::Refused(
                    "the recovery code changed during the backup; run it again".into(),
                ));
            }
            Ok(Written {
                time,
                bytes: whole.replace().await?,
                suppressions,
                lost,
            })
        };
        let written = written.await;
        self.kept(Kind::Backup, written).await
    }

    async fn fill<T: Transport + 'static>(
        &self,
        (node, cores): (&Node<T>, u16),
        copied: Copied,
        lock: &Lock,
        writing: &mut Writing<'_>,
    ) -> Result<u64, Failed> {
        let ring = self.keys.ring();
        let mut keyless: BTreeSet<(u32, u32)> = (copied.objects.iter())
            .filter_map(|object| match object {
                Object::Tenant(t) if !t.state.deleted() => Some((t.id, t.generation)),
                _ => None,
            })
            .collect();
        let mut numbers = Numbers {
            sequence: copied.sequence,
            boot: copied.boot,
            dkim_next: copied.dkim_next,
            access_next: copied.access_next,
            domain_next: copied.domain_next,
            hook_next: copied.hook_next,
        };
        for chunk in encode_objects(copied.objects) {
            writing.part(Part::Objects, &chunk).await?;
        }
        let mut suppressions = 0;
        for core in 0..cores {
            let mut from = None;
            loop {
                let page = node.suppressions().copy(core, from, RAW_PAGE).await;
                let page = page.map_err(|e| Failed::Other(e.to_string()))?;
                numbers.sequence = numbers.sequence.max(page.sequence);
                if !page.entries.is_empty() {
                    suppressions += page.entries.len() as u64;
                    let entries = encode_suppressions(&page.entries);
                    writing.part(Part::Suppressions, &entries).await?;
                }
                if page.next.is_none() {
                    break;
                }
                from = page.next;
            }
        }
        writing.part(Part::Numbers, &numbers.encode()).await?;
        let mut after = 0;
        loop {
            let page = ring.export(lock, after).await?;
            for owner in &page.tenants {
                keyless.remove(owner);
            }
            writing.sealer.sealed(Part::Keys, &page.sealed)?;
            writing.flush(FLUSH).await?;
            if page.next == 0 {
                break;
            }
            after = page.next;
        }
        let table = node.table();
        let live = |&&(tenant, generation): &&(u32, u32)| {
            let current = table.tenant(tenant).filter(|t| t.generation == generation);
            current.is_some_and(|t| !t.state.deleted())
        };
        if let Some((tenant, _)) = keyless.iter().find(live) {
            return Err(Failed::Other(format!(
                "the key server has no keys for tenant {tenant}; the backup before is kept"
            )));
        }
        Ok(suppressions)
    }

    async fn kept<V>(&self, kind: Kind, result: Result<V, Failed>) -> Result<V, Failed> {
        if result.is_err() {
            let options = OpenOptions {
                write: true,
                truncate: true,
                ..OpenOptions::default()
            };
            let next = self.dir.join(kind.name()).with_extension("next");
            let _ = File::open(next, &options).await;
        }
        result
    }

    pub(crate) async fn records<T: Transport + 'static>(
        &self,
        node: &Node<T>,
    ) -> Result<u64, Failed> {
        let _turn = self.records.lock(()).await;
        let lock = self.keys.ring().recovery().await?;
        let time = rt::wall_ms();
        let records = {
            let table = node.table();
            let deleted = table.tenants().filter(|t| t.state.deleted());
            Records {
                deleted: deleted.map(|t| (t.id, t.generation)).collect(),
                access: table.every_access().map(|a| (a.id, a.hash)).collect(),
            }
        };
        let mut writing = self.create(node, Kind::Records, time, &lock).await?;
        let written = async {
            for (part, bytes) in records.encode() {
                writing.part(part, &bytes).await?;
            }
            writing.finish().await?.replace().await
        };
        let written = written.await;
        self.kept(Kind::Records, written).await?;
        Ok(time)
    }

    async fn create<T: Transport + 'static>(
        &self,
        node: &Node<T>,
        kind: Kind,
        time: u64,
        lock: &Lock,
    ) -> Result<Writing<'_>, Failed> {
        (self.private)(&self.dir, self.owner).map_err(Failed::Refused)?;
        let settings = node.settings();
        let head = Head {
            kind,
            installation: naming_check(&settings.naming.key),
            lock: lock.id(),
            time,
            node: settings.node,
            shards: settings.naming.shards,
        };
        let path = self.dir.join(kind.name());
        let next = path.with_extension("next");
        let options = OpenOptions {
            write: true,
            create: true,
            truncate: true,
            mode: Some(MODE),
            ..OpenOptions::default()
        };
        let file = File::open(&next, &options)
            .await
            .map_err(|e| broken(&next, &e))?;
        Ok(Writing {
            file,
            at: 0,
            sealer: Sealer::new(&head, Lock::new(*lock.public(), lock.mac_key().copy())),
            dir: &self.dir,
            next,
            path,
        })
    }

    pub(crate) async fn time(&self, kind: Kind) -> String {
        if (self.private)(&self.dir, self.owner).is_err() {
            return "unreadable".into();
        }
        let options = OpenOptions {
            read: true,
            ..OpenOptions::default()
        };
        let read = async {
            let file = File::open(self.dir.join(kind.name()), &options).await?;
            let (read, buf) = file.read_at(Buf::new(HEAD), 0).await;
            read.map(|_| buf)
        };
        match read.await {
            Ok(buf) => match Head::decode(&buf).filter(|head| head.kind == kind) {
                Some(head) => http::rfc3339(head.time),
                None => "unreadable".into(),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => "never".into(),
            Err(_) => "unreadable".into(),
        }
    }
}

struct Writing<'a> {
    file: File,
    at: u64,
    sealer: Sealer,
    dir: &'a Path,
    next: PathBuf,
    path: PathBuf,
}

impl<'a> Writing<'a> {
    async fn part(&mut self, part: Part, clear: &[u8]) -> Result<(), Failed> {
        self.sealer.part(part, clear)?;
        self.flush(FLUSH).await
    }

    async fn flush(&mut self, least: usize) -> Result<(), Failed> {
        if self.sealer.waiting() < least {
            return Ok(());
        }
        let bytes = self.sealer.take();
        self.write(bytes).await
    }

    async fn write(&mut self, bytes: Vec<u8>) -> Result<(), Failed> {
        let len = bytes.len() as u64;
        let (written, _) = self
            .file
            .write_all_at(Buf::from_slice(&bytes), self.at)
            .await;
        written.map_err(|e| broken(&self.next, &e))?;
        self.at += len;
        Ok(())
    }

    async fn finish(mut self) -> Result<Whole<'a>, Failed> {
        self.flush(1).await?;
        let mac = self.sealer.finish();
        let (written, _) = self.file.write_all_at(Buf::from_slice(&mac), self.at).await;
        let done = async {
            written?;
            self.file.sync_data().await
        };
        done.await.map_err(|e| broken(&self.next, &e))?;
        Ok(Whole {
            bytes: self.at + mac.len() as u64,
            dir: self.dir,
            next: self.next,
            path: self.path,
        })
    }
}

struct Whole<'a> {
    bytes: u64,
    dir: &'a Path,
    next: PathBuf,
    path: PathBuf,
}

impl Whole<'_> {
    async fn replace(self) -> Result<u64, Failed> {
        let done = async {
            rt::rename(&self.next, &self.path).await?;
            rt::sync_dir(self.dir).await
        };
        done.await.map_err(|e| broken(&self.path, &e))?;
        Ok(self.bytes)
    }
}

fn broken(path: &Path, error: &io::Error) -> Failed {
    Failed::Other(format!("{}: {error}", path.display()))
}
