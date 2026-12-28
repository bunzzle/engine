use std::collections::BTreeMap;
use std::fmt::Write;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use control::{Domain, Hook, HookState, NextIds, Object, State, Tenant, Writer, naming_check};
use crypto::{Code, TenantKeys};
use keys::{KeyExport, TenantKey};
use rt::spawn;
use sched::{CONTROL_SHARD, Cursor, load_suppressions, write_cursor};
use store::{Booted, Changes, DataFile, LAST_BOOT, Options, Origin, Setup, Shards, boot_from};

use crate::backup::{
    Head, Kind, Numbers, Part, Parts, Records, Unusable, decode_objects, decode_suppressions,
};
use crate::ops::{scope_list, state};

mod files;

pub use files::Target;

const IDS: u32 = 1 << 20;
const BOOTS: u32 = 1 << 16;
const SEQUENCES: u64 = 1 << 40;
const PER_MS: u64 = 1 << 20;
const CREDITS: u32 = 256;

pub struct Contents<R> {
    read: R,
    len: u64,
    head: Head,
    numbers: Numbers,
    objects: Vec<Object>,
    keys: KeyExport,
    suppressed: BTreeMap<(u32, u32), u64>,
}

impl<R> Contents<R> {
    pub fn head(&self) -> &Head {
        &self.head
    }
}

impl<R: Read + Seek> Contents<R> {
    pub fn read(mut read: R, len: u64, code: &Code) -> Result<Self, Unusable> {
        let lock = code.lock().map_err(|_| Unusable::Code)?;
        let (head, mut parts) = Parts::open(BufReader::new(&mut read), len, Kind::Backup, &lock)?;
        let mut numbers = None;
        let mut objects = Vec::new();
        let mut keys: Option<KeyExport> = None;
        let mut suppressed = BTreeMap::new();
        while let Some((part, sealed)) = parts.part()? {
            if part == Part::Keys {
                let page = KeyExport::open(code, &sealed).map_err(|_| Unusable::Changed)?;
                match &mut keys {
                    Some(keys) => keys.tenants.extend(page.tenants),
                    None => keys = Some(page),
                }
                continue;
            }
            let clear = part.open(code, &sealed)?;
            match part {
                Part::Numbers => numbers = Numbers::decode(&clear),
                Part::Objects => {
                    objects.extend(decode_objects(&clear).ok_or(Unusable::Changed)?);
                }
                Part::Suppressions => {
                    for raw in decode_suppressions(&clear).ok_or(Unusable::Changed)? {
                        let owner = raw.owner().ok_or(Unusable::Changed)?;
                        *suppressed.entry(owner).or_default() += 1;
                    }
                }
                Part::Keys | Part::Deleted | Part::Access => return Err(Unusable::Changed),
            }
        }
        drop(parts);
        let numbers = numbers.ok_or(Unusable::Changed)?;
        let keys = keys
            .filter(|keys| naming_check(keys.naming.expose()) == head.installation)
            .ok_or(Unusable::Changed)?;
        Ok(Self {
            read,
            len,
            head,
            numbers,
            objects,
            keys,
            suppressed,
        })
    }

    async fn suppressions(
        &mut self,
        code: &Code,
        changes: &Changes,
        alive: &BTreeMap<u32, u32>,
    ) -> Result<(), String> {
        let unlike = |e: Unusable| format!("the backup changed while it was read: {e}");
        let lock = code.lock().map_err(|e| e.to_string())?;
        self.read
            .seek(SeekFrom::Start(0))
            .map_err(|e| e.to_string())?;
        let expected: u64 = (self.suppressed.iter())
            .filter(|((tenant, generation), _)| alive.get(tenant) == Some(generation))
            .map(|(_, count)| count)
            .sum();
        let mut loaded = 0;
        let read = BufReader::new(&mut self.read);
        let (head, mut parts) = Parts::open(read, self.len, Kind::Backup, &lock).map_err(unlike)?;
        if head != self.head {
            return Err(unlike(Unusable::Changed));
        }
        while let Some((part, sealed)) = parts.part().map_err(unlike)? {
            if part != Part::Suppressions {
                continue;
            }
            let clear = part.open(code, &sealed).map_err(unlike)?;
            let mut page = decode_suppressions(&clear).ok_or_else(|| unlike(Unusable::Changed))?;
            page.retain(|raw| {
                let owner = raw.owner();
                owner.is_some_and(|(tenant, generation)| alive.get(&tenant) == Some(&generation))
            });
            loaded += page.len() as u64;
            load_suppressions(changes, page)
                .await
                .map_err(|e| e.to_string())?;
        }
        if loaded != expected {
            return Err(format!(
                "{loaded} suppressed addresses instead of {expected}"
            ));
        }
        Ok(())
    }
}

pub fn read_records(
    read: impl Read,
    len: u64,
    code: &Code,
    backup: &Head,
) -> Result<(u64, Records), String> {
    let lock = code.lock().map_err(|e| e.to_string())?;
    let (head, mut parts) =
        Parts::open(BufReader::new(read), len, Kind::Records, &lock).map_err(|e| e.to_string())?;
    let mut records = Records::default();
    while let Some((part, sealed)) = parts.part().map_err(|e| e.to_string())? {
        let clear = part.open(code, &sealed).map_err(|e| e.to_string())?;
        records
            .add(part, &clear)
            .ok_or_else(|| Unusable::Changed.to_string())?;
    }
    if head.installation != backup.installation || head.node != backup.node {
        return Err("made for another installation".into());
    }
    if head.time < backup.time {
        return Err(format!(
            "older than the backup, {}",
            http::rfc3339(head.time)
        ));
    }
    Ok((head.time, records))
}

pub struct Settled {
    pub report: String,
    newest: u64,
    objects: Vec<Object>,
    alive: BTreeMap<u32, u32>,
}

pub fn settle<R>(contents: &Contents<R>, records: Option<&(u64, Records)>, now: u64) -> Settled {
    let written = records.map_or(0, |(time, _)| *time);
    let mut settled = Settled {
        report: String::new(),
        newest: contents.head.time.max(written),
        objects: Vec::new(),
        alive: BTreeMap::new(),
    };
    let report = &mut settled.report;
    let head = &contents.head;
    let _ = writeln!(
        report,
        "backup {} of node {}",
        http::rfc3339(head.time),
        head.node
    );
    let records = if let Some((time, records)) = records {
        let _ = writeln!(report, "records {}", http::rfc3339(*time));
        Some(records)
    } else {
        report.push_str("records not used: later deletions and revocations are not known\n");
        None
    };
    let _ = writeln!(report, "clock of this server {}", http::rfc3339(now));
    settled.tenants(contents, records);
    settled.owned(contents, records);
    settled
}

impl Settled {
    pub fn clock(&self, now: u64) -> Result<(), String> {
        if now >= self.newest {
            return Ok(());
        }
        Err(format!(
            "the clock of this server shows {}, but the backup was written at {}; set the clock",
            http::rfc3339(now),
            http::rfc3339(self.newest)
        ))
    }

    fn tenants<R>(&mut self, contents: &Contents<R>, records: Option<&Records>) {
        const DELETED: &str = "deleted in the recovery records";
        let mut later = records.map(|r| r.deleted.clone()).unwrap_or_default();
        for object in &contents.objects {
            let Object::Tenant(tenant) = object else {
                if let Object::Pool(_) = object {
                    self.objects.push(object.clone());
                }
                continue;
            };
            let (id, generation) = (tenant.id, tenant.generation);
            let recorded = later.remove(&id).filter(|&g| g >= generation);
            let keyed = contents.keys.tenants.get(&id);
            let why = if tenant.state.deleted() {
                Some("deleted in the backup")
            } else if recorded.is_some() {
                Some(DELETED)
            } else if keyed.is_none_or(|key| key.generation != generation) {
                Some("without keys in the backup")
            } else {
                None
            };
            let _ = write!(self.report, "tenant {id} {} -> ", state(tenant.state));
            let restored = if let Some(why) = why {
                let _ = writeln!(self.report, "deleted ({why})");
                Tenant {
                    generation: recorded.unwrap_or(generation),
                    state: State::Deleted,
                    ..tenant.clone()
                }
            } else {
                self.alive.insert(id, generation);
                let count = |kind| {
                    let mine = contents
                        .objects
                        .iter()
                        .filter(|o| o.kind() == kind && o.owner() == Some((id, generation)));
                    mine.count()
                };
                let _ = writeln!(
                    self.report,
                    "suspended, domains {}, webhooks {}, suppressed addresses {}",
                    count(control::KIND_DOMAIN),
                    count(control::KIND_HOOK),
                    contents
                        .suppressed
                        .get(&(id, generation))
                        .copied()
                        .unwrap_or(0),
                );
                Tenant {
                    state: State::Suspended,
                    ..tenant.clone()
                }
            };
            self.objects.push(Object::Tenant(restored));
        }
        for (id, generation) in later {
            let _ = writeln!(
                self.report,
                "tenant {id} not in the backup -> deleted ({DELETED})"
            );
            self.objects.push(Object::Tenant(Tenant {
                id,
                generation,
                state: State::Deleted,
                default_pool: 1,
                pools: vec![1],
                limits: control::Limits::default(),
            }));
        }
    }

    fn owned<R>(&mut self, contents: &Contents<R>, records: Option<&Records>) {
        for object in &contents.objects {
            let alive = object
                .owner()
                .is_some_and(|(tenant, generation)| self.alive.get(&tenant) == Some(&generation));
            if !alive {
                continue;
            }
            match object {
                Object::Access(access) => {
                    let known = |r: &Records| r.access.get(&access.id) == Some(&access.hash);
                    let fate = if records.is_some_and(|r| !known(r)) {
                        "revoked in the recovery records"
                    } else {
                        "disabled"
                    };
                    let _ = writeln!(
                        self.report,
                        "access key {} of tenant {}, scopes {}, pool {} -> {fate}",
                        access.id,
                        access.tenant,
                        scope_list(access.scopes),
                        access.pool,
                    );
                }
                Object::Hook(hook) => {
                    let _ = writeln!(
                        self.report,
                        "webhook {} of tenant {} -> paused, with a new id and without a secret",
                        hook.id, hook.tenant
                    );
                    self.objects.push(Object::Hook(Hook {
                        state: HookState::Paused,
                        version: 0,
                        previous_until: 0,
                        ..hook.clone()
                    }));
                }
                Object::Domain(domain) if domain.return_path => {
                    let _ = writeln!(
                        self.report,
                        "domain {} of tenant {} -> bounces off",
                        domain.name, domain.tenant
                    );
                    self.objects.push(Object::Domain(Domain {
                        return_path: false,
                        ..domain.clone()
                    }));
                }
                object => self.objects.push(object.clone()),
            }
        }
        let Some(records) = records else { return };
        let mut later = records.access.clone();
        for object in &contents.objects {
            if let Object::Access(access) = object {
                later.remove(&access.id);
            }
        }
        if !later.is_empty() {
            let _ = writeln!(
                self.report,
                "access keys made after the backup: {}, not restored",
                later.len()
            );
        }
    }
}

pub fn origin(now: u64, numbers: &Numbers) -> Option<Origin> {
    let seconds = u32::try_from(now / 1000).ok()?;
    let boot = numbers.boot.checked_add(BOOTS)?.max(seconds);
    let later = numbers.sequence.checked_add(SEQUENCES)?;
    Some(Origin {
        boot: Some(boot).filter(|&boot| boot <= LAST_BOOT)?,
        sequence: now.checked_mul(PER_MS)?.max(later),
    })
}

pub fn next_ids(now: u64, numbers: &Numbers) -> Option<NextIds> {
    let seconds = u32::try_from(now / 1000).ok()?;
    let after = |next: u32| Some(next.checked_add(IDS)?.max(seconds));
    Some(NextIds {
        dkim: after(numbers.dkim_next)?,
        access: after(numbers.access_next)?,
        domain: after(numbers.domain_next)?,
        hook: after(numbers.hook_next)?,
    })
}

pub async fn build<R: Read + Seek>(
    path: &Path,
    options: &Options,
    setup: Setup,
    (contents, code): (&mut Contents<R>, &Code),
    settled: &Settled,
) -> Result<u64, String> {
    let fail = |e: store::Error| format!("{}: {e}", path.display());
    let used = "the numbers in the backup are used up";
    let now = rt::wall_ms();
    let origin = origin(now, &contents.numbers).ok_or(used)?;
    let mut next = next_ids(now, &contents.numbers).ok_or(used)?;
    let objects = renumbered(&settled.objects, &mut next.hook).ok_or(used)?;
    let setup = Setup {
        cores: 1,
        credits: CREDITS,
        ..setup
    };
    let data = DataFile::create(path, options).await.map_err(fail)?;
    let bytes = data.superblock().file_size();
    drop(data);
    let Booted {
        committer,
        client,
        mut starts,
    } = boot_from(path, setup, Some(origin)).await.map_err(fail)?;
    let committer = spawn(committer.run());
    drop(client);
    let opened = starts.remove(0).open().await.map_err(fail)?;
    let budget = usize::try_from(options.region_size / 2).unwrap_or(usize::MAX);
    let loaded = Writer::load(&opened.keeper, CONTROL_SHARD, budget);
    let (shards, changes) = Shards::new(opened);
    let owner = spawn(shards.run());
    let filled = match loaded {
        Ok((loaded, _)) => {
            let mut writer = loaded.writer(changes.clone());
            let settings = settings(&mut writer, contents, &objects, next).await;
            match settings.map_err(|e| e.to_string()) {
                Ok(()) => {
                    let shards = u16::try_from(options.shards).unwrap_or(u16::MAX);
                    positions(&changes, shards, &objects).await.map_err(fail)
                }
                failed => failed,
            }
        }
        Err(e) => Err(e.to_string()),
    };
    let filled = match filled {
        Ok(()) => contents.suppressions(code, &changes, &settled.alive).await,
        failed => failed,
    };
    changes.close();
    drop(changes);
    drop(owner.await);
    let failed = committer.await.is_failed();
    filled.map_err(|e| format!("{}: {e}", path.display()))?;
    if failed {
        return Err(fail(store::Error::Failed));
    }
    Ok(bytes)
}

fn renumbered(objects: &[Object], next: &mut u32) -> Option<Vec<Object>> {
    let mut objects = objects.to_vec();
    for object in &mut objects {
        if let Object::Hook(hook) = object {
            hook.id = *next;
            *next = next.checked_add(1)?;
        }
    }
    Some(objects)
}

async fn settings<R>(
    writer: &mut Writer,
    contents: &Contents<R>,
    objects: &[Object],
    next: NextIds,
) -> Result<(), control::Error> {
    writer.set_naming_check(contents.head.installation).await?;
    writer.set_node_id(contents.head.node.into()).await?;
    writer.raise_ids(next).await?;
    for object in objects {
        let sealing = object.sealed().and_then(|label| {
            let kept = contents.keys.tenants.get(&label.tenant)?;
            let root = crypto::Tenant::new(&kept.key);
            Some(TenantKeys::derive(
                label.tenant,
                label.generation,
                &root,
                keys::VERSION,
            ))
        });
        let object = object.clone();
        match sealing {
            Some(keys) => writer.write_sealed(object, &keys).await?,
            None => writer.write(object).await?,
        };
    }
    Ok(())
}

async fn positions(changes: &Changes, shards: u16, objects: &[Object]) -> Result<(), store::Error> {
    for object in objects {
        let Object::Hook(hook) = object else {
            continue;
        };
        let (id, tenant) = (hook.id, hook.tenant);
        let cursor = Cursor {
            generation: hook.generation,
            acked: changes.watch().head(),
            lost: 0,
            counted: 0,
        };
        let writes: Vec<_> = (0..shards)
            .map(|shard| {
                let changes = changes.clone();
                spawn(async move { write_cursor(&changes, shard, tenant, id, &cursor).await })
            })
            .collect();
        for write in writes {
            write.await?;
        }
    }
    Ok(())
}

pub fn living_keys<R>(contents: &Contents<R>, settled: &Settled) -> KeyExport {
    let keys = &contents.keys;
    let living = (keys.tenants.iter())
        .filter(|(id, key)| settled.alive.get(id) == Some(&key.generation))
        .map(|(&id, key)| {
            let key = TenantKey {
                key: key.key.copy(),
                ..*key
            };
            (id, key)
        });
    KeyExport {
        naming: keys.naming.copy(),
        system: keys.system.copy(),
        tenants: living.collect(),
    }
}
