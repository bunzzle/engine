use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::ops::Bound;
use std::path::{Path, PathBuf};

use crypto::{
    DataKey, Lock, Secret, Tenant, Wrap, day_public, day_secret, next_day, open_batch, ratchet,
    search_key,
};
use rt::{Buf, File, OpenOptions};

use crate::file::{self, MASTER, Master};
use crate::recovery::{self, Exported, KeyExport, PAGE, TenantKey};
use crate::state::{LOWERING_DELAY_DAYS, PendingRetention};
use crate::{CatchUp, Entry, Error, State};

pub const VERSION: u8 = 1;
pub const MAX_RETENTION: u16 = 3660;
pub const EVENT_DAYS: u32 = 7;
pub const SEARCH_KEYS: usize = EVENT_DAYS as usize + 1;
pub const MODE: u32 = 0o600;
const MASTERS: [&str; 2] = ["master.0", "master.1"];
const SLOTS: [&str; 2] = ["keys.0", "keys.1"];
const PHASE: &str = "phase";
const CHAINS: usize = 1024;
const DONE: u8 = 0;
const INIT: u8 = 1;
const RESTORE: u8 = 2;

pub fn search_floor(oldest: u32, day: u32) -> u32 {
    oldest.max(day.saturating_sub(EVENT_DAYS - 1))
}

pub struct Keys {
    pub day: u32,
    pub oldest: u32,
    pub retention: u16,
    pub pending_retention: Option<PendingRetention>,
    pub data: Secret<32>,
    pub version: u8,
    pub hash: Secret<16>,
    pub ret: Secret<16>,
    pub today: [u8; 32],
    pub tomorrow: [u8; 32],
    pub search: Vec<Secret<16>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listed {
    pub tenant: u32,
    pub generation: u32,
    pub retention: u16,
    pub oldest: u32,
}

pub struct Vault {
    dir: PathBuf,
    marker: File,
    masters: [File; 2],
    slots: [File; 2],
    master: Master,
    master_slot: usize,
    slot: usize,
    sequence: u64,
    state: State,
    pending: BTreeSet<u32>,
    chains: RefCell<BTreeMap<u32, Vec<Secret<32>>>>,
    dirty: bool,
    failed: bool,
}

pub struct Restored(Vault);

impl Restored {
    pub async fn finish(self) -> Result<(), Error> {
        set_phase(&self.0.dir, &self.0.marker, DONE).await
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Create {
    No,
    New,
    Over,
}

fn options(create: Create) -> OpenOptions {
    OpenOptions {
        read: true,
        write: true,
        create_new: create == Create::New,
        create: create == Create::Over,
        truncate: false,
        lock: false,
        direct: false,
        no_follow: create != Create::No,
        mode: Some(MODE),
    }
}

async fn open_pair(dir: &Path, names: [&str; 2], create: Create) -> Result<[File; 2], Error> {
    Ok([
        File::open(dir.join(names[0]), &options(create)).await?,
        File::open(dir.join(names[1]), &options(create)).await?,
    ])
}

async fn vacant(dir: &Path) -> Result<bool, Error> {
    let options = OpenOptions {
        read: true,
        ..OpenOptions::default()
    };
    for name in MASTERS.iter().chain(&SLOTS) {
        match File::open(dir.join(name), &options).await {
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
            Ok(_) => return Ok(false),
        }
    }
    Ok(true)
}

async fn unused(dir: &Path) -> Result<bool, Error> {
    let options = OpenOptions {
        read: true,
        ..OpenOptions::default()
    };
    match File::open(dir.join(SLOTS[1]), &options).await {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error.into()),
        Ok(file) => Ok(file.stat().await?.len == 0),
    }
}

async fn phase(dir: &Path) -> Result<(File, Option<u8>), Error> {
    let options = OpenOptions {
        read: true,
        write: true,
        create: true,
        lock: true,
        no_follow: true,
        mode: Some(MODE),
        ..OpenOptions::default()
    };
    let path = dir.join(PHASE);
    let file = File::open(&path, &options).await?;
    let bytes = read_durable(&path, &file).await?;
    Ok((file, bytes.first().copied()))
}

pub fn restoring(dir: &Path) -> std::io::Result<bool> {
    match std::fs::read(dir.join(PHASE)) {
        Ok(bytes) => Ok(bytes.first() == Some(&RESTORE)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

async fn set_phase(dir: &Path, file: &File, value: u8) -> Result<(), Error> {
    write(file, &[value]).await?;
    rt::sync_dir(dir).await?;
    Ok(())
}

async fn read_durable(path: &Path, file: &File) -> Result<Buf, Error> {
    file.sync_data().await?;
    let options = OpenOptions {
        read: true,
        direct: true,
        ..OpenOptions::default()
    };
    let stored = File::open(path, &options).await?;
    let stat = stored.stat().await?;
    let len = usize::try_from(stat.len).map_err(|_| Error::Corrupt("size"))?;
    let sector = stat.sector_size as usize;
    let buf = Buf::aligned(len.next_multiple_of(sector), sector);
    let (read, buf) = stored.read_at(buf, 0).await;
    if read? != len {
        return Err(Error::Corrupt("short read"));
    }
    Ok(buf)
}

async fn write(file: &File, bytes: &[u8]) -> Result<(), Error> {
    let (written, mut buf) = file.write_all_at(Buf::from_slice(bytes), 0).await;
    sys::mem::wipe(&mut buf);
    written?;
    file.sync_data().await?;
    Ok(())
}

impl Vault {
    pub async fn init(dir: &Path, day: u32) -> Result<Self, Error> {
        let state = State {
            day,
            naming: Secret::random()?,
            system: Secret::random()?,
            catch_up: None,
            tenants: BTreeMap::new(),
        };
        let vault = Self::build(dir, state, INIT).await?;
        set_phase(dir, &vault.marker, DONE).await?;
        Ok(vault)
    }

    pub async fn restore(dir: &Path, day: u32, keys: KeyExport) -> Result<Restored, Error> {
        let mut tenants = BTreeMap::new();
        for (tenant, kept) in keys.tenants {
            let entry = Entry {
                generation: kept.generation,
                retention: kept.retention,
                pending_retention: None,
                oldest: day,
                key: kept.key,
                ratchet: Secret::random()?,
                hooks: Secret::random()?,
            };
            tenants.insert(tenant, entry);
        }
        let state = State {
            day,
            naming: keys.naming,
            system: keys.system,
            catch_up: None,
            tenants,
        };
        Self::build(dir, state, RESTORE).await.map(Restored)
    }

    async fn build(dir: &Path, state: State, step: u8) -> Result<Self, Error> {
        let (marker, current) = phase(dir).await?;
        let create = match current {
            Some(INIT) if unused(dir).await? => Create::Over,
            Some(RESTORE) if step == RESTORE && unused(dir).await? => Create::Over,
            None | Some(DONE) if vacant(dir).await? => Create::New,
            _ => return Err(Error::Exists),
        };
        set_phase(dir, &marker, step).await?;
        let opened = async {
            let masters = open_pair(dir, MASTERS, create).await?;
            Ok((masters, open_pair(dir, SLOTS, create).await?))
        };
        let (masters, slots) = match opened.await {
            Err(Error::Io(ErrorKind::AlreadyExists)) => {
                set_phase(dir, &marker, DONE).await?;
                return Err(Error::Exists);
            }
            opened => opened?,
        };
        if create == Create::Over {
            for master in &masters {
                write(master, &[0; MASTER]).await?;
            }
        }
        let master = Master::generate(1)?;
        write(&masters[0], &master.encode()).await?;
        write(&slots[0], &file::seal(&master, 1, &state.encode())?).await?;
        rt::sync_dir(dir).await?;
        Ok(Self {
            dir: dir.to_path_buf(),
            marker,
            masters,
            slots,
            master,
            master_slot: 0,
            slot: 0,
            sequence: 1,
            state,
            pending: BTreeSet::new(),
            chains: RefCell::new(BTreeMap::new()),
            dirty: false,
            failed: false,
        })
    }

    pub async fn open(dir: &Path) -> Result<Self, Error> {
        let (marker, current) = phase(dir).await?;
        if current != Some(DONE) {
            return Err(Error::Interrupted);
        }
        let masters = open_pair(dir, MASTERS, Create::No).await?;
        let slots = open_pair(dir, SLOTS, Create::No).await?;
        let mut found: [Option<Master>; 2] = [None, None];
        let mut written = [false; 2];
        for (i, file) in masters.iter().enumerate() {
            let mut buf = read_durable(&dir.join(MASTERS[i]), file).await?;
            found[i] = Master::decode(&buf);
            written[i] = buf.iter().any(|&b| b != 0);
            sys::mem::wipe(&mut buf);
        }
        let mut best: Option<(u64, usize, usize, State)> = None;
        let mut unsaved = false;
        for (i, file) in slots.iter().enumerate() {
            let bytes = read_durable(&dir.join(SLOTS[i]), file).await?;
            unsaved |= bytes.is_empty();
            let Some(header) = file::Header::decode(&bytes) else {
                continue;
            };
            if best.as_ref().is_some_and(|b| b.0 >= header.sequence) {
                continue;
            }
            for (m, master) in found.iter().enumerate() {
                let Some(master) = master.as_ref().filter(|m| m.id == header.master) else {
                    continue;
                };
                let Ok(clear) = file::open(master, &bytes) else {
                    continue;
                };
                let Ok(state) = State::decode(&clear) else {
                    continue;
                };
                best = Some((header.sequence, i, m, state));
            }
        }
        let Some((sequence, slot, master_slot, state)) = best else {
            return Err(Error::Unreadable);
        };
        let master = found[master_slot].take().ok_or(Error::Unreadable)?;
        let other = 1 - master_slot;
        if written[other] {
            write(&masters[other], &[0; MASTER]).await?;
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            marker,
            masters,
            slots,
            master,
            master_slot,
            slot,
            sequence,
            state,
            pending: BTreeSet::new(),
            chains: RefCell::new(BTreeMap::new()),
            dirty: unsaved,
            failed: false,
        })
    }

    pub async fn recovery(&self) -> Result<Lock, Error> {
        recovery::recovery(&self.dir).await
    }

    pub fn export(&self, lock: &Lock, after: u32) -> Result<Exported, Error> {
        self.check()?;
        let mut left = self
            .state
            .tenants
            .range((Bound::Excluded(after), Bound::Unbounded))
            .filter(|(tenant, _)| !self.pending.contains(tenant))
            .peekable();
        let tenants: BTreeMap<u32, TenantKey> = left
            .by_ref()
            .take(PAGE)
            .map(|(&tenant, entry)| {
                let retention = entry.pending_retention.map_or(entry.retention, |p| p.days);
                let key = TenantKey {
                    generation: entry.generation,
                    retention,
                    key: entry.key.copy(),
                };
                (tenant, key)
            })
            .collect();
        let last = tenants.last_key_value().map(|(&tenant, _)| tenant);
        let next = last.filter(|_| left.peek().is_some()).unwrap_or(0);
        let page = KeyExport {
            naming: self.state.naming.copy(),
            system: self.state.system.copy(),
            tenants,
        };
        Ok(Exported {
            next,
            tenants: (page.tenants.iter())
                .map(|(&tenant, key)| (tenant, key.generation))
                .collect(),
            sealed: page.seal(lock)?,
        })
    }

    pub fn day(&self) -> u32 {
        self.state.day
    }

    pub fn catch_up(&self) -> Option<CatchUp> {
        self.state.catch_up
    }

    pub fn listed(&self) -> Vec<Listed> {
        self.state
            .tenants
            .iter()
            .map(|(&tenant, entry)| Listed {
                tenant,
                generation: entry.generation,
                retention: entry.retention,
                oldest: entry.oldest,
            })
            .collect()
    }

    pub fn naming(&self) -> &Secret<16> {
        &self.state.naming
    }

    pub fn system(&self) -> (Secret<32>, Secret<16>) {
        let root = Tenant::new(&self.state.system);
        (root.data_secret(0, VERSION), root.hash_key(0))
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn create(&mut self, tenant: u32, generation: u32, retention: u16) -> Result<(), Error> {
        self.check()?;
        if retention == 0 || retention > MAX_RETENTION {
            return Err(Error::Retention);
        }
        if let Some(entry) = self.state.tenants.get(&tenant) {
            return if entry.generation == generation {
                Ok(())
            } else {
                Err(Error::Generation)
            };
        }
        let entry = Entry {
            generation,
            retention,
            pending_retention: None,
            oldest: self.state.day,
            key: Secret::random()?,
            ratchet: Secret::random()?,
            hooks: Secret::random()?,
        };
        self.state.tenants.insert(tenant, entry);
        self.pending.insert(tenant);
        self.dirty = true;
        Ok(())
    }

    pub async fn set_retention(
        &mut self,
        tenant: u32,
        generation: u32,
        days: u16,
    ) -> Result<(), Error> {
        self.check()?;
        if days == 0 || days > MAX_RETENTION {
            return Err(Error::Retention);
        }
        let day = self.state.day;
        let entry = self.entry_mut(tenant, generation)?;
        let pending_retention = if days < entry.retention {
            match entry.pending_retention {
                Some(pending) if pending.days == days => Some(pending),
                _ => Some(PendingRetention {
                    days,
                    effective_day: day.checked_add(LOWERING_DELAY_DAYS).ok_or(Error::Bad)?,
                }),
            }
        } else {
            None
        };
        let retention = entry.retention.max(days);
        if (entry.retention, entry.pending_retention) != (retention, pending_retention) {
            entry.retention = retention;
            entry.pending_retention = pending_retention;
            self.dirty = true;
        }
        self.flush().await
    }

    pub fn keys(&self, tenant: u32, generation: u32) -> Result<Keys, Error> {
        let entry = self.durable(tenant, generation)?;
        let day = self.state.day;
        let root = Tenant::new(&entry.key);
        let public = |state: &Secret<32>| day_public(&day_secret(state));
        let today = self.with_day(tenant, entry, day, public)?;
        let tomorrow = self.with_day(tenant, entry, day + 1, public)?;
        let mut search = Vec::with_capacity(SEARCH_KEYS);
        for at in search_floor(entry.oldest, day)..=day + 1 {
            search.push(self.with_day(tenant, entry, at, |state| {
                Ok::<_, Error>(search_key(state, tenant, generation, at))
            })?);
        }
        Ok(Keys {
            day,
            oldest: entry.oldest,
            retention: entry.retention,
            pending_retention: entry.pending_retention,
            data: root.data_secret(generation, VERSION),
            version: VERSION,
            hash: root.hash_key(generation),
            ret: root.return_key(generation),
            today,
            tomorrow,
            search,
        })
    }

    pub fn dkim(&self, tenant: u32, generation: u32) -> Result<DataKey, Error> {
        let entry = self.durable(tenant, generation)?;
        Ok(Tenant::new(&entry.key).dkim_key(generation, VERSION))
    }

    pub fn hook(
        &self,
        tenant: u32,
        generation: u32,
        hook: u32,
        version: u8,
    ) -> Result<Secret<32>, Error> {
        let entry = self.durable(tenant, generation)?;
        Ok(Tenant::new(&entry.hooks).hook_secret(generation, hook, version))
    }

    pub fn active(&self, tenant: u32, generation: u32) -> Result<(), Error> {
        self.durable(tenant, generation).map(drop)
    }

    pub fn unwrap(&self, tenant: u32, batch: u64, wrap: &Wrap) -> Result<Secret<32>, Error> {
        let entry = self.durable(tenant, wrap.generation)?;
        self.with_day(tenant, entry, wrap.day, |state| {
            open_batch(&day_secret(state), tenant, batch, wrap).map_err(|_| Error::Open)
        })
    }

    fn durable(&self, tenant: u32, generation: u32) -> Result<&Entry, Error> {
        let entry = self.entry(tenant, generation)?;
        if self.pending.contains(&tenant) {
            return Err(Error::Pending);
        }
        Ok(entry)
    }

    fn with_day<T, E: Into<Error>>(
        &self,
        tenant: u32,
        entry: &Entry,
        day: u32,
        use_key: impl FnOnce(&Secret<32>) -> Result<T, E>,
    ) -> Result<T, Error> {
        let span = usize::try_from(self.state.day + 2 - entry.oldest)
            .map_err(|_| Error::Corrupt("day span"))?;
        let index = day
            .checked_sub(entry.oldest)
            .and_then(|index| usize::try_from(index).ok())
            .filter(|&index| index < span)
            .ok_or(Error::Gone)?;
        let mut chains = self.chains.borrow_mut();
        if chains.get(&tenant).is_none_or(|chain| chain.len() != span) {
            if chains.len() >= CHAINS {
                chains.pop_first();
            }
            let mut state = ratchet(&entry.ratchet, 0);
            let mut chain = Vec::with_capacity(span);
            for _ in 0..span {
                let next = next_day(&state);
                chain.push(state);
                state = next;
            }
            chains.insert(tenant, chain);
        }
        use_key(&chains[&tenant][index]).map_err(Into::into)
    }

    pub fn holds(&self, tenant: u32, generation: u32) -> bool {
        self.state
            .tenants
            .get(&tenant)
            .is_some_and(|entry| entry.generation == generation)
    }

    pub fn covers(&self, tenant: u32, generation: u32) -> bool {
        self.state
            .tenants
            .get(&tenant)
            .is_some_and(|entry| entry.generation <= generation)
    }

    pub async fn delete(&mut self, tenant: u32, generation: u32) -> Result<(), Error> {
        self.check()?;
        if !self.covers(tenant, generation) {
            return match self.state.tenants.get(&tenant) {
                Some(_) => Err(Error::Generation),
                None => Ok(()),
            };
        }
        self.state.tenants.remove(&tenant);
        self.pending.remove(&tenant);
        self.chains.borrow_mut().remove(&tenant);
        self.rotate().await
    }

    pub async fn flush(&mut self) -> Result<(), Error> {
        self.check()?;
        if !self.dirty {
            return Ok(());
        }
        self.commit(None).await
    }

    pub async fn new_day(&mut self, settled: Option<u32>, force: bool) -> Result<(), Error> {
        self.check()?;
        let day = self.state.day + 1;
        if let Some(record) = &mut self.state.catch_up
            && record.from_day == self.state.day
        {
            record.from_day = day;
        }
        self.move_day(day, settled, force).await
    }

    pub async fn catch_up_day(
        &mut self,
        settled: Option<u32>,
        force: bool,
        catch_up: CatchUp,
    ) -> Result<(), Error> {
        self.check()?;
        let day = self.state.day.checked_add(1).ok_or(Error::Bad)?;
        self.state.catch_up = Some(catch_up.validate(day)?);
        self.move_day(day, settled, force).await
    }

    async fn move_day(&mut self, day: u32, settled: Option<u32>, force: bool) -> Result<(), Error> {
        self.state.day = day;
        self.chains.borrow_mut().clear();
        self.advance(settled, force, day);
        self.rotate().await
    }

    pub(crate) async fn finish_catch_up(&mut self) -> Result<(), Error> {
        self.check()?;
        if let Some(record) = &mut self.state.catch_up {
            record.from_day = self.state.day;
            self.dirty = true;
            self.flush().await?;
        }
        Ok(())
    }

    pub async fn shred(
        &mut self,
        settled: Option<u32>,
        force: bool,
        floor: u32,
    ) -> Result<bool, Error> {
        let (shredded, _) = self.shred_progress(settled, force, floor).await?;
        Ok(shredded)
    }

    pub(crate) async fn shred_progress(
        &mut self,
        settled: Option<u32>,
        force: bool,
        floor: u32,
    ) -> Result<(bool, bool), Error> {
        self.check()?;
        let (shredded, retention_changed, capped) = self.advance(settled, force, floor);
        if shredded {
            self.chains.borrow_mut().clear();
            self.rotate().await?;
        } else if retention_changed {
            self.flush().await?;
        }
        Ok((shredded, capped))
    }

    fn advance(&mut self, settled: Option<u32>, force: bool, floor: u32) -> (bool, bool, bool) {
        let day = self.state.day;
        let mut shredded = false;
        let mut retention_changed = false;
        let mut capped = false;
        for entry in self.state.tenants.values_mut() {
            if let Some(pending) = entry.pending_retention
                && day >= pending.effective_day
            {
                entry.retention = pending.days;
                entry.pending_retention = None;
                retention_changed = true;
                self.dirty = true;
            }
            let target = day.saturating_sub(u32::from(entry.retention));
            let allowed = if force {
                target.min(floor)
            } else {
                settled.map_or(entry.oldest, |settled| {
                    target.min(settled.saturating_add(1))
                })
            };
            if allowed > entry.oldest {
                entry.ratchet = ratchet(&entry.ratchet, allowed - entry.oldest);
                entry.oldest = allowed;
                shredded = true;
            }
            capped |= force && entry.oldest < target;
        }
        (shredded, retention_changed, capped)
    }

    fn check(&self) -> Result<(), Error> {
        if self.failed {
            Err(Error::Failed)
        } else {
            Ok(())
        }
    }

    fn entry(&self, tenant: u32, generation: u32) -> Result<&Entry, Error> {
        self.check()?;
        match self.state.tenants.get(&tenant) {
            Some(entry) if entry.generation == generation => Ok(entry),
            _ => Err(Error::Unknown),
        }
    }

    fn entry_mut(&mut self, tenant: u32, generation: u32) -> Result<&mut Entry, Error> {
        match self.state.tenants.get_mut(&tenant) {
            Some(entry) if entry.generation == generation => Ok(entry),
            _ => Err(Error::Unknown),
        }
    }

    async fn commit(&mut self, next: Option<&Master>) -> Result<(), Error> {
        let sequence = self.sequence + 1;
        let bytes = file::seal(next.unwrap_or(&self.master), sequence, &self.state.encode())?;
        let target = 1 - self.slot;
        let written = write(&self.slots[target], &bytes).await;
        self.guard(written)?;
        self.slot = target;
        self.sequence = sequence;
        self.dirty = false;
        self.pending.clear();
        Ok(())
    }

    async fn rotate(&mut self) -> Result<(), Error> {
        let next = Master::generate(self.master.id + 1)?;
        let free = 1 - self.master_slot;
        let written = write(&self.masters[free], &next.encode()).await;
        self.guard(written)?;
        self.commit(Some(&next)).await?;
        let zeroed = write(&self.masters[self.master_slot], &[0; MASTER]).await;
        self.guard(zeroed)?;
        self.master = next;
        self.master_slot = free;
        Ok(())
    }

    fn guard<T>(&mut self, result: Result<T, Error>) -> Result<T, Error> {
        if result.is_err() {
            self.failed = true;
            self.chains.borrow_mut().clear();
        }
        result
    }
}
