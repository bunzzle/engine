use std::cell::{Cell, RefCell};
use std::rc::Rc;

use control::{Created, KeyError, KeySource, Ready};
use crypto::{BatchKey, DkimAlg, Secret, TenantKeys, Wrap};
use keys::{BatchSettings, BatchStats, Batches, Cache, Fault, Ring, Working};

use crate::sealing::{
    Batched, Deleted, HookSecret, Keys, Loaded, Made, Oldest, Searched, Signed, Unsealable,
    Unwrapped,
};
use crate::search::DayKeys;

const DAY_MS: u64 = 86_400_000;

pub struct Keyring {
    ring: Ring,
    retention: u16,
    retentions: Option<RefCell<Cache<(u32, u32), u16>>>,
    snapshots: RefCell<Cache<(u32, u32), WorkingDays>>,
    max_evicted_oldest: Cell<u32>,
    batches: RefCell<Batches>,
    mark: Cell<Option<(u64, rt::Instant)>>,
}

struct BatchFloor {
    observed: u32,
    projected: u32,
    retention: u16,
    from_snapshot: bool,
}

#[derive(Clone, Copy)]
struct WorkingDays {
    oldest: u32,
    retention: u16,
    day: u32,
    seen: u32,
}

impl From<Working> for WorkingDays {
    fn from(working: Working) -> Self {
        Self {
            oldest: working.oldest,
            retention: working.retention,
            day: working.day,
            seen: working.seen,
        }
    }
}

impl Keyring {
    pub fn new(ring: Ring, retention: u16, batches: BatchSettings) -> Self {
        Self {
            ring,
            retention,
            retentions: (batches.cache != 0).then(|| RefCell::new(Cache::new(batches.cache))),
            snapshots: RefCell::new(Cache::new(batches.cache)),
            max_evicted_oldest: Cell::new(0),
            batches: RefCell::new(Batches::new(batches)),
            mark: Cell::new(None),
        }
    }

    pub fn batch_stats(&self) -> BatchStats {
        self.batches.borrow().stats()
    }

    pub fn batch_counts(&self) -> (usize, usize, usize) {
        let batches = self.batches.borrow();
        (
            batches.open_count(),
            batches.floor_count(),
            batches.cached_count(),
        )
    }

    pub fn retention_count(&self) -> usize {
        self.retentions
            .as_ref()
            .map_or(0, |cache| cache.borrow().len())
    }

    pub fn ring(&self) -> &Ring {
        &self.ring
    }

    fn high_ms(&self) -> u64 {
        let now = rt::now();
        let wall = rt::wall_ms();
        let high = match self.mark.get() {
            Some(mark) => high_since(mark, now).max(wall),
            None => wall,
        };
        self.mark.set(Some((high, now)));
        high
    }

    fn stepped_back(&self) -> Option<(u64, rt::Instant)> {
        let high_day = u32::try_from(self.high_ms() / DAY_MS).unwrap_or(u32::MAX);
        self.mark.get().filter(|_| high_day > keys::wall_day())
    }

    fn refuse_failed(&self) -> Result<(), Unsealable> {
        if self.ring.failed() {
            self.batches.borrow_mut().clear();
            return Err(Unsealable::Failed);
        }
        Ok(())
    }

    fn snapshot_working_days(&self, tenant: u32, generation: u32) {
        let Some(working) = self.ring.get(tenant, generation) else {
            return;
        };
        let owner = (tenant, generation);
        let mut snapshots = self.snapshots.borrow_mut();
        let mut days = WorkingDays::from(working);
        if let Some(previous) = snapshots.get(&owner) {
            days.oldest = days.oldest.max(previous.oldest);
            days.retention = days.retention.min(previous.retention);
            (days.day, days.seen) = (days.day, days.seen).max((previous.day, previous.seen));
        }
        if let Some((_, evicted)) = snapshots.put_with_eviction(owner, days) {
            self.max_evicted_oldest
                .set(self.max_evicted_oldest.get().max(evicted.oldest));
        }
    }

    fn advance(
        &self,
        tenant: u32,
        generation: u32,
        snapshot: Option<WorkingDays>,
    ) -> Option<BatchFloor> {
        let wall = keys::wall_day();
        let vault_day = self.ring.day();
        let ring_latest = match vault_day {
            0 => 0,
            day => latest_day(day, self.ring.day_seen(), wall).max(day),
        };
        let working = self.ring.get(tenant, generation).map(WorkingDays::from);
        let snapshot = match (working, snapshot) {
            (None, None) => self.snapshots.borrow_mut().get(&(tenant, generation)),
            (_, snapshot) => snapshot,
        };
        let (observed, latest, retention) = if let Some(days) = working.or(snapshot) {
            if let Some(cache) = &self.retentions {
                cache.borrow_mut().put((tenant, generation), days.retention);
            }
            if working.is_some_and(|working| working.seen < wall) {
                self.ring.refresh(tenant, generation);
            }
            let oldest = days.oldest.max(snapshot.map_or(0, |days| days.oldest));
            let latest = latest_day(days.day, days.seen, wall).max(ring_latest);
            (oldest, latest, days.retention)
        } else if let Some(retention) = self
            .retentions
            .as_ref()
            .and_then(|cache| cache.borrow_mut().get(&(tenant, generation)))
        {
            (0, ring_latest, retention)
        } else {
            self.ring.refresh(tenant, generation);
            return None;
        };
        let projected = observed.max(latest.saturating_sub(u32::from(retention)));
        self.batches
            .borrow_mut()
            .advance(tenant, generation, projected);
        Some(BatchFloor {
            observed,
            projected,
            retention,
            from_snapshot: working.is_none() && snapshot.is_some(),
        })
    }

    fn advance_after_step_back(
        &self,
        tenant: u32,
        generation: u32,
        snapshot: Option<WorkingDays>,
        mark: (u64, rt::Instant),
        wrap_day: u32,
    ) -> Result<bool, Unsealable> {
        let floor = self.advance(tenant, generation, snapshot);
        let (observed, projected, high_floor) = floor.as_ref().map_or((0, 0, 0), |floor| {
            let high = high_since(mark, rt::now()).max(self.high_ms());
            let day = u32::try_from(high / DAY_MS).unwrap_or(u32::MAX);
            let high_floor = day.saturating_sub(u32::from(floor.retention));
            (floor.observed, floor.projected, high_floor)
        });
        let retry_floor = projected.max(high_floor).max(self.max_evicted_oldest.get());
        if retry_floor > projected {
            self.batches
                .borrow_mut()
                .advance(tenant, generation, retry_floor);
        }
        if wrap_day < observed {
            return Err(Unsealable::Gone);
        }
        if wrap_day < retry_floor {
            return Err(Unsealable::Unavailable);
        }
        Ok(floor.is_some())
    }
}

fn high_since((ms, at): (u64, rt::Instant), now: rt::Instant) -> u64 {
    let elapsed = u64::try_from(now.saturating_duration_since(at).as_millis()).unwrap_or(u64::MAX);
    ms.saturating_add(elapsed)
}

fn latest_day(day: u32, seen: u32, wall: u32) -> u32 {
    day.saturating_add(wall.saturating_sub(seen))
        .saturating_add(1)
        .min(wall.max(seen))
}

fn key_error(fault: Fault) -> KeyError {
    match fault {
        Fault::Unknown | Fault::Gone => KeyError::Unknown,
        Fault::Unavailable => KeyError::Unavailable,
        Fault::Busy => KeyError::Busy,
        Fault::Failed | Fault::Bad => KeyError::Failed,
        Fault::Conflict => KeyError::Conflict,
    }
}

fn unsealable(fault: Fault) -> Unsealable {
    match fault {
        Fault::Unavailable | Fault::Busy => Unsealable::Unavailable,
        Fault::Gone => Unsealable::Gone,
        Fault::Unknown | Fault::Conflict => Unsealable::Unknown,
        Fault::Bad => Unsealable::Bad,
        Fault::Failed => Unsealable::Failed,
    }
}

impl KeySource for Keyring {
    fn get(&self, tenant: u32, generation: u32) -> Option<TenantKeys> {
        self.ring
            .get(tenant, generation)
            .map(|working| working.keys)
    }

    fn ready(&self, tenant: u32, generation: u32) -> Ready<'_> {
        Box::pin(async move {
            self.ring
                .open(tenant, generation)
                .await
                .map(|working| working.keys)
                .map_err(key_error)
        })
    }

    fn create(&self, tenant: u32, generation: u32) -> Created<'_> {
        Box::pin(async move {
            self.ring
                .create(tenant, generation, self.retention)
                .await
                .map_err(key_error)
        })
    }
}

impl Keys for Keyring {
    fn ids(&self) -> Option<Secret<16>> {
        self.ring.ids()
    }

    fn search(&self, tenant: u32, generation: u32) -> Searched<'_> {
        Box::pin(async move {
            let working = self
                .ring
                .sealing(tenant, generation)
                .await
                .map_err(key_error)?;
            if self.ring.forgotten(tenant, generation) {
                return Err(KeyError::Unknown);
            }
            let wall = keys::wall_day();
            Ok(DayKeys::new(
                working
                    .search
                    .days()
                    .filter_map(|day| working.search_key(day, wall).map(|key| (day, key.copy())))
                    .collect(),
            ))
        })
    }

    fn system(&self) -> Ready<'_> {
        Box::pin(async move {
            if let Some(keys) = self.ring.system() {
                return Ok(keys);
            }
            self.ring.hello().await.map_err(|error| match error {
                keys::Error::Failed => KeyError::Failed,
                _ => KeyError::Unavailable,
            })?;
            self.ring.system().ok_or(KeyError::Unavailable)
        })
    }

    fn tick(&self) {
        self.high_ms();
        if self.ring.failed() {
            self.batches.borrow_mut().clear();
            return;
        }
        self.batches.borrow_mut().sweep(rt::now());
    }

    fn settled(&self, day: u32) {
        self.ring.settled(day);
    }

    fn forget(&self, tenant: u32, generation: u32) {
        self.ring.forget(tenant, generation);
        self.batches.borrow_mut().forget(tenant, generation);
        self.snapshots
            .borrow_mut()
            .retain(|&(owner, cached_generation), _| {
                owner != tenant || cached_generation > generation
            });
        if let Some(cache) = &self.retentions {
            cache.borrow_mut().remove(&(tenant, generation));
        }
    }

    fn forgotten(&self, tenant: u32, generation: u32) -> bool {
        self.ring.forgotten(tenant, generation)
    }

    fn forget_hook(&self, tenant: u32, generation: u32, hook: u32) {
        self.ring.forget_hook(tenant, generation, hook);
    }

    fn hook_secret(&self, tenant: u32, generation: u32, hook: u32, version: u8) -> HookSecret<'_> {
        Box::pin(async move {
            self.ring
                .hook_secret(tenant, generation, hook, version)
                .await
                .map_err(key_error)
        })
    }

    fn delete(&self, tenant: u32, generation: u32) -> Deleted<'_> {
        Box::pin(async move {
            self.forget(tenant, generation);
            self.ring
                .delete(tenant, generation)
                .await
                .map_err(key_error)
        })
    }

    fn oldest(&self, tenant: u32, generation: u32) -> Oldest<'_> {
        Box::pin(async move {
            self.snapshot_working_days(tenant, generation);
            self.ring
                .fresh(tenant, generation)
                .await
                .map(|working| working.oldest)
                .map_err(key_error)
        })
    }

    fn dkim_new(&self, tenant: u32, generation: u32, key: u32, alg: DkimAlg) -> Made<'_> {
        Box::pin(async move {
            self.ring
                .dkim_new(tenant, generation, key, alg)
                .await
                .map_err(key_error)
        })
    }

    fn dkim_load<'a>(
        &'a self,
        tenant: u32,
        generation: u32,
        key: u32,
        alg: DkimAlg,
        blob: &'a [u8],
    ) -> Loaded<'a> {
        Box::pin(async move {
            self.ring
                .load(tenant, generation, key, alg, blob)
                .await
                .map_err(key_error)
        })
    }

    fn sign(
        &self,
        tenant: u32,
        generation: u32,
        key: u32,
        alg: DkimAlg,
        digest: [u8; 32],
    ) -> Signed<'_> {
        Box::pin(async move {
            self.ring
                .sign(tenant, generation, key, alg, digest)
                .await
                .map_err(key_error)
        })
    }

    fn batch(&self, tenant: u32, generation: u32, shard: u16, first: u64) -> Batched<'_> {
        Box::pin(async move {
            let working = self
                .ring
                .sealing(tenant, generation)
                .await
                .map_err(key_error)?;
            if self.ring.failed() {
                self.batches.borrow_mut().clear();
                return Err(KeyError::Failed);
            }
            if self.ring.forgotten(tenant, generation) {
                return Err(KeyError::Unknown);
            }
            if let Some(cache) = &self.retentions {
                cache
                    .borrow_mut()
                    .put((tenant, generation), working.retention);
            }
            self.batches
                .borrow_mut()
                .seal(&working, shard, first, rt::now())
                .map_err(|_| KeyError::Unavailable)
        })
    }

    fn batch_key(
        &self,
        tenant: u32,
        generation: u32,
        shard: u16,
        id: u64,
        wrap: Wrap,
    ) -> Unwrapped<'_> {
        Box::pin(async move {
            if self.ring.forgotten(tenant, generation) {
                return Err(Unsealable::Gone);
            }
            self.refuse_failed()?;
            let mut refetch_failed = false;
            let cacheable = if let Some(mark) = self.stepped_back() {
                self.snapshot_working_days(tenant, generation);
                let fresh = self.ring.fresh(tenant, generation).await;
                refetch_failed = fresh.is_err();
                if !refetch_failed {
                    self.mark.set(Some((rt::wall_ms(), rt::now())));
                }
                if self.ring.forgotten(tenant, generation) {
                    return Err(Unsealable::Gone);
                }
                self.refuse_failed()?;
                match fresh {
                    Ok(_) => self.advance(tenant, generation, None).is_some(),
                    Err(Fault::Unavailable | Fault::Busy) => {
                        let snapshot = self.snapshots.borrow_mut().get(&(tenant, generation));
                        self.advance_after_step_back(tenant, generation, snapshot, mark, wrap.day)?
                    }
                    Err(_) => false,
                }
            } else {
                let floor = self.advance(tenant, generation, None);
                if floor
                    .as_ref()
                    .is_some_and(|floor| floor.from_snapshot && wrap.day < floor.observed)
                {
                    return Err(Unsealable::Gone);
                }
                floor.is_some()
            };
            if cacheable
                && let Some(key) = self
                    .batches
                    .borrow_mut()
                    .cached(tenant, generation, shard, id)
            {
                return Ok(key);
            }
            let secret = self
                .ring
                .unwrap(tenant, generation, shard, id, &wrap)
                .await
                .map_err(unsealable)?;
            if self.ring.forgotten(tenant, generation) {
                return Err(Unsealable::Gone);
            }
            self.refuse_failed()?;
            if self.stepped_back().is_some()
                || refetch_failed
                || !cacheable
                || self.advance(tenant, generation, None).is_none()
            {
                return Ok(Rc::new(BatchKey::new(&secret)));
            }
            let mut batches = self.batches.borrow_mut();
            if let Some(key) = batches.cached(tenant, generation, shard, id) {
                return Ok(key);
            }
            let key = Rc::new(BatchKey::new(&secret));
            batches.remember(tenant, generation, shard, id, wrap.day, Rc::clone(&key));
            Ok(key)
        })
    }
}
