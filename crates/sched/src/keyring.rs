use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use control::{Created, KeyError, KeySource, Ready};
use crypto::{BatchKey, DkimAlg, Secret, TenantKeys, Wrap};
use keys::{BatchSettings, BatchStats, Batches, Cache, Fault, Floor, MAX_CACHE_AGE, Ring, Working};

use crate::sealing::{
    Batched, Deleted, HookSecret, Keys, Loaded, Made, Oldest, Searched, Signed, Unsealable,
    Unwrapped,
};
use crate::search::DayKeys;
use crate::start::KeyTick;

const DAY_MS: u64 = 86_400_000;

pub struct Keyring {
    ring: Ring,
    retention: u16,
    retentions: Option<RefCell<Cache<(u32, u32), CachedRetention>>>,
    pending_refreshes: RefCell<HashMap<(u32, u32), u32>>,
    batches: RefCell<Batches>,
    mark: Cell<Option<(u64, rt::Instant)>>,
    tick: Cell<Option<KeyTick>>,
    gap_checks: Rc<RefCell<GapChecks>>,
    search_checks: RefCell<SearchChecks>,
}

#[derive(Clone, Copy)]
struct CachedRetention {
    days: u16,
    filled: rt::Instant,
}

#[derive(Default)]
struct GapChecks {
    gap: Option<rt::Instant>,
    owners: HashMap<(u32, u32), GapCheck>,
}

impl GapChecks {
    fn set_gap(&mut self, gap: Option<rt::Instant>) {
        if self.gap != gap {
            self.gap = gap;
            self.owners.clear();
        }
    }

    fn finish_read(&mut self, owner: (u32, u32), result: Result<&Working, Fault>) {
        let previous = if result.is_ok() {
            self.owners.insert(owner, GapCheck::Checked)
        } else if matches!(self.owners.get(&owner), Some(GapCheck::Checking(_))) {
            self.owners.remove(&owner)
        } else {
            None
        };
        if let Some(GapCheck::Checking(waiters)) = previous {
            for waiter in waiters {
                let _ = waiter.send(result.cloned());
            }
        }
    }
}

enum GapCheck {
    Checking(Vec<rt::Sender<Result<Working, Fault>>>),
    Checked,
}

#[derive(Default)]
struct SearchChecks {
    mark: Option<(u64, rt::Instant)>,
    step: u64,
    confirmed: HashMap<(u32, u32), u64>,
    reads: Rc<RefCell<GapChecks>>,
}

struct BatchFloor {
    observed: u32,
    projected: u32,
    retention: u16,
    from_floor: bool,
    cacheable: bool,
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

impl From<Floor> for WorkingDays {
    fn from(floor: Floor) -> Self {
        Self {
            oldest: floor.oldest,
            retention: floor.retention,
            day: floor.day,
            seen: floor.seen,
        }
    }
}

impl Keyring {
    pub fn new(ring: Ring, retention: u16, batches: BatchSettings) -> Self {
        Self {
            ring,
            retention,
            retentions: (batches.cache != 0).then(|| RefCell::new(Cache::new(batches.cache))),
            pending_refreshes: RefCell::new(HashMap::new()),
            batches: RefCell::new(Batches::new(batches)),
            mark: Cell::new(None),
            tick: Cell::new(None),
            gap_checks: Rc::default(),
            search_checks: RefCell::default(),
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

    fn observe_wall(&self) -> (u64, rt::Instant) {
        let now = rt::now();
        let wall = rt::wall_ms();
        let mut checks = self.search_checks.borrow_mut();
        let high = checks
            .mark
            .map_or(wall, |mark| high_since(mark, now).max(wall));
        if high / DAY_MS > wall / DAY_MS {
            checks.step += 1;
            checks.confirmed.clear();
            checks.reads = Rc::default();
            checks.mark = Some((wall, now));
        } else {
            checks.mark = Some((high, now));
        }
        (wall, now)
    }

    fn wall_day(&self) -> u32 {
        u32::try_from(self.observe_wall().0 / DAY_MS).unwrap_or(u32::MAX)
    }

    fn high_ms(&self) -> u64 {
        let (wall, now) = self.observe_wall();
        let high = self
            .mark
            .get()
            .map_or(wall, |mark| high_since(mark, now).max(wall));
        self.mark.set(Some((high, now)));
        high
    }

    fn stepped_back(&self) -> Option<(u64, rt::Instant)> {
        let high_day = u32::try_from(self.high_ms() / DAY_MS).unwrap_or(u32::MAX);
        self.mark.get().filter(|_| high_day > self.wall_day())
    }

    fn refuse_failed(&self) -> Result<(), Unsealable> {
        if self.ring.failed() {
            self.ring.adopt();
            self.batches.borrow_mut().clear();
            return Err(Unsealable::Failed);
        }
        Ok(())
    }

    fn check_pending_floor(
        &self,
        tenant: u32,
        generation: u32,
        day: u32,
        high_ms: Option<u64>,
    ) -> Result<(), Unsealable> {
        let Some(floor) = self.ring.floor(tenant, generation) else {
            return Ok(());
        };
        let projected = high_ms.map_or(floor.projected, |high| {
            self.ring.projected_floor_at(tenant, generation, high)
        });
        if projected.is_none_or(|projected| day >= projected) {
            return Ok(());
        }
        if day < floor.oldest {
            return Err(Unsealable::Gone);
        }
        self.refresh_pending(tenant, generation);
        Err(Unsealable::Unavailable)
    }

    fn refresh_pending(&self, tenant: u32, generation: u32) {
        let day = self.wall_day();
        let mut attempts = self.pending_refreshes.borrow_mut();
        if attempts
            .get(&(tenant, generation))
            .is_some_and(|&highest| day <= highest)
            || self.ring.floor(tenant, generation).is_some_and(|floor| {
                floor.seen >= day
                    && floor
                        .projected
                        .is_some_and(|projected| floor.day < projected)
            })
        {
            return;
        }
        let before = self.ring.stats().refreshes;
        self.ring.refresh(tenant, generation);
        if self.ring.stats().refreshes != before {
            attempts.insert((tenant, generation), day);
        }
    }

    fn remember_retention(&self, tenant: u32, generation: u32, days: u16) {
        if let Some(cache) = &self.retentions {
            cache.borrow_mut().put(
                (tenant, generation),
                CachedRetention {
                    days,
                    filled: rt::now(),
                },
            );
        }
    }

    fn batch_tick_gap(&self) -> Option<rt::Instant> {
        self.tick.get().and_then(|tick| tick.gap_at(rt::now()))
    }

    fn check_batch_tick_gap(&self, gap: Option<rt::Instant>) -> Result<(), Unsealable> {
        if self.batch_tick_gap() != gap {
            return Err(Unsealable::Unavailable);
        }
        Ok(())
    }

    async fn refresh_after_tick_gap(
        &self,
        tenant: u32,
        generation: u32,
        gap: rt::Instant,
    ) -> Result<bool, Fault> {
        let result = self
            .refresh_working((tenant, generation), Some(gap), &self.gap_checks)
            .await;
        if matches!(result, Ok(None)) {
            return Ok(false);
        }
        self.check_batch_tick_gap(Some(gap))
            .map_err(|_| Fault::Unavailable)?;
        if self.ring.forgotten(tenant, generation) {
            return Err(Fault::Gone);
        }
        self.refuse_failed().map_err(|_| Fault::Failed)?;
        result.map(|_| true)
    }

    async fn refresh_working(
        &self,
        owner: (u32, u32),
        gap: Option<rt::Instant>,
        checks: &Rc<RefCell<GapChecks>>,
    ) -> Result<Option<Working>, Fault> {
        let (first, mut answer) = {
            let mut checks = checks.borrow_mut();
            checks.set_gap(gap);
            let GapCheck::Checking(waiters) = checks
                .owners
                .entry(owner)
                .or_insert_with(|| GapCheck::Checking(Vec::new()))
            else {
                return Ok(None);
            };
            let (reply, answer) = rt::channel();
            waiters.push(reply);
            (waiters.len() == 1, answer)
        };
        if first {
            let ring = self.ring.clone();
            let checks = Rc::clone(checks);
            rt::spawn(async move {
                let result = ring.open_direct(owner.0, owner.1).await;
                let mut checks = checks.borrow_mut();
                if checks.gap != gap {
                    return;
                }
                checks.finish_read(owner, result.as_ref().map_err(|fault| *fault));
            });
        }
        answer
            .recv()
            .await
            .unwrap_or(Err(Fault::Unavailable))
            .map(Some)
    }

    fn cached_batch(
        &self,
        tenant: u32,
        generation: u32,
        shard: u16,
        id: u64,
    ) -> Option<Rc<BatchKey>> {
        let mut batches = self.batches.borrow_mut();
        if batches.open_count() == 0 && batches.cached_count() == 0 {
            return None;
        }
        batches.cached(tenant, generation, shard, id)
    }

    fn advance(&self, tenant: u32, generation: u32) -> Result<Option<BatchFloor>, Unsealable> {
        let wall = self.wall_day();
        let vault_day = self.ring.day();
        let ring_latest = match vault_day {
            0 => 0,
            day => latest_day(day, self.ring.day_seen(), wall).max(day),
        };
        let working = self.ring.get(tenant, generation).map(WorkingDays::from);
        let floor = self.ring.floor(tenant, generation);
        let pending = floor.and_then(|floor| floor.projected);
        let floor = floor.map(WorkingDays::from);
        let known_retention = if let Some(working) = working {
            self.remember_retention(tenant, generation, working.retention);
            Some(working.retention)
        } else {
            self.retentions
                .as_ref()
                .and_then(|cache| cache.borrow_mut().get(&(tenant, generation)))
                .filter(|retention| {
                    rt::now().saturating_duration_since(retention.filled) < MAX_CACHE_AGE
                })
                .map(|retention| retention.days)
        };
        if known_retention.is_none() || working.is_some_and(|working| working.seen < wall) {
            if pending.is_some() {
                self.refresh_pending(tenant, generation);
            } else {
                self.ring.refresh(tenant, generation);
            }
            self.refuse_failed()?;
        }
        let (observed, latest, retention) = if let Some(days) = working.or(floor) {
            let oldest = days.oldest.max(floor.map_or(0, |days| days.oldest));
            let latest = latest_day(days.day, days.seen, wall).max(ring_latest);
            (oldest, latest, days.retention)
        } else if let Some(retention) = known_retention {
            (0, ring_latest, retention)
        } else {
            return Ok(None);
        };
        let projected = observed
            .max(latest.saturating_sub(u32::from(retention)))
            .max(pending.unwrap_or(0));
        self.refuse_failed()?;
        self.batches
            .borrow_mut()
            .advance(tenant, generation, projected);
        Ok(Some(BatchFloor {
            observed,
            projected,
            retention,
            from_floor: working.is_none() && floor.is_some(),
            cacheable: known_retention.is_some(),
        }))
    }

    fn advance_after_step_back(
        &self,
        tenant: u32,
        generation: u32,
        mark: (u64, rt::Instant),
        wrap_day: u32,
    ) -> Result<bool, Unsealable> {
        let floor = self.advance(tenant, generation)?;
        let (observed, projected, high_floor) = floor.as_ref().map_or((0, 0, 0), |floor| {
            let high = high_since(mark, rt::now()).max(self.high_ms());
            let day = u32::try_from(high / DAY_MS).unwrap_or(u32::MAX);
            let high_floor = day.saturating_sub(u32::from(floor.retention)).max(
                self.ring
                    .projected_floor_at(tenant, generation, high)
                    .unwrap_or(0),
            );
            (floor.observed, floor.projected, high_floor)
        });
        let retry_floor = projected.max(high_floor);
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
        Ok(floor.is_some_and(|floor| floor.cacheable))
    }

    async fn refetch_after_step_back(
        &self,
        tenant: u32,
        generation: u32,
        day: u32,
        mark: (u64, rt::Instant),
        gap: Option<rt::Instant>,
    ) -> Result<(bool, Option<Fault>), Unsealable> {
        self.check_pending_floor(tenant, generation, day, Some(mark.0))?;
        let fresh = if self.ring.fresh_policy(tenant, generation) {
            self.ring.fresh(tenant, generation).await
        } else {
            self.ring.open(tenant, generation).await
        };
        self.check_batch_tick_gap(gap)?;
        if fresh.is_ok() {
            self.mark.set(Some(self.observe_wall()));
        }
        if self.ring.forgotten(tenant, generation) {
            return Err(Unsealable::Gone);
        }
        self.refuse_failed()?;
        let cacheable = match fresh {
            Ok(_) => self
                .advance(tenant, generation)?
                .is_some_and(|floor| floor.cacheable),
            Err(Fault::Unavailable | Fault::Busy) => {
                self.advance_after_step_back(tenant, generation, mark, day)?
            }
            Err(_) => false,
        };
        Ok((cacheable, fresh.err()))
    }

    async fn batch_key_at_gap(
        &self,
        tenant: u32,
        generation: u32,
        shard: u16,
        id: u64,
        wrap: &Wrap,
        gap: Option<rt::Instant>,
    ) -> Result<Rc<BatchKey>, Unsealable> {
        if self.ring.forgotten(tenant, generation) {
            return Err(Unsealable::Gone);
        }
        self.refuse_failed()?;
        let mut mark = self.stepped_back();
        if let Some(gap) = gap {
            let high_ms = mark.map(|mark| mark.0);
            if self
                .ring
                .floor(tenant, generation)
                .is_some_and(|floor| wrap.day < floor.oldest)
            {
                return Err(Unsealable::Gone);
            }
            if self
                .refresh_after_tick_gap(tenant, generation, gap)
                .await
                .map_err(unsealable)?
            {
                self.check_pending_floor(tenant, generation, wrap.day, high_ms)?;
                if mark.take().is_some() {
                    self.mark.set(Some(self.observe_wall()));
                }
            }
        }
        let (mut cacheable, refetch_fault) = if let Some(mark) = mark {
            self.refetch_after_step_back(tenant, generation, wrap.day, mark, gap)
                .await?
        } else {
            let floor = self.advance(tenant, generation)?;
            if floor
                .as_ref()
                .is_some_and(|floor| floor.from_floor && wrap.day < floor.observed)
            {
                return Err(Unsealable::Gone);
            }
            (floor.is_some_and(|floor| floor.cacheable), None)
        };
        self.check_pending_floor(tenant, generation, wrap.day, None)?;
        if let Some(key) = self.cached_batch(tenant, generation, shard, id) {
            if let Some(fault) = refetch_fault {
                if matches!(fault, Fault::Unavailable | Fault::Busy)
                    && self.ring.recent_policy(tenant, generation)
                {
                    return Ok(key);
                }
                return Err(Unsealable::Unavailable);
            }
            if self.ring.fresh_policy(tenant, generation) {
                return Ok(key);
            }
            drop(key);
            self.ring
                .open(tenant, generation)
                .await
                .map_err(unsealable)?;
            self.check_batch_tick_gap(gap)?;
            self.refuse_failed()?;
            cacheable = self
                .advance(tenant, generation)?
                .is_some_and(|floor| floor.cacheable);
            self.check_pending_floor(tenant, generation, wrap.day, None)?;
            if self.ring.fresh_policy(tenant, generation)
                && let Some(key) = self.cached_batch(tenant, generation, shard, id)
            {
                return Ok(key);
            }
        }
        let secret = self
            .ring
            .unwrap(tenant, generation, shard, id, wrap)
            .await
            .map_err(unsealable)?;
        self.check_batch_tick_gap(gap)?;
        if self.ring.forgotten(tenant, generation) {
            return Err(Unsealable::Gone);
        }
        self.refuse_failed()?;
        self.check_pending_floor(tenant, generation, wrap.day, None)?;
        if self.stepped_back().is_some()
            || refetch_fault.is_some()
            || !cacheable
            || !self.ring.fresh_policy(tenant, generation)
            || !self
                .advance(tenant, generation)?
                .is_some_and(|floor| floor.cacheable)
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
            let owner = (tenant, generation);
            for _ in 0..2 {
                let gap = self.batch_tick_gap();
                self.observe_wall();
                let (step, needs_confirmation, reads) = {
                    let checks = self.search_checks.borrow();
                    let step = checks.step;
                    let needs_confirmation =
                        step != 0 && checks.confirmed.get(&owner) != Some(&step);
                    let reads = (step != 0 && (needs_confirmation || gap.is_some()))
                        .then(|| Rc::clone(&checks.reads));
                    (step, needs_confirmation, reads)
                };
                let working = async {
                    if let Some(reads) = reads {
                        let refreshed = self.refresh_working(owner, gap, &reads).await;
                        self.refuse_failed().map_err(|_| KeyError::Failed)?;
                        let refreshed = refreshed.map_err(|fault| {
                            if needs_confirmation {
                                KeyError::Unavailable
                            } else {
                                key_error(fault)
                            }
                        })?;
                        if let Some(working) = refreshed {
                            return Ok((working, true));
                        }
                    } else if let Some(gap) = gap {
                        let refreshed = self.refresh_after_tick_gap(tenant, generation, gap).await;
                        self.refuse_failed().map_err(|_| KeyError::Failed)?;
                        refreshed.map_err(key_error)?;
                    }
                    self.ring
                        .sealing(tenant, generation)
                        .await
                        .map(|working| (working, false))
                        .map_err(key_error)
                }
                .await;
                self.refuse_failed().map_err(|_| KeyError::Failed)?;
                let wall = self.wall_day();
                if self.batch_tick_gap() != gap || self.search_checks.borrow().step != step {
                    continue;
                }
                let (working, refreshed) = working?;
                if self.ring.forgotten(tenant, generation) {
                    return Err(KeyError::Unknown);
                }
                if refreshed && gap.is_some() {
                    let mut checks = self.gap_checks.borrow_mut();
                    checks.set_gap(gap);
                    checks.finish_read(owner, Ok(&working));
                }
                let floor = self.ring.floor(tenant, generation);
                let projected = floor.and_then(|floor| floor.projected);
                if projected.is_some_and(|floor| working.day < floor) {
                    return Err(KeyError::Unavailable);
                }
                if needs_confirmation {
                    self.search_checks
                        .borrow_mut()
                        .confirmed
                        .insert(owner, step);
                }
                let floor = projected.max(floor.map(|floor| floor.oldest));
                return Ok(DayKeys::new(
                    working
                        .search
                        .days()
                        .filter(|&day| floor.is_none_or(|floor| day >= floor))
                        .filter_map(|day| {
                            working.search_key(day, wall).map(|key| (day, key.copy()))
                        })
                        .collect(),
                ));
            }
            Err(KeyError::Unavailable)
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
        if let Some(tick) = KeyTick::current() {
            self.tick.set(Some(tick));
            if let Some(gap) = tick.gap_at(rt::now()) {
                self.gap_checks.borrow_mut().set_gap(Some(gap));
            }
        }
        self.high_ms();
        if self.ring.failed() {
            self.ring.adopt();
            self.batches.borrow_mut().clear();
            return;
        }
        self.ring.sweep();
        self.batches.borrow_mut().sweep(rt::now());
    }

    fn settled(&self, day: u32) {
        self.ring.settled(day);
    }

    fn forget(&self, tenant: u32, generation: u32) {
        self.ring.forget(tenant, generation);
        self.batches.borrow_mut().forget(tenant, generation);
        self.pending_refreshes
            .borrow_mut()
            .retain(|&(t, g), _| t != tenant || g > generation);
        self.gap_checks
            .borrow_mut()
            .owners
            .retain(|&(t, g), _| t != tenant || g > generation);
        let mut search_checks = self.search_checks.borrow_mut();
        search_checks
            .confirmed
            .retain(|&(t, g), _| t != tenant || g > generation);
        search_checks
            .reads
            .borrow_mut()
            .owners
            .retain(|&(t, g), _| t != tenant || g > generation);
        if let Some(cache) = &self.retentions {
            cache
                .borrow_mut()
                .retain(|&(t, g), _| t != tenant || g > generation);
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

    fn signing_places(&self) -> Option<usize> {
        self.ring.signing_places()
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
            if !self.ring.fresh_policy(tenant, generation) {
                return Err(KeyError::Unavailable);
            }
            self.advance(tenant, generation)
                .map_err(|_| KeyError::Unavailable)?;
            let mut batches = self.batches.borrow_mut();
            if let Some(projected) = self
                .ring
                .floor(tenant, generation)
                .and_then(|floor| floor.projected)
            {
                if working.day < projected {
                    return Err(KeyError::Unavailable);
                }
                batches.advance(tenant, generation, projected);
            }
            self.remember_retention(tenant, generation, working.retention);
            batches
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
            for _ in 0..2 {
                let gap = self.batch_tick_gap();
                let result = self
                    .batch_key_at_gap(tenant, generation, shard, id, &wrap, gap)
                    .await;
                if self.batch_tick_gap() == gap {
                    return result;
                }
            }
            Err(Unsealable::Unavailable)
        })
    }
}
