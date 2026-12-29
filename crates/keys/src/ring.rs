use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::ops::Range;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crypto::{DkimAlg, Lock, Secret, TenantKeys, Wrap};
use rt::{Instant, Sender};

use crate::cache::{Cache, CacheStats};
use crate::proto::{Answer, Request};
use crate::server::FORCE_AFTER;
use crate::{Client, Error, Exported, PendingRetention, search_floor};

pub type Connecting = Pin<Box<dyn Future<Output = Result<Client, Error>>>>;
pub type Connect = Rc<dyn Fn() -> Connecting>;
pub const MAX_CACHE_AGE: Duration = Duration::from_hours(12);
const SYSTEM: u32 = 0;
const REFRESH: Duration = Duration::from_secs(600);
const SWEEP: Duration = Duration::from_secs(60);
const DAY_MS: u64 = 86_400_000;

type Waiters = Vec<Sender<Result<Working, Fault>>>;
type Unwrapping = (Wrap, Vec<Sender<Result<Secret<32>, Fault>>>);
type Loading = (DkimAlg, Vec<u8>, Vec<Sender<Result<(), Fault>>>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingSettings {
    pub node: u32,
    pub deadline: Duration,
    pub slow: Duration,
    pub retry: Duration,
    pub retry_max: Duration,
    pub force_after: Duration,
    pub tenants: usize,
    pub hooks: usize,
}

impl RingSettings {
    pub fn new(node: u32) -> Self {
        Self {
            node,
            deadline: Duration::from_secs(2),
            slow: Duration::from_secs(30),
            retry: Duration::from_millis(100),
            retry_max: Duration::from_secs(5),
            force_after: FORCE_AFTER,
            tenants: 65_536,
            hooks: 4096,
        }
    }
}

#[derive(Clone)]
pub struct Working {
    pub keys: TenantKeys,
    pub day: u32,
    pub oldest: u32,
    pub retention: u16,
    pub pending_retention: Option<PendingRetention>,
    pub force_after: Duration,
    pub today: [u8; 32],
    pub tomorrow: [u8; 32],
    pub search: SearchKeys,
    pub seen: u32,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Floor {
    pub oldest: u32,
    pub projected: Option<u32>,
    pub retention: u16,
    pub day: u32,
    pub seen: u32,
}

#[derive(Clone, Default)]
pub struct SearchKeys {
    first: u32,
    keys: Arc<Vec<Secret<16>>>,
    fetched: Option<FetchTime>,
}

impl SearchKeys {
    pub fn new(last: u32, keys: Vec<Secret<16>>) -> Self {
        let count = u32::try_from(keys.len()).expect("few search keys");
        Self {
            first: last.saturating_add(1).saturating_sub(count),
            keys: Arc::new(keys),
            fetched: None,
        }
    }

    pub fn days(&self) -> Range<u32> {
        let count = u32::try_from(self.keys.len()).expect("few search keys");
        self.first..self.first + count
    }

    fn get(&self, day: u32) -> Option<&Secret<16>> {
        let at = usize::try_from(day.checked_sub(self.first)?).ok()?;
        self.keys.get(at)
    }

    fn kept_from(&self, first: u32) -> Self {
        let skip = usize::try_from(first.saturating_sub(self.first)).unwrap_or(usize::MAX);
        Self {
            first: first.max(self.first),
            keys: Arc::new({
                let mut keys = Vec::with_capacity(self.keys.len().saturating_sub(skip));
                keys.extend(self.keys.iter().skip(skip).map(Secret::copy));
                keys
            }),
            fetched: self.fetched,
        }
    }
}

#[derive(Clone, Copy)]
struct FetchTime {
    wall_ms: u64,
    instant: Instant,
    read_day: u32,
}

impl FetchTime {
    fn age(self) -> Duration {
        rt::now().saturating_duration_since(self.instant)
    }

    fn projected_day(self) -> u32 {
        let elapsed_ms = u64::try_from(self.age().as_millis()).unwrap_or(u64::MAX);
        day_at(self.wall_ms.saturating_add(elapsed_ms))
    }

    fn fresh(self) -> bool {
        self.age() < MAX_CACHE_AGE && wall_day().max(self.projected_day()) <= self.read_day
    }
}

#[derive(Clone, Copy)]
struct PendingFloor {
    oldest: u32,
    day: u32,
    seen: u32,
    retention: u16,
    pending: PendingRetention,
    force_after: Duration,
    fetched: Option<FetchTime>,
}

impl PendingFloor {
    fn at(self, wall_ms: u64) -> (u32, u16) {
        let day = forced_day(wall_ms, self.force_after)
            .max(self.day)
            .max(day_at(wall_ms))
            .max(self.fetched.map_or(0, FetchTime::projected_day));
        let retention = if day >= self.pending.effective_day {
            self.pending.days
        } else {
            self.retention
        };
        let oldest = self.oldest.max(day.saturating_sub(u32::from(retention)));
        (oldest, retention)
    }

    fn stale_at(self, wall_ms: u64) -> bool {
        self.day < self.at(wall_ms).0
    }
}

#[derive(Clone, Copy)]
struct FloorRecord {
    observed: Floor,
    pending: Option<PendingFloor>,
    fetched: Option<FetchTime>,
}

fn expired(fetched: Option<FetchTime>) -> bool {
    fetched.is_some_and(|fetched| !fetched.fresh())
}

impl Working {
    pub fn pending_retention(&self) -> Option<PendingRetention> {
        self.pending_retention
    }

    fn expired(&self) -> bool {
        expired(self.search.fetched)
    }

    fn pending_floor(&self) -> Option<PendingFloor> {
        Some(PendingFloor {
            oldest: self.oldest,
            day: self.day,
            seen: self.seen,
            retention: self.retention,
            pending: self.pending_retention?,
            force_after: self.force_after,
            fetched: self.search.fetched,
        })
    }

    fn trim_cached_search(&mut self, wall_ms: u64) -> bool {
        let oldest = if let Some(pending) = self.pending_floor() {
            pending.at(wall_ms).0
        } else {
            self.oldest.max(
                forced_day(wall_ms, self.force_after).saturating_sub(u32::from(self.retention)),
            )
        };
        self.trim_search(day_at(wall_ms), oldest)
    }

    fn trim_search(&mut self, wall: u32, oldest: u32) -> bool {
        let floor = search_floor(oldest, wall);
        let days = self.search.days();
        if days.start >= floor || days.is_empty() {
            return false;
        }
        self.search = self.search.kept_from(floor);
        true
    }

    fn checked(mut self) -> Result<Self, Fault> {
        if self.expired() {
            return Err(Fault::Unavailable);
        }
        if let Some(pending) = self.pending_floor() {
            let wall_ms = rt::wall_ms();
            let (oldest, retention) = pending.at(wall_ms);
            if self.day < oldest {
                return Err(Fault::Unavailable);
            }
            self.retention = retention;
            self.trim_search(day_at(wall_ms), oldest);
        }
        Ok(self)
    }

    fn checked_for_sealing(self) -> Result<Self, Fault> {
        if wall_day().checked_sub(self.day) == Some(1) {
            return self.next_day().checked();
        }
        self.checked()
    }

    pub fn search_key(&self, day: u32, wall: u32) -> Option<&Secret<16>> {
        if self.expired() {
            return None;
        }
        let oldest = self
            .pending_floor()
            .map_or(self.oldest, |pending| pending.at(rt::wall_ms()).0);
        if day < search_floor(oldest, wall) {
            return None;
        }
        self.search.get(day)
    }

    #[must_use]
    pub fn next_day(&self) -> Self {
        Self {
            day: self.day + 1,
            today: self.tomorrow,
            ..self.clone()
        }
    }
}

pub fn wall_day() -> u32 {
    day_at(rt::wall_ms())
}

fn day_at(wall_ms: u64) -> u32 {
    u32::try_from(wall_ms / DAY_MS).unwrap_or(u32::MAX)
}

fn forced_day(wall_ms: u64, force_after: Duration) -> u32 {
    let force_ms = u64::try_from(force_after.as_millis()).unwrap_or(u64::MAX);
    day_at(wall_ms.saturating_sub(force_ms))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    Unavailable,
    Busy,
    Unknown,
    Failed,
    Conflict,
    Gone,
    Bad,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RingStats {
    pub connects: u64,
    pub drops: u64,
    pub slow: u64,
    pub refused: u64,
    pub opens: u64,
    pub unknown: u64,
    pub unavailable: u64,
    pub busy: u64,
    pub failed: u64,
    pub unwraps: u64,
    pub gone: u64,
    pub bad: u64,
    pub refreshes: u64,
    pub dkim_new: u64,
    pub loads: u64,
    pub signs: u64,
    pub hook_secrets: u64,
    pub search_evicted: u64,
    pub behind: u32,
    pub settled: u32,
    pub tenants: CacheStats,
    pub hooks: CacheStats,
    pub held_tenants: usize,
    pub held_floors: usize,
    pub held_hooks: usize,
    pub held_naming: bool,
    pub gone_hooks: usize,
}

enum Link {
    Down { retry_at: Instant, pause: Duration },
    Connecting,
    Up(Rc<Client>),
}

type HookKey = (u32, u32, u32, u8);
type HookWaiters = Vec<Sender<Result<Arc<Secret<32>>, Fault>>>;

#[derive(Clone, Default)]
pub struct Group(Arc<AtomicBool>);

#[derive(Clone)]
pub struct Ring {
    inner: Rc<Inner>,
}

struct Inner {
    settings: RingSettings,
    connect: Connect,
    group: Group,
    link: RefCell<Link>,
    joining: RefCell<Vec<Sender<()>>>,
    naming: RefCell<Option<(Secret<16>, Secret<16>, TenantKeys)>>,
    day: Cell<u32>,
    day_seen: Cell<u32>,
    failed: Cell<bool>,
    tenants: RefCell<Cache<(u32, u32), Working>>,
    last_sweep: Cell<Option<Instant>>,
    floors: RefCell<HashMap<(u32, u32), FloorRecord>>,
    hooks: RefCell<Cache<HookKey, Arc<Secret<32>>>>,
    hooking: RefCell<HashMap<HookKey, HookWaiters>>,
    hook_calls: RefCell<HashMap<(u32, u32), usize>>,
    hooks_gone: RefCell<HashMap<(u32, u32), u32>>,
    opening: RefCell<HashMap<(u32, u32), Waiters>>,
    unwrapping: RefCell<HashMap<(u32, u32, u16, u64), Unwrapping>>,
    loading: RefCell<HashMap<(u32, u32, u32), Loading>>,
    refreshed: RefCell<HashMap<(u32, u32), Instant>>,
    gone: RefCell<HashMap<u32, u32>>,
    settling: Cell<bool>,
    signing: Cell<Option<usize>>,
    stats: Cell<RingStats>,
}

struct Pending<'a> {
    ring: &'a Ring,
    pause: Duration,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        let inner = &self.ring.inner;
        {
            let mut link = inner.link.borrow_mut();
            if matches!(*link, Link::Connecting) {
                *link = Link::Down {
                    retry_at: rt::now(),
                    pause: self.pause,
                };
            }
        }
        for joined in inner.joining.borrow_mut().drain(..) {
            let _ = joined.send(());
        }
    }
}

struct HookCall<'a> {
    inner: &'a Inner,
    id: (u32, u32),
}

impl Drop for HookCall<'_> {
    fn drop(&mut self) {
        let mut calls = self.inner.hook_calls.borrow_mut();
        let count = calls.get_mut(&self.id).expect("active hook call");
        *count -= 1;
        if *count == 0 {
            calls.remove(&self.id);
            self.inner.hooks_gone.borrow_mut().remove(&self.id);
        }
    }
}

impl Ring {
    pub fn new(connect: Connect, settings: RingSettings) -> Self {
        Self::grouped(connect, settings, Group::default())
    }

    pub fn grouped(connect: Connect, settings: RingSettings, group: Group) -> Self {
        Self {
            inner: Rc::new(Inner {
                settings,
                connect,
                group,
                link: RefCell::new(Link::Down {
                    retry_at: rt::now(),
                    pause: settings.retry,
                }),
                joining: RefCell::new(Vec::new()),
                naming: RefCell::new(None),
                day: Cell::new(0),
                day_seen: Cell::new(0),
                failed: Cell::new(false),
                tenants: RefCell::new(Cache::new(settings.tenants)),
                last_sweep: Cell::new(None),
                floors: RefCell::new(HashMap::new()),
                hooks: RefCell::new(Cache::new(settings.hooks)),
                hooking: RefCell::new(HashMap::new()),
                hook_calls: RefCell::new(HashMap::new()),
                hooks_gone: RefCell::new(HashMap::new()),
                opening: RefCell::new(HashMap::new()),
                unwrapping: RefCell::new(HashMap::new()),
                loading: RefCell::new(HashMap::new()),
                refreshed: RefCell::new(HashMap::new()),
                gone: RefCell::new(HashMap::new()),
                settling: Cell::new(false),
                signing: Cell::new(None),
                stats: Cell::new(RingStats::default()),
            }),
        }
    }

    pub fn failed(&self) -> bool {
        self.inner.failed.get() || self.inner.group.0.load(Ordering::SeqCst)
    }

    pub fn adopt(&self) {
        if self.inner.failed.get() || !self.inner.group.0.load(Ordering::SeqCst) {
            return;
        }
        self.inner.failed.set(true);
        self.inner.tenants.borrow_mut().clear();
        self.inner.floors.borrow_mut().clear();
        self.inner.hooks.borrow_mut().clear();
        self.inner.naming.borrow_mut().take();
        if let Link::Up(client) = self.inner.link.replace(Link::Down {
            retry_at: Instant::default(),
            pause: self.inner.settings.retry,
        }) {
            client.close();
            self.count(|s| s.drops += 1);
        }
    }

    pub fn day(&self) -> u32 {
        self.inner.day.get()
    }

    pub fn day_seen(&self) -> u32 {
        self.inner.day_seen.get()
    }

    pub fn naming(&self) -> Option<[u8; 16]> {
        self.adopt();
        if self.failed() {
            return None;
        }
        self.inner
            .naming
            .borrow()
            .as_ref()
            .map(|(key, _, _)| *key.expose())
    }

    pub fn system(&self) -> Option<TenantKeys> {
        self.adopt();
        if self.failed() {
            return None;
        }
        self.inner
            .naming
            .borrow()
            .as_ref()
            .map(|(_, _, system)| system.clone())
    }

    pub fn ids(&self) -> Option<Secret<16>> {
        self.adopt();
        if self.failed() {
            return None;
        }
        self.inner
            .naming
            .borrow()
            .as_ref()
            .map(|(_, ids, _)| ids.copy())
    }

    pub fn stats(&self) -> RingStats {
        let tenants = self.inner.tenants.borrow();
        let hooks = self.inner.hooks.borrow();
        RingStats {
            tenants: tenants.stats(),
            hooks: hooks.stats(),
            held_tenants: tenants.len(),
            held_floors: self.inner.floors.borrow().len(),
            held_hooks: hooks.len(),
            held_naming: self.inner.naming.borrow().is_some(),
            gone_hooks: self.inner.hooks_gone.borrow().len(),
            ..self.inner.stats.get()
        }
    }

    pub async fn hello(&self) -> Result<(), Error> {
        self.adopt();
        self.client(true).await.map(drop)
    }

    pub fn forget(&self, tenant: u32, generation: u32) {
        let mut gone = self.inner.gone.borrow_mut();
        let through = gone.entry(tenant).or_insert(generation);
        *through = (*through).max(generation);
        drop(gone);
        self.inner
            .tenants
            .borrow_mut()
            .retain(|&(t, g), _| t != tenant || g > generation);
        self.inner
            .floors
            .borrow_mut()
            .retain(|&(t, g), _| t != tenant || g > generation);
        self.inner
            .refreshed
            .borrow_mut()
            .retain(|&(t, g), _| t != tenant || g > generation);
        self.inner
            .hooks
            .borrow_mut()
            .retain(|id, _| id.0 != tenant || id.1 > generation);
        self.inner
            .hooks_gone
            .borrow_mut()
            .retain(|id, removed| id.0 != tenant || *removed > generation);
    }

    pub fn forget_hook(&self, tenant: u32, generation: u32, hook: u32) {
        let id = (tenant, hook);
        if self.inner.hook_calls.borrow().contains_key(&id) {
            let mut gone = self.inner.hooks_gone.borrow_mut();
            let through = gone.entry(id).or_insert(generation);
            *through = (*through).max(generation);
        }
        self.inner
            .hooks
            .borrow_mut()
            .retain(|key, _| (key.0, key.2) != id);
    }

    fn hook_live(&self, tenant: u32, generation: u32, hook: u32) -> Result<(), Fault> {
        self.live(tenant, generation)?;
        if self.inner.hooks_gone.borrow().contains_key(&(tenant, hook)) {
            self.count(|s| s.gone += 1);
            return Err(Fault::Gone);
        }
        Ok(())
    }

    pub fn forgotten(&self, tenant: u32, generation: u32) -> bool {
        self.inner
            .gone
            .borrow()
            .get(&tenant)
            .is_some_and(|through| generation <= *through)
    }

    fn live(&self, tenant: u32, generation: u32) -> Result<(), Fault> {
        if self.forgotten(tenant, generation) {
            self.count(|s| s.gone += 1);
            return Err(Fault::Gone);
        }
        Ok(())
    }

    fn received<T>(&self, result: Result<T, Fault>) -> Result<T, Fault> {
        if self.failed() {
            self.count(|s| s.refused += 1);
            return Err(Fault::Failed);
        }
        result
    }

    pub fn get(&self, tenant: u32, generation: u32) -> Option<Working> {
        self.cached_working((tenant, generation))?.checked().ok()
    }

    pub fn sweep(&self) {
        if self.failed() {
            return;
        }
        let now = rt::now();
        if self
            .inner
            .last_sweep
            .get()
            .is_some_and(|last| now.saturating_duration_since(last) < SWEEP)
        {
            return;
        }
        self.inner.last_sweep.set(Some(now));

        let wall_ms = rt::wall_ms();
        let trimmed = self
            .inner
            .tenants
            .borrow_mut()
            .trim(|_, working| working.trim_cached_search(wall_ms));
        self.count(|s| s.search_evicted += trimmed as u64);
    }

    pub fn fresh_policy(&self, tenant: u32, generation: u32) -> bool {
        !self.failed()
            && !self.forgotten(tenant, generation)
            && self
                .inner
                .tenants
                .borrow()
                .peek(&(tenant, generation))
                .is_some_and(|working| !working.expired())
    }

    pub fn recent_policy(&self, tenant: u32, generation: u32) -> bool {
        self.floor_record((tenant, generation))
            .and_then(|record| record.fetched)
            .is_some_and(FetchTime::fresh)
    }

    fn cached_working(&self, key: (u32, u32)) -> Option<Working> {
        let (tenant, generation) = key;
        if self.failed() || self.forgotten(tenant, generation) {
            return None;
        }
        let mut working = self.inner.tenants.borrow_mut().get(&key)?;
        if working.trim_cached_search(rt::wall_ms()) {
            self.inner.tenants.borrow_mut().put(key, working.clone());
            self.count(|s| s.search_evicted += 1);
        }
        (!working.expired()).then_some(working)
    }

    pub fn floor(&self, tenant: u32, generation: u32) -> Option<Floor> {
        let record = self.floor_record((tenant, generation))?;
        let mut floor = record.observed;
        if let Some(pending) = record.pending {
            let (oldest, retention) = pending.at(rt::wall_ms());
            floor.projected = Some(floor.oldest.max(oldest));
            floor.retention = floor.retention.min(retention);
        }
        Some(floor)
    }

    pub fn projected_floor_at(&self, tenant: u32, generation: u32, wall_ms: u64) -> Option<u32> {
        let record = self.floor_record((tenant, generation))?;
        let pending = record.pending?;
        Some(record.observed.oldest.max(pending.at(wall_ms).0))
    }

    fn floor_record(&self, key: (u32, u32)) -> Option<FloorRecord> {
        if self.failed() {
            return None;
        }
        self.inner.floors.borrow().get(&key).copied()
    }

    fn pending_floor(&self, key: (u32, u32)) -> Option<PendingFloor> {
        self.floor_record(key)?.pending
    }

    fn policy_expired(&self, key: (u32, u32)) -> bool {
        self.inner
            .tenants
            .borrow()
            .peek(&key)
            .is_some_and(Working::expired)
            || self
                .floor_record(key)
                .is_some_and(|record| record.pending.is_some() && expired(record.fetched))
    }

    fn check_wrap_floor(&self, day: u32, oldest: u32) -> Result<(), Fault> {
        if day < oldest {
            self.count(|s| s.gone += 1);
            return Err(Fault::Gone);
        }
        Ok(())
    }

    fn record_floor(&self, key: (u32, u32), working: &Working) {
        let floor = Floor {
            oldest: working.oldest,
            projected: None,
            retention: working.retention,
            day: working.day,
            seen: working.seen,
        };
        let pending = working.pending_floor();
        self.inner
            .floors
            .borrow_mut()
            .entry(key)
            .and_modify(|previous| {
                previous.pending = pending;
                previous.fetched = working.search.fetched;
                let previous = &mut previous.observed;
                previous.oldest = previous.oldest.max(floor.oldest);
                previous.retention = previous.retention.min(floor.retention);
                (previous.day, previous.seen) =
                    (previous.day, previous.seen).max((floor.day, floor.seen));
            })
            .or_insert(FloorRecord {
                observed: floor,
                pending,
                fetched: working.search.fetched,
            });
    }

    fn cache_working(&self, key: (u32, u32), mut working: Working) {
        self.record_floor(key, &working);
        if working.pending_retention.is_some() {
            working.trim_cached_search(rt::wall_ms());
        }
        self.inner.tenants.borrow_mut().put(key, working);
    }

    pub async fn open(&self, tenant: u32, generation: u32) -> Result<Working, Fault> {
        self.adopt();
        self.live(tenant, generation)?;
        if let Some(found) = self.cached_working((tenant, generation)) {
            let wall_ms = rt::wall_ms();
            if found.seen >= day_at(wall_ms)
                || !found
                    .pending_floor()
                    .is_some_and(|pending| pending.stale_at(wall_ms))
            {
                return found.checked();
            }
        }
        self.read_working(tenant, generation).await?.checked()
    }

    async fn read_working(&self, tenant: u32, generation: u32) -> Result<Working, Fault> {
        if self.failed() {
            self.count(|s| s.refused += 1);
            return Err(Fault::Failed);
        }
        let key = (tenant, generation);
        let (reply, mut answer) = rt::channel();
        let first = {
            let mut opening = self.inner.opening.borrow_mut();
            let waiting = opening.entry(key).or_default();
            waiting.push(reply);
            waiting.len() == 1
        };
        if first {
            let ring = self.clone();
            rt::spawn(async move {
                let mut result = ring.fetch(tenant, generation).await;
                if ring.failed() {
                    result = Err(Fault::Failed);
                } else if ring.forgotten(tenant, generation) {
                    result = Err(Fault::Gone);
                } else if let Ok(working) = &result {
                    ring.cache_working(key, working.clone());
                }
                let waiting = ring.inner.opening.borrow_mut().remove(&key);
                for waiter in waiting.unwrap_or_default() {
                    let _ = waiter.send(result.clone());
                }
            });
        }
        let working = self.received(answer.recv().await.unwrap_or(Err(Fault::Unavailable)))?;
        self.live(tenant, generation)?;
        if working.expired() {
            return Err(Fault::Unavailable);
        }
        Ok(working)
    }

    pub async fn call(&self, request: &Request) -> Result<Answer, Error> {
        self.adopt();
        self.request(request, true).await
    }

    async fn request(&self, request: &Request, count_refusal: bool) -> Result<Answer, Error> {
        let client = self.client(count_refusal).await?;
        let settings = self.inner.settings;
        let limit = match request {
            Request::Hello { .. }
            | Request::Open { .. }
            | Request::Unwrap { .. }
            | Request::Sign { .. }
            | Request::Hook { .. } => settings.deadline,
            _ => settings.slow,
        };
        let result = match client.call_within(request, limit).await {
            Err(Error::Timeout) if !self.failed() => {
                self.count(|s| s.slow += 1);
                let hello = Request::Hello {
                    node: settings.node,
                };
                if client.call_within(&hello, settings.deadline).await.is_err() {
                    self.drop_link(&client);
                }
                Err(Error::Timeout)
            }
            Err(Error::Closed) => {
                self.drop_link(&client);
                Err(Error::Closed)
            }
            other => other,
        };
        if self.failed() {
            if count_refusal {
                self.count(|s| s.refused += 1);
            }
            return Err(Error::Failed);
        }
        result
    }

    pub async fn sealing(&self, tenant: u32, generation: u32) -> Result<Working, Fault> {
        self.adopt();
        self.live(tenant, generation)?;
        let key = (tenant, generation);
        let cached = self.cached_working(key);
        let from_cache = cached.is_some();
        let rollover = if from_cache {
            None
        } else {
            self.inner.tenants.borrow().peek(&key).and_then(|working| {
                let wall = wall_day();
                (wall == working.seen.saturating_add(1) && working.pending_retention.is_none())
                    .then_some(wall)
            })
        };
        if rollover.is_some() {
            self.refresh(tenant, generation);
        }
        let mut working = match cached {
            Some(working) => working,
            None => self.read_working(tenant, generation).await?,
        };
        let wall_ms = rt::wall_ms();
        let wall = day_at(wall_ms);
        self.count(|s| {
            let seen = rollover.map_or(working.seen, |day| day.saturating_sub(1));
            s.behind = wall.saturating_sub(seen);
        });
        if let Some(pending) = working.pending_floor() {
            if !from_cache || working.seen >= wall {
                return working.checked_for_sealing();
            }
            if pending.stale_at(wall_ms) {
                return self
                    .read_working(tenant, generation)
                    .await?
                    .checked_for_sealing();
            }
        }
        if wall > working.seen.saturating_add(1) {
            let opening = working.pending_retention.is_some()
                && self.inner.opening.borrow().contains_key(&key);
            working = if opening {
                self.read_working(tenant, generation).await?.checked()?
            } else {
                self.fresh(tenant, generation).await?
            };
            if working.pending_retention.is_some() {
                return working.checked_for_sealing();
            }
        } else if wall > working.seen {
            self.refresh(tenant, generation);
        }
        let wall = wall_day();
        if wall > working.day && (wall > working.seen || rollover == Some(wall)) {
            return working.next_day().checked();
        }
        working.checked_for_sealing()
    }

    pub async fn fresh(&self, tenant: u32, generation: u32) -> Result<Working, Fault> {
        self.adopt();
        self.live(tenant, generation)?;
        let key = (tenant, generation);
        if self.policy_expired(key) {
            return self.read_working(tenant, generation).await?.checked();
        }
        if let Some(pending) = self.pending_floor(key) {
            let wall_ms = rt::wall_ms();
            if pending.stale_at(wall_ms) {
                if pending.seen >= day_at(wall_ms) {
                    return Err(Fault::Unavailable);
                }
                return self.read_working(tenant, generation).await?.checked();
            }
        }
        self.inner.tenants.borrow_mut().remove(&key);
        self.read_working_direct(tenant, generation).await
    }

    pub async fn open_after_tick_gap(
        &self,
        tenant: u32,
        generation: u32,
    ) -> Result<Working, Fault> {
        self.open_direct(tenant, generation).await
    }

    pub async fn open_direct(&self, tenant: u32, generation: u32) -> Result<Working, Fault> {
        self.adopt();
        self.live(tenant, generation)?;
        self.read_working_direct(tenant, generation).await
    }

    async fn read_working_direct(&self, tenant: u32, generation: u32) -> Result<Working, Fault> {
        if self.failed() {
            self.count(|s| s.refused += 1);
            return Err(Fault::Failed);
        }
        let ring = self.clone();
        let result = rt::spawn(async move {
            let result = ring.fetch(tenant, generation).await;
            if ring.failed() {
                return Err(Fault::Failed);
            }
            if ring.forgotten(tenant, generation) {
                return Err(Fault::Gone);
            }
            if let Ok(working) = &result {
                ring.cache_working((tenant, generation), working.clone());
            }
            result
        })
        .await;
        let working = self.received(result)?;
        self.live(tenant, generation)?;
        working.checked()
    }

    pub fn settled(&self, day: u32) {
        self.adopt();
        if self.failed() || self.inner.settling.get() {
            return;
        }
        self.inner.settling.set(true);
        let ring = self.clone();
        rt::spawn(async move {
            let answer = ring.call(&Request::Settled { day }).await;
            ring.inner.settling.set(false);
            if let Ok(Answer::Done) = answer {
                ring.count(|s| s.settled = s.settled.max(day));
            }
        });
    }

    pub fn refresh(&self, tenant: u32, generation: u32) {
        if self.forgotten(tenant, generation) {
            return;
        }
        let now = rt::now();
        {
            let mut refreshed = self.inner.refreshed.borrow_mut();
            let key = (tenant, generation);
            if refreshed
                .get(&key)
                .is_some_and(|at| now.saturating_duration_since(*at) < REFRESH)
            {
                return;
            }
            if refreshed.len() >= self.inner.settings.tenants {
                refreshed.retain(|_, at| now.saturating_duration_since(*at) < REFRESH);
            }
            refreshed.insert(key, now);
        }
        self.count(|s| s.refreshes += 1);
        let ring = self.clone();
        rt::spawn(async move {
            if ring.read_working(tenant, generation).await.is_err() {
                ring.inner
                    .refreshed
                    .borrow_mut()
                    .remove(&(tenant, generation));
            }
        });
    }

    async fn unwrap_floor(
        &self,
        tenant: u32,
        generation: u32,
        day: u32,
    ) -> Result<Option<FloorRecord>, Fault> {
        let key = (tenant, generation);
        let mut record = self.floor_record(key);
        self.check_wrap_floor(day, record.map_or(0, |floor| floor.observed.oldest))?;
        if self.policy_expired(key) {
            self.read_working(tenant, generation).await?;
            record = self.floor_record(key);
            self.check_wrap_floor(day, record.map_or(0, |floor| floor.observed.oldest))?;
        }
        Ok(record)
    }

    pub async fn unwrap(
        &self,
        tenant: u32,
        generation: u32,
        shard: u16,
        id: u64,
        wrap: &Wrap,
    ) -> Result<Secret<32>, Fault> {
        self.adopt();
        if (wrap.generation, wrap.shard) != (generation, shard) {
            self.count(|s| s.bad += 1);
            return Err(Fault::Bad);
        }
        self.live(tenant, generation)?;
        if self.failed() {
            self.count(|s| s.refused += 1);
            return Err(Fault::Failed);
        }
        let before = self.unwrap_floor(tenant, generation, wrap.day).await?;
        let key = (tenant, generation, shard, id);
        let (reply, mut answer) = rt::channel();
        let first = {
            let mut unwrapping = self.inner.unwrapping.borrow_mut();
            let (asked, waiting) = unwrapping
                .entry(key)
                .or_insert_with(|| (wrap.clone(), Vec::new()));
            if asked != wrap {
                drop(unwrapping);
                self.count(|s| s.bad += 1);
                return Err(Fault::Bad);
            }
            waiting.push(reply);
            waiting.len() == 1
        };
        if first {
            let ring = self.clone();
            let request = Request::Unwrap {
                tenant,
                batch: id,
                wrap: wrap.clone(),
            };
            rt::spawn(async move {
                ring.count(|s| s.unwraps += 1);
                let mut result = match ring.request(&request, false).await {
                    Ok(Answer::Key(_)) if ring.forgotten(tenant, generation) => Err(Fault::Gone),
                    Ok(Answer::Key(secret)) => Ok(secret),
                    Ok(Answer::Refused(refused)) => Err(ring.fault(None, Some(refused))),
                    Ok(_) => Err(ring.fault(None, None)),
                    Err(error) => Err(ring.fault(Some(error), None)),
                };
                if ring.failed() {
                    result = Err(Fault::Failed);
                }
                let waiting = ring.inner.unwrapping.borrow_mut().remove(&key);
                for waiter in waiting.map(|(_, waiting)| waiting).unwrap_or_default() {
                    let copy = match &result {
                        Ok(secret) => Ok(secret.copy()),
                        Err(fault) => Err(*fault),
                    };
                    let _ = waiter.send(copy);
                }
            });
        }
        let secret = self.received(answer.recv().await.unwrap_or(Err(Fault::Unavailable)))?;
        self.live(tenant, generation)?;
        let after = self.unwrap_floor(tenant, generation, wrap.day).await?;
        let records = [before, after];
        let wall_ms = rt::wall_ms();
        if records
            .into_iter()
            .flatten()
            .filter(|floor| !expired(floor.fetched))
            .filter_map(|floor| floor.pending)
            .any(|pending| wrap.day < pending.at(wall_ms).0)
        {
            self.count(|s| s.unavailable += 1);
            return Err(Fault::Unavailable);
        }
        Ok(secret)
    }

    pub async fn create(&self, tenant: u32, generation: u32, retention: u16) -> Result<(), Fault> {
        self.adopt();
        self.live(tenant, generation)?;
        let request = Request::Create {
            tenant,
            generation,
            retention,
        };
        let asked = wall_day();
        let key = (tenant, generation);
        let working = self.answered(tenant, generation, asked, self.call(&request).await)?;
        self.live(tenant, generation)?;
        self.record_floor(key, &working);
        let request = Request::RetentionKeys {
            tenant,
            generation,
            days: retention,
        };
        let asked = wall_day();
        let working = self.answered(tenant, generation, asked, self.call(&request).await)?;
        self.live(tenant, generation)?;
        let working = self.received(Ok(working))?;
        self.cache_working(key, working);
        Ok(())
    }

    pub async fn dkim_new(
        &self,
        tenant: u32,
        generation: u32,
        key: u32,
        alg: DkimAlg,
    ) -> Result<(Vec<u8>, Vec<u8>), Fault> {
        self.adopt();
        self.live(tenant, generation)?;
        self.count(|s| s.dkim_new += 1);
        let request = Request::DkimNew {
            tenant,
            generation,
            key,
            alg,
        };
        match self.checked(&request).await? {
            Answer::Dkim { public, blob } => {
                self.live(tenant, generation)?;
                Ok((public, blob))
            }
            _ => Err(self.fault(None, None)),
        }
    }

    pub async fn load(
        &self,
        tenant: u32,
        generation: u32,
        key: u32,
        alg: DkimAlg,
        blob: &[u8],
    ) -> Result<(), Fault> {
        self.adopt();
        self.live(tenant, generation)?;
        let id = (tenant, generation, key);
        let (reply, mut answer) = rt::channel();
        let first = {
            let mut loading = self.inner.loading.borrow_mut();
            let (asked, asked_blob, waiting) = loading
                .entry(id)
                .or_insert_with(|| (alg, blob.to_vec(), Vec::new()));
            if (*asked, asked_blob.as_slice()) != (alg, blob) {
                drop(loading);
                self.count(|s| s.bad += 1);
                return Err(Fault::Conflict);
            }
            waiting.push(reply);
            waiting.len() == 1
        };
        if first {
            let ring = self.clone();
            let request = Request::Load {
                tenant,
                generation,
                key,
                alg,
                blob: blob.to_vec(),
            };
            rt::spawn(async move {
                ring.count(|s| s.loads += 1);
                let result = match ring.checked_request(&request, false).await {
                    Ok(Answer::Done) => Ok(()),
                    Ok(_) => Err(ring.fault(None, None)),
                    Err(fault) => Err(fault),
                };
                let waiting = ring.inner.loading.borrow_mut().remove(&id);
                for waiter in waiting.map(|(_, _, waiting)| waiting).unwrap_or_default() {
                    let _ = waiter.send(result);
                }
            });
        }
        self.received(answer.recv().await.unwrap_or(Err(Fault::Unavailable)))?;
        self.live(tenant, generation)
    }

    pub fn signing_places(&self) -> Option<usize> {
        self.inner.signing.get()
    }

    pub async fn sign(
        &self,
        tenant: u32,
        generation: u32,
        key: u32,
        alg: DkimAlg,
        digest: [u8; 32],
    ) -> Result<Vec<u8>, Fault> {
        self.adopt();
        self.live(tenant, generation)?;
        self.count(|s| s.signs += 1);
        let request = Request::Sign {
            tenant,
            generation,
            key,
            alg,
            digest,
        };
        match self.checked(&request).await? {
            Answer::Signature(signature) => Ok(signature),
            _ => Err(self.fault(None, None)),
        }
    }

    pub async fn hook_secret(
        &self,
        tenant: u32,
        generation: u32,
        hook: u32,
        version: u8,
    ) -> Result<Arc<Secret<32>>, Fault> {
        self.adopt();
        let id = (tenant, hook);
        *self.inner.hook_calls.borrow_mut().entry(id).or_default() += 1;
        let _call = HookCall {
            inner: &self.inner,
            id,
        };
        self.hook_live(tenant, generation, hook)?;
        if self.failed() {
            self.count(|s| s.refused += 1);
            return Err(Fault::Failed);
        }
        let key = (tenant, generation, hook, version);
        if let Some(found) = self.inner.hooks.borrow_mut().get(&key) {
            return Ok(found);
        }
        let (reply, mut answer) = rt::channel();
        let first = {
            let mut hooking = self.inner.hooking.borrow_mut();
            let waiting = hooking.entry(key).or_default();
            waiting.push(reply);
            waiting.len() == 1
        };
        if first {
            let ring = self.clone();
            rt::spawn(async move {
                ring.count(|s| s.hook_secrets += 1);
                let request = Request::Hook {
                    tenant,
                    generation,
                    hook,
                    version,
                };
                let response = ring.checked_request(&request, false).await;
                let result = if ring.failed() {
                    Err(Fault::Failed)
                } else {
                    ring.hook_live(tenant, generation, hook)
                        .and_then(|()| match response {
                            Ok(Answer::Key(secret)) => Ok(Arc::new(secret)),
                            Ok(_) => Err(ring.fault(None, None)),
                            Err(fault) => Err(fault),
                        })
                };
                let waiting = ring
                    .inner
                    .hooking
                    .borrow_mut()
                    .remove(&key)
                    .unwrap_or_default();
                if let Ok(secret) = &result
                    && waiting.iter().any(|waiter| !waiter.is_closed())
                {
                    ring.inner.hooks.borrow_mut().put(key, Arc::clone(secret));
                }
                for waiter in waiting {
                    let _ = waiter.send(result.clone());
                }
            });
        }
        let result = self.received(answer.recv().await.unwrap_or(Err(Fault::Unavailable)));
        if !self.failed() && !matches!(result, Err(Fault::Gone)) {
            self.hook_live(tenant, generation, hook)?;
        }
        let secret = result?;
        self.received(Ok(secret))
    }

    pub async fn delete(&self, tenant: u32, generation: u32) -> Result<(), Fault> {
        self.adopt();
        self.forget(tenant, generation);
        match self
            .checked(&Request::Delete { tenant, generation })
            .await?
        {
            Answer::Done => Ok(()),
            _ => Err(self.fault(None, None)),
        }
    }

    pub async fn recovery(&self) -> Result<Lock, Error> {
        match self.call(&Request::Recovery).await? {
            Answer::Recovery { public, mac } => Ok(Lock::new(public, mac)),
            Answer::Refused(error) => Err(error),
            _ => Err(Error::Bad),
        }
    }

    pub async fn export(&self, lock: &Lock, after: u32) -> Result<Exported, Error> {
        let lock = lock.id();
        match self.call(&Request::Export { lock, after }).await? {
            Answer::Export(page) => Ok(page),
            Answer::Refused(error) => Err(error),
            _ => Err(Error::Bad),
        }
    }

    async fn checked(&self, request: &Request) -> Result<Answer, Fault> {
        self.checked_request(request, true).await
    }

    async fn checked_request(
        &self,
        request: &Request,
        count_refusal: bool,
    ) -> Result<Answer, Fault> {
        if self.failed() {
            if count_refusal {
                self.count(|s| s.refused += 1);
            }
            return Err(Fault::Failed);
        }
        match self.request(request, count_refusal).await {
            Ok(Answer::Refused(refused)) => Err(self.fault(None, Some(refused))),
            Ok(answer) => Ok(answer),
            Err(error) => Err(self.fault(Some(error), None)),
        }
    }

    async fn fetch(&self, tenant: u32, generation: u32) -> Result<Working, Fault> {
        self.count(|s| s.opens += 1);
        let asked = wall_day();
        let answer = self
            .request(&Request::Open { tenant, generation }, false)
            .await;
        self.answered(tenant, generation, asked, answer)
    }

    fn answered(
        &self,
        tenant: u32,
        generation: u32,
        asked: u32,
        answer: Result<Answer, Error>,
    ) -> Result<Working, Fault> {
        match answer {
            Ok(Answer::Keys {
                day,
                oldest,
                retention,
                pending_retention,
                version,
                data,
                hash,
                ret,
                today,
                tomorrow,
                search,
            }) => {
                let expected = day
                    .saturating_add(2)
                    .saturating_sub(search_floor(oldest, day));
                if usize::try_from(expected).ok() != Some(search.len()) {
                    return Err(self.fault(None, None));
                }
                self.saw_day(day, asked);
                let wall_ms = rt::wall_ms();
                let mut search = SearchKeys::new(day.saturating_add(1), search);
                search.fetched = Some(FetchTime {
                    wall_ms,
                    instant: rt::now(),
                    read_day: day.max(day_at(wall_ms)),
                });
                let mut working = Working {
                    keys: TenantKeys::new(tenant, generation, &data, version, hash, ret),
                    day,
                    oldest,
                    retention,
                    pending_retention,
                    force_after: self.inner.settings.force_after,
                    today,
                    tomorrow,
                    search,
                    seen: day_at(wall_ms),
                };
                working.trim_cached_search(wall_ms);
                Ok(working)
            }
            Ok(Answer::Refused(refused)) => Err(self.fault(None, Some(refused))),
            Ok(_) => Err(self.fault(None, None)),
            Err(error) => Err(self.fault(Some(error), None)),
        }
    }

    fn fault(&self, error: Option<Error>, refused: Option<Error>) -> Fault {
        let fault = match (error, refused) {
            (_, Some(Error::Unknown)) => Fault::Unknown,
            (_, Some(Error::Generation | Error::Conflict)) => Fault::Conflict,
            (_, Some(Error::Gone)) => Fault::Gone,
            (_, Some(Error::Busy)) => Fault::Busy,
            (_, Some(Error::Open)) => Fault::Bad,
            (_, Some(Error::Failed | Error::Unreadable))
            | (Some(Error::Failed | Error::Changed), _) => Fault::Failed,
            _ => Fault::Unavailable,
        };
        self.count(|s| match fault {
            Fault::Unknown | Fault::Conflict => s.unknown += 1,
            Fault::Failed => s.failed += 1,
            Fault::Unavailable => s.unavailable += 1,
            Fault::Busy => s.busy += 1,
            Fault::Gone => s.gone += 1,
            Fault::Bad => s.bad += 1,
        });
        fault
    }

    async fn client(&self, count_refusal: bool) -> Result<Rc<Client>, Error> {
        if self.failed() {
            if count_refusal {
                self.count(|s| s.refused += 1);
            }
            return Err(Error::Failed);
        }
        let pause = match &*self.inner.link.borrow() {
            Link::Up(client) if !client.is_closed() => return Ok(Rc::clone(client)),
            Link::Up(_) => Some(self.inner.settings.retry),
            Link::Connecting => None,
            Link::Down { retry_at, pause } => {
                if rt::now() < *retry_at {
                    return Err(Error::Closed);
                }
                Some(*pause)
            }
        };
        let Some(pause) = pause else {
            return self.join().await;
        };
        *self.inner.link.borrow_mut() = Link::Connecting;
        let pending = Pending { ring: self, pause };
        let connected = self.connect().await;
        let next = match &connected {
            Ok(client) => {
                self.count(|s| s.connects += 1);
                self.ask_signing(client);
                Link::Up(Rc::clone(client))
            }
            Err(_) => Link::Down {
                retry_at: rt::now() + pause,
                pause: (pause * 2).min(self.inner.settings.retry_max),
            },
        };
        *self.inner.link.borrow_mut() = next;
        drop(pending);
        connected
    }

    fn ask_signing(&self, client: &Rc<Client>) {
        let (ring, client) = (self.clone(), Rc::clone(client));
        rt::spawn(async move {
            let deadline = ring.inner.settings.deadline;
            let answer = client.call_within(&Request::Signing, deadline).await;
            if let Ok(Answer::Signing { places }) = answer {
                ring.inner.signing.set(usize::try_from(places).ok());
            }
        });
    }

    async fn join(&self) -> Result<Rc<Client>, Error> {
        let (joined, mut connected) = rt::channel();
        self.inner.joining.borrow_mut().push(joined);
        let settings = self.inner.settings;
        let _ = rt::timeout(settings.deadline * 2 + settings.retry, connected.recv()).await;
        if self.failed() {
            return Err(Error::Failed);
        }
        match &*self.inner.link.borrow() {
            Link::Up(client) if !client.is_closed() => Ok(Rc::clone(client)),
            _ => Err(Error::Closed),
        }
    }

    async fn connect(&self) -> Result<Rc<Client>, Error> {
        let settings = self.inner.settings;
        let client = rt::timeout(settings.deadline, (self.inner.connect)())
            .await
            .map_err(|_| Error::Timeout)??;
        let hello = Request::Hello {
            node: settings.node,
        };
        let asked = wall_day();
        let answer = client.call_within(&hello, settings.deadline).await;
        if self.failed() {
            client.close();
            return Err(Error::Failed);
        }
        let Ok(Answer::Hello {
            day,
            naming,
            ids,
            version,
            system,
            system_hash,
        }) = answer
        else {
            client.close();
            return Err(answer.err().unwrap_or(Error::Bad));
        };
        let changed = {
            let mut known = self.inner.naming.borrow_mut();
            if let Some((key, known_ids, _)) = known.as_ref() {
                !(*key == naming && *known_ids == ids)
            } else {
                let ret = match Secret::random() {
                    Ok(ret) => ret,
                    Err(error) => {
                        client.close();
                        return Err(Error::Crypto(error));
                    }
                };
                let system = TenantKeys::new(SYSTEM, 0, &system, version, system_hash, ret);
                *known = Some((naming, ids, system));
                false
            }
        };
        if changed {
            self.inner.group.0.store(true, Ordering::SeqCst);
            client.close();
            self.adopt();
            return Err(Error::Changed);
        }
        self.saw_day(day, asked);
        Ok(Rc::new(client))
    }

    fn drop_link(&self, client: &Rc<Client>) {
        let mut link = self.inner.link.borrow_mut();
        if matches!(&*link, Link::Up(current) if Rc::ptr_eq(current, client)) {
            client.close();
            *link = Link::Down {
                retry_at: rt::now(),
                pause: self.inner.settings.retry,
            };
            self.count(|s| s.drops += 1);
        }
    }

    fn saw_day(&self, day: u32, asked: u32) {
        if day >= self.inner.day.get() {
            self.inner.day.set(day);
            self.inner.day_seen.set(asked);
        }
    }

    fn count(&self, change: impl FnOnce(&mut RingStats)) {
        let mut stats = self.inner.stats.get();
        change(&mut stats);
        self.inner.stats.set(stats);
    }
}
