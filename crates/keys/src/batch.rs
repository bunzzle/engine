use std::collections::HashMap;
use std::rc::Rc;
use std::time::Duration;

use crypto::{BatchKey, Secret, WRAP, seal_batch};
use rt::Instant;

use crate::Working;
use crate::cache::{Cache, CacheStats};

const SWEEP: Duration = Duration::from_secs(1);

pub struct Batch {
    pub id: u64,
    pub tenant: u32,
    pub generation: u32,
    pub day: u32,
    pub shard: u16,
    pub wrap: [u8; WRAP],
    pub key: Rc<BatchKey>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchSettings {
    pub seals: u32,
    pub age: Duration,
    pub cache: usize,
}

impl Default for BatchSettings {
    fn default() -> Self {
        Self {
            seals: 1_024,
            age: Duration::from_secs(60),
            cache: 65_536,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BatchStats {
    pub created: u64,
    pub full: u64,
    pub aged: u64,
    pub day: u64,
    pub mismatched: u64,
    pub floors_evicted: u64,
    pub cache: CacheStats,
}

struct Opened {
    batch: Rc<Batch>,
    seals: u32,
    since: Instant,
}

#[derive(Clone)]
struct Cached {
    tenant: u32,
    generation: u32,
    day: u32,
    key: Rc<BatchKey>,
}

pub struct Batches {
    settings: BatchSettings,
    next_sweep: Option<Instant>,
    floors: Cache<(u32, u32), u32>,
    max_evicted_floor: u32,
    open: HashMap<(u32, u32, u16), Opened>,
    cache: Cache<(u16, u64), Cached>,
    stats: BatchStats,
}

impl Batches {
    pub fn new(settings: BatchSettings) -> Self {
        Self {
            settings,
            next_sweep: None,
            floors: Cache::new(settings.cache),
            max_evicted_floor: 0,
            open: HashMap::new(),
            cache: Cache::new(settings.cache),
            stats: BatchStats::default(),
        }
    }

    pub fn stats(&self) -> BatchStats {
        BatchStats {
            cache: self.cache.stats(),
            floors_evicted: self.floors.stats().evicted,
            ..self.stats
        }
    }

    pub fn open_count(&self) -> usize {
        self.open.len()
    }

    pub fn floor_count(&self) -> usize {
        self.floors.len()
    }

    pub fn seal(
        &mut self,
        working: &Working,
        shard: u16,
        first: u64,
        now: Instant,
    ) -> Result<Rc<Batch>, crypto::Error> {
        if self.next_sweep.is_none_or(|next| now >= next) {
            self.sweep(now);
        }
        let (tenant, generation) = (working.keys.tenant(), working.keys.generation());
        self.advance(tenant, generation, working.oldest);
        let slot = (tenant, generation, shard);
        if let Some(opened) = self.open.get_mut(&slot) {
            if now.saturating_duration_since(opened.since) >= self.settings.age {
                self.stats.aged += 1;
            } else if opened.batch.day != working.day {
                self.stats.day += 1;
            } else if opened.seals >= self.settings.seals {
                self.stats.full += 1;
            } else {
                opened.seals += 1;
                return Ok(Rc::clone(&opened.batch));
            }
        }
        let secret = Secret::<32>::random()?;
        let wrap = seal_batch(
            &working.today,
            tenant,
            generation,
            working.day,
            shard,
            first,
            &secret,
        )?;
        let batch = Rc::new(Batch {
            id: first,
            tenant,
            generation,
            day: working.day,
            shard,
            wrap: wrap.encode(),
            key: Rc::new(BatchKey::new(&secret)),
        });
        self.remember(
            tenant,
            generation,
            shard,
            first,
            working.day,
            Rc::clone(&batch.key),
        );
        if self.settings.cache != 0 {
            self.open.insert(
                slot,
                Opened {
                    batch: Rc::clone(&batch),
                    seals: 1,
                    since: now,
                },
            );
        }
        self.stats.created += 1;
        Ok(batch)
    }

    pub fn cached(
        &mut self,
        tenant: u32,
        generation: u32,
        shard: u16,
        id: u64,
    ) -> Option<Rc<BatchKey>> {
        let floor = self.floor(tenant, generation);
        if let Some(opened) = self.open.get(&(tenant, generation, shard))
            && opened.batch.id == id
        {
            return (opened.batch.day >= floor).then(|| Rc::clone(&opened.batch.key));
        }
        let found = self.cache.get(&(shard, id))?;
        if (found.tenant, found.generation) != (tenant, generation) {
            self.stats.mismatched += 1;
            return None;
        }
        if found.day < floor {
            self.cache.remove(&(shard, id));
            return None;
        }
        Some(found.key)
    }

    pub fn remember(
        &mut self,
        tenant: u32,
        generation: u32,
        shard: u16,
        id: u64,
        day: u32,
        key: Rc<BatchKey>,
    ) {
        if let Some(held) = self.cache.peek(&(shard, id))
            && (held.tenant, held.generation) != (tenant, generation)
        {
            self.stats.mismatched += 1;
            return;
        }
        if self.settings.cache == 0 || day < self.floor(tenant, generation) {
            return;
        }
        self.cache.put(
            (shard, id),
            Cached {
                tenant,
                generation,
                day,
                key,
            },
        );
    }

    fn floor(&mut self, tenant: u32, generation: u32) -> u32 {
        self.floors
            .get(&(tenant, generation))
            .unwrap_or(self.max_evicted_floor)
    }

    pub fn advance(&mut self, tenant: u32, generation: u32, oldest: u32) {
        if self.settings.cache == 0 {
            return;
        }
        let owner = (tenant, generation);
        let previous = self.floors.get(&owner);
        let oldest = oldest.max(previous.unwrap_or(self.max_evicted_floor));
        if previous == Some(oldest) {
            return;
        }
        if let Some(((tenant, generation), floor)) = self.floors.put_with_eviction(owner, oldest) {
            self.max_evicted_floor = self.max_evicted_floor.max(floor);
            self.drop_keys(tenant, generation);
        }
    }

    pub fn sweep(&mut self, now: Instant) {
        self.next_sweep = Some(now + SWEEP);
        let age = self.settings.age;
        let mut closed = Vec::new();
        self.open.retain(|_, opened| {
            let young = now.saturating_duration_since(opened.since) < age;
            if !young {
                closed.push(Rc::clone(&opened.batch));
            }
            young
        });
        self.stats.aged += closed.len() as u64;
        for batch in closed {
            self.remember(
                batch.tenant,
                batch.generation,
                batch.shard,
                batch.id,
                batch.day,
                Rc::clone(&batch.key),
            );
        }
    }

    pub fn clear(&mut self) {
        self.open.clear();
        self.cache.clear();
    }

    pub fn forget(&mut self, tenant: u32, generation: u32) {
        self.floors.remove(&(tenant, generation));
        self.drop_keys(tenant, generation);
    }

    fn drop_keys(&mut self, tenant: u32, generation: u32) {
        self.open
            .retain(|&(t, g, _), _| (t, g) != (tenant, generation));
        self.cache
            .retain(|_, cached| (cached.tenant, cached.generation) != (tenant, generation));
    }
}
