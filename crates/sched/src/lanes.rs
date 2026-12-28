use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Range;

use spool::MessageId;

use crate::memory::share;

pub type QueueId = u32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub active: u32,
    pub queue: u32,
    pub batch: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            active: 20_000,
            queue: 100,
            batch: 100,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub message: MessageId,
    pub recipients: Vec<Range<u32>>,
    pub forced: bool,
}

impl Entry {
    fn count(&self) -> u32 {
        self.recipients.iter().map(|r| r.end - r.start).sum()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Waiting {
    pub recipients: u64,
    pub in_flight: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Take {
    pub queue: QueueId,
    pub tenant: u32,
    pub count: u32,
    pub entries: Vec<Entry>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    Idle,
    Timer(u64),
    Ring,
    Parked,
}

struct Queue {
    tenant: u32,
    entries: BTreeMap<(u64, u64), Entry>,
    in_flight: u32,
    place: Place,
}

impl Queue {
    fn head(&self) -> Option<u64> {
        self.entries.first_key_value().map(|((due, _), _)| *due)
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Turn {
    #[default]
    None,
    Ring,
    Held,
}

#[derive(Default)]
struct Tenant {
    due: VecDeque<QueueId>,
    queues: BTreeSet<QueueId>,
    turn: Turn,
    recipients: u64,
    in_flight: u32,
}

pub struct Lanes {
    limits: Limits,
    queues: BTreeMap<QueueId, Queue>,
    timers: BTreeSet<(u64, QueueId)>,
    ring: VecDeque<u32>,
    held: BTreeSet<(u32, u32)>,
    tenants: BTreeMap<u32, Tenant>,
    seq: u64,
    active: u32,
    recipients: u64,
}

impl Lanes {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            queues: BTreeMap::new(),
            timers: BTreeSet::new(),
            ring: VecDeque::new(),
            held: BTreeSet::new(),
            tenants: BTreeMap::new(),
            seq: 0,
            active: 0,
            recipients: 0,
        }
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    pub fn active(&self) -> u32 {
        self.active
    }

    pub fn recipients(&self) -> u64 {
        self.recipients
    }

    pub fn tenant_recipients(&self, tenant: u32) -> u64 {
        self.tenants.get(&tenant).map_or(0, |t| t.recipients)
    }

    pub fn entries(&self) -> usize {
        self.queues.values().map(|q| q.entries.len()).sum()
    }

    pub fn queues(&self, tenant: u32) -> Vec<QueueId> {
        self.tenants
            .get(&tenant)
            .map(|t| t.queues.iter().copied().collect())
            .unwrap_or_default()
    }

    pub fn deadline(&self) -> Option<u64> {
        self.timers.first().map(|(due, _)| *due)
    }

    pub fn enqueue(&mut self, queue: QueueId, tenant: u32, entry: Entry, due: u64, now: u64) {
        let count = entry.count();
        if count == 0 {
            return;
        }
        let seq = self.next_seq();
        self.recipients += u64::from(count);
        let state = self.queues.entry(queue).or_insert_with(|| Queue {
            tenant,
            entries: BTreeMap::new(),
            in_flight: 0,
            place: Place::Idle,
        });
        state.entries.insert((due, seq), entry);
        let tenant = self.tenants.entry(state.tenant).or_default();
        tenant.queues.insert(queue);
        tenant.recipients += u64::from(count);
        match state.place {
            Place::Timer(at) if due < at => {
                self.timers.remove(&(at, queue));
                self.place(queue, now);
            }
            Place::Idle => self.place(queue, now),
            _ => {}
        }
    }

    pub fn next(&mut self, now: u64) -> Option<Take> {
        while let Some(&(due, queue)) = self.timers.first() {
            if due > now {
                break;
            }
            self.timers.pop_first();
            self.place(queue, now);
        }
        while self.active < self.limits.active {
            let (tenant_id, room) = self.turn()?;
            let tenant = self.tenants.get_mut(&tenant_id).expect("tenant in turn");
            let Some(queue) = tenant.due.pop_front() else {
                continue;
            };
            if !tenant.due.is_empty() {
                tenant.turn = Turn::Ring;
                self.ring.push_back(tenant_id);
            }
            let take = self.take(queue, now, room);
            self.place(queue, now);
            if let Some(take) = take {
                return Some(take);
            }
        }
        None
    }

    fn turn(&mut self) -> Option<(u32, u32)> {
        let free = self.limits.active - self.active;
        if let Some(&(in_flight, tenant_id)) = self.held.first() {
            let room = room(free, in_flight);
            if room > 0 {
                self.held.pop_first();
                self.set_turn(tenant_id, Turn::None);
                return Some((tenant_id, room));
            }
        }
        while let Some(tenant_id) = self.ring.pop_front() {
            let in_flight = self.tenants.get(&tenant_id).map_or(0, |t| t.in_flight);
            let room = room(free, in_flight);
            if room > 0 {
                self.set_turn(tenant_id, Turn::None);
                return Some((tenant_id, room));
            }
            self.held.insert((in_flight, tenant_id));
            self.set_turn(tenant_id, Turn::Held);
        }
        None
    }

    fn set_turn(&mut self, tenant_id: u32, turn: Turn) {
        if let Some(tenant) = self.tenants.get_mut(&tenant_id) {
            tenant.turn = turn;
        }
    }

    pub fn done(&mut self, queue: QueueId, count: u32, now: u64) {
        self.active -= count;
        let Some(state) = self.queues.get_mut(&queue) else {
            return;
        };
        state.in_flight -= count;
        let tenant_id = state.tenant;
        let tenant = self.tenants.get_mut(&tenant_id).expect("tenant of queue");
        let before = tenant.in_flight;
        tenant.in_flight -= count;
        if tenant.turn == Turn::Held {
            self.held.remove(&(before, tenant_id));
            self.held.insert((tenant.in_flight, tenant_id));
        }
        if matches!(state.place, Place::Parked | Place::Idle) {
            self.place(queue, now);
        }
    }

    pub fn waiting(&self, queue: QueueId, tenant: u32) -> Option<Waiting> {
        let state = self.queues.get(&queue).filter(|q| q.tenant == tenant)?;
        Some(Waiting {
            recipients: state.entries.values().map(|e| u64::from(e.count())).sum(),
            in_flight: state.in_flight,
        })
    }

    pub fn retry_queue(&mut self, queue: QueueId, tenant: u32, now: u64) -> bool {
        if self.queues.get(&queue).is_none_or(|q| q.tenant != tenant) {
            return false;
        }
        self.retry_now(queue, now);
        true
    }

    pub fn retry_now(&mut self, queue: QueueId, now: u64) {
        let Some(state) = self.queues.get_mut(&queue) else {
            return;
        };
        let entries = std::mem::take(&mut state.entries);
        for (_, mut entry) in entries {
            entry.forced = true;
            self.seq += 1;
            let seq = self.seq;
            let state = self.queues.get_mut(&queue).expect("queue");
            state.entries.insert((now, seq), entry);
        }
        let state = self.queues.get_mut(&queue).expect("queue");
        if let Place::Timer(at) = state.place {
            self.timers.remove(&(at, queue));
            self.place(queue, now);
        }
    }

    pub fn retry_tenant(&mut self, tenant: u32, now: u64) {
        for queue in self.queues(tenant) {
            self.retry_now(queue, now);
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    fn take(&mut self, queue: QueueId, now: u64, room: u32) -> Option<Take> {
        let limits = self.limits;
        let state = self.queues.get_mut(&queue)?;
        let mut want = limits
            .batch
            .min(limits.queue.saturating_sub(state.in_flight))
            .min(room);
        let mut entries = Vec::new();
        let mut count = 0;
        while want > 0 {
            let Some(mut first) = state.entries.first_entry() else {
                break;
            };
            if first.key().0 > now {
                break;
            }
            let entry = first.get_mut();
            let taken = split(&mut entry.recipients, want);
            let n: u32 = taken.iter().map(|r| r.end - r.start).sum();
            let message = entry.message;
            let forced = entry.forced;
            if entry.recipients.is_empty() {
                first.remove();
            }
            want -= n;
            count += n;
            entries.push(Entry {
                message,
                recipients: taken,
                forced,
            });
        }
        if count == 0 {
            return None;
        }
        state.in_flight += count;
        self.active += count;
        self.recipients -= u64::from(count);
        if let Some(tenant) = self.tenants.get_mut(&state.tenant) {
            tenant.recipients -= u64::from(count);
            tenant.in_flight += count;
        }
        Some(Take {
            queue,
            tenant: state.tenant,
            count,
            entries,
        })
    }

    fn place(&mut self, queue: QueueId, now: u64) {
        let Some(state) = self.queues.get_mut(&queue) else {
            return;
        };
        let place = match state.head() {
            None => Place::Idle,
            Some(_) if state.in_flight >= self.limits.queue => Place::Parked,
            Some(due) if due <= now => Place::Ring,
            Some(due) => Place::Timer(due),
        };
        state.place = place;
        let tenant_id = state.tenant;
        match place {
            Place::Idle if state.in_flight == 0 => {
                self.queues.remove(&queue);
                if let Some(tenant) = self.tenants.get_mut(&tenant_id) {
                    tenant.queues.remove(&queue);
                    if tenant.queues.is_empty() && tenant.turn == Turn::None {
                        self.tenants.remove(&tenant_id);
                    }
                }
            }
            Place::Ring => {
                let tenant = self.tenants.entry(tenant_id).or_default();
                tenant.due.push_back(queue);
                if tenant.turn == Turn::None {
                    tenant.turn = Turn::Ring;
                    self.ring.push_back(tenant_id);
                }
            }
            Place::Timer(due) => {
                self.timers.insert((due, queue));
            }
            Place::Idle | Place::Parked => {}
        }
    }
}

fn room(free: u32, in_flight: u32) -> u32 {
    u32::try_from(share(u64::from(free), u64::from(in_flight))).unwrap_or(free)
}

fn split(ranges: &mut Vec<Range<u32>>, want: u32) -> Vec<Range<u32>> {
    let mut taken = Vec::new();
    let mut left = want;
    let mut used = 0;
    for range in ranges.iter_mut() {
        if left == 0 {
            break;
        }
        let len = range.end - range.start;
        if len <= left {
            taken.push(range.clone());
            left -= len;
            used += 1;
        } else {
            taken.push(range.start..range.start + left);
            range.start += left;
            left = 0;
        }
    }
    ranges.drain(..used);
    taken
}

pub fn ranges(recipients: impl IntoIterator<Item = u32>) -> Vec<Range<u32>> {
    let mut out: Vec<Range<u32>> = Vec::new();
    for r in recipients {
        match out.last_mut() {
            Some(last) if last.end == r => last.end += 1,
            _ => out.push(r..r + 1),
        }
    }
    out
}
