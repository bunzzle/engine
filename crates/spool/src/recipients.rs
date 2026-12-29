use std::collections::{BTreeMap, BTreeSet};
use std::mem;

use rt::{Sender, channel, spawn};
use store::{
    Batch, Change, Delivery, HEAD_ITEM, INDEX_SIZE, IndexRecord, Keeper, MAX_PAYLOAD, Op, fits,
    record_size,
};

use crate::error::Error;
use crate::intake::{Closed, MessageId, Spool};
use crate::items::{HeadClear, STATE_BASE, STATE_CLEAR, Stamp, StateClear, state_item};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Ready,
    Deferred,
    Delivered,
    Failed,
}

impl Status {
    fn code(self) -> u8 {
        match self {
            Self::Ready => 0,
            Self::Deferred => 1,
            Self::Delivered => 2,
            Self::Failed => 3,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Deferred),
            2 => Some(Self::Delivered),
            3 => Some(Self::Failed),
            _ => None,
        }
    }

    pub fn is_final(self) -> bool {
        matches!(self, Self::Delivered | Self::Failed)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recipient {
    pub status: Status,
    pub attempts: u16,
    pub due: u64,
    pub class: u8,
    pub notified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct States {
    pub total: u32,
    pub done: bool,
    pub recipients: Vec<(u32, Recipient)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Deferred { due: u64, class: u8, notified: bool },
    Delivered,
    Failed,
}

impl Outcome {
    fn is_final(self) -> bool {
        !matches!(self, Self::Deferred { .. })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub stamp: Stamp,
    pub sealed: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub recipient: u32,
    pub record: IndexRecord,
    pub search: Vec<IndexRecord>,
    pub stamp: Stamp,
    pub carried: u32,
}

impl Event {
    pub fn records(&self) -> usize {
        1 + self.search.len()
    }

    fn all(&self) -> impl Iterator<Item = &IndexRecord> {
        std::iter::once(&self.record).chain(&self.search)
    }

    fn bytes(&self) -> u64 {
        self.all()
            .map(|r| record_size(r.encode().len()) as u64)
            .sum()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EventStats {
    pub lost: u64,
    pub busy_event: u64,
    pub busy_search: u64,
    pub refused: u64,
    pub search_skipped: u64,
}

#[derive(Clone, Copy, Default)]
struct Units {
    events: u32,
    skipped: u32,
}

impl Units {
    fn add(&mut self, event: &Event) {
        self.events = self.events.saturating_add(1);
        if event.search.is_empty() {
            self.skipped = self.skipped.saturating_add(1);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub recipient: u32,
    pub outcome: Outcome,
    pub reply: Option<Reply>,
    pub event: Option<Event>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Done {
    Kept,
    Dropped,
}

type Waiter = Sender<Result<Done, Error>>;

struct Call {
    reports: Vec<Report>,
    waiter: Waiter,
}

struct Entry {
    tenant: u32,
    day: u32,
    recipients: u32,
    ready: u64,
    expiry: u64,
    finals: u32,
    states: BTreeMap<u32, Recipient>,
    claimed: BTreeSet<u32>,
    reported: BTreeSet<u32>,
    pending: Vec<Call>,
    ending: Vec<Waiter>,
    closing: Vec<Event>,
    flushing: bool,
    dropping: bool,
}

impl Entry {
    fn new(tenant: u32, head: &HeadClear, expiry: u64) -> Self {
        Self {
            tenant,
            day: head.day,
            recipients: head.recipients,
            ready: head.accepted.max(head.not_before),
            expiry,
            finals: 0,
            states: BTreeMap::new(),
            claimed: BTreeSet::new(),
            reported: BTreeSet::new(),
            pending: Vec::new(),
            ending: Vec::new(),
            closing: Vec::new(),
            flushing: false,
            dropping: false,
        }
    }

    fn recipient(&self, recipient: u32) -> Option<Recipient> {
        if recipient >= self.recipients {
            return None;
        }
        Some(self.states.get(&recipient).copied().unwrap_or(Recipient {
            status: Status::Ready,
            attempts: 0,
            due: self.ready,
            class: 0,
            notified: false,
        }))
    }

    fn take_closing(
        &mut self,
        finished: &BTreeSet<u32>,
        events: &mut Vec<IndexRecord>,
        units: &mut Units,
        room: impl Fn(usize, u64) -> bool,
    ) -> u32 {
        let mut lost = 0u32;
        let (mut records, mut bytes) = (0, 0);
        for event in mem::take(&mut self.closing) {
            let open = !finished.contains(&event.recipient)
                && self
                    .recipient(event.recipient)
                    .is_some_and(|state| !state.status.is_final());
            if !open {
                continue;
            }
            let size = event.bytes();
            if room(records + event.records(), bytes + size) {
                records += event.records();
                bytes += size;
                units.add(&event);
                events.push(event.record);
                events.extend(event.search);
            } else {
                lost = lost.saturating_add(1);
            }
        }
        lost
    }

    fn answered(&mut self, calls: &[Call], saved: bool) {
        for report in calls.iter().flat_map(|c| c.reports.iter()) {
            self.reported.remove(&report.recipient);
            if saved {
                self.claimed.remove(&report.recipient);
            }
        }
    }

    fn next(&self, report: &Report) -> Recipient {
        let current = self.recipient(report.recipient).expect("claimed recipient");
        let attempts = current.attempts.saturating_add(1);
        let (status, due, class, notified) = match report.outcome {
            Outcome::Deferred {
                due,
                class,
                notified,
            } => (Status::Deferred, due, class, notified),
            Outcome::Delivered => (Status::Delivered, 0, current.class, current.notified),
            Outcome::Failed => (Status::Failed, 0, current.class, current.notified),
        };
        Recipient {
            status,
            attempts,
            due,
            class,
            notified,
        }
    }
}

struct Merge {
    batch: Batch,
    events: Vec<IndexRecord>,
    units: Units,
    carried: u32,
    lost: u32,
    calls: Vec<Call>,
    ending: Vec<Waiter>,
    completing: bool,
}

#[derive(Default)]
pub(crate) struct Table {
    messages: BTreeMap<(u16, u64), Entry>,
    expiries: BTreeSet<(u64, u16, u64)>,
    writes: BTreeMap<u16, u64>,
    open: BTreeMap<u32, u64>,
    days: BTreeMap<u32, u64>,
    lost: BTreeMap<u32, u32>,
    lost_total: u64,
    stats: EventStats,
}

impl Table {
    pub(crate) fn rebuild(keeper: &Keeper, shards: &[u16]) -> Result<Self, Error> {
        let mut table = Self::default();
        for &shard in shards {
            let state = keeper.state(shard).ok_or(store::Error::Invalid("owner"))?;
            for (key, item) in state.entries() {
                if store::is_control(key.message) {
                    continue;
                }
                if key.item == HEAD_ITEM {
                    let head = HeadClear::decode(&item.clear).ok_or(Error::State("head"))?;
                    let entry = Entry::new(item.tenant, &head, item.delivery.due);
                    table
                        .expiries
                        .insert((item.delivery.due, shard, key.message));
                    table.messages.insert((shard, key.message), entry);
                    continue;
                }
                if key.item < STATE_BASE {
                    continue;
                }
                let entry = table
                    .messages
                    .get_mut(&(shard, key.message))
                    .ok_or(Error::State("state without head"))?;
                let recipient = key.item - STATE_BASE;
                let status = Status::from_code(item.delivery.status);
                let clear = StateClear::decode(&item.clear);
                let (Some(status), Some(clear)) = (status, clear) else {
                    return Err(Error::State("state"));
                };
                if recipient >= entry.recipients {
                    return Err(Error::State("state"));
                }
                if status.is_final() {
                    entry.finals += 1;
                }
                entry.states.insert(
                    recipient,
                    Recipient {
                        status,
                        attempts: item.delivery.attempts,
                        due: item.delivery.due,
                        class: clear.class,
                        notified: clear.notified,
                    },
                );
            }
        }
        for entry in table.messages.values() {
            *table.open.entry(entry.tenant).or_default() +=
                u64::from(entry.recipients - entry.finals);
            *table.days.entry(entry.day).or_default() += 1;
        }
        Ok(table)
    }

    pub(crate) fn insert(
        &mut self,
        shard: u16,
        message: u64,
        tenant: u32,
        head: &HeadClear,
        expiry: u64,
    ) {
        self.expiries.insert((expiry, shard, message));
        *self.open.entry(tenant).or_default() += u64::from(head.recipients);
        *self.days.entry(head.day).or_default() += 1;
        self.messages
            .insert((shard, message), Entry::new(tenant, head, expiry));
    }

    fn remove(&mut self, key: (u16, u64)) -> Option<Closed> {
        let entry = self.messages.remove(&key)?;
        self.expiries.remove(&(entry.expiry, key.0, key.1));
        if let Some(count) = self.days.get_mut(&entry.day) {
            *count -= 1;
            if *count == 0 {
                self.days.remove(&entry.day);
            }
        }
        let open = u64::from(entry.recipients - entry.finals);
        self.close(entry.tenant, open);
        Some(Closed {
            tenant: entry.tenant,
            open,
            gone: Some(entry.recipients),
        })
    }

    fn close(&mut self, tenant: u32, closed: u64) -> Option<Closed> {
        if let Some(open) = self.open.get_mut(&tenant) {
            *open = open.saturating_sub(closed);
            if *open == 0 {
                self.open.remove(&tenant);
            }
        }
        (closed > 0).then_some(Closed {
            tenant,
            open: closed,
            gone: None,
        })
    }

    pub(crate) fn kept(&self) -> Vec<(u32, u64, u64)> {
        let mut kept: BTreeMap<u32, (u64, u64)> = BTreeMap::new();
        for entry in self.messages.values() {
            let (messages, recipients) = kept.entry(entry.tenant).or_default();
            *messages += 1;
            *recipients += u64::from(entry.recipients);
        }
        kept.into_iter().map(|(t, (m, r))| (t, m, r)).collect()
    }

    pub(crate) fn counts(&self) -> Vec<(u32, u64)> {
        self.open.iter().map(|(t, n)| (*t, *n)).collect()
    }

    pub(crate) fn open(&self) -> impl Iterator<Item = (u16, u64, u32, Vec<(u32, Recipient)>)> + '_ {
        self.messages.iter().filter_map(|(&(shard, key), entry)| {
            let open: Vec<(u32, Recipient)> = (0..entry.recipients)
                .filter_map(|r| entry.recipient(r).map(|state| (r, state)))
                .filter(|(_, state)| !state.status.is_final())
                .collect();
            (!open.is_empty()).then_some((shard, key, entry.tenant, open))
        })
    }
}

fn event_records(reports: &[Report]) -> usize {
    reports
        .iter()
        .filter_map(|r| r.event.as_ref())
        .map(Event::records)
        .sum()
}

fn state_bytes(report: &Report) -> usize {
    let sealed = report.reply.as_ref().map_or(0, |r| r.sealed.len());
    let event = report
        .event
        .as_ref()
        .map_or(0, |e| usize::try_from(e.bytes()).unwrap_or(usize::MAX));
    record_size(INDEX_SIZE + STATE_CLEAR + sealed) + event
}

impl Spool {
    pub fn take_lost(&self, tenant: u32) -> u32 {
        self.inner
            .table
            .borrow_mut()
            .lost
            .remove(&tenant)
            .unwrap_or(0)
    }

    pub fn lost_events(&self) -> u64 {
        self.inner.table.borrow().lost_total
    }

    pub fn event_stats(&self) -> EventStats {
        let table = self.inner.table.borrow();
        EventStats {
            lost: table.lost_total,
            ..table.stats
        }
    }

    pub fn stamp(&self, shard: u16) -> Result<Stamp, Error> {
        let boot = self
            .inner
            .ids
            .borrow()
            .boot(shard)
            .ok_or(store::Error::Invalid("owner"))?;
        let mut table = self.inner.table.borrow_mut();
        let next = table.writes.entry(shard).or_default();
        let write = *next;
        *next += 1;
        Ok(Stamp { boot, write })
    }

    pub fn recipient(&self, id: MessageId, recipient: u32) -> Option<Recipient> {
        let table = self.inner.table.borrow();
        table
            .messages
            .get(&(id.shard, id.key))?
            .recipient(recipient)
    }

    pub fn states(&self, tenant: u32, id: MessageId, from: u32, limit: u32) -> Option<States> {
        if id.node != self.inner.node {
            return None;
        }
        let table = self.inner.table.borrow();
        let entry = table
            .messages
            .get(&(id.shard, id.key))
            .filter(|entry| entry.tenant == tenant)?;
        let end = from.saturating_add(limit).min(entry.recipients);
        Some(States {
            total: entry.recipients,
            done: entry.finals >= entry.recipients,
            recipients: (from..end)
                .filter_map(|r| entry.recipient(r).map(|state| (r, state)))
                .collect(),
        })
    }

    pub fn oldest_day(&self) -> Option<u32> {
        self.inner.table.borrow().days.keys().next().copied()
    }

    pub fn messages(&self) -> Vec<MessageId> {
        let table = self.inner.table.borrow();
        table
            .messages
            .keys()
            .map(|&(shard, key)| self.message_id(shard, key))
            .collect()
    }

    pub fn messages_of(&self, tenant: u32) -> Vec<MessageId> {
        let table = self.inner.table.borrow();
        table
            .messages
            .iter()
            .filter(|(_, entry)| entry.tenant == tenant)
            .map(|(&(shard, key), _)| self.message_id(shard, key))
            .collect()
    }

    pub fn expired(&self, now: u64) -> Vec<MessageId> {
        let table = self.inner.table.borrow();
        table
            .expiries
            .iter()
            .take_while(|(expiry, _, _)| *expiry <= now)
            .map(|&(_, shard, key)| self.message_id(shard, key))
            .collect()
    }

    pub fn next_expiry(&self, after: u64) -> Option<u64> {
        let table = self.inner.table.borrow();
        let start = after.checked_add(1)?;
        table
            .expiries
            .range((start, 0, 0)..)
            .next()
            .map(|(expiry, _, _)| *expiry)
    }

    fn message_id(&self, shard: u16, key: u64) -> MessageId {
        MessageId {
            node: self.inner.node,
            shard,
            key,
        }
    }

    pub fn claim(&self, id: MessageId, recipient: u32) -> Result<Recipient, Error> {
        let mut table = self.inner.table.borrow_mut();
        let entry = table
            .messages
            .get_mut(&(id.shard, id.key))
            .ok_or(Error::State("message"))?;
        if !entry.ending.is_empty() || entry.dropping {
            return Err(Error::State("ending"));
        }
        let current = entry
            .recipient(recipient)
            .ok_or(Error::State("recipient"))?;
        if current.status.is_final() {
            return Err(Error::State("final"));
        }
        if !entry.claimed.insert(recipient) {
            return Err(Error::State("claimed"));
        }
        Ok(current)
    }

    pub fn release(&self, id: MessageId, recipients: &[u32]) {
        let mut table = self.inner.table.borrow_mut();
        let Some(entry) = table.messages.get_mut(&(id.shard, id.key)) else {
            return;
        };
        for r in recipients {
            if !entry.reported.contains(r) {
                entry.claimed.remove(r);
            }
        }
        if !entry.ending.is_empty() {
            self.start(entry, id);
        }
    }

    pub async fn report(&self, id: MessageId, reports: Vec<Report>) -> Result<Done, Error> {
        let (waiter, mut answer) = channel();
        let admitted = self.admit(id, &reports);
        match admitted {
            Err(error) => {
                self.lose(&reports);
                return Err(error);
            }
            Ok(seen) => {
                let mut table = self.inner.table.borrow_mut();
                let entry = table
                    .messages
                    .get_mut(&(id.shard, id.key))
                    .expect("admitted message");
                entry.reported.extend(seen);
                entry.pending.push(Call { reports, waiter });
                self.start(entry, id);
            }
        }
        answer
            .recv()
            .await
            .unwrap_or(Err(Error::Store(store::Error::Failed)))
    }

    fn admit(&self, id: MessageId, reports: &[Report]) -> Result<BTreeSet<u32>, Error> {
        let table = self.inner.table.borrow();
        let written = table.writes.get(&id.shard).copied().unwrap_or(0);
        let entry = table
            .messages
            .get(&(id.shard, id.key))
            .ok_or(Error::State("message"))?;
        let mut seen = BTreeSet::new();
        for report in reports {
            let r = report.recipient;
            if !seen.insert(r) || !entry.claimed.contains(&r) || entry.reported.contains(&r) {
                return Err(Error::State("not claimed"));
            }
            let late = |stamp: Stamp| stamp.write >= written;
            if report.reply.as_ref().is_some_and(|r| late(r.stamp))
                || report.event.as_ref().is_some_and(|e| late(e.stamp))
            {
                return Err(Error::State("stamp"));
            }
        }
        let bytes: usize = reports.iter().map(state_bytes).sum();
        let large = reports.iter().any(|report| {
            let sealed = report.reply.as_ref().map_or(0, |r| r.sealed.len());
            INDEX_SIZE + STATE_CLEAR + sealed > MAX_PAYLOAD
        });
        let events = event_records(reports);
        if reports.is_empty()
            || large
            || bytes as u64 > self.inner.region_size
            || !fits(1, 1, reports.len() + events, reports.len())
        {
            return Err(Error::Limit("report"));
        }
        Ok(seen)
    }

    fn lose(&self, reports: &[Report]) {
        let mut table = self.inner.table.borrow_mut();
        for event in reports.iter().filter_map(|r| r.event.as_ref()) {
            let tenant = event.record.write(0).tenant;
            let count = table.lost.entry(tenant).or_default();
            *count = count.saturating_add(event.carried).saturating_add(1);
            table.lost_total += 1;
        }
    }

    pub fn ending(&self, id: MessageId) -> bool {
        let table = self.inner.table.borrow();
        let entry = table.messages.get(&(id.shard, id.key));
        entry.is_some_and(|entry| !entry.ending.is_empty() || entry.dropping)
    }

    pub fn claimed(&self, id: MessageId) -> bool {
        let table = self.inner.table.borrow();
        let entry = table.messages.get(&(id.shard, id.key));
        entry.is_some_and(|entry| !entry.claimed.is_empty())
    }

    pub async fn cancel(&self, id: MessageId) -> Result<(), Error> {
        self.end(id, None, Vec::new()).await
    }

    pub async fn expire(&self, id: MessageId, now: u64) -> Result<(), Error> {
        self.end(id, Some(now), Vec::new()).await
    }

    pub async fn expire_with(
        &self,
        id: MessageId,
        now: u64,
        events: Vec<Event>,
    ) -> Result<(), Error> {
        self.end(id, Some(now), events).await
    }

    pub fn open_recipients(&self, id: MessageId) -> Vec<(u32, Recipient)> {
        let table = self.inner.table.borrow();
        let Some(entry) = table.messages.get(&(id.shard, id.key)) else {
            return Vec::new();
        };
        (0..entry.recipients)
            .filter_map(|r| entry.recipient(r).map(|state| (r, state)))
            .filter(|(_, state)| !state.status.is_final())
            .collect()
    }

    pub fn tenant(&self, id: MessageId) -> Option<u32> {
        let table = self.inner.table.borrow();
        table.messages.get(&(id.shard, id.key)).map(|e| e.tenant)
    }

    pub fn count_lost(&self, tenant: u32, lost: u32) {
        let mut table = self.inner.table.borrow_mut();
        let count = table.lost.entry(tenant).or_default();
        *count = count.saturating_add(lost);
        table.lost_total += u64::from(lost);
    }

    async fn end(&self, id: MessageId, now: Option<u64>, events: Vec<Event>) -> Result<(), Error> {
        let (waiter, mut answer) = channel();
        {
            let mut table = self.inner.table.borrow_mut();
            let entry = table
                .messages
                .get_mut(&(id.shard, id.key))
                .ok_or(Error::State("message"))?;
            if now.is_some_and(|now| entry.expiry > now) {
                return Err(Error::State("not expired"));
            }
            entry.closing.extend(events);
            entry.ending.push(waiter);
            self.start(entry, id);
        }
        match answer.recv().await {
            Some(Ok(_)) => Ok(()),
            Some(Err(e)) => Err(e),
            None => Err(Error::Store(store::Error::Failed)),
        }
    }

    fn start(&self, entry: &mut Entry, id: MessageId) {
        if entry.flushing {
            return;
        }
        entry.flushing = true;
        let spool = self.clone();
        drop(spawn(async move { spool.flush(id.shard, id.key).await }));
    }

    fn merge(&self, shard: u16, message: u64) -> Option<Merge> {
        let mut table = self.inner.table.borrow_mut();
        let entry = table.messages.get_mut(&(shard, message))?;
        let mut calls = Vec::new();
        let mut bytes = 0u64;
        let mut count = 0;
        let mut live = 0;
        while let Some(call) = entry.pending.first() {
            let more: u64 = call.reports.iter().map(|r| state_bytes(r) as u64).sum();
            let n = count + call.reports.len();
            let l = live + call.reports.len() + event_records(&call.reports);
            if !calls.is_empty() && (bytes + more > self.inner.region_size || !fits(1, 1, l, n)) {
                break;
            }
            bytes += more;
            count = n;
            live = l;
            calls.push(entry.pending.remove(0));
        }
        let ends = !entry.ending.is_empty() && entry.claimed.len() == count;
        if calls.is_empty() && !ends {
            entry.flushing = false;
            return None;
        }
        let reports = || calls.iter().flat_map(|c| c.reports.iter());
        let finals = reports().filter(|r| r.outcome.is_final()).count();
        let completing = ends || entry.finals as usize + finals == entry.recipients as usize;
        let ops = if completing {
            vec![Op {
                item: HEAD_ITEM,
                change: Change::Drop,
                clear: Vec::new(),
                bodies: Vec::new(),
                sealed: Vec::new(),
            }]
        } else {
            reports()
                .map(|report| {
                    let next = entry.next(report);
                    let reply = report.reply.as_ref();
                    let clear = StateClear {
                        class: next.class,
                        notified: next.notified,
                        stamp: reply.map(|r| r.stamp).unwrap_or_default(),
                    };
                    Op {
                        item: state_item(report.recipient),
                        change: Change::Put(Delivery {
                            status: next.status.code(),
                            attempts: next.attempts,
                            due: next.due,
                        }),
                        clear: clear.encode(),
                        bodies: Vec::new(),
                        sealed: reply.map(|r| r.sealed.clone()).unwrap_or_default(),
                    }
                })
                .collect()
        };
        entry.dropping = completing;
        let ending = if completing {
            mem::take(&mut entry.ending)
        } else {
            Vec::new()
        };
        let (mut units, mut carried) = (Units::default(), 0u32);
        let mut events: Vec<IndexRecord> = Vec::new();
        for event in reports().filter_map(|r| r.event.as_ref()) {
            units.add(event);
            carried = carried.saturating_add(event.carried);
            events.extend(event.all().cloned());
        }
        let lost = if completing {
            let finished: BTreeSet<u32> = reports()
                .filter(|r| r.outcome.is_final())
                .map(|r| r.recipient)
                .collect();
            let region = self.inner.region_size;
            entry.take_closing(&finished, &mut events, &mut units, |n, more| {
                fits(1, 1, live + n, count) && bytes + more <= region
            })
        } else {
            0
        };
        let batch = Batch {
            shard,
            message,
            tenant: entry.tenant,
            ops,
        };
        Some(Merge {
            batch,
            events,
            units,
            carried,
            lost,
            calls,
            ending,
            completing,
        })
    }

    async fn flush(&self, shard: u16, message: u64) {
        while let Some(merge) = self.merge(shard, message) {
            let tenant = merge.batch.tenant;
            let events = merge.units.events;
            let first = merge.events.first().map(|r| r.kind);
            let mut cause = None;
            let (result, kept) = if merge.events.is_empty() {
                (self.inner.changes.apply(merge.batch).await.map(drop), true)
            } else {
                let plain = merge.batch.clone();
                match self
                    .inner
                    .changes
                    .apply_indexed(merge.batch, shard, merge.events, true)
                    .await
                {
                    Ok(applied) => {
                        let kept = !applied.indexed.is_empty();
                        if !kept {
                            cause = Some(if applied.busy.is_some() && applied.busy == first {
                                Cause::BusyEvent
                            } else if applied.busy.is_some() {
                                Cause::BusySearch
                            } else {
                                Cause::Refused
                            });
                        }
                        (Ok(()), kept)
                    }
                    Err(store::Error::Invalid(_) | store::Error::CommitTooLarge) => {
                        cause = Some(Cause::Refused);
                        (self.inner.changes.apply(plain).await.map(drop), false)
                    }
                    Err(e) => (Err(e), false),
                }
            };
            let mut table = self.inner.table.borrow_mut();
            if result.is_ok() {
                let stats = &mut table.stats;
                let units = u64::from(events);
                match cause {
                    Some(Cause::BusyEvent) => stats.busy_event += units,
                    Some(Cause::BusySearch) => stats.busy_search += units,
                    Some(Cause::Refused) => stats.refused += units,
                    None => stats.search_skipped += u64::from(merge.units.skipped),
                }
            }
            let dropped = result.is_ok() && !kept;
            if dropped || merge.lost > 0 {
                let lost = if dropped { events } else { 0 }.saturating_add(merge.lost);
                let carried = if dropped { merge.carried } else { 0 };
                let count = table.lost.entry(tenant).or_default();
                *count = count.saturating_add(lost).saturating_add(carried);
                table.lost_total += u64::from(lost);
            }
            let key = (shard, message);
            let mut closed = None;
            let answer = match result {
                Ok(()) if merge.completing => {
                    closed = table.remove(key);
                    Ok(Done::Dropped)
                }
                Ok(()) => {
                    let entry = table.messages.get_mut(&key).expect("flushed message");
                    let mut finals = 0;
                    for report in merge.calls.iter().flat_map(|c| c.reports.iter()) {
                        let next = entry.next(report);
                        if next.status.is_final() {
                            entry.finals += 1;
                            finals += 1;
                        }
                        entry.states.insert(report.recipient, next);
                    }
                    let tenant = entry.tenant;
                    closed = table.close(tenant, finals);
                    Ok(Done::Kept)
                }
                Err(e) => Err(e),
            };
            if let Some(entry) = table.messages.get_mut(&key) {
                entry.dropping = false;
                entry.answered(&merge.calls, answer.is_ok());
            }
            drop(table);
            if let Some(closed) = closed {
                self.closed(closed);
            }
            let waiters = merge.calls.iter().map(|c| &c.waiter).chain(&merge.ending);
            for waiter in waiters {
                let _ = waiter.send(clone_answer(&answer));
            }
            if matches!(answer, Ok(Done::Dropped)) {
                return;
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Cause {
    BusyEvent,
    BusySearch,
    Refused,
}

fn clone_answer(answer: &Result<Done, store::Error>) -> Result<Done, Error> {
    match answer {
        Ok(done) => Ok(*done),
        Err(store::Error::Invalid(what)) => Err(Error::Store(store::Error::Invalid(what))),
        Err(store::Error::NotFound) => Err(Error::Store(store::Error::NotFound)),
        Err(store::Error::Reserve) => Err(Error::Store(store::Error::Reserve)),
        Err(store::Error::Full) => Err(Error::Store(store::Error::Full)),
        Err(store::Error::JournalFull) => Err(Error::Store(store::Error::JournalFull)),
        Err(_) => Err(Error::Store(store::Error::Failed)),
    }
}
