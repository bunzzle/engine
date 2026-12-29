use std::cell::{Cell, OnceCell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::future::poll_fn;
use std::ops::Range;
use std::pin::pin;
use std::rc::{Rc, Weak};
use std::task::{Poll, Waker};

use control::{Table, Tenancy, queue_shard};
use rt::{JoinHandle, Notify, Peers, sleep_until, spawn};
use spool::{
    Done, Error, Event, Message, MessageId, Outcome, Pending, Reply, Report, Spool, Stamp, Stored,
};

use crate::clock::Clock;
use crate::error::Refusal;
use crate::lanes::{Entry, Lanes, Limits, QueueId, Take, Waiting, ranges};
use crate::pause::{NoteEnds, Pause, Unsaved};
use crate::policy::{Answer, BACKOFF, Kind, clamp, delay};
use crate::sealing::{Keys, Unsealable};
use crate::sign::{Outgoing, Signing, expiry_events};
use crate::signing::{SigningPlaces, SigningStats};
use crate::start::Node;
use crate::status::{HookReport, REPORT_CHUNK, Reports};
use crate::transport::{Answered, Attempt, Bounced, Claimed, Destination, Transport};
use crate::unopened::{Action, Breaker, UnopenedStats, action};

const HOLD: u64 = 3_600_000;
const QUARANTINE: u64 = u64::MAX / 2;
const UNREADABLE: u64 = 30_000;
const UNROUTED: u64 = 30_000;
const UNSAVED: u64 = 60_000;
const DAMAGED_TRIES: u8 = 3;
const DAMAGED_KEPT: usize = 4096;
const UPKEEP: u64 = 60_000;
const BOUNCE_TRIES: u8 = 4;
const BOUNCE_WAIT: u64 = 100;
const BOUNCE_MOST: usize = 256;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AnswerStats {
    pub delivered: u64,
    pub failed: u64,
    pub deferred: u64,
    pub later: u64,
}

impl AnswerStats {
    fn count(&mut self, answer: Answer) {
        let slot = match answer {
            Answer::Delivered => &mut self.delivered,
            Answer::Failed => &mut self.failed,
            Answer::Deferred(_) => &mut self.deferred,
            Answer::Unopened { .. } | Answer::Later(_) => &mut self.later,
        };
        *slot += 1;
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TenantStats {
    pub queued: u64,
    pub accepted: u64,
    pub answers: AnswerStats,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub shards: u32,
    pub limits: Limits,
    pub slack: u64,
    pub bound: u64,
    pub ending: u64,
}

impl Config {
    pub fn new(shards: u32) -> Self {
        Self {
            shards,
            limits: Limits::default(),
            slack: 1_000,
            bound: 600_000,
            ending: 60_000,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Claim {
    Claimed {
        attempts: u16,
        class: u8,
        notified: bool,
        stamp: Stamp,
    },
    Early(u64),
    Ending,
    Gone,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub queue: QueueId,
    pub tenant: u32,
    pub message: MessageId,
}

pub enum Note {
    Enqueue {
        queue: QueueId,
        tenant: u32,
        generation: u32,
        entry: Entry,
        due: u64,
    },
    Claim {
        route: Route,
        recipients: Vec<Range<u32>>,
        forced: bool,
    },
    Claimed {
        route: Route,
        answers: Vec<(u32, Claim)>,
        stored: Option<Stored>,
    },
    Report {
        route: Route,
        reports: Vec<Report>,
    },
    Reported {
        route: Route,
        reports: Vec<(u32, Option<u64>)>,
        done: Option<Done>,
        wait: u64,
    },
    Low {
        core: u16,
        day: u32,
    },
    Hooks {
        core: u16,
        at: u64,
        reports: Vec<HookReport>,
        last: bool,
    },
    Released {
        route: Route,
        recipients: Vec<(u32, u64)>,
    },
    Dropped {
        route: Route,
        recipients: Vec<u32>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Arrival {
    pub id: MessageId,
    pub tenant: u32,
    pub generation: u32,
    pub due: u64,
    pub queues: Vec<QueueId>,
}

impl Arrival {
    pub fn of(message: &Message, generation: u32) -> Self {
        let clear = &message.head.clear;
        Self {
            id: message.id,
            tenant: message.tenant,
            generation,
            due: clear.accepted.max(clear.not_before),
            queues: message
                .slices
                .iter()
                .flat_map(|s| s.queues.iter().copied())
                .collect(),
        }
    }
}

pub fn queue_core(queue: QueueId, shards: u32, cores: u16) -> u16 {
    queue_shard(queue, shards) % cores
}

struct Started {
    at: u64,
    waker: Option<Waker>,
}

struct Inner<T> {
    config: Config,
    index: u16,
    cores: u16,
    lows: RefCell<BTreeMap<u16, u32>>,
    keys: OnceCell<Rc<dyn Keys>>,
    breaker: RefCell<Breaker>,
    clock: Clock,
    spool: Spool,
    transport: T,
    tenancy: Rc<dyn Tenancy>,
    lanes: RefCell<Lanes>,
    peers: OnceCell<Peers<Note>>,
    notify: Notify,
    expiry: Notify,
    upkeep: Notify,
    expiring: RefCell<BTreeSet<MessageId>>,
    expired: Cell<u64>,
    closed: Cell<bool>,
    draining: Rc<Cell<bool>>,
    settled: Notify,
    attempts: RefCell<BTreeMap<u64, Started>>,
    next_attempt: Cell<u64>,
    report_errors: Cell<ReportErrors>,
    unsaved: Unsaved,
    places: SigningPlaces,
    refused: Cell<u64>,
    unreadable: Cell<u64>,
    unrouted: Cell<u64>,
    bounced: Cell<u64>,
    bounce_failed: Cell<u64>,
    bouncing: Cell<usize>,
    answers: Cell<AnswerStats>,
    watched: RefCell<BTreeMap<u32, TenantStats>>,
    damaged: RefCell<BTreeMap<MessageId, u8>>,
    signing: OnceCell<Rc<Signing>>,
    table: OnceCell<Rc<RefCell<Table>>>,
    hook_reports: OnceCell<Rc<RefCell<Reports>>>,
    node: OnceCell<Weak<crate::start::Inner<T>>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReportErrors {
    pub space: u64,
    pub busy: u64,
    pub failed: u64,
    pub other: u64,
}

impl ReportErrors {
    pub fn total(self) -> u64 {
        self.space + self.busy + self.failed + self.other
    }

    pub fn count(&mut self, error: &Error) {
        use store::Error as E;
        match error {
            error if is_full(error) => self.space += 1,
            Error::Store(E::Busy) => self.busy += 1,
            Error::Store(E::Failed | E::Io(_)) => self.failed += 1,
            _ => self.other += 1,
        }
    }
}

fn is_full(error: &Error) -> bool {
    use store::Error as E;
    matches!(error, Error::Store(E::Full | E::Reserve | E::JournalFull))
}

pub struct Sched<T> {
    inner: Rc<Inner<T>>,
}

impl<T> Clone for Sched<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Rc::clone(&self.inner),
        }
    }
}

impl<T: Transport + 'static> Sched<T> {
    pub fn start(
        ends: NoteEnds,
        spool: Spool,
        transport: T,
        tenancy: Rc<dyn Tenancy>,
        clock: Clock,
        config: Config,
        watched: &[u32],
    ) -> (Self, JoinHandle<()>) {
        let inner = Rc::new(Inner {
            config,
            index: ends.notes.index(),
            cores: ends.notes.cores(),
            lows: RefCell::new(BTreeMap::new()),
            keys: OnceCell::new(),
            breaker: RefCell::new(Breaker::default()),
            clock,
            spool,
            transport,
            tenancy,
            lanes: RefCell::new(Lanes::new(config.limits)),
            peers: OnceCell::new(),
            notify: Notify::default(),
            expiry: Notify::default(),
            upkeep: Notify::default(),
            expiring: RefCell::new(BTreeSet::new()),
            expired: Cell::new(0),
            closed: Cell::new(false),
            draining: Rc::default(),
            settled: Notify::default(),
            attempts: RefCell::new(BTreeMap::new()),
            next_attempt: Cell::new(0),
            report_errors: Cell::new(ReportErrors::default()),
            unsaved: ends.unsaved,
            places: ends.signing,
            refused: Cell::new(0),
            unreadable: Cell::new(0),
            unrouted: Cell::new(0),
            bounced: Cell::new(0),
            bounce_failed: Cell::new(0),
            bouncing: Cell::new(0),
            answers: Cell::default(),
            watched: RefCell::new(
                watched
                    .iter()
                    .map(|t| (*t, TenantStats::default()))
                    .collect(),
            ),
            damaged: RefCell::new(BTreeMap::new()),
            signing: OnceCell::new(),
            table: OnceCell::new(),
            hook_reports: OnceCell::new(),
            node: OnceCell::new(),
        });
        let sched = Self { inner };
        let handler = sched.clone();
        let (peers, mesh) = ends.notes.start(move |_, note| handler.handle(note));
        let _ = sched.inner.peers.set(peers);
        let runner = sched.clone();
        let run = spawn(async move { runner.run().await });
        let expirer = sched.clone();
        let expiry = spawn(async move { expirer.expire().await });
        let keeper = sched.clone();
        let upkeep = spawn(async move { keeper.upkeep().await });
        let done = spawn(async move {
            run.await;
            expiry.await;
            upkeep.await;
            mesh.await;
        });
        (sched, done)
    }

    pub fn clock(&self) -> Clock {
        self.inner.clock
    }

    pub fn transport(&self) -> &T {
        &self.inner.transport
    }

    pub fn closed(&self) -> bool {
        self.inner.closed.get()
    }

    fn store_failed(&self) -> bool {
        self.inner.spool.changes().store_failed()
    }

    pub fn unsaved(&self) -> u64 {
        self.inner.unsaved.count(self.inner.index)
    }

    fn pause(&self, owner: u16) -> Pause {
        let changes = self.inner.spool.changes().clone();
        let draining = Rc::clone(&self.inner.draining);
        Pause::new(changes, self.inner.unsaved.clone(), owner, draining)
    }

    pub fn active(&self) -> u32 {
        self.inner.lanes.borrow().active()
    }

    pub fn queued(&self) -> u64 {
        self.inner.lanes.borrow().recipients()
    }

    pub fn overdue(&self) -> usize {
        let now = self.inner.clock.now();
        let bound = self.inner.config.bound;
        self.inner
            .attempts
            .borrow()
            .values()
            .filter(|started| now > started.at + bound)
            .count()
    }

    pub fn report_errors(&self) -> ReportErrors {
        self.inner.report_errors.get()
    }

    pub fn refused(&self) -> u64 {
        self.inner.refused.get()
    }

    pub fn unreadable(&self) -> u64 {
        self.inner.unreadable.get()
    }

    pub fn answers(&self) -> AnswerStats {
        self.inner.answers.get()
    }

    pub fn tenant_stats(&self, tenant: u32) -> TenantStats {
        let stats = self
            .inner
            .watched
            .borrow()
            .get(&tenant)
            .copied()
            .unwrap_or_default();
        TenantStats {
            queued: self.inner.lanes.borrow().tenant_recipients(tenant),
            ..stats
        }
    }

    pub(crate) fn tenant_accepted(&self, tenant: u32) {
        if let Some(stats) = self.inner.watched.borrow_mut().get_mut(&tenant) {
            stats.accepted += 1;
        }
    }

    pub fn unrouted(&self) -> u64 {
        self.inner.unrouted.get()
    }

    pub fn bounced(&self) -> u64 {
        self.inner.bounced.get()
    }

    pub fn bounce_failed(&self) -> u64 {
        self.inner.bounce_failed.get()
    }

    pub fn unsigned(&self) -> u64 {
        self.inner.signing.get().map_or(0, |s| s.unsigned())
    }

    pub fn signing_stats(&self) -> SigningStats {
        self.inner.places.stats()
    }

    pub fn signed_cached(&self) -> usize {
        self.inner.signing.get().map_or(0, |s| s.cached())
    }

    pub(crate) fn forget_signed(&self, id: MessageId) {
        if let Some(signing) = self.inner.signing.get() {
            signing.forget(id);
        }
    }

    pub fn use_table(&self, table: Rc<RefCell<Table>>) {
        let _ = self.inner.table.set(Rc::clone(&table));
        if let Some(keys) = self.inner.keys.get() {
            let _ = self.inner.signing.set(Rc::new(Signing::new(
                Rc::clone(keys),
                table,
                self.inner.places.clone(),
            )));
        }
    }

    pub(crate) fn use_hook_reports(&self, reports: Rc<RefCell<Reports>>) {
        let _ = self.inner.hook_reports.set(reports);
    }

    pub(crate) fn use_node(&self, node: Weak<crate::start::Inner<T>>) {
        let _ = self.inner.node.set(node);
    }

    pub(crate) fn report_hooks(&self, reports: Vec<HookReport>) {
        let core = self.inner.index;
        let at = self.inner.clock.now();
        if reports.is_empty() {
            let note = Note::Hooks {
                core,
                at,
                reports,
                last: true,
            };
            if core == 0 {
                self.handle(note);
            } else {
                self.send(0, note);
            }
            return;
        }
        let chunks = reports.chunks(REPORT_CHUNK);
        let count = chunks.len();
        for (index, chunk) in chunks.enumerate() {
            let note = Note::Hooks {
                core,
                at,
                reports: chunk.to_vec(),
                last: index + 1 == count,
            };
            if core == 0 {
                self.handle(note);
            } else {
                self.send(0, note);
            }
        }
    }

    pub(crate) fn use_node_config(
        &self,
        keys: &Rc<dyn Keys>,
        table: &Rc<RefCell<Table>>,
        reports: &Rc<RefCell<Reports>>,
        pending: Vec<Pending>,
    ) -> u64 {
        self.use_keys(Rc::clone(keys));
        self.use_table(Rc::clone(table));
        self.use_hook_reports(Rc::clone(reports));
        crate::start::restore_live(self, pending, table)
    }

    pub fn waiting(&self, queue: QueueId, tenant: u32) -> Option<Waiting> {
        self.inner.lanes.borrow().waiting(queue, tenant)
    }

    pub fn retry_queue(&self, queue: QueueId, tenant: u32) -> bool {
        let now = self.inner.clock.now();
        let found = self
            .inner
            .lanes
            .borrow_mut()
            .retry_queue(queue, tenant, now);
        if found {
            self.inner.notify.notify();
        }
        found
    }

    pub fn retry_now(&self, queue: QueueId) {
        let now = self.inner.clock.now();
        self.inner.lanes.borrow_mut().retry_now(queue, now);
        self.inner.notify.notify();
    }

    pub fn enqueue(&self, arrival: Arrival) {
        let mut by_queue: BTreeMap<QueueId, Vec<u32>> = BTreeMap::new();
        for (r, queue) in (0..).zip(arrival.queues) {
            by_queue.entry(queue).or_default().push(r);
        }
        for (queue, recipients) in by_queue {
            let entry = Entry {
                message: arrival.id,
                recipients: ranges(recipients),
                forced: false,
            };
            self.send(
                queue_core(queue, self.inner.config.shards, self.inner.cores),
                Note::Enqueue {
                    queue,
                    tenant: arrival.tenant,
                    generation: arrival.generation,
                    entry,
                    due: arrival.due,
                },
            );
        }
        self.inner.expiry.notify();
    }

    pub fn restore(&self, pending: Vec<Pending>, generation: impl Fn(u32) -> Option<u32>) {
        let now = self.inner.clock.now();
        for message in pending {
            let Some(generation) = generation(message.tenant) else {
                self.refuse();
                continue;
            };
            let mut groups: BTreeMap<(QueueId, u64), Vec<u32>> = BTreeMap::new();
            for open in message.recipients {
                let due = clamp(open.due, now);
                groups
                    .entry((open.queue, due))
                    .or_default()
                    .push(open.recipient);
            }
            for ((queue, due), recipients) in groups {
                let entry = Entry {
                    message: message.id,
                    recipients: ranges(recipients),
                    forced: false,
                };
                self.send(
                    queue_core(queue, self.inner.config.shards, self.inner.cores),
                    Note::Enqueue {
                        queue,
                        tenant: message.tenant,
                        generation,
                        entry,
                        due,
                    },
                );
            }
        }
        self.inner.expiry.notify();
    }

    pub fn retry_tenant(&self, tenant: u32) {
        let now = self.inner.clock.now();
        self.inner.lanes.borrow_mut().retry_tenant(tenant, now);
        self.inner.notify.notify();
    }

    pub fn expired(&self) -> u64 {
        self.inner.expired.get()
    }

    pub fn close(&self) {
        self.inner.closed.set(true);
        self.inner.notify.notify();
        self.inner.expiry.notify();
        self.inner.upkeep.notify();
        if let Some(peers) = self.inner.peers.get() {
            peers.close();
        }
    }

    pub async fn drain(&self) {
        self.inner.draining.set(true);
        for started in self.inner.attempts.borrow_mut().values_mut() {
            if let Some(waker) = started.waker.take() {
                waker.wake();
            }
        }
        while self.active() > 0 || self.inner.bouncing.get() > 0 {
            self.inner.settled.wait().await;
        }
    }

    pub fn use_keys(&self, keys: Rc<dyn Keys>) {
        let _ = self.inner.keys.set(keys);
    }

    pub fn unopened_stats(&self) -> UnopenedStats {
        self.inner.breaker.borrow().stats.clone()
    }

    pub fn report_low(&self, day: u32) {
        match self.inner.index {
            0 => {
                self.inner.lows.borrow_mut().insert(0, day);
            }
            core => self.send(0, Note::Low { core, day }),
        }
    }

    pub fn settled_low(&self) -> Option<u32> {
        let lows = self.inner.lows.borrow();
        if lows.len() < usize::from(self.inner.cores) {
            return None;
        }
        lows.values().copied().min()
    }

    fn send(&self, core: u16, note: Note) {
        if let Some(peers) = self.inner.peers.get() {
            peers.send(core, note);
        }
    }

    fn refuse(&self) {
        self.inner.refused.set(self.inner.refused.get() + 1);
    }

    fn owner(&self, message: MessageId) -> u16 {
        message.shard % self.inner.cores
    }

    fn handle(&self, note: Note) {
        match note {
            Note::Enqueue {
                queue,
                tenant,
                generation,
                entry,
                due,
            } => {
                if self.inner.tenancy.holder(queue) != Some((tenant, generation)) {
                    self.refuse();
                    return;
                }
                let now = self.inner.clock.now();
                self.inner
                    .lanes
                    .borrow_mut()
                    .enqueue(queue, tenant, entry, due, now);
                self.inner.notify.notify();
            }
            Note::Claim {
                route,
                recipients,
                forced,
            } => self.claim(route, &recipients, forced),
            Note::Claimed {
                route,
                answers,
                stored,
            } => self.claimed(route, answers, stored),
            Note::Report { route, reports } => self.report(route, reports),
            Note::Reported {
                route,
                reports,
                done,
                wait,
            } => self.reported(route, &reports, done, wait),
            Note::Low { core, day } => {
                if self.inner.index != 0 || core >= self.inner.cores {
                    self.refuse();
                    return;
                }
                self.inner.lows.borrow_mut().insert(core, day);
            }
            Note::Hooks {
                core,
                at,
                reports,
                last,
            } => {
                if self.inner.index != 0 || core >= self.inner.cores {
                    self.refuse();
                    return;
                }
                let (Some(all), Some(table), Some(control)) = (
                    self.inner.hook_reports.get(),
                    self.inner.table.get(),
                    self.inner.node.get().and_then(Weak::upgrade),
                ) else {
                    self.refuse();
                    return;
                };
                let decisions = all.borrow_mut().ingest(
                    core,
                    at,
                    reports,
                    last,
                    &table.borrow(),
                    self.inner.clock.now(),
                );
                if decisions.is_empty() {
                    return;
                }
                let control = Node { inner: control };
                drop(spawn(async move {
                    for decision in decisions {
                        control.disable_hook(decision).await;
                    }
                }));
            }
            Note::Released { route, recipients } => self.released(route, recipients),
            Note::Dropped { route, recipients } => self.dropped(route, recipients),
        }
    }

    fn claim(&self, route: Route, recipients: &[Range<u32>], forced: bool) {
        let spool = &self.inner.spool;
        let now = self.inner.clock.now();
        let id = route.message;
        let paused = self.pause(self.inner.index).stopped();
        let mut answers = Vec::new();
        for r in recipients.iter().flat_map(Clone::clone) {
            let answer = match spool.recipient(id, r) {
                None => Claim::Gone,
                Some(state) if state.status.is_final() => Claim::Gone,
                Some(state) if !forced && state.due > now + self.inner.config.slack => {
                    Claim::Early(state.due)
                }
                Some(_) if paused => Claim::Early(now + UNSAVED),
                Some(_) => match spool.claim(id, r) {
                    Ok(state) => {
                        if let Ok(stamp) = spool.stamp(id.shard) {
                            Claim::Claimed {
                                attempts: state.attempts,
                                class: state.class,
                                notified: state.notified,
                                stamp,
                            }
                        } else {
                            spool.release(id, &[r]);
                            Claim::Gone
                        }
                    }
                    Err(Error::State("ending")) => Claim::Ending,
                    Err(_) => Claim::Gone,
                },
            };
            answers.push((r, answer));
        }
        let core = queue_core(route.queue, self.inner.config.shards, self.inner.cores);
        if !answers
            .iter()
            .any(|(_, a)| matches!(a, Claim::Claimed { .. }))
        {
            self.send(
                core,
                Note::Claimed {
                    route,
                    answers,
                    stored: None,
                },
            );
            return;
        }
        let sched = self.clone();
        drop(spawn(async move {
            let spool = &sched.inner.spool;
            let wanted: Vec<u32> = answers
                .iter()
                .filter(|(_, a)| matches!(a, Claim::Claimed { .. }))
                .map(|(r, _)| *r)
                .collect();
            let stored = spool.stored(id, &wanted).await.ok();
            if stored.is_none() {
                let due = sched.inner.clock.now() + UNREADABLE;
                for (r, answer) in &mut answers {
                    if matches!(answer, Claim::Claimed { .. }) {
                        spool.release(id, &[*r]);
                        *answer = Claim::Early(due);
                    }
                }
            }
            sched.send(
                core,
                Note::Claimed {
                    route,
                    answers,
                    stored,
                },
            );
        }));
    }

    fn claimed(&self, route: Route, answers: Vec<(u32, Claim)>, stored: Option<Stored>) {
        let now = self.inner.clock.now();
        let mut relane = Vec::new();
        let mut claimed = Vec::new();
        let mut refused = 0;
        for (recipient, answer) in answers {
            match answer {
                Claim::Claimed {
                    attempts,
                    class,
                    notified,
                    stamp,
                } => claimed.push(Claimed {
                    recipient,
                    attempts,
                    class,
                    notified,
                    stamp,
                }),
                Claim::Early(due) => {
                    relane.push((recipient, due));
                    refused += 1;
                }
                Claim::Ending => {
                    relane.push((recipient, now + self.inner.config.ending));
                    refused += 1;
                }
                Claim::Gone => refused += 1,
            }
        }
        self.relane(route, relane, now);
        self.done(route, refused, now);
        let Some(stored) = stored.filter(|_| !claimed.is_empty()) else {
            return;
        };
        let sched = self.clone();
        drop(spawn(
            async move { sched.attempt(route, claimed, stored).await },
        ));
    }

    fn done(&self, route: Route, count: u32, now: u64) {
        self.inner.lanes.borrow_mut().done(route.queue, count, now);
        self.inner.notify.notify();
        self.inner.settled.notify();
    }

    async fn sent(&self, attempt: Attempt, pause: &Pause) -> Option<Vec<Answered>> {
        let id = self.inner.next_attempt.get();
        self.inner.next_attempt.set(id + 1);
        let at = self.inner.clock.now();
        let started = Started { at, waker: None };
        self.inner.attempts.borrow_mut().insert(id, started);
        let mut sending = pin!(self.inner.transport.send(attempt));
        let answers = poll_fn(|cx| {
            if let Poll::Ready(answers) = sending.as_mut().poll(cx) {
                return Poll::Ready(Some(answers));
            }
            if pause.abandoned() {
                return Poll::Ready(None);
            }
            if let Some(started) = self.inner.attempts.borrow_mut().get_mut(&id) {
                started.waker = Some(cx.waker().clone());
            }
            Poll::Pending
        })
        .await;
        self.inner.attempts.borrow_mut().remove(&id);
        answers
    }

    async fn attempt(&self, route: Route, mut claimed: Vec<Claimed>, stored: Stored) {
        let pause = self.pause(self.owner(route.message));
        let Some(attempt) = self.prepare(route, &claimed, stored, &pause).await else {
            return;
        };
        if pause.stopped() {
            self.put_back(route, &claimed, UNSAVED);
            return;
        }
        let Some(answers) = self.sent(attempt, &pause).await else {
            self.put_back(route, &claimed, UNSAVED);
            return;
        };
        let now = self.inner.clock.now();
        let mut by_recipient: BTreeMap<u32, Answered> =
            answers.into_iter().map(|a| (a.recipient, a)).collect();
        let Some(open) = self.later(route, claimed, &mut by_recipient, now) else {
            return;
        };
        claimed = open;
        let unopened = by_recipient.values().find_map(|a| match a.answer {
            Answer::Unopened {
                fault,
                generation,
                day,
            } => Some((fault, generation, day)),
            _ => None,
        });
        if let Some((fault, generation, day)) = unopened {
            let (shut, open): (Vec<Claimed>, Vec<Claimed>) = claimed.into_iter().partition(|c| {
                by_recipient
                    .get(&c.recipient)
                    .is_some_and(|a| matches!(a.answer, Answer::Unopened { .. }))
            });
            let mixed = !open.is_empty();
            self.unopened(route, &shut, fault, generation, day, mixed)
                .await;
            if !mixed {
                return;
            }
            claimed = open;
        }
        self.bounce(route.tenant, &claimed, &mut by_recipient);
        let reports = claimed
            .iter()
            .map(|c| {
                let answered = by_recipient.remove(&c.recipient);
                let answer = answered
                    .as_ref()
                    .map_or(Answer::Deferred(Kind::Temporary), |a| a.answer);
                self.count(route.tenant, answer);
                let outcome = match answer {
                    Answer::Delivered => Outcome::Delivered,
                    Answer::Failed => Outcome::Failed,
                    Answer::Unopened { .. } | Answer::Later(_) => {
                        let (wait, class) = delay(Kind::Temporary, c.attempts.saturating_add(1));
                        Outcome::Deferred {
                            due: now + wait,
                            class,
                            notified: c.notified,
                        }
                    }
                    Answer::Deferred(kind) => {
                        let (wait, class) = delay(kind, c.attempts.saturating_add(1));
                        Outcome::Deferred {
                            due: now + wait,
                            class,
                            notified: c.notified,
                        }
                    }
                };
                let (reply, event) = answered.map_or((None, None), |a| {
                    let event = a.event.map(|written| Event {
                        recipient: c.recipient,
                        record: written.record,
                        search: written.search,
                        stamp: c.stamp,
                        carried: 0,
                    });
                    let reply = (!a.reply.is_empty()).then_some(Reply {
                        stamp: c.stamp,
                        sealed: a.reply,
                    });
                    (reply, event)
                });
                Report {
                    recipient: c.recipient,
                    outcome,
                    reply,
                    event,
                }
            })
            .collect();
        self.send(self.owner(route.message), Note::Report { route, reports });
    }

    fn later(
        &self,
        route: Route,
        claimed: Vec<Claimed>,
        by_recipient: &mut BTreeMap<u32, Answered>,
        now: u64,
    ) -> Option<Vec<Claimed>> {
        let (later, open): (Vec<Claimed>, Vec<Claimed>) = claimed.into_iter().partition(|c| {
            by_recipient
                .get(&c.recipient)
                .is_some_and(|a| matches!(a.answer, Answer::Later(_)))
        });
        if later.is_empty() {
            return Some(open);
        }
        let recipients = later
            .iter()
            .map(|c| {
                let wait = match by_recipient.remove(&c.recipient).map(|a| a.answer) {
                    Some(Answer::Later(wait)) => wait,
                    _ => 0,
                };
                self.count(route.tenant, Answer::Later(wait));
                (c.recipient, now + wait)
            })
            .collect();
        self.send(
            self.owner(route.message),
            Note::Released { route, recipients },
        );
        (!open.is_empty()).then_some(open)
    }

    async fn prepare(
        &self,
        route: Route,
        claimed: &[Claimed],
        stored: Stored,
        pause: &Pause,
    ) -> Option<Attempt> {
        let Some(destination) = self.destination(route) else {
            self.unroute(route, claimed);
            return None;
        };
        let opened = if stored.tenant == route.tenant && stored.id == route.message {
            self.inner.spool.open_stored(&stored).await
        } else {
            Err(Error::State("tenant"))
        };
        let opened = match opened {
            Ok(opened) => {
                self.inner.damaged.borrow_mut().remove(&route.message);
                opened
            }
            Err(error) => {
                self.skip(route, claimed, &error);
                return None;
            }
        };
        Some(Attempt {
            queue: route.queue,
            tenant: route.tenant,
            message: route.message,
            destination,
            recipients: claimed.to_vec(),
            outgoing: Outgoing::new(
                stored,
                opened,
                self.inner.signing.get().cloned(),
                claimed.iter().map(|c| c.recipient).collect(),
                pause.clone(),
            ),
        })
    }

    fn destination(&self, route: Route) -> Option<Destination> {
        let name = self.inner.tenancy.name(route.queue)?;
        if name.tenant != route.tenant {
            return None;
        }
        let egress = self
            .inner
            .table
            .get()
            .and_then(|t| t.borrow().pool(name.pool).map(|p| p.addresses.clone()))
            .unwrap_or_default();
        Some(Destination {
            domain: name.domain,
            pool: name.pool,
            egress,
        })
    }

    fn count(&self, tenant: u32, answer: Answer) {
        let mut answers = self.inner.answers.get();
        answers.count(answer);
        self.inner.answers.set(answers);
        if let Some(stats) = self.inner.watched.borrow_mut().get_mut(&tenant) {
            stats.answers.count(answer);
        }
    }

    fn bounce(&self, tenant: u32, claimed: &[Claimed], by_recipient: &mut BTreeMap<u32, Answered>) {
        let mut bounced = Vec::new();
        for c in claimed {
            if let Some(a) = by_recipient.get_mut(&c.recipient)
                && a.answer == Answer::Failed
                && let Some(b) = a.bounced.take()
            {
                bounced.push(b);
            }
        }
        if bounced.is_empty() {
            return;
        }
        let failed = &self.inner.bounce_failed;
        let node = self.inner.node.get().and_then(Weak::upgrade);
        let busy = self.inner.bouncing.get() >= BOUNCE_MOST;
        let Some(node) = node.filter(|_| !busy && !self.closed()) else {
            failed.set(failed.get() + bounced.len() as u64);
            return;
        };
        let suppressions = node.suppressions.clone();
        drop(node);
        let sched = self.clone();
        let bouncing = &self.inner.bouncing;
        bouncing.set(bouncing.get() + 1);
        drop(spawn(async move {
            for Bounced {
                generation,
                address,
            } in bounced
            {
                let mut tries = 0;
                let added = loop {
                    if sched.closed() {
                        break Err(Refusal::Failed);
                    }
                    match suppressions.bounce(tenant, generation, &address).await {
                        Err(refusal) if refusal.temporary() && tries < BOUNCE_TRIES => {
                            tries += 1;
                            rt::sleep(std::time::Duration::from_millis(BOUNCE_WAIT << tries)).await;
                        }
                        done => break done,
                    }
                };
                let counter = match added {
                    Ok(()) => &sched.inner.bounced,
                    Err(_) => &sched.inner.bounce_failed,
                };
                counter.set(counter.get() + 1);
            }
            let bouncing = &sched.inner.bouncing;
            bouncing.set(bouncing.get() - 1);
            sched.inner.settled.notify();
        }));
    }

    fn unroute(&self, route: Route, claimed: &[Claimed]) {
        self.inner.unrouted.set(self.inner.unrouted.get() + 1);
        self.put_back(route, claimed, UNROUTED);
    }

    fn put_back(&self, route: Route, claimed: &[Claimed], wait: u64) {
        let due = self.inner.clock.now() + wait;
        self.send(
            self.owner(route.message),
            Note::Released {
                route,
                recipients: claimed.iter().map(|c| (c.recipient, due)).collect(),
            },
        );
    }

    fn skip(&self, route: Route, claimed: &[Claimed], error: &Error) {
        self.inner.unreadable.set(self.inner.unreadable.get() + 1);
        let now = self.inner.clock.now();
        let tries = if matches!(error, Error::Store(store::Error::NotFound)) {
            0
        } else {
            let mut damaged = self.inner.damaged.borrow_mut();
            if damaged.len() >= DAMAGED_KEPT && !damaged.contains_key(&route.message) {
                damaged.clear();
            }
            let tries = damaged.entry(route.message).or_default();
            *tries += 1;
            *tries
        };
        let note = if tries >= DAMAGED_TRIES {
            self.inner.damaged.borrow_mut().remove(&route.message);
            Note::Report {
                route,
                reports: claimed
                    .iter()
                    .map(|c| {
                        let (wait, class) = delay(Kind::Temporary, c.attempts.saturating_add(1));
                        Report {
                            recipient: c.recipient,
                            outcome: Outcome::Deferred {
                                due: now + wait,
                                class,
                                notified: c.notified,
                            },
                            reply: None,
                            event: None,
                        }
                    })
                    .collect(),
            }
        } else {
            Note::Released {
                route,
                recipients: claimed
                    .iter()
                    .map(|c| (c.recipient, now + UNREADABLE))
                    .collect(),
            }
        };
        self.send(self.owner(route.message), note);
    }

    fn report(&self, route: Route, mut reports: Vec<Report>) {
        let sched = self.clone();
        drop(spawn(async move {
            carry_lost(&sched.inner.spool, route.tenant, &mut reports);
            let back: Vec<(u32, Option<u64>)> = reports
                .iter()
                .map(|r| match r.outcome {
                    Outcome::Deferred { due, .. } => (r.recipient, Some(due)),
                    Outcome::Delivered | Outcome::Failed => (r.recipient, None),
                })
                .collect();
            let Some(saved) = sched.save(route.message, reports).await else {
                return;
            };
            if saved.is_err() {
                let recipients: Vec<u32> = back.iter().map(|(r, _)| *r).collect();
                sched.inner.spool.release(route.message, &recipients);
            }
            let core = queue_core(route.queue, sched.inner.config.shards, sched.inner.cores);
            sched.send(
                core,
                Note::Reported {
                    route,
                    reports: back,
                    done: saved.ok(),
                    wait: UNSAVED,
                },
            );
        }));
    }

    async fn save(&self, id: MessageId, reports: Vec<Report>) -> Option<Result<Done, Error>> {
        let mut full = false;
        let saved = loop {
            let saved = self.inner.spool.report(id, reports.clone()).await;
            let Err(error) = &saved else {
                break Some(saved);
            };
            let mut errors = self.inner.report_errors.get();
            errors.count(error);
            self.inner.report_errors.set(errors);
            if !matches!(error, Error::Store(_)) {
                break Some(saved);
            }
            if self.closed() || self.store_failed() {
                break None;
            }
            if is_full(error) && !full {
                full = true;
                self.inner.unsaved.add(self.inner.index);
            }
            rt::sleep(std::time::Duration::from_millis(UNSAVED)).await;
        };
        if full && saved.is_some() {
            self.inner.unsaved.remove(self.inner.index);
        }
        saved
    }

    fn reported(
        &self,
        route: Route,
        reports: &[(u32, Option<u64>)],
        done: Option<Done>,
        wait: u64,
    ) {
        let now = self.inner.clock.now();
        let relane = match done {
            Some(Done::Kept) => reports
                .iter()
                .filter_map(|(r, due)| due.map(|due| (*r, due)))
                .collect(),
            Some(Done::Dropped) => {
                self.forget_signed(route.message);
                Vec::new()
            }
            None => reports
                .iter()
                .map(|(r, due)| (*r, due.unwrap_or(0).max(now + wait)))
                .collect(),
        };
        self.relane(route, relane, now);
        let count = u32::try_from(reports.len()).expect("batch fits");
        self.done(route, count, now);
    }

    async fn unopened(
        &self,
        route: Route,
        claimed: &[Claimed],
        fault: Unsealable,
        generation: u32,
        day: u32,
        mixed: bool,
    ) {
        let answer = Answer::Unopened {
            fault,
            generation,
            day,
        };
        for _ in claimed {
            self.count(route.tenant, answer);
        }
        let now = self.inner.clock.now();
        let mut oldest = None;
        if fault == Unsealable::Gone && !mixed {
            let room = self.inner.breaker.borrow_mut().room(now);
            if let (true, Some(keys)) = (room, self.inner.keys.get()) {
                oldest = keys.oldest(route.tenant, generation).await.ok();
            }
        }
        let now = self.inner.clock.now();
        let forgotten = self
            .inner
            .keys
            .get()
            .is_some_and(|keys| keys.forgotten(route.tenant, generation));
        let chosen = if forgotten {
            self.inner.breaker.borrow_mut().forgotten()
        } else {
            self.inner
                .breaker
                .borrow_mut()
                .decide(route.tenant, action(fault, day, oldest), now)
        };
        let note = match chosen {
            Action::Drop => Note::Dropped {
                route,
                recipients: claimed.iter().map(|c| c.recipient).collect(),
            },
            Action::Quarantine => Note::Report {
                route,
                reports: claimed
                    .iter()
                    .map(|c| Report {
                        recipient: c.recipient,
                        outcome: Outcome::Deferred {
                            due: QUARANTINE,
                            class: c.class,
                            notified: c.notified,
                        },
                        reply: None,
                        event: None,
                    })
                    .collect(),
            },
            Action::Hold | Action::Defer => {
                let wait = if chosen == Action::Hold {
                    HOLD
                } else {
                    BACKOFF[0]
                };
                Note::Released {
                    route,
                    recipients: claimed.iter().map(|c| (c.recipient, now + wait)).collect(),
                }
            }
        };
        self.send(self.owner(route.message), note);
    }

    fn released(&self, route: Route, recipients: Vec<(u32, u64)>) {
        let ids: Vec<u32> = recipients.iter().map(|(r, _)| *r).collect();
        self.inner.spool.release(route.message, &ids);
        let core = queue_core(route.queue, self.inner.config.shards, self.inner.cores);
        self.send(
            core,
            Note::Reported {
                route,
                reports: recipients
                    .into_iter()
                    .map(|(r, due)| (r, Some(due)))
                    .collect(),
                done: None,
                wait: 0,
            },
        );
    }

    fn dropped(&self, route: Route, recipients: Vec<u32>) {
        let sched = self.clone();
        drop(spawn(async move {
            let spool = &sched.inner.spool;
            spool.release(route.message, &recipients);
            let done = spool
                .cancel(route.message)
                .await
                .ok()
                .map(|()| Done::Dropped);
            let now = sched.inner.clock.now();
            let reports = recipients
                .into_iter()
                .map(|r| (r, done.is_none().then_some(now + HOLD)))
                .collect();
            let core = queue_core(route.queue, sched.inner.config.shards, sched.inner.cores);
            sched.send(
                core,
                Note::Reported {
                    route,
                    reports,
                    done,
                    wait: BACKOFF[0],
                },
            );
        }));
    }

    fn relane(&self, route: Route, recipients: Vec<(u32, u64)>, now: u64) {
        let mut by_due: BTreeMap<u64, Vec<u32>> = BTreeMap::new();
        for (r, due) in recipients {
            by_due.entry(due).or_default().push(r);
        }
        let mut lanes = self.inner.lanes.borrow_mut();
        for (due, mut recipients) in by_due {
            recipients.sort_unstable();
            let entry = Entry {
                message: route.message,
                recipients: ranges(recipients),
                forced: false,
            };
            lanes.enqueue(route.queue, route.tenant, entry, due, now);
        }
    }

    fn dispatch(&self, take: &Take) {
        for entry in &take.entries {
            let route = Route {
                queue: take.queue,
                tenant: take.tenant,
                message: entry.message,
            };
            self.send(
                self.owner(entry.message),
                Note::Claim {
                    route,
                    recipients: entry.recipients.clone(),
                    forced: entry.forced,
                },
            );
        }
    }

    async fn expire(&self) {
        let inner = &self.inner;
        while !inner.closed.get() {
            let now = inner.clock.now();
            for id in inner.spool.expired(now) {
                if !inner.expiring.borrow_mut().insert(id) {
                    continue;
                }
                let sched = self.clone();
                drop(spawn(async move {
                    let inner = &sched.inner;
                    let events = match inner.keys.get() {
                        Some(keys) => expiry_events(&inner.spool, &**keys, id, now).await,
                        None => Err(u32::try_from(inner.spool.open_recipients(id).len())
                            .unwrap_or(u32::MAX)),
                    };
                    let events = events.unwrap_or_else(|lost| {
                        if let Some(tenant) = inner.spool.tenant(id) {
                            inner.spool.count_lost(tenant, lost);
                        }
                        Vec::new()
                    });
                    if inner.spool.expire_with(id, now, events).await.is_ok() {
                        sched.forget_signed(id);
                        inner.expired.set(inner.expired.get() + 1);
                    } else {
                        rt::sleep(std::time::Duration::from_millis(inner.config.ending)).await;
                    }
                    inner.expiring.borrow_mut().remove(&id);
                    inner.expiry.notify();
                }));
            }
            let next = inner.spool.next_expiry(now);
            self.wait(&inner.expiry, next).await;
        }
    }

    async fn upkeep(&self) {
        let inner = &self.inner;
        while !inner.closed.get() {
            {
                let mut tick = pin!(inner.transport.tick());
                let mut wake = pin!(inner.upkeep.wait());
                poll_fn(|cx| {
                    if wake.as_mut().poll(cx).is_ready() || tick.as_mut().poll(cx).is_ready() {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
            }
            if inner.closed.get() {
                break;
            }
            let next = inner.clock.now() + UPKEEP;
            self.wait(&inner.upkeep, Some(next)).await;
        }
    }

    async fn wait(&self, notify: &Notify, deadline: Option<u64>) {
        let mut wake = pin!(notify.wait());
        match deadline {
            None => wake.await,
            Some(at) => {
                let mut timer = pin!(sleep_until(self.inner.clock.instant(at)));
                poll_fn(|cx| {
                    if wake.as_mut().poll(cx).is_ready() || timer.as_mut().poll(cx).is_ready() {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
            }
        }
    }

    async fn run(&self) {
        let inner = &self.inner;
        while !inner.closed.get() {
            let now = inner.clock.now();
            while !inner.draining.get() {
                let take = inner.lanes.borrow_mut().next(now);
                let Some(take) = take else { break };
                self.dispatch(&take);
            }
            let deadline = inner.lanes.borrow().deadline();
            let deadline = deadline.filter(|_| !inner.draining.get());
            self.wait(&inner.notify, deadline).await;
        }
    }
}

fn carry_lost(spool: &Spool, tenant: u32, reports: &mut [Report]) {
    let Some(event) = reports.iter_mut().find_map(|r| r.event.as_mut()) else {
        return;
    };
    if crate::events::Event::decode(&event.record.entry.value).is_none() {
        return;
    }
    let carried = spool.take_lost(tenant);
    if crate::events::add_lost(&mut event.record, carried) {
        event.carried = carried;
    }
}
