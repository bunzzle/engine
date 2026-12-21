use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::future::poll_fn;
use std::pin::pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use control::{Created, KeyError, KeySource, Name, Ready, Tenancy};
use crypto::{TenantKeys, Wrap};
use rt::sim::{Config, Disk, Faults, Machine, SimDriver, Stalls, check};
use rt::{JoinHandle, Mesh, Runtime, sleep, spawn, timeout};
use sched::{
    Answer, AnswerStats, Answered, Arrival, Attempt, Batched, Clock, Keys, Kind, Limits, Note,
    Oldest, Sched, Transport, Unsealable, Unwrapped,
};
use spool::{Body, Head, HeadClear, Message, MessageId, SLICE, Slice, Spool};
use store::{Claim, Client, DataFile, Keeper, Options, SLOT_SIZE, Setup, boot};

const PATH: &str = "/data/store";
const SHARDS: u16 = 4;
const CORES: u16 = 2;
const MESSAGES: u64 = 30;
const SLACK: u64 = 1_000;
const HORIZON: Duration = Duration::from_hours(7 * 24);
const FIRST: Duration = Duration::from_mins(30);
const MILLION: u32 = 1_000_000;
const NOTICED: Duration = Duration::from_millis(50);
const FILL_AT: Duration = Duration::from_mins(29);
const FILL_FOR: Duration = Duration::from_mins(20);

const OPTIONS: Options = Options {
    journal_size: 8 * SLOT_SIZE,
    region_size: 2 * SLOT_SIZE,
    region_count: 64,
    shards: SHARDS as u32,
};

const LIMITS: spool::Limits = spool::Limits {
    recipients: 3000,
    inline: 2048,
    body: 512 * 1024,
    read: 1024 * 1024,
};

type MessageKey = (u16, u64);
type Key = (u16, u64, u32);

#[derive(Default)]
struct World {
    recipients: BTreeSet<Key>,
    submitted: BTreeSet<Key>,
    queues: BTreeMap<Key, u32>,
    misrouted: u64,
    unrouted: u64,
    in_attempt: BTreeSet<Key>,
    finals: BTreeMap<Key, u32>,
    durable: BTreeSet<Key>,
    expiries: BTreeMap<MessageKey, u64>,
    cancelling: BTreeSet<MessageKey>,
    forgotten: BTreeSet<MessageKey>,
    overlaps: u64,
    early: u64,
    again: u64,
    attempts: u64,
    replies: u64,
    restored: u64,
    spools: Vec<Spool>,
    closing: bool,
    given: BTreeMap<u32, AnswerStats>,
    fault: Option<u64>,
    failed_at: Option<rt::Instant>,
    after_fault: u64,
    fill: bool,
    scheds: Vec<Sched<Simulated>>,
    unsaved_at: BTreeMap<usize, rt::Instant>,
    while_unsaved: u64,
}

type Shared = Rc<RefCell<World>>;

fn key(id: MessageId, r: u32) -> Key {
    (id.shard, id.key, r)
}

struct Tens {
    world: Shared,
    named: RefCell<BTreeSet<u32>>,
}

impl Tenancy for Tens {
    fn holder(&self, queue: u32) -> Option<(u32, u32)> {
        Some((queue / 10, 1))
    }

    fn name(&self, queue: u32) -> Option<Name> {
        let (mut tenant, mut domain) = (queue / 10, domain(queue));
        if self.named.borrow_mut().insert(queue) {
            self.world.borrow_mut().unrouted += 1;
            tenant += 1;
            domain = "other.example".into();
        }
        Some(Name {
            tenant,
            domain: domain.into(),
            generation: 1,
            pool: queue % 3,
        })
    }
}

fn domain(queue: u32) -> String {
    format!("q{queue}.example")
}

struct Shredded;

impl KeySource for Shredded {
    fn get(&self, _: u32, _: u32) -> Option<TenantKeys> {
        None
    }

    fn ready(&self, _: u32, _: u32) -> Ready<'_> {
        Box::pin(async { Err(KeyError::Unavailable) })
    }

    fn create(&self, _: u32, _: u32) -> Created<'_> {
        Box::pin(async { Err(KeyError::Unavailable) })
    }
}

impl Keys for Shredded {
    fn batch(&self, _: u32, _: u32, _: u16, _: u64) -> Batched<'_> {
        Box::pin(async { Err(KeyError::Unavailable) })
    }

    fn batch_key(&self, _: u32, _: u32, _: u16, _: u64, _: Wrap) -> Unwrapped<'_> {
        Box::pin(async { Err(Unsealable::Unavailable) })
    }

    fn oldest(&self, _: u32, _: u32) -> Oldest<'_> {
        Box::pin(async { Ok(1) })
    }

    fn forgotten(&self, _: u32, generation: u32) -> bool {
        generation == FORGOTTEN
    }
}

const FORGOTTEN: u32 = 9;

struct Simulated {
    world: Shared,
    driver: Rc<SimDriver>,
    clock: Clock,
}

impl Simulated {
    fn below(&self, n: u64) -> u64 {
        self.driver.random() % n
    }

    fn record(&self, attempt: &Attempt) {
        let now = self.clock.now();
        let mut world = self.world.borrow_mut();
        world.attempts += 1;
        let visible = world.spools.iter().any(|s| s.changes().store_failed());
        let late = world
            .failed_at
            .is_some_and(|at| rt::now().saturating_duration_since(at) > NOTICED);
        if visible || late {
            world.after_fault += 1;
        }
        let owner = usize::from(attempt.message.shard % CORES);
        let paused = world.scheds.get(owner).is_some_and(|s| s.unsaved() > 0);
        let since = world.unsaved_at.get(&owner);
        if paused && since.is_some_and(|at| rt::now().saturating_duration_since(*at) > NOTICED) {
            world.while_unsaved += 1;
        }
        let destination = &attempt.destination;
        if *destination.domain != domain(attempt.queue) || destination.pool != attempt.queue % 3 {
            world.misrouted += 1;
        }
        let Some(spool) = world.spools.get(owner).cloned() else {
            assert!(world.closing, "attempt without its spool");
            return;
        };
        for c in &attempt.recipients {
            let k = key(attempt.message, c.recipient);
            let state = spool
                .recipient(attempt.message, c.recipient)
                .expect("claimed recipient");
            if state.due > now + SLACK {
                world.early += 1;
            }
            if world.queues.get(&k) != Some(&attempt.queue) {
                world.misrouted += 1;
            }
            if world.durable.contains(&k) {
                world.again += 1;
            }
            if !world.in_attempt.insert(k) {
                world.overlaps += 1;
            }
        }
    }

    fn answer(&self) -> Answer {
        match self.below(20) {
            0..=9 => Answer::Delivered,
            10..=11 => Answer::Failed,
            12..=14 => Answer::Deferred(Kind::Temporary),
            15 => Answer::Deferred(Kind::Greylisted),
            16 => Answer::Deferred(Kind::Throttled),
            17 => Answer::Deferred(Kind::MailboxFull),
            _ => Answer::Deferred(Kind::RetryAfter(self.below(3_600_000))),
        }
    }
}

impl Transport for Simulated {
    async fn send(&self, attempt: Attempt) -> Vec<Answered> {
        self.record(&attempt);
        sleep(Duration::from_millis(1 + self.below(2_000))).await;
        let (fault, mixed, generation) = match self.below(40) {
            0 => (Some(Unsealable::Unavailable), false, 1),
            1 => (Some(Unsealable::Unknown), false, 1),
            2 => (Some(Unsealable::Gone), false, 1),
            3 => (Some(Unsealable::Gone), true, 1),
            4 => (Some(Unsealable::Unknown), false, FORGOTTEN),
            _ => (None, false, 1),
        };
        let mut world = self.world.borrow_mut();
        let message = (attempt.message.shard, attempt.message.key);
        let (fault, mixed, generation) = if world.forgotten.contains(&message) {
            (Some(Unsealable::Unknown), false, FORGOTTEN)
        } else {
            (fault, mixed, generation)
        };
        if generation == FORGOTTEN {
            world.forgotten.insert(message);
        }
        if let Some(fault) = fault {
            if (fault == Unsealable::Gone && !mixed) || generation == FORGOTTEN {
                world
                    .cancelling
                    .insert((attempt.message.shard, attempt.message.key));
            }
            return (0..)
                .zip(&attempt.recipients)
                .map(|(n, c)| {
                    let k = key(attempt.message, c.recipient);
                    world.in_attempt.remove(&k);
                    let answer = if mixed && n == 0 {
                        self.answer()
                    } else {
                        Answer::Unopened {
                            fault,
                            generation,
                            day: 0,
                        }
                    };
                    if matches!(answer, Answer::Delivered | Answer::Failed) {
                        *world.finals.entry(k).or_default() += 1;
                    }
                    give(&mut world, attempt.queue / 10, answer);
                    Answered {
                        recipient: c.recipient,
                        answer,
                        reply: Vec::new(),
                        event: None,
                        bounced: None,
                    }
                })
                .collect();
        }
        attempt
            .recipients
            .iter()
            .map(|c| {
                let k = key(attempt.message, c.recipient);
                world.in_attempt.remove(&k);
                let answer = self.answer();
                if matches!(answer, Answer::Delivered | Answer::Failed) {
                    *world.finals.entry(k).or_default() += 1;
                }
                give(&mut world, attempt.queue / 10, answer);
                let reply = if self.below(3) == 0 {
                    world.replies += 1;
                    vec![9; 24]
                } else {
                    Vec::new()
                };
                Answered {
                    recipient: c.recipient,
                    answer,
                    reply,
                    event: None,
                    bounced: None,
                }
            })
            .collect()
    }
}

fn created(seed: u64) -> Disk {
    let setup = Rc::new(SimDriver::new(seed, Config::default()));
    Runtime::new(setup.clone()).block_on(async {
        DataFile::create(PATH, &OPTIONS).await.expect("create");
    });
    setup.crash()
}

fn message(id: MessageId, now: u64, driver: &SimDriver, expiring: bool) -> Message {
    let tenant = u32::try_from(driver.random() % 3).expect("small");
    let count = 1 + usize::try_from(driver.random() % 40).expect("small");
    let queues: Vec<u32> = (0..count)
        .map(|_| tenant * 10 + u32::try_from(driver.random() % 5).expect("small"))
        .collect();
    let not_before = if expiring || driver.random().is_multiple_of(5) {
        now + 1_800_000
    } else {
        0
    };
    let expiry = if expiring {
        now + 600_000
    } else if driver.random().is_multiple_of(5) {
        now + driver.random() % 7_200_000
    } else {
        u64::MAX / 2
    };
    let slices = queues
        .chunks(SLICE as usize)
        .map(|chunk| Slice {
            queues: chunk.to_vec(),
            sealed: vec![6; 4 * chunk.len()],
        })
        .collect();
    Message {
        id,
        tenant,
        head: Head {
            clear: HeadClear {
                recipients: u32::try_from(count).expect("small"),
                accepted: now,
                not_before,
                ..HeadClear::default()
            },
            expiry,
            wrap: [3; spool::WRAP],
            sealed: vec![1; 64],
        },
        body: Body::Inline(vec![2; 300]),
        slices,
    }
}

async fn intake(
    spool: Spool,
    sched: Sched<Simulated>,
    shards: Vec<u16>,
    driver: Rc<SimDriver>,
    world: Shared,
) {
    for n in 0..MESSAGES {
        let shard = shards[usize::try_from(n).expect("small") % shards.len()];
        let Ok(id) = spool.id(shard).await else {
            return;
        };
        let message = message(id, sched.clock().now(), &driver, n == 0);
        let arrival = Arrival::of(&message, 1);
        let count = u32::try_from(arrival.queues.len()).expect("small");
        {
            let mut world = world.borrow_mut();
            world
                .expiries
                .insert((id.shard, id.key), message.head.expiry);
            for (r, queue) in (0..count).zip(&arrival.queues) {
                world.submitted.insert(key(id, r));
                world.queues.insert(key(id, r), *queue);
            }
        }
        if spool.accept(vec![message]).await.is_err() {
            return;
        }
        {
            let mut world = world.borrow_mut();
            for r in 0..count {
                world.recipients.insert(key(id, r));
            }
        }
        if driver.random().is_multiple_of(4) {
            let mut stale = arrival.clone();
            stale.due = 0;
            sched.enqueue(stale);
        }
        sched.enqueue(arrival);
        if n > 0 && driver.random().is_multiple_of(6) {
            let spool = spool.clone();
            let wait = Duration::from_millis(driver.random() % 3_000);
            world.borrow_mut().cancelling.insert((id.shard, id.key));
            drop(spawn(async move {
                sleep(wait).await;
                let _ = spool.cancel(id).await;
            }));
        }
        if driver.random().is_multiple_of(3) {
            sleep(Duration::from_millis(driver.random() % 500)).await;
        }
    }
}

fn config() -> sched::Config {
    sched::Config {
        limits: Limits {
            active: 60,
            queue: 12,
            batch: 7,
            ..Limits::default()
        },
        slack: SLACK,
        ..sched::Config::new(u32::from(SHARDS))
    }
}

async fn settle(world: &Shared) {
    loop {
        sleep(Duration::from_secs(10)).await;
        let empty = world
            .borrow()
            .spools
            .iter()
            .all(|s| s.messages().is_empty());
        if empty {
            return;
        }
    }
}

fn ticker(client: Client, running: Rc<Cell<bool>>) -> JoinHandle<()> {
    spawn(async move {
        while running.get() {
            sleep(Duration::from_secs(20)).await;
            if client.checkpoint().await.is_err() {
                return;
            }
        }
    })
}

async fn note_failure(driver: Rc<SimDriver>, world: Shared, fault: u64) {
    while driver.syncs() < fault {
        sleep(Duration::from_millis(1)).await;
    }
    world.borrow_mut().failed_at = Some(rt::now());
}

fn disturb(machine: &Machine, driver: &Rc<SimDriver>, world: &Shared, client: &Client) {
    let fault = world.borrow().fault;
    if let Some(fault) = fault {
        let noting = note_failure(Rc::clone(driver), Rc::clone(world), fault);
        drop(machine.spawn_on(0, noting));
    }
    if world.borrow().fill {
        drop(machine.spawn_on(0, fill(client.clone())));
        drop(machine.spawn_on(0, note_unsaved(Rc::clone(world))));
    }
}

async fn note_unsaved(world: Shared) {
    sleep(FILL_AT).await;
    let end = rt::now() + 2 * FILL_FOR;
    while rt::now() < end {
        {
            let mut world = world.borrow_mut();
            for owner in 0..world.scheds.len() {
                if world.scheds[owner].unsaved() > 0 {
                    world.unsaved_at.entry(owner).or_insert_with(rt::now);
                } else {
                    world.unsaved_at.remove(&owner);
                }
            }
        }
        sleep(Duration::from_millis(10)).await;
    }
    world.borrow_mut().unsaved_at.clear();
}

async fn fill(client: Client) {
    sleep(FILL_AT).await;
    let mut leases = Vec::new();
    for _ in 0..FILL_FOR.as_secs() {
        while let Ok(lease) = client.allocate(Claim::Control).await {
            leases.push(lease);
        }
        sleep(Duration::from_secs(1)).await;
    }
}

async fn halted(driver: Rc<SimDriver>) {
    while !driver.is_halted() {
        sleep(Duration::from_secs(1)).await;
    }
}

async fn unless_halted(driver: Rc<SimDriver>, work: impl Future<Output = ()>) {
    let mut work = pin!(work);
    let mut halt = pin!(halted(driver));
    poll_fn(|cx| {
        if work.as_mut().poll(cx).is_ready() || halt.as_mut().poll(cx).is_ready() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}

fn durable(world: &mut World) {
    let spools = world.spools.clone();
    let mut finals = BTreeSet::new();
    for &(shard, message, r) in &world.submitted {
        let id = MessageId {
            node: 3,
            shard,
            key: message,
        };
        let spool = &spools[usize::from(shard % CORES)];
        if spool.recipient(id, r).is_none_or(|s| s.status.is_final()) {
            finals.insert((shard, message, r));
        }
    }
    world.durable = finals;
}

#[derive(Default)]
struct Session {
    finished: bool,
    overdue: usize,
    errors: u64,
    expired: u64,
    refused: u64,
    dropped: u64,
    held: u64,
    deferred: u64,
    forgotten: u64,
    answers: AnswerStats,
    tenants: BTreeMap<u32, AnswerStats>,
}

type Feed = (usize, Spool, Vec<u16>);

type Started = (
    Vec<Sched<Simulated>>,
    Vec<JoinHandle<()>>,
    Vec<Feed>,
    Vec<JoinHandle<Keeper>>,
    Vec<store::Changes>,
);

fn start_cores(
    machine: &Machine,
    starts: Vec<store::Start>,
    driver: &Rc<SimDriver>,
    world: &Shared,
) -> Option<Started> {
    let mesh = Arc::new(Mesh::<Note>::new(CORES));
    let mut started: Started = Default::default();
    for start in starts {
        let index = start.index();
        let core = usize::from(index) + 1;
        let (spool, owner, pending) = machine.block_on(core, async move {
            let core = timeout(Duration::from_secs(60), start.open())
                .await
                .ok()?
                .ok()?;
            timeout(Duration::from_secs(60), Spool::open(core, 3, LIMITS))
                .await
                .ok()?
                .ok()
        })?;
        let shards: Vec<u16> = (0..SHARDS).filter(|s| s % CORES == index).collect();
        world.borrow_mut().spools.push(spool.clone());
        world.borrow_mut().restored += pending.len() as u64;
        started.3.push(machine.spawn_on(core, owner.run()));
        started.4.push(spool.changes().clone());
        let ends = mesh.take(index).expect("ends");
        let transport_world = Rc::clone(world);
        let transport_driver = Rc::clone(driver);
        let opened = spool.clone();
        let (sched, done) = machine.block_on(core, async move {
            let clock = Clock::start();
            let transport = Simulated {
                world: transport_world,
                driver: transport_driver,
                clock,
            };
            let tens = Tens {
                world: Rc::clone(&transport.world),
                named: RefCell::default(),
            };
            let (sched, done) = Sched::start(
                ends,
                opened,
                transport,
                Rc::new(tens),
                clock,
                config(),
                &WATCHED,
            );
            sched.use_keys(Rc::new(Shredded));
            sched.restore(pending, |_| Some(1));
            (sched, done)
        });
        started.1.push(done);
        started.2.push((core, spool, shards));
        world.borrow_mut().scheds.push(sched.clone());
        started.0.push(sched);
    }
    Some(started)
}

fn session(driver: &Rc<SimDriver>, world: &Shared, intake_on: bool, limit: Duration) -> Session {
    let stalls = Stalls {
        per_mille: 50,
        max: Duration::from_millis(5),
    };
    let machine = Machine::new(Rc::clone(driver), usize::from(CORES) + 1, stalls);
    let setup = Setup {
        cores: CORES,
        credits: 4,
        reserve: 0,
        flush: u32::from(world.borrow().fill),
    };
    let Ok(Ok(booted)) = machine.block_on(0, async move {
        timeout(Duration::from_secs(60), boot(PATH, setup)).await
    }) else {
        return Session::default();
    };
    let committer = machine.spawn_on(0, booted.committer.run());
    world.borrow_mut().spools.clear();
    world.borrow_mut().scheds.clear();
    world.borrow_mut().in_attempt.clear();
    world.borrow_mut().closing = false;
    let Some((scheds, meshes, feeds, owners, closers)) =
        start_cores(&machine, booted.starts, driver, world)
    else {
        return Session::default();
    };
    durable(&mut world.borrow_mut());
    let mut intakes = Vec::new();
    if intake_on {
        for ((core, spool, shards), sched) in feeds.into_iter().zip(&scheds) {
            let feed = intake(
                spool,
                sched.clone(),
                shards,
                Rc::clone(driver),
                Rc::clone(world),
            );
            intakes.push(machine.spawn_on(core, feed));
        }
    }
    let client = booted.client;
    disturb(&machine, driver, world, &client);
    let watched = Rc::clone(world);
    let power = Rc::clone(driver);
    let result = machine.block_on(0, async move {
        let running = Rc::new(Cell::new(true));
        let ticker = ticker(client.clone(), Rc::clone(&running));
        let settled = Rc::clone(&watched);
        let mut work = pin!(async move {
            for feed in intakes {
                feed.await;
            }
            settle(&settled).await;
        });
        let mut halt = pin!(halted(Rc::clone(&power)));
        let race = poll_fn(|cx| {
            if work.as_mut().poll(cx).is_ready() {
                return Poll::Ready(true);
            }
            halt.as_mut().poll(cx).map(|()| false)
        });
        let finished = matches!(timeout(limit, race).await, Ok(true));
        running.set(false);
        let session = tally(&scheds, finished);
        if power.is_halted() {
            return session;
        }
        watched.borrow_mut().closing = true;
        let stop = async move {
            ticker.await;
            for sched in &scheds {
                sched.close();
            }
            for done in meshes {
                done.await;
            }
            for closer in closers {
                closer.close();
            }
            for owner in owners {
                drop(owner.await);
            }
            drop(scheds);
            watched.borrow_mut().spools.clear();
            watched.borrow_mut().scheds.clear();
            drop(client);
            drop(committer.await);
        };
        let _ = timeout(Duration::from_secs(600), unless_halted(power, stop)).await;
        session
    });
    world.borrow_mut().spools.clear();
    world.borrow_mut().scheds.clear();
    result
}

fn tally(scheds: &[Sched<Simulated>], finished: bool) -> Session {
    Session {
        finished,
        overdue: scheds.iter().map(Sched::overdue).sum(),
        errors: scheds.iter().map(|s| s.report_errors().total()).sum(),
        refused: scheds.iter().map(Sched::refused).sum(),
        expired: scheds.iter().map(Sched::expired).sum(),
        dropped: scheds.iter().map(|s| s.unopened_stats().dropped).sum(),
        held: scheds.iter().map(|s| s.unopened_stats().held).sum(),
        deferred: scheds.iter().map(|s| s.unopened_stats().deferred).sum(),
        forgotten: scheds.iter().map(|s| s.unopened_stats().forgotten).sum(),
        answers: answers(scheds),
        tenants: WATCHED
            .iter()
            .map(|t| (*t, tenant_answers(scheds, *t)))
            .filter(|(_, stats)| *stats != AnswerStats::default())
            .collect(),
    }
}

const WATCHED: [u32; 4] = [0, 1, 2, 3];

fn answers(scheds: &[Sched<Simulated>]) -> AnswerStats {
    let mut all = AnswerStats::default();
    let mut split = AnswerStats::default();
    for sched in scheds {
        add(&mut all, sched.answers());
        for tenant in WATCHED {
            add(&mut split, sched.tenant_stats(tenant).answers);
        }
    }
    assert_eq!(split, all, "tenant answers add up to the totals");
    all
}

fn tenant_answers(scheds: &[Sched<Simulated>], tenant: u32) -> AnswerStats {
    let mut all = AnswerStats::default();
    for sched in scheds {
        add(&mut all, sched.tenant_stats(tenant).answers);
    }
    all
}

fn give(world: &mut World, tenant: u32, answer: Answer) {
    let stats = world.given.entry(tenant).or_default();
    match answer {
        Answer::Delivered => stats.delivered += 1,
        Answer::Failed => stats.failed += 1,
        Answer::Deferred(_) => stats.deferred += 1,
        Answer::Unopened { .. } | Answer::Later(_) => stats.later += 1,
    }
}

fn add(all: &mut AnswerStats, stats: AnswerStats) {
    all.delivered += stats.delivered;
    all.failed += stats.failed;
    all.deferred += stats.deferred;
    all.later += stats.later;
}

fn verify(seed: u64, world: &World) {
    assert_eq!(world.overlaps, 0, "seed {seed}: recipient in two attempts");
    assert_eq!(world.early, 0, "seed {seed}: attempt before due");
    assert_eq!(world.again, 0, "seed {seed}: durable final attempted again");
    assert_eq!(
        world.misrouted, 0,
        "seed {seed}: attempt in the wrong queue"
    );
    let finals: BTreeSet<Key> = world.finals.keys().copied().collect();
    assert!(finals.is_subset(&world.submitted));
    for &(shard, message, r) in world.recipients.difference(&finals) {
        let cancelled = world.cancelling.contains(&(shard, message));
        let expires = world.expiries[&(shard, message)] < u64::MAX / 2;
        assert!(
            cancelled || expires,
            "seed {seed}: recipient {r} of ({shard}, {message}) never final"
        );
    }
    assert!(world.attempts > 0);
    assert!(world.unrouted > 0);
}

fn one_session(seed: u64) {
    let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
    let world: Shared = Rc::default();
    let run = session(&driver, &world, true, HORIZON);
    assert!(run.finished, "seed {seed}: not every message finished");
    assert_eq!(run.overdue, 0, "seed {seed}: attempt over the bound");
    assert_eq!(run.errors, 0, "seed {seed}: report refused");
    assert_eq!(run.refused, 0, "seed {seed}: enqueue refused");
    assert!(run.expired > 0, "seed {seed}: no expiry ran");
    assert!(
        run.dropped > 0 && run.held > 0 && run.deferred > 0,
        "seed {seed}: unopened answers not seen"
    );
    assert!(
        run.forgotten > 0,
        "seed {seed}: no forgotten generation dropped"
    );
    let world = world.borrow();
    verify(seed, &world);
    assert!(
        world.finals.values().all(|n| *n == 1),
        "seed {seed}: final answer twice"
    );
    assert!(world.replies > 0);
    let finals: u64 = world.finals.values().map(|n| u64::from(*n)).sum();
    assert_eq!(
        run.answers.delivered + run.answers.failed,
        finals,
        "seed {seed}: final answers counted"
    );
    assert!(run.answers.delivered > 0 && run.answers.failed > 0 && run.answers.deferred > 0);
    assert!(
        run.answers.later > 0,
        "seed {seed}: unopened answers counted"
    );
    assert_eq!(run.tenants, world.given, "seed {seed}: answers per tenant");
}

fn restart(seed: u64) {
    let world: Shared = Rc::default();
    let config = Config {
        halt_after: Some(200 + seed * 7_919 % 4_000),
        faults: Faults {
            torn_write: MILLION / 4,
            ..Faults::default()
        },
        ..Config::default()
    };
    let first = Rc::new(SimDriver::with_disk(seed, config, created(seed)));
    session(&first, &world, true, FIRST);
    let second = Rc::new(SimDriver::with_disk(
        seed + 1,
        Config::default(),
        first.crash(),
    ));
    let run = session(&second, &world, false, HORIZON);
    assert!(
        run.finished,
        "seed {seed}: not every message finished after restart"
    );
    assert_eq!(run.overdue, 0, "seed {seed}: attempt over the bound");
    assert_eq!(run.refused, 0, "seed {seed}: enqueue refused");
    assert!(world.borrow().restored > 0, "seed {seed}: nothing restored");
    verify(seed, &world.borrow());
}

fn store_failure(seed: u64) {
    let fault = 25 + seed;
    let world: Shared = Rc::default();
    world.borrow_mut().fault = Some(fault);
    let first = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
    first.fail_sync(fault);
    let run = session(&first, &world, true, Duration::from_hours(12));
    assert!(first.syncs() >= fault, "seed {seed}: no sync failed");
    assert!(run.errors > 0, "seed {seed}: no result write failed");
    {
        let mut world = world.borrow_mut();
        let most = world.finals.values().max().copied();
        assert_eq!(
            most,
            Some(1),
            "seed {seed}: sent again after a final answer"
        );
        assert_eq!(world.after_fault, 0, "seed {seed}: attempt after the fault");
        assert!(world.failed_at.is_some(), "seed {seed}: fault not seen");
        world.fault = None;
        world.failed_at = None;
    }
    let second = Rc::new(SimDriver::with_disk(
        seed + 1,
        Config::default(),
        first.crash(),
    ));
    let run = session(&second, &world, false, HORIZON);
    assert!(
        run.finished,
        "seed {seed}: not every message finished after restart"
    );
    let world = world.borrow();
    assert!(world.restored > 0, "seed {seed}: nothing restored");
    verify(seed, &world);
    assert!(
        world.finals.values().all(|n| *n <= 2),
        "seed {seed}: sent again more than once"
    );
}

fn store_full(seed: u64) {
    let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
    let world: Shared = Rc::default();
    world.borrow_mut().fill = true;
    let run = session(&driver, &world, true, HORIZON);
    assert!(run.finished, "seed {seed}: not every message finished");
    assert!(run.errors > 0, "seed {seed}: no result write failed");
    let world = world.borrow();
    verify(seed, &world);
    assert_eq!(world.while_unsaved, 0, "seed {seed}: attempt while paused");
    assert!(
        world.finals.values().all(|n| *n == 1),
        "seed {seed}: sent again after a final answer"
    );
}

#[test]
fn a_store_failure_stops_delivery_and_a_restart_resends_at_most_once() {
    check(10..22, store_failure);
}

#[test]
fn a_full_store_keeps_results_until_they_are_saved() {
    check(0..8, store_full);
}

#[test]
fn every_recipient_is_attempted_until_final_once_at_a_time() {
    check(0..8, one_session);
}

#[test]
fn queues_are_rebuilt_after_a_crash_and_finish() {
    check(0..12, restart);
}
