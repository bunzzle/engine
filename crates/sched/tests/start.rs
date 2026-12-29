use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::future::poll_fn;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::pin;
use std::rc::Rc;
use std::task::Poll;
use std::time::Duration;

use control::{
    Created, KeyError, KeySource, Limits as TenantLimits, Name, Naming, Object, Pool, Ready,
    SiteHealth, State, Tenant,
};
use crypto::{BatchKey, Secret, Tenant as Root, TenantKeys, Wrap, day_public, open_batch};
use keys::{BatchSettings, Batches, SearchKeys, Working};
use rt::sim::{Config, Disk, Faults, Machine, SimDriver, Stalls, check};
use rt::{JoinHandle, Runtime, sleep, spawn, timeout};
use sched::{
    Answer, Answered, Attempt, Batched, Bounced, Clock, Draft, Keys, Kind, Limits, Meshes, Node,
    OwnStats, Parts, QUEUE_MEMORY, QueueDone, QueueRefusal, Reason, Refusal, Running, SITE_PAGE,
    Settings, SiteRow, Suppression, Transport, Unsealable, Unwrapped, queue_cost,
};
use spool::{Body, Head, HeadClear, Message, MessageId, SLICE, Slice};
use store::{Client, DataFile, Options, SLOT_SIZE, Setup, boot};

const PATH: &str = "/data/store";
const SHARDS: u16 = 8;
const MESSAGES: u64 = 12;
const SLACK: u64 = 1_000;
const HORIZON: Duration = Duration::from_hours(7 * 24);
const FIRST: Duration = Duration::from_mins(30);
const MILLION: u32 = 1_000_000;
const MOST: u32 = 1_373;
const TENANTS: [u32; 3] = [1, 2, 3];
const QUEUED_TWO: u64 = 1_500;
const QUEUED_THREE: u64 = 60;
const CHANGES: u32 = 30;

const OPTIONS: Options = Options {
    journal_size: 8 * SLOT_SIZE,
    region_size: 8 * SLOT_SIZE,
    region_count: 160,
    shards: SHARDS as u32,
};

const DOMAINS: [&str; 10] = [
    "example.org",
    "example.net",
    "mail.example.com",
    "a.example",
    "b.example",
    "xn--bcher-kva.example",
    "d-1.example",
    "f.g.h.example",
    "test",
    "z.example",
];

const REBOUND: [&str; 2] = ["example.org", "a.example"];

type Key = (u16, u64, u32);
type Named = (u32, Box<str>, u32);
type Pair = (u32, Box<str>);

#[derive(Default)]
struct World {
    nodes: Vec<Node<Simulated>>,
    cores: u16,
    accepted: BTreeMap<Key, (u32, Box<str>, u32)>,
    tenants: BTreeMap<(u16, u64), u32>,
    names: BTreeMap<Named, u32>,
    clashes: u64,
    finals: BTreeSet<Key>,
    misrouted: u64,
    wrong: u64,
    over: u64,
    refusals: BTreeMap<String, u64>,
    attempts: u64,
    restored: u64,
    writes: u64,
    rebinds: u64,
    taken: BTreeMap<u32, u64>,
    counted: BTreeMap<u32, u64>,
    bounces: Vec<(u32, Box<str>, bool)>,
    earlier: BTreeSet<Pair>,
    recovered: Vec<(Pair, Option<Suppression>)>,
    before_suspend: BTreeMap<Pair, Option<Suppression>>,
    unread: u64,
    memory: Option<u64>,
    most: u64,
}

type Shared = Rc<RefCell<World>>;

fn key(id: MessageId, r: u32) -> Key {
    (id.shard, id.key, r)
}

fn queued_limit(tenant: u32) -> u64 {
    match tenant {
        2 => QUEUED_TWO,
        3 => QUEUED_THREE,
        _ => 0,
    }
}

fn tenant(id: u32, rate: u32, state: State) -> Object {
    let limits = match id {
        2 => TenantLimits {
            rate,
            burst: 500,
            connections: 0,
            queued: QUEUED_TWO,
        },
        3 => TenantLimits {
            rate: 100,
            burst: 20,
            connections: 0,
            queued: QUEUED_THREE,
        },
        _ => TenantLimits::default(),
    };
    Object::Tenant(Tenant {
        id,
        generation: 1,
        state,
        default_pool: 1,
        pools: vec![1, 2],
        limits,
    })
}

fn pool(id: u32) -> Object {
    let octet = u8::try_from(id).expect("small");
    Object::Pool(Pool {
        id,
        addresses: vec![(IpAddr::V4(Ipv4Addr::new(192, 0, 2, octet)), 1)],
    })
}

struct Toy {
    batches: RefCell<Batches>,
}

impl Default for Toy {
    fn default() -> Self {
        Self {
            batches: RefCell::new(Batches::new(BatchSettings::default())),
        }
    }
}

impl KeySource for Toy {
    fn get(&self, tenant: u32, generation: u32) -> Option<TenantKeys> {
        let root = Root::new(&Secret::new(
            [u8::try_from(tenant % 200).expect("small"); 32],
        ));
        Some(TenantKeys::derive(tenant, generation, &root, 1))
    }

    fn create(&self, _: u32, _: u32) -> Created<'_> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn ready(&self, tenant: u32, generation: u32) -> Ready<'_> {
        Box::pin(std::future::ready(
            self.get(tenant, generation).ok_or(KeyError::Unknown),
        ))
    }
}

const TOY_DAY: u32 = 20_000;

fn toy_day_secret(tenant: u32, day: u32) -> Secret<32> {
    let mut bytes = [9; 32];
    bytes[..4].copy_from_slice(&tenant.to_le_bytes());
    bytes[4..8].copy_from_slice(&day.to_le_bytes());
    Secret::new(bytes)
}

impl Keys for Toy {
    fn batch(&self, tenant: u32, generation: u32, shard: u16, first: u64) -> Batched<'_> {
        let batch = match self.get(tenant, generation) {
            Some(keys) => {
                let public = |day| day_public(&toy_day_secret(tenant, day)).expect("public");
                let working = Working {
                    keys,
                    day: TOY_DAY,
                    oldest: TOY_DAY,
                    retention: 30,
                    pending_retention: None,
                    force_after: Duration::ZERO,
                    today: public(TOY_DAY),
                    tomorrow: public(TOY_DAY + 1),
                    search: SearchKeys::default(),
                    seen: TOY_DAY,
                };
                self.batches
                    .borrow_mut()
                    .seal(&working, shard, first, rt::now())
                    .map_err(|_| KeyError::Unavailable)
            }
            None => Err(KeyError::Unavailable),
        };
        Box::pin(std::future::ready(batch))
    }

    fn batch_key(
        &self,
        tenant: u32,
        generation: u32,
        shard: u16,
        id: u64,
        wrap: Wrap,
    ) -> Unwrapped<'_> {
        let key = if (wrap.generation, wrap.shard) == (generation, shard) {
            open_batch(&toy_day_secret(tenant, wrap.day), tenant, id, &wrap)
                .map(|secret| Rc::new(BatchKey::new(&secret)))
                .map_err(|_| Unsealable::Bad)
        } else {
            Err(Unsealable::Bad)
        };
        Box::pin(std::future::ready(key))
    }
}

struct Simulated {
    world: Shared,
    driver: Rc<SimDriver>,
    core: u16,
}

impl Simulated {
    fn below(&self, n: u64) -> u64 {
        self.driver.random() % n
    }

    fn answer(&self) -> Answer {
        match self.below(20) {
            0..=10 => Answer::Delivered,
            11..=12 => Answer::Failed,
            13..=15 => Answer::Deferred(Kind::Temporary),
            16 => Answer::Deferred(Kind::Greylisted),
            17 => Answer::Deferred(Kind::Throttled),
            _ => Answer::Deferred(Kind::RetryAfter(self.below(600_000))),
        }
    }
}

impl Transport for Simulated {
    async fn send(&self, attempt: Attempt) -> Vec<Answered> {
        {
            let mut world = self.world.borrow_mut();
            world.attempts += 1;
            let entry = world.nodes[usize::from(self.core)]
                .queues()
                .entry(attempt.queue);
            for c in &attempt.recipients {
                let k = key(attempt.message, c.recipient);
                let Some((tenant, domain, queue)) = world.accepted.get(&k).cloned() else {
                    world.misrouted += 1;
                    continue;
                };
                if queue != attempt.queue || tenant != attempt.tenant {
                    world.misrouted += 1;
                }
                let right = entry.as_ref().is_some_and(|e| {
                    e.name.tenant == tenant && e.name.domain == domain && e.name.generation == 1
                });
                if !right {
                    world.wrong += 1;
                }
            }
        }
        sleep(Duration::from_millis(1 + self.below(2_000))).await;
        let answered: Vec<Answered> = {
            let mut world = self.world.borrow_mut();
            attempt
                .recipients
                .iter()
                .map(|c| {
                    let answer = self.answer();
                    if matches!(answer, Answer::Delivered | Answer::Failed) {
                        world.finals.insert(key(attempt.message, c.recipient));
                    }
                    let bounced = (answer == Answer::Failed).then(|| {
                        let id = attempt.message;
                        let address: Box<str> =
                            format!("gone{}x{}x{}@example.org", id.shard, id.key, c.recipient)
                                .into();
                        let live = !self.below(4).is_multiple_of(4);
                        world.bounces.push((attempt.tenant, address.clone(), live));
                        Bounced {
                            generation: if live { 1 } else { 2 },
                            address,
                        }
                    });
                    Answered {
                        recipient: c.recipient,
                        answer,
                        reply: Vec::new(),
                        event: None,
                        bounced,
                    }
                })
                .collect()
        };
        for bounced in answered.iter().filter_map(|a| a.bounced.as_ref()) {
            let pair = (attempt.tenant, bounced.address.clone());
            if !self.world.borrow().earlier.contains(&pair) {
                continue;
            }
            let node = self.world.borrow().nodes[usize::from(self.core)].clone();
            let lists = node.suppressions();
            let read = timeout(
                Duration::from_secs(60),
                lists.get(attempt.tenant, &bounced.address),
            )
            .await;
            let suspended = node
                .table()
                .tenant(attempt.tenant)
                .is_some_and(|t| t.state == State::Suspended);
            let mut world = self.world.borrow_mut();
            let captured = match read {
                Ok(Ok(value)) => Some(value),
                Ok(Err(Refusal::Tenant)) if suspended => world.before_suspend.get(&pair).copied(),
                _ => None,
            };
            if let Some(value) = captured {
                world.recovered.push((pair, value));
            } else {
                world.unread += 1;
            }
        }
        answered
    }

    fn sites(&self) -> Vec<SiteRow> {
        (0..300_u32)
            .map(|n| {
                let n = n * 2 + u32::from(self.core);
                SiteRow {
                    egress: IpAddr::V4(Ipv4Addr::new(
                        10,
                        0,
                        0,
                        u8::try_from(self.core).expect("core") + 1,
                    )),
                    site: format!("site-{n:05}.example").into(),
                    window: 5,
                    limit: 400,
                    in_use: u64::from(n % 7),
                    health: SiteHealth::Normal,
                    paused: n % 11 == 0,
                    rate: (n % 3 == 0).then_some(1_000),
                }
            })
            .collect()
    }

    fn pause_site(&self, egress: IpAddr, site: &str, on: bool) -> bool {
        let _ = (egress, site, on);
        true
    }
}

fn created(seed: u64) -> Disk {
    let setup = Rc::new(SimDriver::new(seed, Config::default()));
    Runtime::new(setup.clone()).block_on(async {
        DataFile::create(PATH, &OPTIONS).await.expect("create");
    });
    setup.crash()
}

fn settings() -> Settings {
    Settings {
        node: 3,
        spool: spool::Limits {
            recipients: MOST,
            inline: 2048,
            body: 512 * 1024,
            read: 1024 * 1024,
        },
        naming: Naming {
            key: *b"naming key 16 by",
            shards: u32::from(SHARDS),
            cache: 16,
        },
        sched: sched::Config {
            limits: Limits {
                active: 60,
                queue: 12,
                batch: 25,
            },
            slack: SLACK,
            ..sched::Config::new(u32::from(SHARDS))
        },
        budget: usize::try_from(OPTIONS.region_size / 2).expect("fits"),
        watched: TENANTS.to_vec(),
    }
}

fn refused(world: &Shared, refusal: Refusal) {
    *world
        .borrow_mut()
        .refusals
        .entry(format!("{refusal:?}"))
        .or_default() += 1;
}

fn open_total(world: &World, tenant: u32) -> u64 {
    world
        .nodes
        .iter()
        .flat_map(|n| n.spool().open_counts())
        .filter(|(t, _)| *t == tenant)
        .map(|(_, n)| n)
        .sum()
}

fn note_name(world: &mut World, tenant: u32, domain: &str, pool: u32, queue: u32) {
    if REBOUND.contains(&domain) {
        return;
    }
    let name = (tenant, Box::from(domain), pool);
    if let Some(old) = world.names.insert(name, queue)
        && old != queue
    {
        world.clashes += 1;
    }
}

async fn recipients(
    node: &Node<Simulated>,
    draft: &mut Draft,
    count: u32,
    driver: &SimDriver,
    world: &Shared,
) -> Option<Vec<Box<str>>> {
    let mut domains = Vec::new();
    for r in 0..count {
        let domain = DOMAINS[usize::try_from(driver.random() % 10).expect("small")];
        let blocked = driver.random().is_multiple_of(50)
            || !world.borrow().refusals.contains_key("Suppressed");
        let address = if blocked {
            format!("blocked@{domain}")
        } else {
            format!("r{r}@{}", domain.to_ascii_uppercase())
        };
        let mut tries = 0;
        loop {
            match node.recipient(draft, &address).await {
                Ok(queue) => {
                    note_name(
                        &mut world.borrow_mut(),
                        draft.tenant(),
                        domain,
                        draft.pool(),
                        queue,
                    );
                    domains.push(Box::from(domain));
                    break;
                }
                Err(Refusal::Suppressed) => {
                    refused(world, Refusal::Suppressed);
                    break;
                }
                Err(Refusal::Busy) if tries < 40 => {
                    refused(world, Refusal::Busy);
                    tries += 1;
                    sleep(Duration::from_millis(50 + driver.random() % 400)).await;
                }
                Err(refusal) => {
                    refused(world, refusal);
                    return None;
                }
            }
        }
    }
    Some(domains)
}

fn message(id: MessageId, draft: &Draft, now: u64) -> Message {
    let queues = draft.queues();
    let slices = queues
        .chunks(SLICE as usize)
        .map(|chunk| Slice {
            queues: chunk.to_vec(),
            sealed: vec![6; 4 * chunk.len()],
        })
        .collect();
    Message {
        id,
        tenant: draft.tenant(),
        head: Head {
            clear: HeadClear {
                recipients: u32::try_from(queues.len()).expect("fits"),
                accepted: now,
                ..HeadClear::default()
            },
            expiry: u64::MAX / 2,
            wrap: [3; spool::WRAP],
            sealed: vec![1; 64],
        },
        body: Body::Inline(vec![2; 300]),
        slices,
    }
}

async fn intake(node: Node<Simulated>, shards: Vec<u16>, driver: Rc<SimDriver>, world: Shared) {
    for n in 0..MESSAGES {
        let shard = shards[usize::try_from(n).expect("small") % shards.len()];
        let tenant = TENANTS[usize::try_from(driver.random() % 3).expect("small")];
        let count = if tenant == 1 && driver.random().is_multiple_of(8) {
            MOST - u32::try_from(driver.random() % 40).expect("small")
        } else {
            1 + u32::try_from(driver.random() % 40).expect("small")
        };
        let pool = driver.random().is_multiple_of(3).then_some(2);
        let mut draft = match node.draft(tenant, pool) {
            Ok(draft) => draft,
            Err(refusal) => {
                refused(&world, refusal);
                sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let Some(domains) = recipients(&node, &mut draft, count, &driver, &world).await else {
            continue;
        };
        if domains.is_empty() {
            continue;
        }
        let Ok(id) = node.spool().id(shard).await else {
            return;
        };
        let message = message(id, &draft, node.sched().clock().now());
        let queues = draft.queues().to_vec();
        {
            let mut world = world.borrow_mut();
            world.tenants.insert((id.shard, id.key), tenant);
            for (r, (domain, queue)) in (0..).zip(domains.into_iter().zip(queues)) {
                world.accepted.insert(key(id, r), (tenant, domain, queue));
            }
        }
        match node.accept(draft, message).await {
            Ok(()) => {
                let mut world = world.borrow_mut();
                *world.taken.entry(tenant).or_default() += 1;
                let limit = queued_limit(tenant);
                if limit > 0 && open_total(&world, tenant) > limit {
                    world.over += 1;
                }
                let stats = node.memory().stats();
                world.over += u64::from(stats.used > stats.limit);
                world.most = world.most.max(stats.used);
            }
            Err(refusal) => {
                world
                    .borrow_mut()
                    .accepted
                    .retain(|&(shard, k, _), _| (shard, k) != (id.shard, id.key));
                refused(&world, refusal);
            }
        }
        if driver.random().is_multiple_of(3) {
            sleep(Duration::from_millis(driver.random() % 500)).await;
        }
    }
}

async fn admin(
    node: Node<Simulated>,
    driver: Rc<SimDriver>,
    world: Shared,
    running: Rc<Cell<bool>>,
) {
    let mut suspended = false;
    for _ in 0..CHANGES {
        if !running.get() {
            break;
        }
        sleep(Duration::from_millis(500 + driver.random() % 2_000)).await;
        let change = if driver.random().is_multiple_of(2) {
            suspended = !suspended;
            let state = if suspended {
                State::Suspended
            } else {
                State::Active
            };
            tenant(3, 500, state)
        } else {
            let rate = 1_000 + u32::try_from(driver.random() % 9_000).expect("small");
            tenant(2, rate, State::Active)
        };
        if node.write(change).await.is_ok() {
            world.borrow_mut().writes += 1;
        }
    }
    if suspended && node.write(tenant(3, 500, State::Active)).await.is_ok() {
        world.borrow_mut().writes += 1;
    }
}

async fn rebinder(
    node: Node<Simulated>,
    core: u16,
    driver: Rc<SimDriver>,
    world: Shared,
    running: Rc<Cell<bool>>,
) {
    for _ in 0..CHANGES {
        if !running.get() {
            break;
        }
        sleep(Duration::from_millis(300 + driver.random() % 3_000)).await;
        let tenant = TENANTS[usize::try_from(driver.random() % 3).expect("small")];
        let domain = REBOUND[usize::try_from(driver.random() % 2).expect("small")];
        if node.queues().naming_core(tenant, domain) != core {
            continue;
        }
        let from = 1 + u32::try_from(driver.random() % 2).expect("small");
        let name = Name {
            tenant,
            domain: domain.into(),
            generation: 1,
            pool: from,
        };
        if node.rebind(&name, 3 - from).await.is_ok() {
            world.borrow_mut().rebinds += 1;
        }
    }
}

async fn setup(node: &Node<Simulated>, world: &Shared) -> bool {
    let missing: Vec<Object> = {
        let table = node.table();
        let mut objects = Vec::new();
        for id in [1, 2] {
            if table.pool(id).is_none() {
                objects.push(pool(id));
            }
        }
        for id in TENANTS {
            if table.tenant(id).is_none_or(|t| t.state != State::Active) {
                objects.push(tenant(id, 5_000, State::Active));
            }
        }
        objects
    };
    for object in missing {
        if node.write(object).await.is_err() {
            return false;
        }
        world.borrow_mut().writes += 1;
    }
    for tenant in TENANTS {
        for domain in DOMAINS {
            let address = format!("Blocked@{}", domain.to_ascii_uppercase());
            loop {
                let added = node
                    .suppressions()
                    .add(tenant, &address, Reason::Manual, None)
                    .await;
                match added {
                    Ok(()) => break,
                    Err(Refusal::Tenant | Refusal::Busy) => sleep(Duration::from_millis(10)).await,
                    Err(_) => return false,
                }
            }
        }
    }
    let earlier: Vec<Pair> = world
        .borrow()
        .earlier
        .iter()
        .filter(|(tenant, _)| *tenant == 3)
        .cloned()
        .collect();
    for pair in earlier {
        let Ok(value) = node.suppressions().get(pair.0, &pair.1).await else {
            return false;
        };
        world.borrow_mut().before_suspend.insert(pair, value);
    }
    true
}

async fn ready(node: &Node<Simulated>) {
    loop {
        let all = {
            let table = node.table();
            TENANTS
                .iter()
                .all(|t| table.tenant(*t).is_some_and(|t| t.state == State::Active))
        };
        if all {
            return;
        }
        sleep(Duration::from_millis(10)).await;
    }
}

async fn settle(world: &Shared) {
    loop {
        sleep(Duration::from_secs(10)).await;
        let empty = world
            .borrow()
            .nodes
            .iter()
            .all(|n| n.spool().messages().is_empty());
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

#[derive(Default)]
struct Session {
    finished: bool,
    refused: u64,
    versions: BTreeSet<u64>,
    tables: BTreeSet<String>,
    leaked: u64,
    bounced: u64,
    bounce_wrong: u64,
}

fn start(
    machine: &Machine,
    starts: Vec<store::Start>,
    driver: &Rc<SimDriver>,
    world: &Shared,
    cores: u16,
) -> Option<(Vec<Running>, Vec<Vec<u16>>)> {
    let memory = world.borrow().memory.unwrap_or(QUEUE_MEMORY);
    let meshes = std::sync::Arc::new(Meshes::limited(cores, memory));
    let mut tasks = Vec::new();
    for start in starts {
        let index = start.index();
        let links = meshes.take(index).expect("links");
        let transport = Simulated {
            world: Rc::clone(world),
            driver: Rc::clone(driver),
            core: index,
        };
        tasks.push(machine.spawn_on(usize::from(index) + 1, async move {
            let core = timeout(Duration::from_secs(60), start.open())
                .await
                .ok()?
                .ok()?;
            let shards = core.shards.clone();
            let parts = Parts {
                keys: Rc::new(Toy::default()),
                transport,
                clock: Clock::start(),
            };
            let started = Node::start(core, links, settings(), parts);
            let (node, running) = timeout(Duration::from_secs(60), started).await.ok()?.ok()?;
            Some((node, running, shards))
        }));
    }
    let started = machine.block_on(0, async move {
        let mut started = Vec::new();
        for task in tasks {
            started.push(task.await);
        }
        started
    });
    let mut runnings = Vec::new();
    let mut shards = Vec::new();
    let mut world = world.borrow_mut();
    world.nodes.clear();
    world.cores = cores;
    for one in started {
        let (node, running, owned) = one?;
        world.restored += node.restored();
        world.nodes.push(node);
        runnings.push(running);
        shards.push(owned);
    }
    assert_eq!(miscounted(&world.nodes), 0, "queue memory after the start");
    Some((runnings, shards))
}

struct Tasks {
    work: Vec<JoinHandle<()>>,
    side: Vec<JoinHandle<()>>,
}

fn spawn_tasks(
    machine: &Machine,
    shards: &[Vec<u16>],
    driver: &Rc<SimDriver>,
    world: &Shared,
    running: &Rc<Cell<bool>>,
) -> Tasks {
    let nodes = world.borrow().nodes.clone();
    let mut tasks = Tasks {
        work: Vec::new(),
        side: Vec::new(),
    };
    for (index, node) in nodes.iter().enumerate() {
        let core = index + 1;
        let waited = node.clone();
        tasks
            .work
            .push(machine.spawn_on(core, async move { ready(&waited).await }));
        let at = u16::try_from(index).expect("small");
        let rebinds = rebinder(
            node.clone(),
            at,
            Rc::clone(driver),
            Rc::clone(world),
            Rc::clone(running),
        );
        tasks.side.push(machine.spawn_on(core, rebinds));
        let feed = intake(
            node.clone(),
            shards[index].clone(),
            Rc::clone(driver),
            Rc::clone(world),
        );
        tasks.work.push(machine.spawn_on(core, feed));
    }
    let changes = admin(
        nodes[0].clone(),
        Rc::clone(driver),
        Rc::clone(world),
        Rc::clone(running),
    );
    tasks.side.push(machine.spawn_on(1, changes));
    tasks
}

fn miscounted(nodes: &[Node<Simulated>]) -> u64 {
    let mut counted: BTreeMap<u32, u64> = BTreeMap::new();
    for (tenant, messages, recipients) in nodes.iter().flat_map(|n| n.spool().kept()) {
        *counted.entry(tenant).or_default() += queue_cost(messages, recipients);
    }
    let Some(node) = nodes.first() else { return 0 };
    let held = |tenant| node.memory().held(tenant);
    let of = |tenant| counted.get(&tenant).copied().unwrap_or(0);
    let wrong = TENANTS.into_iter().filter(|t| held(*t) != of(*t)).count();
    let all: u64 = counted.values().sum();
    wrong as u64 + u64::from(node.memory().stats().used != all)
}

fn observe(nodes: &[Node<Simulated>], finished: bool) -> Session {
    let mut session = Session {
        finished,
        leaked: miscounted(nodes),
        ..Session::default()
    };
    for node in nodes {
        session.refused += node.sched().refused();
        let table = node.table();
        session.versions.insert(table.version());
        session
            .tables
            .insert(format!("{:?}", table.tenants().collect::<Vec<_>>()));
        for (tenant, open) in node.spool().open_counts() {
            if node.leases().used(&tenant) != open && queued_limit(tenant) > 0 {
                session.leaked += 1;
            }
        }
        for tenant in TENANTS {
            let open = node.spool().open_counts().iter().any(|(t, _)| *t == tenant);
            if !open && node.leases().used(&tenant) > 0 {
                session.leaked += 1;
            }
        }
    }
    session
}

fn count_accepted(world: &Shared, nodes: Vec<Node<Simulated>>) {
    let counts = TENANTS.map(|tenant| {
        let sum: u64 = nodes
            .iter()
            .map(|n| n.sched().tenant_stats(tenant).accepted)
            .sum();
        (tenant, sum)
    });
    drop(nodes);
    let mut world = world.borrow_mut();
    world.nodes.clear();
    for (tenant, sum) in counts.into_iter().filter(|(_, sum)| *sum > 0) {
        *world.counted.entry(tenant).or_default() += sum;
    }
}

fn session(
    driver: &Rc<SimDriver>,
    world: &Shared,
    cores: u16,
    limit: Duration,
    started: impl FnOnce(&World),
) -> Session {
    let stalls = Stalls {
        per_mille: 50,
        max: Duration::from_millis(5),
    };
    let machine = Machine::new(Rc::clone(driver), usize::from(cores) + 1, stalls);
    let setup_store = Setup {
        cores,
        credits: 4,
        reserve: 4,
        flush: 0,
    };
    let Ok(Ok(booted)) = machine.block_on(0, async move {
        timeout(Duration::from_secs(60), boot(PATH, setup_store)).await
    }) else {
        return Session::default();
    };
    let committer = machine.spawn_on(0, booted.committer.run());
    let Some((runnings, shards)) = start(&machine, booted.starts, driver, world, cores) else {
        return Session::default();
    };
    let before = std::mem::take(&mut world.borrow_mut().bounces);
    let live = before
        .into_iter()
        .filter(|(_, _, live)| *live)
        .map(|(t, a, _)| (t, a));
    world.borrow_mut().earlier.extend(live);
    world.borrow_mut().recovered.clear();
    world.borrow_mut().before_suspend.clear();
    world.borrow_mut().unread = 0;
    started(&world.borrow());
    let running = Rc::new(Cell::new(true));
    let nodes = world.borrow().nodes.clone();
    let configured = {
        let node = nodes[0].clone();
        let world = Rc::clone(world);
        machine.block_on(1, async move {
            timeout(Duration::from_secs(60), setup(&node, &world))
                .await
                .unwrap_or(false)
        })
    };
    if !configured {
        return Session::default();
    }
    let Tasks { work, side } = spawn_tasks(&machine, &shards, driver, world, &running);
    let client = booted.client;
    let watched = Rc::clone(world);
    let power = Rc::clone(driver);
    machine.block_on(0, async move {
        let ticker = ticker(client.clone(), Rc::clone(&running));
        let settled = Rc::clone(&watched);
        let mut all = pin!(async move {
            for task in work {
                task.await;
            }
            settle(&settled).await;
        });
        let mut halt = pin!(halted(Rc::clone(&power)));
        let race = poll_fn(|cx| {
            if all.as_mut().poll(cx).is_ready() {
                return Poll::Ready(true);
            }
            halt.as_mut().poll(cx).map(|()| false)
        });
        let finished = matches!(timeout(limit, race).await, Ok(true));
        running.set(false);
        if power.is_halted() {
            return Session::default();
        }
        let wind = async {
            for task in side {
                task.await;
            }
            sleep(Duration::from_secs(1)).await;
        };
        let _ = timeout(
            Duration::from_secs(600),
            unless_halted(Rc::clone(&power), wind),
        )
        .await;
        let mut session = observe(&nodes, finished);
        bounce_check(&power, &watched, &nodes, &mut session).await;
        let stop = async move {
            ticker.await;
            for node in &nodes {
                node.close();
            }
            for running in runnings {
                drop(running.stop().await);
            }
            count_accepted(&watched, nodes);
            drop(client);
            drop(committer.await);
        };
        let _ = timeout(Duration::from_secs(600), unless_halted(power, stop)).await;
        session
    })
}

async fn bounce_check(
    power: &Rc<SimDriver>,
    world: &Shared,
    nodes: &[Node<Simulated>],
    session: &mut Session,
) {
    let bounces = world.borrow().bounces.clone();
    let checked = Rc::new(Cell::new(None));
    let check = {
        let checked = Rc::clone(&checked);
        let nodes = nodes.to_vec();
        let world = Rc::clone(world);
        async move {
            let want = u64::try_from(bounces.len()).expect("fits");
            while nodes
                .iter()
                .map(|n| n.sched().bounced() + n.sched().bounce_failed())
                .sum::<u64>()
                < want
            {
                sleep(Duration::from_millis(100)).await;
            }
            let (earlier, recovered, unread) = {
                let world = world.borrow();
                (world.earlier.clone(), world.recovered.clone(), world.unread)
            };
            let found = bounces_checked(&nodes[0], bounces, &earlier, &recovered, unread);
            checked.set(found.await);
        }
    };
    let _ = timeout(
        Duration::from_secs(600),
        unless_halted(Rc::clone(power), check),
    )
    .await;
    if let Some((bounced, wrong)) = checked.get() {
        session.bounced = bounced;
        session.bounce_wrong = wrong;
    }
}

async fn bounces_checked(
    node: &Node<Simulated>,
    bounces: Vec<(u32, Box<str>, bool)>,
    earlier: &BTreeSet<Pair>,
    recovered: &[(Pair, Option<Suppression>)],
    unread: u64,
) -> Option<(u64, u64)> {
    let current: BTreeSet<Pair> = bounces
        .iter()
        .filter(|(_, _, live)| *live)
        .map(|(t, a, _)| (*t, a.clone()))
        .collect();
    let (mut suppressed, mut wrong) = (0, unread);
    for (tenant, address, live) in bounces {
        let other = tenant % 3 + 1;
        let mine = node.suppressions().get(tenant, &address).await.ok()?;
        let theirs = node.suppressions().get(other, &address).await.ok()?;
        let valid = |s: Option<Suppression>| {
            s.is_none_or(|s| s.reason == Reason::Bounce && s.until.is_none())
        };
        let permanent = mine.is_some() && valid(mine);
        let pair = (tenant, address);
        let reads: Vec<Option<Suppression>> = recovered
            .iter()
            .filter(|(p, _)| *p == pair)
            .map(|(_, r)| *r)
            .collect();
        let captured = !reads.is_empty() && reads.iter().all(|r| valid(*r));
        let recovering = earlier.contains(&pair);
        let right = theirs.is_none()
            && if current.contains(&pair) {
                permanent
                    && (!recovering || captured && reads.iter().all(|r| r.is_none() || *r == mine))
            } else if recovering {
                captured && reads.iter().all(|r| *r == mine)
            } else {
                mine.is_none()
            };
        if !right {
            wrong += 1;
        } else if live {
            suppressed += 1;
        }
    }
    Some((suppressed, wrong))
}

fn verify(seed: u64, world: &World, run: &Session) {
    assert!(run.finished, "seed {seed}: not every message finished");
    assert_eq!(run.refused, 0, "seed {seed}: enqueue refused");
    assert_eq!(run.leaked, 0, "seed {seed}: slots not freed");
    assert_eq!(run.versions.len(), 1, "seed {seed}: versions differ");
    assert_eq!(run.tables.len(), 1, "seed {seed}: tables differ");
    assert_eq!(
        world.misrouted, 0,
        "seed {seed}: attempt in the wrong queue"
    );
    assert_eq!(world.wrong, 0, "seed {seed}: queue entry does not match");
    assert_eq!(run.bounce_wrong, 0, "seed {seed}: bounce suppression wrong");
    assert!(run.bounced > 0, "seed {seed}: no bounce suppressed");
    assert_eq!(world.clashes, 0, "seed {seed}: one name, two ids");
    assert_eq!(world.over, 0, "seed {seed}: queued over the limit");
    assert!(world.attempts > 0, "seed {seed}: nothing attempted");
    assert!(
        world.refusals.contains_key("Suppressed"),
        "seed {seed}: no suppressed recipient"
    );
}

fn names_survive(seed: u64, world: &World) {
    for ((tenant, domain, pool), id) in &world.names {
        let name = Name {
            tenant: *tenant,
            domain: domain.clone(),
            generation: 1,
            pool: *pool,
        };
        let core = world.nodes[0].queues().naming_core(*tenant, domain);
        let owned = world.nodes[usize::from(core)].queues().owned(&name);
        assert_eq!(owned, Some(*id), "seed {seed}: {name:?} changed id");
    }
}

fn one_session(seed: u64, cores: u16) {
    let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
    let world: Shared = Rc::default();
    let run = session(&driver, &world, cores, HORIZON, |_| {});
    verify(seed, &world.borrow(), &run);
    let done = world.borrow();
    assert!(!done.taken.is_empty(), "seed {seed}: nothing accepted");
    assert_eq!(done.counted, done.taken, "seed {seed}: accepted per tenant");
    drop(done);
    assert_eq!(
        run.versions.first().copied(),
        Some(world.borrow().writes),
        "seed {seed}: version gap"
    );
}

fn some_cores(seed: u64) -> u16 {
    if seed.is_multiple_of(2) { 2 } else { 4 }
}

fn restart(seed: u64, cores: u16, memory: Option<u64>) {
    let world: Shared = Rc::new(RefCell::new(World {
        memory,
        ..World::default()
    }));
    let config = Config {
        halt_after: Some(2_000 + seed * 7_919 % 6_000),
        faults: Faults {
            torn_write: MILLION / 4,
            ..Faults::default()
        },
        ..Config::default()
    };
    let first = Rc::new(SimDriver::with_disk(seed, config, created(seed)));
    session(&first, &world, cores, FIRST, |_| {});
    let second = Rc::new(SimDriver::with_disk(
        seed + 1,
        Config::default(),
        first.crash(),
    ));
    let run = session(&second, &world, cores, HORIZON, |world| {
        names_survive(seed, world);
    });
    verify(seed, &world.borrow(), &run);
    if first.is_halted() {
        assert!(world.borrow().restored > 0, "seed {seed}: nothing restored");
    }
}

#[test]
fn intake_names_limits_and_delivers_on_two_cores() {
    check(0..4, |seed| one_session(seed, 2));
}

#[test]
fn intake_names_limits_and_delivers_on_four_cores() {
    check(0..4, |seed| one_session(seed, 4));
}

#[test]
fn start_order_restores_everything_after_a_crash() {
    check(0..6, |seed| {
        restart(seed, some_cores(seed), None);
    });
}

const TIGHT: u64 = 1_000_000;

#[test]
fn a_full_queue_refuses_new_mail_and_loses_none() {
    let refused = Cell::new(0);
    check(0..4, |seed| {
        let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
        let world: Shared = Rc::new(RefCell::new(World {
            memory: Some(TIGHT),
            ..World::default()
        }));
        let run = session(&driver, &world, some_cores(seed), HORIZON, |_| {});
        let world = world.borrow();
        verify(seed, &world, &run);
        assert!(world.most > 0 && world.most <= TIGHT, "seed {seed}");
        let busy = |kind| world.refusals.get(kind).copied().unwrap_or(0);
        refused.set(refused.get() + busy("Full") + busy("Busy"));
    });
    assert!(refused.get() > 0);
}

#[test]
fn a_full_queue_is_counted_again_after_a_crash() {
    check(0..4, |seed| restart(seed, some_cores(seed), Some(TIGHT)));
}

async fn fill(nodes: &[Node<Simulated>], tenant: u32) -> (Vec<Draft>, Refusal) {
    let mut drafts = Vec::new();
    loop {
        let node = &nodes[drafts.len() % nodes.len()];
        let mut draft = node.draft(tenant, None).expect("draft");
        match node.recipient(&mut draft, "one@example.org").await {
            Ok(_) => drafts.push(draft),
            Err(refusal) => return (drafts, refusal),
        }
    }
}

#[test]
fn all_cores_share_one_queue_memory_and_one_share_per_tenant() {
    let driver = Rc::new(SimDriver::with_disk(8, Config::default(), created(8)));
    let limit = Some(100 * queue_cost(1, 1));
    limited_cores(&driver, limit, true, |nodes, shard| async move {
        let memory = nodes[0].memory().clone();
        let (first, refusal) = fill(&nodes, 1).await;
        assert_eq!((first.len(), refusal), (80, Refusal::Busy));
        let (second, refusal) = fill(&nodes, 2).await;
        assert_eq!((second.len(), refusal), (16, Refusal::Busy));
        assert_eq!(nodes[1].memory().stats(), memory.stats());
        assert_eq!(nodes[0].leases().used(&2), 8);
        drop(first);
        assert_eq!(memory.stats().used, memory.held(2));

        let node = &nodes[0];
        let mut draft = node.draft(1, None).expect("draft");
        for r in 0..3 {
            let to = format!("r{r}@example.org");
            node.recipient(&mut draft, &to).await.expect("room");
        }
        let id = node.spool().id(shard).await.expect("id");
        let message = message(id, &draft, node.sched().clock().now());
        node.accept(draft, message).await.expect("accepted");
        assert_eq!(memory.held(1), queue_cost(1, 3));
        node.spool().cancel(id).await.expect("cancelled");
        assert_eq!(memory.held(1), 0);

        let mut wide = node.draft(1, None).expect("draft");
        let mut refusal = None;
        while refusal.is_none() {
            refusal = node.recipient(&mut wide, "a@example.org").await.err();
        }
        drop((second, wide));
        assert_eq!(memory.stats().used, 0);
        assert!(refusal.is_some_and(Refusal::temporary));
        assert!(Refusal::Full.temporary());
    });
}

async fn refusals(nodes: Vec<Node<Simulated>>, shard: u16) {
    let node = &nodes[0];
    assert_eq!(node.draft(9, None).err(), Some(Refusal::Tenant));
    assert_eq!(node.draft(1, Some(7)).err(), Some(Refusal::Pool));
    let mut draft = node.draft(1, None).expect("draft");
    assert_eq!(draft.pool(), 1);
    for bad in [
        "nobody",
        "@example.org",
        "a@-bad.example",
        "a@exa mple.org",
        "a@",
    ] {
        assert_eq!(node.recipient(&mut draft, bad).await, Err(Refusal::Address));
    }
    assert_eq!(
        node.recipient(&mut draft, "blocked@example.org").await,
        Err(Refusal::Suppressed)
    );
    let queue = node
        .recipient(&mut draft, "Someone@Example.ORG")
        .await
        .expect("named");
    let core = usize::from(node.queues().naming_core(1, "example.org"));
    let entry = nodes[core].queues().entry(queue).expect("entry");
    assert_eq!((entry.name.tenant, &*entry.name.domain), (1, "example.org"));
    assert_eq!(draft.queues(), &[queue]);
    let id = node.spool().id(shard).await.expect("id");
    let mut wrong = message(id, &draft, 0);
    wrong.tenant = 2;
    assert_eq!(node.accept(draft, wrong).await, Err(Refusal::Message));
    let mut draft = node.draft(1, None).expect("draft");
    node.recipient(&mut draft, "b@example.org")
        .await
        .expect("named");
    let mut wrong = message(id, &draft, 0);
    wrong.slices[0].queues[0] += 1;
    assert_eq!(node.accept(draft, wrong).await, Err(Refusal::Message));

    let mut draft = node.draft(2, Some(2)).expect("draft");
    for r in 0..10 {
        node.recipient(&mut draft, &format!("r{r}@a.example"))
            .await
            .expect("taken");
    }
    assert_eq!(node.leases().used(&2), 10);
    drop(draft);
    assert_eq!(node.leases().used(&2), 0);

    let mut draft = node.draft(3, None).expect("draft");
    let refused = loop {
        if let Err(refused) = node.recipient(&mut draft, "x@b.example").await {
            break refused;
        }
    };
    let named = draft.queues().len() as u64;
    assert!(refused == Refusal::Busy && named > 0);
    assert_eq!(node.memory().held(3), queue_cost(1, named));
    drop(draft);
    assert_eq!(node.memory().held(3), 0);

    let mut draft = node.draft(3, None).expect("draft");
    node.write(tenant(3, 100, State::Suspended))
        .await
        .expect("suspend");
    while node
        .table()
        .tenant(3)
        .is_some_and(|t| t.state == State::Active)
    {
        sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(
        node.recipient(&mut draft, "x@b.example").await,
        Err(Refusal::Tenant)
    );
    assert_eq!(node.draft(3, None).err(), Some(Refusal::Tenant));
    assert!(!Refusal::Tenant.temporary() && Refusal::Busy.temporary());
}

#[test]
fn node_exposes_the_transports_own_stats() {
    struct Stated {
        stats: OwnStats,
    }

    impl Transport for Stated {
        fn send(&self, _: Attempt) -> impl Future<Output = Vec<Answered>> {
            std::future::ready(Vec::new())
        }

        fn own_stats(&self) -> OwnStats {
            self.stats
        }
    }

    let seed = 5;
    let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
    let machine = Machine::new(Rc::clone(&driver), 3, Stalls::default());
    let setup_store = Setup {
        cores: 2,
        credits: 4,
        reserve: 4,
        flush: 0,
    };
    let booted = machine.block_on(0, boot(PATH, setup_store)).expect("boot");
    let committer = machine.spawn_on(0, booted.committer.run());
    let client = booted.client;
    let meshes = std::sync::Arc::new(Meshes::new(2));
    let mut cores = booted.starts.into_iter();
    let stats = OwnStats {
        ipv4_off: true,
        ipv6_off: false,
        unclear: 3,
        partly_refused: 0,
    };
    let stated = {
        let start = cores.next().expect("first core");
        let links = meshes.take(0).expect("links");
        machine.spawn_on(1, async move {
            let core = timeout(Duration::from_secs(60), start.open())
                .await
                .ok()?
                .ok()?;
            let parts = Parts {
                keys: Rc::new(Toy::default()),
                transport: Stated { stats },
                clock: Clock::start(),
            };
            timeout(
                Duration::from_secs(60),
                Node::start(core, links, settings(), parts),
            )
            .await
            .ok()?
            .ok()
        })
    };
    let plain = {
        let start = cores.next().expect("second core");
        let links = meshes.take(1).expect("links");
        let world: Shared = Rc::default();
        let transport_driver = Rc::clone(&driver);
        machine.spawn_on(2, async move {
            let core = timeout(Duration::from_secs(60), start.open())
                .await
                .ok()?
                .ok()?;
            let parts = Parts {
                keys: Rc::new(Toy::default()),
                transport: Simulated {
                    world,
                    driver: transport_driver,
                    core: 1,
                },
                clock: Clock::start(),
            };
            timeout(
                Duration::from_secs(60),
                Node::start(core, links, settings(), parts),
            )
            .await
            .ok()?
            .ok()
        })
    };
    let (stated, plain) = machine.block_on(0, async move { (stated.await, plain.await) });
    let (stated_node, stated_running) = stated.expect("stated node");
    let (plain_node, plain_running) = plain.expect("plain node");
    assert_eq!(stated_node.own_stats(), stats);
    assert_eq!(plain_node.own_stats(), OwnStats::default());
    machine.block_on(0, async move {
        stated_node.close();
        plain_node.close();
        drop(stated_running.stop().await);
        drop(plain_running.stop().await);
        drop(stated_node);
        drop(plain_node);
        drop(client);
        drop(committer.await);
    });
}

fn on_two_cores<F, Fut>(seed: u64, check: F)
where
    F: FnOnce(Vec<Node<Simulated>>, u16) -> Fut + 'static,
    Fut: Future<Output = ()> + 'static,
{
    let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
    two_cores(&driver, true, check);
}

fn two_cores<F, Fut, T>(driver: &Rc<SimDriver>, stop: bool, check: F) -> T
where
    F: FnOnce(Vec<Node<Simulated>>, u16) -> Fut + 'static,
    Fut: Future<Output = T> + 'static,
    T: 'static,
{
    limited_cores(driver, None, stop, check)
}

fn limited_cores<F, Fut, T>(driver: &Rc<SimDriver>, memory: Option<u64>, stop: bool, check: F) -> T
where
    F: FnOnce(Vec<Node<Simulated>>, u16) -> Fut + 'static,
    Fut: Future<Output = T> + 'static,
    T: 'static,
{
    let world: Shared = Rc::new(RefCell::new(World {
        memory,
        ..World::default()
    }));
    let machine = Machine::new(Rc::clone(driver), 3, Stalls::default());
    let setup_store = Setup {
        cores: 2,
        credits: 4,
        reserve: 4,
        flush: 0,
    };
    let booted = machine.block_on(0, boot(PATH, setup_store)).expect("boot");
    let committer = machine.spawn_on(0, booted.committer.run());
    let (runnings, shards) = start(&machine, booted.starts, driver, &world, 2).expect("start");
    let nodes = world.borrow().nodes.clone();
    let configured = {
        let node = nodes[0].clone();
        let world = Rc::clone(&world);
        machine.block_on(1, async move { setup(&node, &world).await })
    };
    assert!(configured);
    let checked = nodes.clone();
    let shard = shards[0][0];
    let out = machine.block_on(1, async move {
        ready(&checked[0]).await;
        check(checked, shard).await
    });
    if !stop {
        world.borrow_mut().nodes.clear();
        return out;
    }
    let client = booted.client;
    machine.block_on(0, async move {
        for node in &nodes {
            node.close();
        }
        for running in runnings {
            drop(running.stop().await);
        }
        drop(nodes);
        world.borrow_mut().nodes.clear();
        drop(client);
        drop(committer.await);
    });
    out
}

#[test]
fn intake_refuses_what_the_rules_forbid() {
    on_two_cores(5, refusals);
}

async fn named(node: &Node<Simulated>, tenant: u32, pool: u32, address: &str) -> u32 {
    let mut draft = node.draft(tenant, Some(pool)).expect("draft");
    node.recipient(&mut draft, address).await.expect("named")
}

async fn queue_admin(nodes: Vec<Node<Simulated>>, _shard: u16) {
    let node = &nodes[0];
    let mut ones = Vec::new();
    for domain in DOMAINS {
        ones.push(named(node, 1, 1, &format!("a@{domain}")).await);
    }
    let two = named(node, 2, 1, "a@example.org").await;
    let three = named(node, 3, 1, "a@b.example").await;
    let cores: BTreeSet<u16> = ones
        .iter()
        .map(|q| sched::queue_core(*q, settings().naming.shards, 2))
        .collect();
    assert_eq!(cores.len(), 2);

    let page = node.queue_list(1, 0).await.expect("list");
    let listed: Vec<u32> = page.rows.iter().map(|r| r.id).collect();
    let mut sorted = ones.clone();
    sorted.sort_unstable();
    assert_eq!(listed, sorted);
    assert_eq!(page.next, None);
    assert!(page.rows.iter().all(|r| r.generation == 1 && r.pool == 1));
    let domains: BTreeSet<&str> = page.rows.iter().map(|r| &*r.domain).collect();
    assert_eq!(domains, DOMAINS.into_iter().collect());
    let later = node.queue_list(1, sorted[5]).await.expect("list");
    assert_eq!(later.rows.len(), sorted.len() - 5);
    let only = node.queue_list(2, 0).await.expect("list");
    assert_eq!(only.rows.iter().map(|r| r.id).collect::<Vec<_>>(), [two]);
    assert_eq!(node.queue_list(9, 0).await.expect("list").rows, []);

    for queue in &ones {
        assert_eq!(node.queue_retry(1, *queue).await, Ok(QueueDone::Retried(0)));
        assert_eq!(
            nodes[1].queue_retry(2, *queue).await,
            Err(QueueRefusal::NotFound)
        );
        assert_eq!(
            node.queue_rebind(2, *queue, 2).await,
            Err(QueueRefusal::NotFound)
        );
    }
    assert_eq!(node.queue_retry(1, two).await, Err(QueueRefusal::NotFound));
    assert_eq!(
        node.queue_retry(1, 999_999).await,
        Err(QueueRefusal::NotFound)
    );
    assert_eq!(
        node.queue_rebind(1, ones[0], 7).await,
        Err(QueueRefusal::Pool)
    );

    let moved = ones[0];
    let rebound = node.queue_rebind(1, moved, 2).await.expect("rebind");
    assert_eq!(rebound, QueueDone::Rebound(moved));
    let page = node.queue_list(1, moved).await.expect("list");
    assert_eq!((page.rows[0].id, page.rows[0].pool), (moved, 2));
    let other = named(node, 1, 1, &format!("b@{}", page.rows[0].domain)).await;
    assert_ne!(other, moved);
    assert_eq!(
        node.queue_rebind(1, other, 2).await,
        Ok(QueueDone::Rebound(moved))
    );
    let page = node.queue_list(1, other).await.expect("list");
    assert!(page.rows[0].id == other && page.rows[0].draining);
    assert_eq!(
        node.queue_rebind(1, other, 1).await,
        Err(QueueRefusal::Draining)
    );
    let page = node.queue_list(1, moved).await.expect("list");
    assert_eq!((page.rows[0].id, page.rows[0].pool), (moved, 2));

    node.write(tenant(3, 100, State::Suspended))
        .await
        .expect("suspend");
    for core in &nodes {
        while core
            .table()
            .tenant(3)
            .is_some_and(|t| t.state == State::Active)
        {
            sleep(Duration::from_millis(1)).await;
        }
    }
    assert_eq!(node.queue_retry(3, three).await, Err(QueueRefusal::Tenant));
    assert_eq!(
        node.queue_rebind(3, three, 2).await,
        Err(QueueRefusal::Tenant)
    );
    assert_eq!(node.queue_list(3, 0).await.expect("list").rows.len(), 1);

    node.delete_tenant(3).await.expect("delete");
    for core in &nodes {
        while !core.table().gone(3, 1) {
            sleep(Duration::from_millis(1)).await;
        }
    }
    assert_eq!(node.queue_list(3, 0).await.expect("list").rows, []);
    assert_eq!(
        node.queue_retry(3, three).await,
        Err(QueueRefusal::NotFound)
    );
}

#[test]
fn admin_queue_commands_stay_inside_the_tenant() {
    on_two_cores(6, queue_admin);
}

async fn site_admin(nodes: Vec<Node<Simulated>>, _shard: u16) {
    let node = &nodes[0];
    let page = node.site_list(None).await.expect("list");
    assert_eq!(page.rows.len(), SITE_PAGE);
    let keys: Vec<(Box<str>, IpAddr)> = page
        .rows
        .iter()
        .map(|row| (row.site.clone(), row.egress))
        .collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted, "rows from both cores merged in order");
    let next = page.next.expect("600 rows over two cores page");
    assert!(
        next > keys[SITE_PAGE - 1],
        "next is the first row not shown"
    );
    assert!(!keys.contains(&next));
    assert!(node.site_pause(next.1, &next.0, true));
    let rest = node.site_list(Some(next.clone())).await.expect("next page");
    assert_eq!(rest.next, None);
    assert_eq!(rest.rows.len(), 600 - SITE_PAGE);
    assert!(
        rest.rows
            .iter()
            .all(|row| (&row.site, row.egress) >= (&next.0, next.1))
    );
    let rest_keys: Vec<(Box<str>, IpAddr)> = rest
        .rows
        .iter()
        .map(|row| (row.site.clone(), row.egress))
        .collect();
    let mut sorted = rest_keys.clone();
    sorted.sort();
    assert_eq!(rest_keys, sorted);
    let all: BTreeSet<(Box<str>, IpAddr)> = keys.into_iter().chain(rest_keys).collect();
    assert_eq!(all.len(), 600, "pages together hold every row once");
}

#[test]
fn admin_site_list_merges_and_pages_rows_from_every_core() {
    on_two_cores(7, site_admin);
}

async fn bounce_kept(nodes: Vec<Node<Simulated>>, _shard: u16) -> Suppression {
    timeout(Duration::from_secs(60), async {
        for core in &nodes {
            ready(core).await;
        }
        let lists = nodes[0].suppressions();
        lists
            .bounce(1, 1, "kept@example.org")
            .await
            .expect("bounce");
        let kept = lists.get(1, "kept@example.org").await.expect("get");
        let kept = kept.expect("kept");
        assert_eq!((kept.reason, kept.until), (Reason::Bounce, None));
        assert_eq!(
            lists.bounce(1, 2, "kept@example.org").await,
            Err(Refusal::Tenant)
        );
        assert_eq!(lists.get(1, "kept@example.org").await, Ok(Some(kept)));
        assert_eq!(
            lists.bounce(1, 2, "clean@example.org").await,
            Err(Refusal::Tenant)
        );
        assert_eq!(lists.get(1, "clean@example.org").await, Ok(None));
        kept
    })
    .await
    .expect("bounce written in time")
}

async fn refused_after_crash(nodes: Vec<Node<Simulated>>, kept: Suppression) {
    timeout(Duration::from_secs(60), async {
        for core in &nodes {
            ready(core).await;
        }
        let lists = nodes[0].suppressions();
        assert_eq!(lists.get(1, "kept@example.org").await, Ok(Some(kept)));
        assert_eq!(lists.get(1, "clean@example.org").await, Ok(None));
        assert_eq!(
            lists.bounce(1, 2, "kept@example.org").await,
            Err(Refusal::Tenant)
        );
        assert_eq!(lists.get(1, "kept@example.org").await, Ok(Some(kept)));
        assert_eq!(
            lists.bounce(1, 2, "clean@example.org").await,
            Err(Refusal::Tenant)
        );
        assert_eq!(lists.get(1, "clean@example.org").await, Ok(None));
        lists
            .bounce(1, 1, "kept@example.org")
            .await
            .expect("duplicate bounce");
        assert_eq!(lists.get(1, "kept@example.org").await, Ok(Some(kept)));
        for other in [2, 3] {
            assert_eq!(lists.get(other, "kept@example.org").await, Ok(None));
            assert_eq!(lists.get(other, "clean@example.org").await, Ok(None));
        }
        assert_eq!(lists.remove(2, "kept@example.org").await, Ok(false));
        assert_eq!(lists.get(1, "kept@example.org").await, Ok(Some(kept)));
        lists
            .bounce(1, 1, "fresh@example.org")
            .await
            .expect("bounce");
        let fresh = lists.get(1, "fresh@example.org").await.expect("get");
        assert_eq!(
            fresh.map(|s| (s.reason, s.until)),
            Some((Reason::Bounce, None))
        );
        assert_eq!(lists.get(2, "fresh@example.org").await, Ok(None));
    })
    .await
    .expect("refused bounce checked in time");
}

#[test]
fn a_refused_bounce_keeps_suppressions_across_a_crash() {
    let first = Rc::new(SimDriver::with_disk(8, Config::default(), created(8)));
    let kept = two_cores(&first, false, bounce_kept);
    let second = Rc::new(SimDriver::with_disk(9, Config::default(), first.crash()));
    let check = move |nodes, _| refused_after_crash(nodes, kept);
    two_cores(&second, true, check);
}

#[test]
fn acknowledged_scheduler_bounces_survive_a_crash() {
    let first = Rc::new(SimDriver::with_disk(8, Config::default(), created(8)));
    let kept = two_cores(&first, false, |nodes, shard| async move {
        timeout(HORIZON, async {
            let node = &nodes[0];
            let transport = node.sched().transport();
            let world = Rc::clone(&transport.world);
            let driver = Rc::clone(&transport.driver);
            intake(
                node.clone(),
                vec![shard],
                Rc::clone(&driver),
                Rc::clone(&world),
            )
            .await;
            settle(&world).await;
            let mut run = Session::default();
            bounce_check(&driver, &world, &nodes, &mut run).await;
            assert_eq!(run.bounce_wrong, 0);
            assert!(run.bounced > 0);
            assert_eq!(
                nodes.iter().map(|n| n.sched().bounced()).sum::<u64>(),
                run.bounced
            );
            let bounces = world.borrow().bounces.clone();
            let mut kept = Vec::new();
            for (tenant, address, live) in bounces {
                if live {
                    let value = node
                        .suppressions()
                        .get(tenant, &address)
                        .await
                        .expect("get")
                        .expect("bounce");
                    kept.push((tenant, address, value));
                }
            }
            kept
        })
        .await
        .expect("scheduler bounces acknowledged in time")
    });
    let second = Rc::new(SimDriver::with_disk(9, Config::default(), first.crash()));
    two_cores(&second, true, |nodes, _| async move {
        timeout(Duration::from_secs(60), async {
            let lists = nodes[0].suppressions();
            for (tenant, address, value) in kept {
                assert_eq!(lists.get(tenant, &address).await, Ok(Some(value)));
                assert_eq!(lists.get(tenant % 3 + 1, &address).await, Ok(None));
            }
        })
        .await
        .expect("scheduler bounces checked in time");
    });
}
