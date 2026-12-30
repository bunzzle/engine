mod common;

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::future::poll_fn;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::pin;
use std::rc::Rc;
use std::task::Poll;
use std::time::Duration;

use common::{Script, Seen, Zone, policy, policy_server, serve, serve_policy};
use control::{Created, KeyError, KeySource, Leases, Object, Pool, Ready, State, Tenant};
use crypto::{BatchKey, DkimAlg, Secret, TenantKeys, Wrap, day_public, open_batch, seal_batch};
use deliver::{
    Applied, Applies, Cidr, Deliver, Detail, EightBit, Header, Local, Message, Outcome, OwnStats,
    Remote, ResultType, Settings, Site, Taken, Warmup, limits,
};
use dns::{Found, Name, Record, Type};
use rt::sim::{Config, SimDriver};
use rt::{
    Instant, JoinHandle, Mesh, Receiver, Runtime, Sender, channel, now, sleep, spawn, timeout,
};
use sched::{
    Answer, Answered, Attempt, Batched, Body, Bounced, Destination, Done, Envelope, Keys, Kind,
    Made, Node, Recipient, Records as Saving, Reported, Required, Restore, Running, Saved, Signed,
    Transport, Unsealable, Unwrapped, encode_slice,
};
use store::{Claim, Client, Committer, DataFile, Lease, Options, SLOT_SIZE, Setup, boot};
use tls::{Connector, simulated};

const EGRESS: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
const EGRESS2: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
const MX1: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1));
const MX2: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2));
const MX3: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 3));
const WEB: IpAddr = IpAddr::V4(Ipv4Addr::new(11, 0, 2, 1));
const OWN: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 3, 9));
const ROOTS: &[u8] = include_bytes!("data/ca.pem");
const LEAF: &str = "b144595e51e3ade2a723db0ddb2b560ba510fd1da2d9246d45b4618481d8bb01";
const ROOT: &str = "86ee2f95596152cea98375f669a6e13a72a7de0671efcc61dcde8b5d501e8bc1";
const ENFORCE: &str = "version: STSv1\nmode: enforce\nmx: mx2.example.com\nmax_age: 86400\n";
const HEADER: &[u8] = b"Received: from a\r\nSubject: hi\r\n";
const TEMPORARY: Answer = Answer::Deferred(Kind::Temporary);

type Records = &'static [(u8, u8, u8, &'static str)];

fn run<T: 'static>(future: impl Future<Output = T> + 'static) -> T {
    let driver = Rc::new(SimDriver::new(7, Config::default()));
    Runtime::new(driver).block_on(future)
}

fn mx(records: &[(u16, &str)]) -> Found {
    Found::Records(
        records
            .iter()
            .map(|(preference, name)| Record::Mx {
                preference: *preference,
                exchange: Name::parse(name).expect("name"),
            })
            .collect(),
    )
}

fn a(ips: &[IpAddr]) -> Found {
    Found::Records(
        ips.iter()
            .map(|ip| match ip {
                IpAddr::V4(v4) => Record::A(*v4),
                IpAddr::V6(v6) => Record::Aaaa(*v6),
            })
            .collect(),
    )
}

fn zone() -> Zone {
    let zone = Zone::default();
    zone.set(
        "example.com",
        Type::Mx,
        mx(&[(20, "mx2.example.com"), (10, "mx1.example.com")]),
    );
    zone.set("mx1.example.com", Type::A, a(&[MX1]));
    zone.set("mx2.example.com", Type::A, a(&[MX2]));
    zone
}

fn deliverer(zone: Zone, settings: Settings) -> Deliver<Zone, Owns> {
    limited(zone, settings, None)
}

fn limited(zone: Zone, settings: Settings, leases: Option<Leases<Remote>>) -> Deliver<Zone, Owns> {
    let connector = Connector::new(simulated(2), None).expect("connector");
    Deliver::with_local(zone, connector, settings, leases, 9, Owns(Vec::new())).expect("deliver")
}

fn verifying(zone: Zone, settings: Settings) -> Deliver<Zone, Owns> {
    owning(zone, settings, Vec::new())
}

fn owning(zone: Zone, settings: Settings, owned: Vec<IpAddr>) -> Deliver<Zone, Owns> {
    let connector = Connector::new(simulated(2), Some(ROOTS)).expect("connector");
    Deliver::with_local(zone, connector, settings, None, 9, Owns(owned)).expect("deliver")
}

fn signed(only: bool) -> Zone {
    let zone = zone();
    if only {
        zone.set("example.com", Type::Mx, mx(&[(10, "mx1.example.com")]));
    }
    zone.sign("example.com", Type::Mx);
    zone.sign("mx1.example.com", Type::A);
    zone.sign("mx2.example.com", Type::A);
    zone
}

fn tlsa(zone: &Zone, host: &str, records: &[(u8, u8, u8, &str)]) {
    let name = format!("_25._tcp.{host}");
    let records = records
        .iter()
        .map(|(usage, selector, matching, data)| Record::Tlsa {
            usage: *usage,
            selector: *selector,
            matching: *matching,
            data: (0..data.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&data[i..i + 2], 16).expect("hex"))
                .collect(),
        })
        .collect();
    zone.set(&name, Type::Tlsa, Found::Records(records));
    zone.sign(&name, Type::Tlsa);
}

fn sts(zone: &Zone, id: &str) {
    zone.set(
        "_mta-sts.example.com",
        Type::Txt,
        Found::Records(vec![Record::Txt(format!("v=STSv1; id={id}").into_bytes())]),
    );
    zone.set("mta-sts.example.com", Type::A, a(&[WEB]));
}

fn strict() -> Settings {
    let mut settings = settings();
    settings.mta_sts = true;
    settings
}

fn mailed(seen: &Rc<RefCell<Seen>>) -> bool {
    commands(seen).iter().any(|c| c.starts_with("MAIL"))
}

fn settings() -> Settings {
    let mut settings = Settings::new("out.sender.example");
    settings
        .allow
        .push(Cidr::parse("10.0.0.0/8").expect("cidr"));
    settings
}

struct Owns(Vec<IpAddr>);

impl Local for Owns {
    fn bound(&self, ip: IpAddr) -> impl Future<Output = Option<bool>> {
        std::future::ready(Some(self.0.contains(&ip)))
    }
}

struct Everything;

impl Local for Everything {
    fn bound(&self, _ip: IpAddr) -> impl Future<Output = Option<bool>> {
        std::future::ready(Some(true))
    }
}

struct NonLocal;

impl Local for NonLocal {
    fn bound(&self, ip: IpAddr) -> impl Future<Output = Option<bool>> {
        let probe = match ip {
            IpAddr::V4(ip) => ip == Ipv4Addr::new(192, 0, 2, 1),
            IpAddr::V6(ip) => ip == "2001:db8::1".parse::<std::net::Ipv6Addr>().expect("probe"),
        };
        std::future::ready(Some(probe))
    }
}

struct Unclear {
    ip: IpAddr,
    calls: Rc<Cell<usize>>,
}

impl Local for Unclear {
    fn bound(&self, ip: IpAddr) -> impl Future<Output = Option<bool>> {
        if ip != self.ip {
            return std::future::ready(Some(false));
        }
        self.calls.set(self.calls.get() + 1);
        std::future::ready(None)
    }
}

struct V4Sentinel;

impl Local for V4Sentinel {
    fn bound(&self, ip: IpAddr) -> impl Future<Output = Option<bool>> {
        std::future::ready(Some(ip.is_ipv4()))
    }
}

struct Unknown;

impl Local for Unknown {
    fn bound(&self, _ip: IpAddr) -> impl Future<Output = Option<bool>> {
        std::future::ready(None)
    }
}

fn envelope() -> Envelope {
    Envelope {
        sender: "bounce@sender.example".into(),
        ..Envelope::default()
    }
}

fn destination(domain: &str) -> Destination {
    destination_from(domain, EGRESS)
}

fn destination_from(domain: &str, egress: IpAddr) -> Destination {
    Destination {
        domain: domain.into(),
        pool: 1,
        egress: vec![(egress, 1)],
    }
}

async fn send<L: Local>(
    deliver: &Deliver<Zone, L>,
    envelope: &Envelope,
    destination: &Destination,
    addresses: &[&str],
    body: &[u8],
) -> Vec<Outcome> {
    send_if(deliver, envelope, destination, (addresses, body), &|| true).await
}

async fn send_if<L: Local>(
    deliver: &Deliver<Zone, L>,
    envelope: &Envelope,
    destination: &Destination,
    (addresses, body): (&[&str], &[u8]),
    begin: &dyn Fn() -> bool,
) -> Vec<Outcome> {
    let recipients: Vec<(u32, Recipient)> = (1..)
        .step_by(2)
        .zip(addresses)
        .map(|(index, address)| {
            let recipient = Recipient {
                address: (*address).to_owned(),
                ..Recipient::default()
            };
            (index, recipient)
        })
        .collect();
    let mut body = Body::Inline(body.to_vec());
    let message = Message {
        tenant: 1,
        envelope,
        recipients: &recipients,
        header: Header::Signed(HEADER),
        body: &mut body,
        body_size: 98 - HEADER.len() as u64,
        begin,
        gone: &|| false,
    };
    deliver.deliver(destination, message).await.expect("signed")
}

async fn simple<L: Local>(deliver: &Deliver<Zone, L>, domain: &str) -> Vec<Outcome> {
    send(
        deliver,
        &envelope(),
        &destination(domain),
        &["a@example.com"],
        b"hello\r\n",
    )
    .await
}

fn answers(outcomes: &[Outcome]) -> Vec<Answer> {
    outcomes.iter().map(|o| o.answer).collect()
}

fn reply(outcome: &Outcome) -> String {
    String::from_utf8_lossy(&outcome.reply).into_owned()
}

fn commands(seen: &Rc<RefCell<Seen>>) -> Vec<String> {
    seen.borrow().commands.clone()
}

#[derive(Default)]
struct DeliveryKeys {
    gone: Cell<Option<(u32, u32)>>,
    signed: RefCell<Vec<u32>>,
    size: Cell<usize>,
    work: Cell<Duration>,
    down: Cell<bool>,
}

impl DeliveryKeys {
    fn signed(&self, tenant: u32) -> usize {
        self.signed
            .borrow()
            .iter()
            .filter(|t| **t == tenant)
            .count()
    }
}

impl KeySource for DeliveryKeys {
    fn get(&self, tenant: u32, generation: u32) -> Option<TenantKeys> {
        (!self.forgotten(tenant, generation)).then(|| {
            let root = crypto::Tenant::new(&Secret::new([7; 32]));
            TenantKeys::derive(tenant, generation, &root, 1)
        })
    }

    fn create(&self, _: u32, _: u32) -> Created<'_> {
        Box::pin(async { Ok(()) })
    }

    fn ready(&self, tenant: u32, generation: u32) -> Ready<'_> {
        Box::pin(async move { self.get(tenant, generation).ok_or(KeyError::Unknown) })
    }
}

impl Keys for DeliveryKeys {
    fn forget(&self, tenant: u32, generation: u32) {
        self.gone.set(Some((tenant, generation)));
    }

    fn forgotten(&self, tenant: u32, generation: u32) -> bool {
        self.gone.get() == Some((tenant, generation))
    }

    fn dkim_new(&self, _: u32, _: u32, _: u32, _: DkimAlg) -> Made<'_> {
        Box::pin(async { Ok((vec![1; 32], vec![2; 16])) })
    }

    fn sign(&self, tenant: u32, _: u32, _: u32, _: DkimAlg, _: [u8; 32]) -> Signed<'_> {
        self.signed.borrow_mut().push(tenant);
        Box::pin(async {
            if self.down.get() {
                return Err(KeyError::Unavailable);
            }
            sleep(self.work.get()).await;
            Ok(vec![3; self.size.get().max(64)])
        })
    }

    fn batch(&self, tenant: u32, generation: u32, shard: u16, id: u64) -> Batched<'_> {
        Box::pin(async move {
            let day = u32::try_from(rt::wall_ms() / 86_400_000).expect("day");
            let public = day_public(&Secret::new([8; 32])).expect("day public key");
            let secret = Secret::new([9; 32]);
            let wrap = seal_batch(&public, tenant, generation, day, shard, id, &secret)
                .expect("wrap batch");
            Ok(Rc::new(keys::Batch {
                id,
                tenant,
                generation,
                day,
                shard,
                wrap: wrap.encode(),
                key: Rc::new(BatchKey::new(&secret)),
            }))
        })
    }

    fn batch_key(&self, tenant: u32, _: u32, _: u16, id: u64, wrap: Wrap) -> Unwrapped<'_> {
        Box::pin(async move {
            let secret = open_batch(&Secret::new([8; 32]), tenant, id, &wrap)
                .map_err(|_| Unsealable::Bad)?;
            Ok(Rc::new(BatchKey::new(&secret)))
        })
    }
}

struct ObservedDelivery {
    deliver: Rc<Deliver<Zone, Owns>>,
    answers: Sender<Vec<Answered>>,
}

impl Transport for ObservedDelivery {
    async fn send(&self, attempt: Attempt) -> Vec<Answered> {
        let answers = self.deliver.send(attempt).await;
        self.answers.send(answers.clone()).expect("observer");
        answers
    }
}

async fn enqueue_delivery(node: &Node<ObservedDelivery>) {
    let sender = prepare_sender(node).await;
    enqueue_to(node, &sender, &["a@example.com", "gone@example.com"]).await;
}

struct Sending {
    tenant: u32,
    key: u32,
    envelope: Vec<u8>,
    headers: Vec<u8>,
}

async fn prepare_sender(node: &Node<ObservedDelivery>) -> Sending {
    prepare_tenant(node, 1).await
}

fn tenant(id: u32, state: State) -> Object {
    Object::Tenant(Tenant {
        id,
        generation: 1,
        state,
        default_pool: 1,
        pools: vec![1],
        limits: control::Limits::default(),
    })
}

async fn prepare_tenant(node: &Node<ObservedDelivery>, id: u32) -> Sending {
    node.write(Object::Pool(Pool {
        id: 1,
        addresses: vec![(EGRESS, 1)],
    }))
    .await
    .expect("pool");
    node.write(tenant(id, State::Active)).await.expect("tenant");

    let alg = DkimAlg::Ed25519Sha256;
    let domain = "sender.example";
    let selector = "s1";
    let key = node
        .dkim_new(id, alg, domain, selector)
        .await
        .expect("dkim");
    let envelope = Envelope {
        signatures: vec![(key.id, alg)],
        ..envelope()
    }
    .encode()
    .expect("envelope");
    let from = b"From: sender@sender.example\r\n";
    let signature = dkim::unsigned(
        &dkim::Template {
            alg,
            domain,
            selector,
            time: 1,
            expiry: 2,
        },
        &dkim::parse(from).expect("from"),
        &[0; 32],
    )
    .expect("unsigned signature");
    let headers = [b"Received: by test\r\n".as_slice(), &signature, from].concat();
    Sending {
        tenant: id,
        key: key.id,
        envelope,
        headers,
    }
}

async fn enqueue_to(node: &Node<ObservedDelivery>, sender: &Sending, addresses: &[&str]) {
    let mut draft = node.draft(sender.tenant, None).expect("draft");
    let mut recipients = Vec::new();
    for &address in addresses {
        node.recipient(&mut draft, address)
            .await
            .expect("recipient");
        recipients.push(Recipient {
            address: address.into(),
            ..Recipient::default()
        });
    }
    let mut sealing = node.sealing(&mut draft, 1).await.expect("sealing");
    let clear = spool::HeadClear {
        recipients: u32::try_from(addresses.len()).expect("count"),
        accepted: rt::wall_ms(),
        body_size: 7,
        ..spool::HeadClear::default()
    };
    let head = sealing
        .head(
            clear,
            clear.accepted + 3_600_000,
            &sender.envelope,
            &sender.headers,
        )
        .expect("head");
    let body = sealing.inline_body(b"hello\r\n").expect("body");
    let plain = encode_slice(&recipients).expect("encode recipients");
    let slice = sealing
        .slice(0, draft.queues().to_vec(), &plain)
        .expect("seal recipients");
    let message = spool::Message {
        id: sealing.id(),
        tenant: sender.tenant,
        head,
        body,
        slices: vec![slice],
    };
    node.accept(draft, message).await.expect("accept");
}

type Delivering = (
    Node<ObservedDelivery>,
    Running,
    JoinHandle<Committer>,
    Receiver<Vec<Answered>>,
    Client,
);

async fn delivering(keys: Rc<DeliveryKeys>, zone: Zone) -> Delivering {
    delivering_by(keys, Rc::new(deliverer(zone, settings()))).await
}

async fn delivering_by(keys: Rc<DeliveryKeys>, deliver: Rc<Deliver<Zone, Owns>>) -> Delivering {
    let options = Options {
        journal_size: 8 * SLOT_SIZE,
        region_size: 8 * SLOT_SIZE,
        region_count: 96,
        shards: 8,
    };
    let path = "/data/store";
    DataFile::create(path, &options)
        .await
        .expect("create store");
    let setup = Setup {
        cores: 1,
        credits: 4,
        reserve: 4,
        flush: 1,
    };
    let booted = boot(path, setup).await.expect("boot store");
    let committer = spawn(booted.committer.run());
    let client = booted.client;
    let core = booted.starts.into_iter().next().expect("core");
    let core = core.open().await.expect("open core");
    let node_settings = sched::Settings {
        node: 3,
        spool: spool::Limits {
            recipients: 100,
            inline: 2048,
            body: 64 * 1024,
            read: 1024 * 1024,
        },
        naming: control::Naming {
            key: [7; 16],
            shards: options.shards,
            cache: 16,
        },
        sched: sched::Config::new(options.shards),
        budget: usize::try_from(options.region_size / 2).expect("budget"),
        watched: Vec::new(),
    };
    let (answers, observed) = channel();
    let parts = sched::Parts {
        keys,
        transport: ObservedDelivery { deliver, answers },
        clock: sched::Clock::at(rt::wall_ms(), now()),
    };
    let links = sched::Meshes::new(1).take(0).expect("links");
    let (node, running) = Node::start(core, links, node_settings, parts)
        .await
        .expect("start node");
    (node, running, committer, observed, client)
}

#[test]
fn no_transaction_starts_after_the_store_fails() {
    let driver = Rc::new(SimDriver::new(7, Config::default()));
    let faults = Rc::clone(&driver);
    let work = async move {
        let (node, running, _, mut observed, _) = delivering(Rc::default(), zone()).await;
        let mut script = Script::new(&["PIPELINING"]);
        script.ehlo_wait = Duration::from_secs(1);
        let writer = node.clone();
        script.before_ehlo = Rc::new(move || {
            faults.fail_sync(faults.syncs() + 1);
            let writer = writer.clone();
            drop(spawn(async move {
                let pool = Pool {
                    id: 2,
                    addresses: vec![(EGRESS, 1)],
                };
                assert!(writer.write(Object::Pool(pool)).await.is_err());
            }));
        });
        let seen = serve(MX1, script);
        enqueue_delivery(&node).await;
        let answers = observed.recv().await.expect("delivery answers");
        assert!(node.spool().changes().store_failed());
        assert_eq!(seen.borrow().connections, 1);
        assert!(!mailed(&seen), "{:?}", commands(&seen));
        assert_eq!(answers.len(), 2);
        for answer in answers {
            assert!(matches!(answer.answer, Answer::Later(_)), "{answer:?}");
        }
        node.close();
        drop(running.stop().await);
    };
    Runtime::new(driver).block_on(async move {
        timeout(Duration::from_secs(30), work)
            .await
            .expect("delivery test in time");
    });
}

async fn fill(node: &Node<ObservedDelivery>, client: &Client) -> Vec<Lease> {
    let mut leases = Vec::new();
    while let Ok(lease) = client.allocate(Claim::Control).await {
        leases.push(lease);
    }
    for _ in 0..10_000 {
        let pool = Pool {
            id: 2,
            addresses: vec![(EGRESS, 1)],
        };
        match node.write(Object::Pool(pool)).await {
            Ok(_) => {}
            Err(sched::Error::Control(control::Error::Store(store::Error::Full))) => return leases,
            Err(error) => panic!("fill: {error:?}"),
        }
    }
    panic!("the store never filled");
}

struct Waits {
    node: Node<ObservedDelivery>,
    running: Running,
    observed: Receiver<Vec<Answered>>,
    client: Client,
    leases: Vec<Lease>,
    first: Rc<RefCell<Seen>>,
    open: Rc<RefCell<Seen>>,
    next: Rc<RefCell<Seen>>,
}

async fn waits_for_space(greeting: u64) -> Waits {
    let zone = Zone::default();
    for (name, ip) in [("first", MX1), ("open", MX2), ("next", MX3)] {
        let host = format!("mx.{name}.example");
        zone.set(&format!("{name}.example"), Type::Mx, mx(&[(10, &host)]));
        zone.set(&host, Type::A, a(&[ip]));
    }
    let (node, running, _, mut observed, client) = delivering(Rc::default(), zone).await;
    let script = |ehlo, done| {
        let mut script = Script::new(&["PIPELINING"]);
        script.ehlo_wait = Duration::from_secs(ehlo);
        script.done_wait = Duration::from_secs(done);
        script
    };
    let first = serve(MX1, script(0, 10));
    let open = serve(MX2, script(0, 20));
    let next = serve(MX3, script(greeting, 0));
    let sender = prepare_sender(&node).await;
    for address in ["a@first.example", "a@open.example", "a@next.example"] {
        enqueue_to(&node, &sender, &[address]).await;
    }
    sleep(Duration::from_secs(2)).await;
    assert!(mailed(&first) && mailed(&open));
    let leases = fill(&node, &client).await;
    assert_eq!(node.sched().unsaved(), 0);
    for unsaved in 0..2 {
        let answers = observed.recv().await.expect("answers");
        assert_eq!(answers[0].answer, Answer::Delivered);
        assert_eq!(node.sched().unsaved(), unsaved);
    }
    sleep(Duration::from_secs(1)).await;
    assert_eq!(node.sched().unsaved(), 2);
    assert_eq!(next.borrow().connections, 1);
    Waits {
        node,
        running,
        observed,
        client,
        leases,
        first,
        open,
        next,
    }
}

#[test]
fn no_transaction_starts_while_results_wait_for_space() {
    run(async {
        let mut waits = waits_for_space(30).await;
        let node = &waits.node;
        let answers = waits.observed.recv().await.expect("answers");
        assert!(matches!(answers[0].answer, Answer::Later(_)), "{answers:?}");
        sleep(Duration::from_secs(300)).await;
        assert_eq!(node.sched().unsaved(), 2);
        assert!(!mailed(&waits.next), "{:?}", commands(&waits.next));
        assert!(!node.spool().changes().store_failed());

        drop(waits.leases);
        waits.client.checkpoint().await.expect("checkpoint");
        let answers = timeout(Duration::from_secs(300), waits.observed.recv())
            .await
            .expect("delivery resumes")
            .expect("answers");
        assert_eq!(answers[0].answer, Answer::Delivered);
        sleep(Duration::from_secs(300)).await;
        assert_eq!(node.sched().unsaved(), 0);
        for seen in [&waits.first, &waits.open, &waits.next] {
            assert_eq!(seen.borrow().bodies.len(), 1);
        }
        assert_eq!(node.spool().messages(), []);
        node.close();
        drop(waits.running.stop().await);
    });
}

#[test]
fn no_transaction_starts_after_a_close_loses_unsaved_results() {
    run(async {
        let mut waits = waits_for_space(100).await;
        waits.node.close();
        let answers = timeout(Duration::from_secs(300), waits.observed.recv())
            .await
            .expect("answers in time")
            .expect("answers");
        assert!(!mailed(&waits.next), "{:?}", commands(&waits.next));
        assert!(matches!(answers[0].answer, Answer::Later(_)), "{answers:?}");
    });
}

#[test]
fn a_message_of_a_gone_tenant_is_never_ended() {
    for size in [0, 10, 3000, 300_000] {
        let (outcomes, seen) = run(async move {
            let seen = serve(MX1, Script::new(&["PIPELINING"]));
            let deliver = deliverer(zone(), settings());
            let recipient = Recipient {
                address: "a@example.com".into(),
                ..Recipient::default()
            };
            let mut body = Body::Inline(vec![b'a'; size]);
            let message = Message {
                tenant: 1,
                envelope: &envelope(),
                recipients: &[(0, recipient)],
                header: Header::Signed(HEADER),
                body: &mut body,
                body_size: 98 - HEADER.len() as u64,
                begin: &|| true,
                gone: &|| true,
            };
            let destination = destination("example.com");
            let outcomes = deliver
                .deliver(&destination, message)
                .await
                .expect("signed");
            sleep(Duration::from_secs(60)).await;
            (outcomes, seen)
        });
        assert!(commands(&seen).contains(&"DATA".into()), "size {size}");
        assert!(seen.borrow().bodies.is_empty(), "size {size}");
        assert_eq!(answers(&outcomes), [TEMPORARY], "size {size}");
    }
}

fn state_of(node: &Node<ObservedDelivery>) -> Option<State> {
    node.table().tenant(1).map(|t| t.state)
}

async fn deleted_during(script: Script) -> (Rc<RefCell<Seen>>, Option<State>, usize) {
    let seen = serve(MX1, script);
    let keys = Rc::new(DeliveryKeys::default());
    let (node, running, _, _observed, _) = delivering(keys, zone()).await;
    let sender = prepare_sender(&node).await;
    enqueue_to(&node, &sender, &["a@example.com"]).await;
    sleep(Duration::from_secs(2)).await;
    assert_eq!(node.sched().active(), 1);
    node.delete_tenant(1).await.expect("delete");
    sleep(Duration::from_secs(5)).await;
    let during = state_of(&node);
    sleep(Duration::from_secs(300)).await;
    assert_eq!(state_of(&node), Some(State::Deleted));
    let left = node.spool().messages().len();
    node.close();
    drop(running.stop().await);
    (seen, during, left)
}

#[test]
fn a_delivery_that_waits_for_the_greeting_is_not_sent_after_a_delete() {
    run(async {
        let mut script = Script::new(&["PIPELINING"]);
        script.ehlo_wait = Duration::from_secs(10);
        let (seen, during, left) = deleted_during(script).await;
        assert!(!mailed(&seen), "{:?}", commands(&seen));
        assert_eq!((during, left), (Some(State::Deleting), 0));
    });
}

#[test]
fn a_transaction_is_cut_before_its_end_after_a_delete() {
    run(async {
        let mut script = Script::new(&["PIPELINING"]);
        script.go_wait = Duration::from_secs(10);
        let (seen, during, left) = deleted_during(script).await;
        assert!(mailed(&seen));
        assert!(seen.borrow().bodies.is_empty(), "the message was ended");
        assert_eq!((during, left), (Some(State::Deleting), 0));
        assert_eq!(seen.borrow().connections, 1);
    });
}

#[test]
fn an_ended_message_keeps_its_tenant_deleting_until_the_reply() {
    run(async {
        let mut script = Script::new(&["PIPELINING"]);
        script.done_wait = Duration::from_secs(10);
        let (seen, during, left) = deleted_during(script).await;
        assert_eq!(seen.borrow().bodies.len(), 1);
        assert_eq!((during, left), (Some(State::Deleting), 0));
        assert_eq!(seen.borrow().connections, 1);
    });
}

#[test]
fn a_slow_delivery_does_not_hold_the_other_mail_of_a_deleted_tenant() {
    run(async {
        let zone = zone();
        zone.set("other.example", Type::Mx, mx(&[(10, "mx1.other.example")]));
        zone.set("mx1.other.example", Type::A, a(&[MX3]));
        let mut script = Script::new(&["PIPELINING"]);
        script.done_wait = Duration::from_secs(100);
        let seen = serve(MX1, script);
        let refusing = Script::new(&["PIPELINING"]);
        *refusing.mail.borrow_mut() = "451 4.3.0 later";
        serve(MX3, refusing);
        let (node, running, _, _observed, _) = delivering(Rc::default(), zone).await;
        let sender = prepare_sender(&node).await;
        enqueue_to(&node, &sender, &["a@example.com"]).await;
        for _ in 0..4 {
            enqueue_to(&node, &sender, &["a@other.example"]).await;
        }
        sleep(Duration::from_secs(10)).await;
        assert_eq!(node.spool().messages().len(), 5);
        node.delete_tenant(1).await.expect("delete");
        sleep(Duration::from_secs(10)).await;
        assert_eq!(node.spool().messages().len(), 1);
        assert_eq!(state_of(&node), Some(State::Deleting));
        sleep(Duration::from_secs(200)).await;
        assert_eq!(node.spool().messages(), []);
        assert_eq!(state_of(&node), Some(State::Deleted));
        assert_eq!(seen.borrow().bodies.len(), 1);
        node.close();
        drop(running.stop().await);
    });
}

#[test]
fn a_stop_does_not_wait_for_a_slow_delivery_of_a_deleted_tenant() {
    run(async {
        let mut script = Script::new(&["PIPELINING"]);
        script.done_wait = Duration::from_secs(100);
        serve(MX1, script);
        let (node, running, _, _observed, _) = delivering(Rc::default(), zone()).await;
        let sender = prepare_sender(&node).await;
        enqueue_to(&node, &sender, &["a@example.com"]).await;
        sleep(Duration::from_secs(2)).await;
        node.delete_tenant(1).await.expect("delete");
        sleep(Duration::from_secs(2)).await;
        node.close();
        let stopped = timeout(Duration::from_secs(5), running.stop()).await;
        assert!(stopped.is_ok(), "the stop hangs");
    });
}

#[test]
fn a_delete_waits_for_space_and_then_drops_the_rest_of_the_mail() {
    run(async {
        let refusing = Script::new(&["PIPELINING"]);
        *refusing.mail.borrow_mut() = "451 4.3.0 later";
        serve(MX1, refusing);
        let (node, running, _, _observed, client) = delivering(Rc::default(), zone()).await;
        let sender = prepare_sender(&node).await;
        for _ in 0..40 {
            enqueue_to(&node, &sender, &["a@example.com"]).await;
        }
        sleep(Duration::from_secs(10)).await;
        node.delete_tenant(1).await.expect("delete");
        let leases = fill(&node, &client).await;
        sleep(Duration::from_secs(20)).await;
        assert_ne!(node.spool().messages(), []);
        assert_eq!(state_of(&node), Some(State::Deleting));
        drop(leases);
        client.checkpoint().await.expect("checkpoint");
        sleep(Duration::from_secs(100)).await;
        assert_eq!(node.spool().messages(), []);
        assert_eq!(state_of(&node), Some(State::Deleted));
        node.close();
        drop(running.stop().await);
    });
}

struct Shared {
    node: Node<ObservedDelivery>,
    running: Running,
    answers: Receiver<Vec<Answered>>,
    keys: Rc<DeliveryKeys>,
    deliver: Rc<Deliver<Zone, Owns>>,
    leases: Leases<Remote>,
    seen: Rc<RefCell<Seen>>,
    senders: [Sending; 2],
}

const LARGE: usize = 0;
const SMALL: usize = 1;

impl Shared {
    async fn start(script: Script, sites: Vec<Site>, deadline: Duration) -> Self {
        Self::with(1, script, sites, deadline).await
    }

    async fn with(most: u32, script: Script, sites: Vec<Site>, deadline: Duration) -> Self {
        let zone = one_mx(MX1);
        zone.set("example.net", Type::Mx, mx(&[(10, "mx.example.com")]));
        let seen = serve(MX1, script);
        let ends = Mesh::new(1).take(0).expect("ends");
        let (leases, _) = limits(ends, most, &sites, &[], [7; 16]);
        let mut settings = settings();
        settings.sites = sites;
        settings.deadline = deadline;
        let deliver = Rc::new(limited(zone, settings, Some(leases.clone())));
        let keys = Rc::new(DeliveryKeys::default());
        let started = delivering_by(Rc::clone(&keys), Rc::clone(&deliver)).await;
        let (node, running, _, answers, _) = started;
        let senders = [
            prepare_tenant(&node, 1).await,
            prepare_tenant(&node, 2).await,
        ];
        Self {
            node,
            running,
            answers,
            keys,
            deliver,
            leases,
            seen,
            senders,
        }
    }

    async fn enqueue(&self, sender: usize, name: &str, count: usize) {
        self.enqueue_at(sender, &format!("{name}@example.com"), count)
            .await;
    }

    async fn enqueue_at(&self, sender: usize, address: &str, count: usize) {
        for _ in 0..count {
            enqueue_to(&self.node, &self.senders[sender], &[address]).await;
        }
    }

    fn pause(&self, on: bool) {
        assert!(self.deliver.pause_site(EGRESS, "example", on));
    }

    fn sent(&self, name: &str) -> usize {
        let to = format!("RCPT TO:<{name}@example.");
        let seen = self.seen.borrow();
        seen.commands.iter().filter(|c| c.starts_with(&to)).count()
    }

    fn ended(&self) -> usize {
        self.seen.borrow().bodies.len()
    }

    async fn stop(self) {
        self.node.close();
        drop(self.running.stop().await);
        sleep(Duration::from_secs(6)).await;
        drop(self.answers);
        assert_eq!(self.deliver.waiting(), 0);
    }
}

fn slow_receiver(millis: u64) -> Script {
    let mut script = Script::new(&["PIPELINING"]);
    script.done_wait = Duration::from_millis(millis);
    script
}

const DEADLINE: Duration = Duration::from_mins(9);

#[test]
fn mail_without_a_free_connection_is_not_signed_again() {
    run(async {
        let sites = vec![site_rule(None, None, None)];
        let shared = Shared::start(slow_receiver(200_000), sites, DEADLINE).await;
        shared.keys.size.set(1024 * 1024);
        shared.enqueue(LARGE, "a", 30).await;
        sleep(Duration::from_secs(20)).await;
        let first = shared.keys.signed(1);
        assert!(first <= 30, "{first} signatures in the first round");
        sleep(Duration::from_secs(150)).await;
        assert_eq!((shared.ended(), shared.keys.signed(1)), (1, first));
        while shared.deliver.waiting() < 29 {
            sleep(Duration::from_millis(100)).await;
        }
        let site = Remote::Site(EGRESS, "example".into());
        assert_eq!(shared.leases.waiting(&site), 1);
        assert_eq!(shared.ended(), 1);
        while shared.ended() < 2 {
            sleep(Duration::from_secs(1)).await;
        }
        assert_eq!((shared.sent("a"), shared.keys.signed(1)), (2, first + 1));
        shared.stop().await;
    });
}

#[test]
fn tenants_take_turns_for_the_connections_of_a_receiver() {
    for (reuse, turn) in [(None, 700), (Some(1), 1500)] {
        run(async move {
            let sites = vec![site_rule(None, None, reuse)];
            let shared = Shared::start(slow_receiver(100), sites, DEADLINE).await;
            shared.enqueue(LARGE, "large", 400).await;
            sleep(Duration::from_secs(8)).await;
            for sent in 1..=10 {
                let large = shared.sent("large");
                shared.enqueue(SMALL, "small", 1).await;
                sleep(Duration::from_millis(turn)).await;
                assert_eq!(shared.sent("small"), sent, "reuse {reuse:?}");
                assert!(shared.sent("large") > large, "reuse {reuse:?}");
            }
            while !shared.node.spool().messages().is_empty() {
                sleep(Duration::from_secs(1)).await;
            }
            assert_eq!((shared.sent("large"), shared.sent("small")), (400, 10));
            let connections = shared.seen.borrow().connections;
            assert!(reuse.is_some() || connections < 10, "{connections}");
            shared.stop().await;
        });
    }
}

#[test]
fn a_small_tenant_with_another_domain_does_not_wait_for_a_large_one() {
    run(async {
        let sites = vec![site_rule(None, None, None)];
        let shared = Shared::start(slow_receiver(100), sites, DEADLINE).await;
        shared.enqueue(LARGE, "large", 400).await;
        sleep(Duration::from_secs(8)).await;
        for sent in 1..=8 {
            let large = shared.sent("large");
            shared.enqueue_at(SMALL, "small@example.net", 1).await;
            sleep(Duration::from_secs(5)).await;
            assert_eq!(shared.sent("small"), sent);
            assert!(shared.sent("large") > large + 10);
        }
        let connections = shared.seen.borrow().connections;
        assert!(connections <= 20, "{connections}");
        assert_eq!(shared.seen.borrow().most_open, 1);
        shared.stop().await;
    });
}

#[test]
fn tenants_with_two_domains_share_a_receiver_with_few_connections() {
    run(async {
        let sites = vec![site_rule(None, None, None)];
        let shared = Shared::start(slow_receiver(100), sites, DEADLINE).await;
        shared.enqueue(LARGE, "a", 200).await;
        shared.enqueue_at(SMALL, "b@example.net", 200).await;
        while shared.sent("a") + shared.sent("b") < 200 {
            sleep(Duration::from_millis(100)).await;
        }
        let (a, b) = (shared.sent("a"), shared.sent("b"));
        assert!(a.min(b) >= 60, "{a} and {b}");
        while !shared.node.spool().messages().is_empty() {
            sleep(Duration::from_secs(1)).await;
        }
        assert_eq!((shared.sent("a"), shared.sent("b")), (200, 200));
        let connections = shared.seen.borrow().connections;
        assert!(connections <= 60, "{connections}");
        shared.stop().await;
    });
}

#[test]
fn nothing_is_sent_to_a_paused_receiver_after_the_wait_for_a_signature() {
    run(async {
        let sites = vec![site_rule(None, None, None)];
        let shared = Shared::with(5, slow_receiver(0), sites, DEADLINE).await;
        shared.keys.work.set(Duration::from_millis(500));
        shared.enqueue(LARGE, "a", 60).await;
        sleep(Duration::from_secs(5)).await;
        shared.pause(true);
        sleep(Duration::from_millis(100)).await;
        let sent = shared.sent("a");
        assert!((10..50).contains(&sent), "{sent}");
        assert!(shared.deliver.pooled() > 0);
        sleep(Duration::from_mins(1)).await;
        assert_eq!(shared.sent("a"), sent);
        shared.pause(false);
        sleep(Duration::from_mins(1)).await;
        assert_eq!(shared.sent("a"), 60);
        shared.stop().await;
    });
}

#[test]
fn a_connection_that_waits_for_a_signature_sends_nothing_after_a_pause() {
    run(async {
        let sites = vec![site_rule(None, None, None)];
        let shared = Shared::start(slow_receiver(8_000), sites, DEADLINE).await;
        shared.enqueue(LARGE, "first", 1).await;
        sleep(Duration::from_millis(100)).await;
        shared.enqueue(LARGE, "first", 1).await;
        sleep(Duration::from_secs(6)).await;
        shared.keys.work.set(Duration::from_secs(5));
        shared.enqueue(SMALL, "small", 1).await;
        while shared.keys.signed(2) == 0 {
            sleep(Duration::from_millis(100)).await;
        }
        assert_eq!((shared.ended(), shared.deliver.pooled()), (1, 0));
        shared.pause(true);
        sleep(Duration::from_mins(1)).await;
        assert_eq!((shared.sent("small"), shared.ended()), (0, 1));
        shared.pause(false);
        sleep(Duration::from_mins(1)).await;
        assert_eq!((shared.sent("small"), shared.sent("first")), (1, 2));
        shared.stop().await;
    });
}

#[test]
fn mail_is_not_signed_for_a_receiver_that_was_paused() {
    run(async {
        let sites = vec![site_rule(None, None, None)];
        let shared = Shared::start(slow_receiver(100_000), sites, DEADLINE).await;
        shared.enqueue(LARGE, "a", 1).await;
        sleep(Duration::from_secs(1)).await;
        shared.pause(true);
        sleep(Duration::from_millis(100)).await;
        shared.enqueue(LARGE, "a", 20).await;
        sleep(Duration::from_mins(1)).await;
        shared.pause(false);
        sleep(Duration::from_secs(20)).await;
        assert_eq!((shared.sent("a"), shared.keys.signed(1)), (1, 1));
        sleep(Duration::from_secs(40)).await;
        assert_eq!((shared.sent("a"), shared.keys.signed(1)), (2, 2));
        shared.stop().await;
    });
}

#[test]
fn mail_without_a_free_rate_is_signed_only_with_a_connection() {
    run(async {
        let sites = vec![site_rule(Some(1), None, None)];
        let shared = Shared::with(2, slow_receiver(0), sites, DEADLINE).await;
        shared.keys.size.set(1024 * 1024);
        shared.enqueue(LARGE, "a", 40).await;
        sleep(Duration::from_secs(20)).await;
        let first = shared.keys.signed(1);
        sleep(Duration::from_mins(2)).await;
        let later = shared.keys.signed(1) - first;
        assert_eq!(shared.sent("a"), 1);
        assert!(first <= 48 && later <= 52, "{first} and {later}");
        shared.stop().await;
    });
}

#[test]
fn a_message_uses_one_token_of_the_rate_when_it_is_sent() {
    for case in ["slow", "failed", "paused", "suspended"] {
        run(async move {
            let mut rule = site_rule(Some(1), None, None);
            rule.burst = 6;
            let shared = Shared::with(3, slow_receiver(1_000), vec![rule], DEADLINE).await;
            shared.keys.work.set(Duration::from_millis(400));
            shared.keys.down.set(case == "failed");
            shared.enqueue(LARGE, "large", 12).await;
            sleep(Duration::from_millis(300)).await;
            if case == "paused" {
                shared.pause(true);
            }
            if case == "suspended" {
                let suspended = tenant(1, State::Suspended);
                shared.node.write(suspended).await.expect("suspend");
            }
            sleep(Duration::from_secs(45)).await;
            let early = if case == "slow" { 6 } else { 0 };
            assert_eq!(shared.sent("large"), early, "{case}");
            shared.keys.down.set(false);
            shared.pause(false);
            shared.enqueue(SMALL, "small", 12).await;
            sleep(Duration::from_mins(2)).await;
            let sent = shared.sent("large") + shared.sent("small");
            assert_eq!((sent, shared.ended()), (6, 6), "{case}");
            shared.stop().await;
        });
    }
}

#[test]
fn slow_signatures_do_not_lower_the_rate() {
    for (most, work) in [(2, 150), (20, 150), (20, 1_000)] {
        run(async move {
            let sites = vec![site_rule(Some(1800), None, None)];
            let shared = Shared::with(most, slow_receiver(0), sites, DEADLINE).await;
            shared.keys.work.set(Duration::from_millis(work));
            shared.enqueue(LARGE, "a", 200).await;
            sleep(Duration::from_secs(20)).await;
            let first = shared.sent("a");
            sleep(Duration::from_mins(5)).await;
            let sent = shared.sent("a") - first;
            assert!((148..=151).contains(&sent), "{sent} with {most}, {work}");
            shared.stop().await;
        });
    }
}

#[test]
fn slow_signatures_do_not_gather_mail_above_the_rate() {
    run(async {
        let sites = vec![site_rule(Some(1800), None, None)];
        let shared = Shared::with(20, slow_receiver(0), sites, DEADLINE).await;
        shared.enqueue(LARGE, "a", 5).await;
        sleep(Duration::from_secs(8)).await;
        shared.keys.work.set(Duration::from_secs(20));
        shared.enqueue(SMALL, "b", 8).await;
        sleep(Duration::from_secs(8)).await;
        shared.keys.work.set(Duration::ZERO);
        let mut sent = shared.sent("a") + shared.sent("b");
        for second in 0..60 {
            sleep(Duration::from_secs(1)).await;
            let now = shared.sent("a") + shared.sent("b");
            assert!(now <= sent + 1, "{} sent in second {second}", now - sent);
            sent = now;
        }
        assert_eq!((shared.sent("a"), shared.sent("b")), (5, 8));
        shared.stop().await;
    });
}

#[test]
fn a_delivery_waits_again_when_the_connection_it_gets_is_refused() {
    run(async {
        let script = slow_receiver(1_000);
        script.rset.set("421 4.3.2 closing");
        let shared = Shared::start(script, Vec::new(), DEADLINE).await;
        shared.enqueue(LARGE, "a", 2).await;
        shared.enqueue(SMALL, "b", 1).await;
        sleep(Duration::from_millis(3500)).await;
        assert_eq!(
            (shared.sent("a"), shared.sent("b"), shared.ended()),
            (2, 1, 3)
        );
        assert_eq!(shared.seen.borrow().connections, 3);
        shared.stop().await;
    });
}

#[test]
fn a_cut_delivery_hands_its_connection_to_the_next_one() {
    run(async {
        let seen = serve(MX1, slow_receiver(2_000));
        let (leases, _) = limits(Mesh::new(1).take(0).expect("ends"), 1, &[], &[], [7; 16]);
        let deliver = Rc::new(limited(one_mx(MX1), settings(), Some(leases)));
        let start = now();
        let send =
            |deliver: Rc<Deliver<Zone, Owns>>| async move { simple(&deliver, "example.com").await };
        let first = spawn(send(Rc::clone(&deliver)));
        sleep(Duration::from_millis(100)).await;
        let mut second = Box::pin(send(Rc::clone(&deliver)));
        let waits = timeout(Duration::from_millis(100), &mut second).await;
        assert!(waits.is_err());
        let third = spawn(send(Rc::clone(&deliver)));
        assert_eq!(answers(&first.await), [Answer::Delivered]);
        sleep(Duration::from_millis(500)).await;
        assert_eq!((deliver.waiting(), deliver.pooled()), (2, 0));
        drop(second);
        assert_eq!(answers(&third.await), [Answer::Delivered]);
        let took = now().saturating_duration_since(start);
        assert!(took < Duration::from_secs(5), "{took:?}");
        assert_eq!((deliver.waiting(), deliver.pooled()), (0, 1));
        assert_eq!(seen.borrow().connections, 1);
    });
}

async fn two_domains(connect_rate: Option<u32>) -> (Duration, Duration, [u32; 3]) {
    let zone = one_mx(MX1);
    zone.set("example.net", Type::Mx, mx(&[(10, "mx.example.com")]));
    let mut script = slow_receiver(1_000);
    script.quit_wait = Duration::from_secs(1);
    let seen = serve(MX1, script);
    let sites = vec![site_rule(None, connect_rate, None)];
    let (leases, _) = limits(Mesh::new(1).take(0).expect("ends"), 1, &sites, &[], [7; 16]);
    let mut settings = settings();
    settings.sites = sites;
    let deliver = Rc::new(limited(zone, settings, Some(leases)));
    let start = now();
    let other = Rc::clone(&deliver);
    let first = spawn(async move {
        let first = simple(&other, "example.com").await;
        assert_eq!(answers(&first), [Answer::Delivered]);
        now().saturating_duration_since(start)
    });
    sleep(Duration::from_millis(500)).await;
    let second = simple(&deliver, "example.net").await;
    let took = now().saturating_duration_since(start);
    let first = first.await;
    let seen = seen.borrow();
    let pooled = u32::try_from(deliver.pooled()).expect("count");
    let delivered = u32::from(answers(&second) == [Answer::Delivered]);
    assert_eq!(seen.most_open, 1);
    (first, took, [delivered, seen.connections, pooled])
}

#[test]
fn a_connection_without_more_mail_makes_room_for_another_domain() {
    run(async {
        let (first, second, seen) = two_domains(None).await;
        assert!(first < Duration::from_millis(1900), "{first:?}");
        assert!(second < Duration::from_millis(4500), "{second:?}");
        assert_eq!(seen, [1, 2, 1]);
    });
}

#[test]
fn a_connection_stays_when_the_others_wait_for_the_connect_rate() {
    run(async {
        let (_, _, seen) = two_domains(Some(1)).await;
        assert_eq!(seen, [0, 1, 1]);
    });
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lost {
    Tenant,
    Active,
    Key,
}

#[test]
fn signed_mail_is_not_sent_after_its_tenant_or_key_is_gone() {
    for lost in [Lost::Tenant, Lost::Active, Lost::Key] {
        run(async move {
            let shared = Shared::start(slow_receiver(4_000), Vec::new(), DEADLINE).await;
            shared.enqueue(LARGE, "large", 1).await;
            sleep(Duration::from_secs(1)).await;
            shared.enqueue(SMALL, "small", 1).await;
            sleep(Duration::from_secs(1)).await;
            assert_eq!((shared.keys.signed(2), shared.deliver.waiting()), (1, 1));
            let node = &shared.node;
            match lost {
                Lost::Tenant => drop(node.delete_tenant(2).await.expect("delete")),
                Lost::Active => {
                    let suspended = tenant(2, State::Suspended);
                    node.write(suspended).await.expect("suspend");
                }
                Lost::Key => {
                    let key = shared.senders[SMALL].key;
                    node.dkim_remove(2, key).await.expect("remove");
                }
            }
            sleep(Duration::from_mins(3)).await;
            assert_eq!((shared.sent("small"), shared.ended()), (0, 1), "{lost:?}");
            let kept = node.spool().messages().len();
            assert_eq!(kept, usize::from(lost == Lost::Active), "{lost:?}");
            if lost == Lost::Active {
                node.write(tenant(2, State::Active)).await.expect("resume");
                sleep(Duration::from_mins(1)).await;
                assert_eq!((shared.sent("small"), shared.ended()), (1, 2));
            }
            shared.stop().await;
        });
    }
}

#[test]
fn a_tenant_suspended_during_the_wait_for_the_rate_sends_nothing() {
    run(async {
        let sites = vec![site_rule(Some(1800), None, None)];
        let shared = Shared::start(slow_receiver(0), sites, DEADLINE).await;
        shared.enqueue(LARGE, "large", 1).await;
        sleep(Duration::from_millis(300)).await;
        shared.enqueue(SMALL, "small", 1).await;
        sleep(Duration::from_millis(700)).await;
        assert_eq!((shared.ended(), shared.keys.signed(2)), (1, 1));
        assert_eq!((shared.deliver.waiting(), shared.deliver.pooled()), (0, 0));
        let suspended = tenant(2, State::Suspended);
        shared.node.write(suspended).await.expect("suspend");
        sleep(Duration::from_mins(1)).await;
        assert_eq!((shared.sent("small"), shared.keys.signed(2)), (0, 1));
        assert_eq!(shared.node.spool().messages().len(), 1);
        shared.stop().await;
    });
}

#[test]
fn a_failed_signature_gives_back_the_connection_and_the_rate() {
    run(async {
        let mut rule = site_rule(Some(1), None, None);
        rule.burst = 2;
        let shared = Shared::start(slow_receiver(12_000), vec![rule], DEADLINE).await;
        shared.enqueue(SMALL, "first", 1).await;
        sleep(Duration::from_millis(100)).await;
        shared.enqueue(SMALL, "next", 1).await;
        sleep(Duration::from_secs(8)).await;
        shared.keys.down.set(true);
        shared.enqueue(LARGE, "large", 1).await;
        sleep(Duration::from_millis(3500)).await;
        assert_eq!((shared.keys.signed(1), shared.deliver.waiting()), (0, 2));
        sleep(Duration::from_secs(1)).await;
        assert_eq!((shared.keys.signed(1), shared.sent("large")), (1, 0));
        assert_eq!((shared.sent("first"), shared.sent("next")), (1, 1));
        assert_eq!(shared.seen.borrow().connections, 1);
        shared.stop().await;
    });
}

#[test]
fn the_time_for_signing_is_not_taken_from_the_delivery() {
    run(async {
        let deadline = Duration::from_secs(20);
        let mut shared = Shared::start(slow_receiver(6_000), Vec::new(), deadline).await;
        shared.keys.work.set(Duration::from_secs(30));
        shared.enqueue(SMALL, "first", 1).await;
        let answers = shared.answers.recv().await.expect("answers");
        assert_eq!(answers[0].answer, Answer::Delivered);
        shared.keys.work.set(Duration::ZERO);
        shared.enqueue(LARGE, "a", 2).await;
        sleep(Duration::from_secs(7)).await;
        assert_eq!(shared.sent("a"), 1);
        shared.keys.work.set(Duration::from_secs(30));
        shared.enqueue(LARGE, "b", 1).await;
        while !shared.node.spool().messages().is_empty() {
            sleep(Duration::from_secs(1)).await;
        }
        while let Some(answers) = shared.answers.try_recv() {
            let answer = answers[0].answer;
            assert!(!matches!(answer, Answer::Deferred(_)), "{answer:?}");
        }
        assert_eq!((shared.keys.signed(1), shared.ended()), (3, 4));
        shared.stop().await;
    });
}

async fn drained(node: &Node<ObservedDelivery>) -> Duration {
    let started = now();
    node.sched().drain().await;
    assert_eq!(node.sched().active(), 0);
    now().saturating_duration_since(started)
}

#[test]
fn a_drain_finishes_an_open_transaction_and_saves_its_result() {
    run(async {
        let mut script = Script::new(&["PIPELINING"]);
        script.done_wait = Duration::from_secs(10);
        let seen = serve(MX1, script);
        let (node, running, _, mut observed, _) = delivering(Rc::default(), zone()).await;
        enqueue_delivery(&node).await;
        sleep(Duration::from_secs(2)).await;
        assert_eq!(seen.borrow().bodies.len(), 1);
        let waited = drained(&node).await;
        assert!(
            waited > Duration::from_secs(7) && waited < Duration::from_secs(10),
            "{waited:?}"
        );
        let answers = observed.recv().await.expect("answers");
        assert!(answers.iter().all(|a| a.answer == Answer::Delivered));
        assert_eq!(node.spool().messages(), []);
        assert_eq!(seen.borrow().bodies.len(), 1);
        node.close();
        drop(running.stop().await);
    });
}

#[test]
fn a_retry_due_during_a_drain_does_not_hold_it() {
    run(async {
        let zone = zone();
        zone.set("other.example", Type::Mx, mx(&[(10, "mx1.other.example")]));
        zone.set("mx1.other.example", Type::A, a(&[MX3]));
        let mut script = Script::new(&["PIPELINING"]);
        script.done_wait = Duration::from_secs(100);
        let seen = serve(MX1, script);
        let refusing = Script::new(&["PIPELINING"]);
        *refusing.mail.borrow_mut() = "451 4.3.0 later";
        let refused = serve(MX3, refusing);
        let (node, running, _, _observed, _) = delivering(Rc::default(), zone).await;
        let sender = prepare_sender(&node).await;
        enqueue_to(&node, &sender, &["a@other.example"]).await;
        enqueue_to(&node, &sender, &["a@example.com"]).await;
        sleep(Duration::from_secs(2)).await;
        assert!(mailed(&refused) && mailed(&seen));
        let waited = drained(&node).await;
        assert!(waited > Duration::from_secs(90), "{waited:?}");
        assert_eq!(refused.borrow().connections, 1);
        assert_eq!(node.spool().messages().len(), 1);
        node.close();
        drop(running.stop().await);
    });
}

#[test]
fn a_drain_drops_a_delivery_that_sent_nothing_and_keeps_its_mail() {
    run(async {
        let mut script = Script::new(&["PIPELINING"]);
        script.ehlo_wait = Duration::from_secs(100);
        let seen = serve(MX1, script);
        let (node, running, _, _observed, _) = delivering(Rc::default(), zone()).await;
        let sender = prepare_sender(&node).await;
        enqueue_to(&node, &sender, &["a@example.com"]).await;
        sleep(Duration::from_secs(2)).await;
        assert_eq!(commands(&seen).len(), 1);
        assert_eq!(node.sched().active(), 1);
        let waited = drained(&node).await;
        assert!(waited < Duration::from_secs(1), "{waited:?}");
        assert_eq!(node.spool().messages().len(), 1);

        enqueue_to(&node, &sender, &["b@example.com"]).await;
        sleep(Duration::from_secs(300)).await;
        assert_eq!(node.spool().messages().len(), 2);
        assert_eq!(seen.borrow().connections, 1);
        assert!(!mailed(&seen), "{:?}", commands(&seen));
        node.close();
        drop(running.stop().await);
    });
}

#[test]
fn delivery_does_not_seal_after_tenant_is_forgotten() {
    for forget in [false, true] {
        let answers = run(async move {
            timeout(Duration::from_secs(30), async move {
                let keys = Rc::new(DeliveryKeys::default());
                let mut script = Script::new(&["PIPELINING"]);
                script.rcpt = Rc::new(|address| {
                    if address == "gone@example.com" {
                        "550 5.1.1 no such user".into()
                    } else {
                        "250 2.1.5 ok".into()
                    }
                });
                if forget {
                    let keys = Rc::clone(&keys);
                    script.before_done = Rc::new(move || keys.forget(1, 1));
                }
                let seen = serve(MX1, script);
                let (node, running, committer, mut observed, client) =
                    delivering(keys.clone(), zone()).await;
                drop(client);
                enqueue_delivery(&node).await;
                let answers = observed.recv().await.expect("delivery answers");
                assert_eq!(seen.borrow().bodies.len(), 1);
                assert_eq!(keys.forgotten(1, 1), forget);
                node.close();
                drop(running.stop().await);
                drop(node);
                drop(committer.await);
                answers
            })
            .await
            .expect("delivery test in time")
        });

        assert_eq!(answers.len(), 2);
        let accepted = answers.iter().find(|a| a.recipient == 0).expect("accepted");
        assert_eq!(accepted.answer, Answer::Delivered);
        assert_eq!(accepted.bounced, None);
        let gone = answers.iter().find(|a| a.recipient == 1).expect("gone");
        assert_eq!(gone.answer, Answer::Failed);
        let expected = (!forget).then(|| Bounced {
            generation: 1,
            address: "gone@example.com".into(),
        });
        assert_eq!(gone.bounced, expected);
        for answer in answers {
            assert_eq!(answer.event.is_none(), forget);
            assert_eq!(answer.reply.is_empty(), forget);
        }
    }
}

#[test]
fn delivers_with_pipelining() {
    let (outcomes, seen) = run(async {
        let seen = serve(
            MX1,
            Script::new(&["PIPELINING", "8BITMIME", "SIZE 1000000"]),
        );
        let deliver = deliverer(zone(), settings());
        let outcomes = send(
            &deliver,
            &envelope(),
            &destination("example.com"),
            &["a@example.com", "b@example.com"],
            b".dot\r\nline\r\n",
        )
        .await;
        (outcomes, seen)
    });
    assert_eq!(answers(&outcomes), [Answer::Delivered, Answer::Delivered]);
    assert_eq!(
        outcomes.iter().map(|o| o.recipient).collect::<Vec<_>>(),
        [1, 3]
    );
    assert_eq!(reply(&outcomes[0]), "250 2.0.0 queued");
    assert_eq!(
        commands(&seen),
        [
            "EHLO out.sender.example",
            "MAIL FROM:<bounce@sender.example> SIZE=100",
            "RCPT TO:<a@example.com>",
            "RCPT TO:<b@example.com>",
            "DATA",
        ]
    );
    assert_eq!(
        seen.borrow().bodies,
        [b"Received: from a\r\nSubject: hi\r\n\r\n..dot\r\nline\r\n".to_vec()]
    );
}

#[test]
fn starts_tls_when_offered() {
    let (outcomes, seen) = run(async {
        let seen = serve(MX1, Script::new(&["STARTTLS", "PIPELINING"]));
        let deliver = deliverer(zone(), settings());
        (simple(&deliver, "example.com").await, seen)
    });
    assert_eq!(answers(&outcomes), [Answer::Delivered]);
    assert!(seen.borrow().tls);
    assert_eq!(
        commands(&seen)[..3],
        [
            "EHLO out.sender.example",
            "STARTTLS",
            "EHLO out.sender.example"
        ]
    );
}

#[test]
fn refuses_bytes_sent_ahead_of_tls() {
    let (outcomes, seen) = run(async {
        let mut script = Script::new(&["STARTTLS"]);
        script.inject = true;
        let seen = serve(MX1, script);
        let deliver = deliverer(zone(), settings());
        (simple(&deliver, "example.com").await, seen)
    });
    assert_eq!(answers(&outcomes), [TEMPORARY]);
    assert!(!seen.borrow().tls);
    assert_eq!(commands(&seen), ["EHLO out.sender.example", "STARTTLS"]);
}

#[test]
fn answers_each_recipient() {
    let (outcomes, seen) = run(async {
        let mut script = Script::new(&["ENHANCEDSTATUSCODES"]);
        script.rcpt = Rc::new(|address| {
            match address.split('@').next().unwrap_or_default() {
                "gone" => "550 5.1.1 no such user",
                "grey" => "450 4.7.1 greylisted, try later",
                "full" => "452 4.2.2 mailbox full",
                "slow" => "451 4.3.0 local error",
                _ => "250 2.1.5 ok",
            }
            .to_owned()
        });
        let seen = serve(MX1, script);
        let deliver = deliverer(zone(), settings());
        let outcomes = send(
            &deliver,
            &envelope(),
            &destination("example.com"),
            &[
                "ok@example.com",
                "gone@example.com",
                "grey@example.com",
                "full@example.com",
                "slow@example.com",
            ],
            b"hello\r\n",
        )
        .await;
        (outcomes, seen)
    });
    assert_eq!(
        answers(&outcomes),
        [
            Answer::Delivered,
            Answer::Failed,
            Answer::Deferred(Kind::Greylisted),
            Answer::Deferred(Kind::MailboxFull),
            TEMPORARY,
        ]
    );
    assert_eq!(reply(&outcomes[1]), "550 5.1.1 no such user");
    let gone: Vec<bool> = outcomes.iter().map(|o| o.gone).collect();
    assert_eq!(gone, [false, true, false, false, false]);
    assert_eq!(seen.borrow().bodies.len(), 1);
}

#[test]
fn recipients_over_the_limit_come_later() {
    let outcomes = run(async {
        let mut script = Script::new(&["PIPELINING", "ENHANCEDSTATUSCODES"]);
        let count = Cell::new(0);
        script.rcpt = Rc::new(move |_| {
            count.set(count.get() + 1);
            if count.get() > 2 {
                "452 4.5.3 too many recipients".to_owned()
            } else {
                "250 2.1.5 ok".to_owned()
            }
        });
        serve(MX1, script);
        let deliver = deliverer(zone(), settings());
        send(
            &deliver,
            &envelope(),
            &destination("example.com"),
            &["a@example.com", "b@example.com", "c@example.com"],
            b"hello\r\n",
        )
        .await
    });
    assert_eq!(
        answers(&outcomes),
        [Answer::Delivered, Answer::Delivered, Answer::Later(0)]
    );
}

#[test]
fn too_many_with_nothing_sent_defers() {
    let outcomes = run(async {
        let mut script = Script::new(&["PIPELINING", "ENHANCEDSTATUSCODES"]);
        script.rcpt = Rc::new(|_| "452 4.5.3 too many recipients".to_owned());
        serve(MX1, script);
        let deliver = deliverer(zone(), settings());
        simple(&deliver, "example.com").await
    });
    assert_eq!(answers(&outcomes), [TEMPORARY]);
}

#[test]
fn transaction_replies_answer_everyone() {
    let cases = [
        (
            "550 5.7.1 sender blocked",
            "250 2.0.0 queued",
            Answer::Failed,
        ),
        ("250 2.1.0 ok", "554 5.7.1 spam", Answer::Failed),
        ("250 2.1.0 ok", "451 4.3.0 try later", TEMPORARY),
        ("550 5.1.1 no such user", "250 2.0.0 queued", Answer::Failed),
        ("250 2.1.0 ok", "550 5.1.1 no such user", Answer::Failed),
    ];
    for (mail, done, want) in cases {
        let outcomes = run(async move {
            let mut script = Script::new(&["PIPELINING", "ENHANCEDSTATUSCODES"]);
            *script.mail.borrow_mut() = mail;
            script.done = done;
            serve(MX1, script);
            let deliver = deliverer(zone(), settings());
            send(
                &deliver,
                &envelope(),
                &destination("example.com"),
                &["a@example.com", "b@example.com"],
                b"hello\r\n",
            )
            .await
        });
        assert_eq!(answers(&outcomes), [want, want], "{mail} / {done}");
        assert!(outcomes.iter().all(|o| !o.gone), "{mail} / {done}");
    }
}

#[test]
fn tries_hosts_in_preference_order() {
    let (outcomes, first, second) = run(async {
        let first = serve(MX1, Script::new(&[]));
        let second = serve(MX2, Script::new(&[]));
        let deliver = deliverer(zone(), settings());
        (simple(&deliver, "example.com").await, first, second)
    });
    assert_eq!(answers(&outcomes), [Answer::Delivered]);
    assert_eq!(first.borrow().connections, 1);
    assert_eq!(second.borrow().connections, 0);
}

#[test]
fn falls_back_to_the_next_host() {
    let banners = ["", "421 4.3.2 busy", "554 5.7.1 go away"];
    for banner in banners {
        let (outcomes, second) = run(async move {
            if !banner.is_empty() {
                let mut script = Script::new(&[]);
                script.banner = banner;
                serve(MX1, script);
            }
            let second = serve(MX2, Script::new(&[]));
            let deliver = deliverer(zone(), settings());
            (simple(&deliver, "example.com").await, second)
        });
        assert_eq!(answers(&outcomes), [Answer::Delivered], "{banner}");
        assert_eq!(second.borrow().connections, 1, "{banner}");
    }
}

#[test]
fn no_reachable_host_defers() {
    let outcomes = run(async {
        let mut script = Script::new(&[]);
        script.banner = "421 4.3.2 busy";
        serve(MX2, script);
        let deliver = deliverer(zone(), settings());
        simple(&deliver, "example.com").await
    });
    assert_eq!(answers(&outcomes), [TEMPORARY]);
    assert_eq!(reply(&outcomes[0]), "421 4.3.2 busy");
}

type Case = (
    &'static str,
    Option<Found>,
    Option<Option<Found>>,
    Answer,
    &'static str,
);

fn record(zone: &Zone, name: &str, kind: Type, found: Option<Found>) {
    match found {
        Some(found) => zone.set(name, kind, found),
        None => zone.fail(name, kind),
    }
}

#[test]
fn answers_from_dns() {
    let cases: [Case; 7] = [
        (
            "missing.test",
            Some(Found::NxDomain),
            None,
            Answer::Failed,
            "550 5.1.2",
        ),
        (
            "null.test",
            Some(mx(&[(0, ".")])),
            None,
            Answer::Failed,
            "556 5.1.10",
        ),
        ("broken.test", None, None, TEMPORARY, "451 4.4.3 MX"),
        (
            "implicit.test",
            Some(Found::NoData),
            Some(Some(a(&[MX1]))),
            Answer::Delivered,
            "250",
        ),
        (
            "mixed.test",
            Some(mx(&[(0, "."), (10, "mx.mixed.test")])),
            Some(Some(a(&[MX1]))),
            Answer::Delivered,
            "250",
        ),
        (
            "nohost.test",
            Some(mx(&[(10, "mx.nohost.test")])),
            Some(Some(Found::NoData)),
            TEMPORARY,
            "451 4.4.4",
        ),
        (
            "hostfail.test",
            Some(mx(&[(10, "mx.hostfail.test")])),
            Some(None),
            TEMPORARY,
            "451 4.4.3 Mail",
        ),
    ];
    for (domain, records, host, want, text) in cases {
        let outcomes = run(async move {
            serve(MX1, Script::new(&[]));
            let zone = Zone::default();
            record(&zone, domain, Type::Mx, records);
            if let Some(host) = host {
                let name = if domain == "implicit.test" {
                    domain.to_owned()
                } else {
                    format!("mx.{domain}")
                };
                record(&zone, &name, Type::A, host);
            }
            let deliver = deliverer(zone, settings());
            simple(&deliver, domain).await
        });
        assert_eq!(answers(&outcomes), [want], "{domain}");
        assert!(
            reply(&outcomes[0]).starts_with(text),
            "{domain}: {}",
            reply(&outcomes[0])
        );
    }
}

#[test]
fn skips_literal_and_local_addresses() {
    let outcomes = run(async {
        let zone = Zone::default();
        zone.set(
            "example.com",
            Type::Mx,
            mx(&[(10, "192.0.2.1"), (20, "mx.example.com")]),
        );
        zone.set(
            "mx.example.com",
            Type::A,
            a(&[IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        );
        let asked = Rc::clone(&zone.asked);
        let deliver = deliverer(zone, settings());
        let outcomes = simple(&deliver, "example.com").await;
        assert_eq!(asked.borrow().len(), 2);
        outcomes
    });
    assert_eq!(answers(&outcomes), [Answer::Failed]);
    assert!(reply(&outcomes[0]).starts_with("550 5.4.4"));
}

fn one_mx(ip: IpAddr) -> Zone {
    let zone = Zone::default();
    zone.set("example.com", Type::Mx, mx(&[(10, "mx.example.com")]));
    let kind = if ip.is_ipv4() { Type::A } else { Type::Aaaa };
    zone.set("mx.example.com", kind, a(&[ip]));
    zone
}

fn refused_delivery(ip: IpAddr, settings: Settings) -> (Vec<Outcome>, Rc<RefCell<Seen>>, bool) {
    run(async move {
        let seen = serve(ip, Script::new(&[]));
        let zone = one_mx(ip);
        let kind = if ip.is_ipv4() { Type::A } else { Type::Aaaa };
        zone.sign("example.com", Type::Mx);
        zone.sign("mx.example.com", kind);
        tlsa(&zone, "mx.example.com", &[(3, 1, 1, "00")]);
        let deliver = deliverer(zone.clone(), settings);
        let outcomes = send(
            &deliver,
            &envelope(),
            &destination_from(
                "example.com",
                if ip.is_ipv4() {
                    EGRESS
                } else {
                    "fd00::1".parse().expect("egress")
                },
            ),
            &["a@example.com", "b@example.com"],
            b"hello\r\n",
        )
        .await;
        let tlsa = zone
            .asked
            .borrow()
            .iter()
            .any(|(_, kind)| *kind == Type::Tlsa);
        (outcomes, seen, tlsa)
    })
}

#[test]
fn refuses_non_global_mx_addresses_by_default() {
    for text in [
        "10.0.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "::ffff:10.0.0.1",
        "64:ff9b::10.0.0.1",
    ] {
        let (outcomes, seen, tlsa) = refused_delivery(
            text.parse().expect("address"),
            Settings::new("out.sender.example"),
        );
        assert_eq!(
            answers(&outcomes),
            [Answer::Failed, Answer::Failed],
            "{text}"
        );
        for outcome in &outcomes {
            assert_eq!(reply(outcome), "550 5.4.4 No allowed mail server address");
        }
        assert_eq!(seen.borrow().connections, 0, "{text}");
        assert!(!tlsa, "{text}");
    }
}

#[test]
fn falls_back_after_a_refused_mx() {
    let global: IpAddr = "11.0.1.1".parse().expect("address");
    let (outcomes, refused, allowed) = run(async move {
        let refused = serve(MX1, Script::new(&[]));
        let allowed = serve(global, Script::new(&[]));
        let zone = zone();
        zone.set("mx2.example.com", Type::A, a(&[global]));
        let deliver = deliverer(zone, Settings::new("out.sender.example"));
        (simple(&deliver, "example.com").await, refused, allowed)
    });
    assert_eq!(answers(&outcomes), [Answer::Delivered]);
    assert_eq!(refused.borrow().connections, 0);
    assert_eq!(allowed.borrow().connections, 1);
}

#[test]
fn counts_a_host_with_partly_refused_addresses() {
    let public: IpAddr = "11.0.1.1".parse().expect("address");
    let refused: IpAddr = "10.0.0.1".parse().expect("address");
    let (outcomes, seen, stats) = run(async move {
        let seen = serve(public, Script::new(&[]));
        let zone = Zone::default();
        zone.set("example.com", Type::Mx, mx(&[(10, "mx.example.com")]));
        zone.set("mx.example.com", Type::A, a(&[public, refused]));
        let deliver = deliverer(zone, Settings::new("out.sender.example"));
        let outcomes = simple(&deliver, "example.com").await;
        (outcomes, seen, deliver.own_stats())
    });
    assert_eq!(answers(&outcomes), [Answer::Delivered]);
    assert_eq!(seen.borrow().connections, 1);
    assert_eq!(stats.partly_refused, 1);
}

#[test]
fn a_host_with_all_addresses_refused_is_not_partly_refused() {
    let stats = run(async {
        let deliver = deliverer(one_mx(MX1), Settings::new("out.sender.example"));
        let outcomes = simple(&deliver, "example.com").await;
        assert_eq!(answers(&outcomes), [Answer::Failed]);
        deliver.own_stats()
    });
    assert_eq!(stats.partly_refused, 0);
}

#[test]
fn a_host_with_only_public_addresses_is_not_partly_refused() {
    let public: IpAddr = "11.0.1.1".parse().expect("address");
    let (outcomes, seen, stats) = run(async move {
        let seen = serve(public, Script::new(&[]));
        let deliver = deliverer(one_mx(public), Settings::new("out.sender.example"));
        let outcomes = simple(&deliver, "example.com").await;
        (outcomes, seen, deliver.own_stats())
    });
    assert_eq!(answers(&outcomes), [Answer::Delivered]);
    assert_eq!(seen.borrow().connections, 1);
    assert_eq!(stats.partly_refused, 0);
}

#[test]
fn refused_mx_and_lookup_failure_stays_temporary() {
    let (outcomes, seen) = run(async {
        let seen = serve(MX1, Script::new(&[]));
        let zone = zone();
        zone.fail("mx2.example.com", Type::A);
        let deliver = deliverer(zone, Settings::new("out.sender.example"));
        (simple(&deliver, "example.com").await, seen)
    });
    assert_eq!(answers(&outcomes), [TEMPORARY]);
    assert!(reply(&outcomes[0]).starts_with("451 4.4.3 Mail"));
    assert_eq!(seen.borrow().connections, 0);
}

#[test]
fn deliver_allow_keeps_the_address_floor() {
    let mut settings = Settings::new("out.sender.example");
    for cidr in ["10.0.1.0/24", "127.0.0.0/8", "169.254.0.0/16", "::/0"] {
        settings.allow.push(Cidr::parse(cidr).expect("cidr"));
    }
    let (outcomes, seen) = run({
        let settings = settings.clone();
        async move {
            let seen = serve(MX1, Script::new(&[]));
            let deliver = deliverer(one_mx(MX1), settings);
            (simple(&deliver, "example.com").await, seen)
        }
    });
    assert_eq!(answers(&outcomes), [Answer::Delivered]);
    assert_eq!(seen.borrow().connections, 1);
    for text in ["127.0.0.1", "169.254.1.1", "::ffff:10.0.1.1"] {
        let (outcomes, seen, _) =
            refused_delivery(text.parse().expect("address"), settings.clone());
        assert_eq!(
            answers(&outcomes),
            [Answer::Failed, Answer::Failed],
            "{text}"
        );
        assert_eq!(seen.borrow().connections, 0, "{text}");
    }
}

#[test]
fn own_mx_address_is_refused_even_when_allowed() {
    let ip: IpAddr = "11.0.1.1".parse().expect("address");
    let (outcomes, seen) = run(async move {
        let seen = serve(ip, Script::new(&[]));
        let mut settings = Settings::new("out.sender.example");
        settings
            .allow
            .push(Cidr::parse("11.0.0.0/8").expect("cidr"));
        let connector = Connector::new(simulated(2), None).expect("connector");
        let deliver = Deliver::with_local(one_mx(ip), connector, settings, None, 9, Owns(vec![ip]))
            .expect("deliver");
        (simple(&deliver, "example.com").await, seen)
    });
    assert_eq!(answers(&outcomes), [TEMPORARY]);
    assert!(reply(&outcomes[0]).starts_with("451"));
    assert_eq!(seen.borrow().connections, 0);
}

#[test]
fn non_local_bind_disables_own_probing() {
    let ip: IpAddr = "11.0.1.1".parse().expect("address");
    let (outcomes, seen, stats) = run(async move {
        let seen = serve(ip, Script::new(&[]));
        let connector = Connector::new(simulated(2), None).expect("connector");
        let settings = Settings::new("out.sender.example");
        let deliver = Deliver::with_local(one_mx(ip), connector, settings, None, 9, Everything)
            .expect("deliver");
        let outcomes = simple(&deliver, "example.com").await;
        (outcomes, seen, deliver.own_stats())
    });
    assert_eq!(answers(&outcomes), [Answer::Delivered]);
    assert_eq!(seen.borrow().connections, 1);
    assert!(stats.ipv4_off);
    assert!(!stats.ipv6_off);
    assert_eq!(stats.unclear, 0);
}

#[test]
fn unclear_bind_answers_refuse_without_caching() {
    let ip: IpAddr = "11.0.1.1".parse().expect("address");
    let (outcomes, seen, calls, stats) = run(async move {
        let seen = serve(ip, Script::new(&[]));
        let local = Unclear {
            ip,
            calls: Rc::new(Cell::new(0)),
        };
        let calls = Rc::clone(&local.calls);
        let connector = Connector::new(simulated(2), None).expect("connector");
        let settings = Settings::new("out.sender.example");
        let deliver =
            Deliver::with_local(one_mx(ip), connector, settings, None, 9, local).expect("deliver");
        let first = simple(&deliver, "example.com").await;
        let second = simple(&deliver, "example.com").await;
        (vec![first, second], seen, calls, deliver.own_stats())
    });
    assert_eq!(answers(&outcomes[0]), [TEMPORARY]);
    assert_eq!(answers(&outcomes[1]), [TEMPORARY]);
    assert_eq!(seen.borrow().connections, 0);
    assert_eq!(calls.get(), 2);
    assert_eq!(stats.unclear, 2);
}

#[test]
fn probe_own_reports_each_family_before_any_delivery() {
    let (probed, stats) = run(async {
        let connector = Connector::new(simulated(2), None).expect("connector");
        let settings = Settings::new("out.sender.example");
        let deliver =
            Deliver::with_local(zone(), connector, settings, None, 9, V4Sentinel).expect("deliver");
        let probed = deliver.probe_own().await;
        (probed, deliver.own_stats())
    });
    let expected = OwnStats {
        ipv4_off: true,
        ipv6_off: false,
        unclear: 0,
        partly_refused: 0,
    };
    assert_eq!(probed, expected);
    assert_eq!(stats, expected);
}

#[test]
fn probe_own_counts_unclear_sentinel_answers() {
    let probed = run(async {
        let connector = Connector::new(simulated(2), None).expect("connector");
        let settings = Settings::new("out.sender.example");
        let deliver =
            Deliver::with_local(zone(), connector, settings, None, 9, Unknown).expect("deliver");
        deliver.probe_own().await
    });
    assert_eq!(
        probed,
        OwnStats {
            ipv4_off: false,
            ipv6_off: false,
            unclear: 2,
            partly_refused: 0,
        }
    );
}

#[test]
fn pool_egress_is_own_when_probing_is_off() {
    let (outcomes, seen, stats) = run(async move {
        let seen = serve(EGRESS, Script::new(&[]));
        let connector = Connector::new(simulated(2), None).expect("connector");
        let deliver = Deliver::with_local(one_mx(EGRESS), connector, settings(), None, 9, NonLocal)
            .expect("deliver");
        let outcomes = simple(&deliver, "example.com").await;
        (outcomes, seen, deliver.own_stats())
    });
    assert_eq!(answers(&outcomes), [TEMPORARY]);
    assert!(reply(&outcomes[0]).starts_with("451"));
    assert_eq!(seen.borrow().connections, 0);
    assert!(stats.ipv4_off);
}

#[test]
fn mixed_family_pool_keeps_refusals_temporary() {
    let (outcomes, seen) = run(async move {
        let seen = serve(MX1, Script::new(&[]));
        let zone = one_mx(MX1);
        zone.set(
            "mx.example.com",
            Type::Aaaa,
            a(&["2606:4700::1111".parse().expect("address")]),
        );
        let deliver = deliverer(zone, Settings::new("out.sender.example"));
        let mut destination = destination("example.com");
        destination
            .egress
            .push(("fd00::1".parse().expect("egress"), 1));
        let outcomes = send(
            &deliver,
            &envelope(),
            &destination,
            &["a@example.com"],
            b"hello\r\n",
        )
        .await;
        (outcomes, seen)
    });
    assert_eq!(answers(&outcomes), [TEMPORARY]);
    assert!(reply(&outcomes[0]).starts_with("451"));
    assert_eq!(seen.borrow().connections, 0);
}

#[test]
fn refused_addresses_do_not_consume_address_limit() {
    let global: IpAddr = "11.0.1.1".parse().expect("address");
    let (outcomes, seen) = run(async move {
        let seen = serve(global, Script::new(&[]));
        let mut ips: Vec<IpAddr> = (1..=10)
            .map(|last| IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)))
            .collect();
        ips.push(global);
        let zone = Zone::default();
        zone.set("example.com", Type::Mx, mx(&[(10, "mx.example.com")]));
        zone.set("mx.example.com", Type::A, a(&ips));
        let deliver = deliverer(zone, Settings::new("out.sender.example"));
        (simple(&deliver, "example.com").await, seen)
    });
    assert_eq!(answers(&outcomes), [Answer::Delivered]);
    assert_eq!(seen.borrow().connections, 1);
}

#[test]
fn own_addresses_across_hosts_do_not_consume_address_limit() {
    let global: IpAddr = "11.4.0.1".parse().expect("address");
    let (outcomes, allowed, refused) = run(async move {
        let allowed = serve(global, Script::new(&[]));
        let names = ["mx1.example.com", "mx2.example.com", "mx3.example.com"];
        let zone = Zone::default();
        let mut records = Vec::new();
        let mut own = Vec::new();
        let mut refused = Vec::new();
        for (index, name) in names.iter().enumerate() {
            let third = u8::try_from(index + 1).expect("octet");
            let ips: Vec<IpAddr> = (1..=4)
                .map(|last| IpAddr::V4(Ipv4Addr::new(11, third, 0, last)))
                .collect();
            for &ip in &ips {
                refused.push(serve(ip, Script::new(&[])));
            }
            own.extend(ips.iter().copied());
            zone.set(name, Type::A, a(&ips));
            records.push((u16::try_from(index + 1).expect("preference") * 10, *name));
        }
        records.push((40, "mx4.example.com"));
        zone.set("example.com", Type::Mx, mx(&records));
        zone.set("mx4.example.com", Type::A, a(&[global]));
        let connector = Connector::new(simulated(2), None).expect("connector");
        let settings = Settings::new("out.sender.example");
        let deliver =
            Deliver::with_local(zone, connector, settings, None, 9, Owns(own)).expect("deliver");
        (simple(&deliver, "example.com").await, allowed, refused)
    });
    assert_eq!(answers(&outcomes), [Answer::Delivered]);
    assert_eq!(allowed.borrow().connections, 1);
    assert!(refused.iter().all(|seen| seen.borrow().connections == 0));
}

#[test]
fn checks_what_the_message_needs() {
    let utf8 = Envelope {
        required: Required::new(true, false),
        ..envelope()
    };
    let tls = Envelope {
        required: Required::new(false, true),
        ..envelope()
    };
    let eight = Envelope {
        eight_bit: true,
        ..envelope()
    };
    let mut strict = settings();
    strict.eight_bit = EightBit::Fail;
    let cases = [
        (utf8, settings(), "8BITMIME", Answer::Failed, "553 5.6.7"),
        (tls, settings(), "8BITMIME", Answer::Failed, "550 5.7.30"),
        (
            eight.clone(),
            strict,
            "PIPELINING",
            Answer::Failed,
            "554 5.6.3",
        ),
        (eight, settings(), "PIPELINING", Answer::Delivered, "250"),
        (
            envelope(),
            settings(),
            "SIZE 50",
            Answer::Failed,
            "552 5.3.4",
        ),
    ];
    for (envelope, settings, extension, want, text) in cases {
        let (outcomes, seen) = run(async move {
            let seen = serve(MX1, Script::new(&[extension]));
            let deliver = deliverer(zone(), settings);
            let outcomes = send(
                &deliver,
                &envelope,
                &destination("example.com"),
                &["a@example.com"],
                b"hello\r\n",
            )
            .await;
            (outcomes, seen)
        });
        assert_eq!(answers(&outcomes), [want], "{text}");
        assert!(reply(&outcomes[0]).starts_with(text), "{text}");
        let commands = commands(&seen);
        assert!(!commands.iter().any(|c| c.contains("BODY=")), "{text}");
        if want == Answer::Failed {
            assert!(!commands.iter().any(|c| c.starts_with("MAIL")), "{text}");
        }
    }
}

#[test]
fn falls_back_to_helo() {
    let (outcomes, seen) = run(async {
        let mut script = Script::new(&[]);
        script.ehlo = "502 5.5.1 not here".to_owned();
        let seen = serve(MX1, script);
        let deliver = deliverer(zone(), settings());
        (simple(&deliver, "example.com").await, seen)
    });
    assert_eq!(answers(&outcomes), [Answer::Delivered]);
    assert_eq!(
        commands(&seen)[..3],
        [
            "EHLO out.sender.example",
            "HELO out.sender.example",
            "MAIL FROM:<bounce@sender.example>"
        ]
    );
}

#[test]
fn deadline_bounds_the_attempt() {
    let (outcomes, elapsed, seen) = run(async {
        let mut script = Script::new(&["PIPELINING"]);
        script.done = "";
        let seen = serve(MX1, script);
        let mut settings = settings();
        settings.deadline = Duration::from_secs(20);
        let deliver = deliverer(zone(), settings);
        let start = now();
        let outcomes = simple(&deliver, "example.com").await;
        (outcomes, now().saturating_duration_since(start), seen)
    });
    assert_eq!(answers(&outcomes), [TEMPORARY]);
    assert_eq!(reply(&outcomes[0]), "451 4.4.2 Timed out");
    assert!(elapsed >= Duration::from_secs(20), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(21), "{elapsed:?}");
    assert_eq!(seen.borrow().bodies.len(), 1);
}

#[test]
fn refused_hosts_stay_permanent_after_the_deadline() {
    let outcomes = run(async {
        let mut settings = Settings::new("out.sender.example");
        settings.deadline = Duration::ZERO;
        let deliver = deliverer(one_mx(MX1), settings);
        simple(&deliver, "example.com").await
    });
    assert_eq!(answers(&outcomes), [Answer::Failed]);
    assert_eq!(
        reply(&outcomes[0]),
        "550 5.4.4 No allowed mail server address"
    );
}

#[test]
fn no_egress_defers_without_lookups() {
    let (outcomes, asked) = run(async {
        let zone = zone();
        let asked = Rc::clone(&zone.asked);
        let deliver = deliverer(zone, settings());
        let mut destination = destination("example.com");
        destination.egress.clear();
        let outcomes = send(
            &deliver,
            &envelope(),
            &destination,
            &["a@example.com"],
            b"hello\r\n",
        )
        .await;
        (outcomes, asked)
    });
    assert_eq!(answers(&outcomes), [TEMPORARY]);
    assert!(asked.borrow().is_empty());
}

#[test]
fn reuses_an_idle_connection() {
    let (seen, pooled) = run(async {
        let seen = serve(MX1, Script::new(&["PIPELINING"]));
        let deliver = deliverer(zone(), settings());
        for _ in 0..2 {
            let outcomes = simple(&deliver, "example.com").await;
            assert_eq!(answers(&outcomes), [Answer::Delivered]);
        }
        assert_eq!(deliver.pooled(), 1);
        sleep(Duration::from_secs(6)).await;
        (seen, deliver.pooled())
    });
    assert_eq!(pooled, 0);
    assert_eq!(seen.borrow().connections, 1);
    let commands = commands(&seen);
    assert_eq!(commands.iter().filter(|c| *c == "RSET").count(), 1);
    assert_eq!(commands.last().map(String::as_str), Some("QUIT"));
}

#[test]
fn retires_a_connection_after_its_transactions() {
    let seen = run(async {
        let seen = serve(MX1, Script::new(&[]));
        let mut settings = settings();
        settings.reuse = 2;
        let deliver = deliverer(zone(), settings);
        for _ in 0..3 {
            let outcomes = simple(&deliver, "example.com").await;
            assert_eq!(answers(&outcomes), [Answer::Delivered]);
        }
        seen
    });
    assert_eq!(seen.borrow().connections, 2);
}

#[test]
fn skips_a_dead_host_for_a_while() {
    let (skipped, later, second) = run(async {
        let second = serve(MX2, Script::new(&[]));
        let mut settings = settings();
        settings.pooled = 0;
        let deliver = deliverer(zone(), settings);
        let outcomes = simple(&deliver, "example.com").await;
        assert_eq!(answers(&outcomes), [Answer::Delivered]);
        assert_eq!(deliver.dead_hosts(), 1);
        let first = serve(MX1, Script::new(&[]));
        let outcomes = simple(&deliver, "example.com").await;
        assert_eq!(answers(&outcomes), [Answer::Delivered]);
        let skipped = first.borrow().connections;
        sleep(Duration::from_secs(61)).await;
        let outcomes = simple(&deliver, "example.com").await;
        assert_eq!(answers(&outcomes), [Answer::Delivered]);
        let later = first.borrow().connections;
        (skipped, later, second.borrow().connections)
    });
    assert_eq!((skipped, later, second), (0, 1, 2));
}

#[test]
fn a_5xx_banner_marks_the_host_dead() {
    let (outcomes, seen) = run(async {
        let mut script = Script::new(&[]);
        script.banner = "554 5.7.1 go away";
        let seen = serve(MX1, script);
        let deliver = deliverer(one_mx(MX1), settings());
        let refused = simple(&deliver, "example.com").await;
        assert_eq!(answers(&refused), [TEMPORARY]);
        assert_eq!(reply(&refused[0]), "554 5.7.1 go away");
        assert_eq!(deliver.dead_hosts(), 1);
        (simple(&deliver, "example.com").await, seen)
    });
    assert_eq!(answers(&outcomes), [TEMPORARY]);
    assert_eq!(
        reply(&outcomes[0]),
        "451 4.4.1 Mail server recently unreachable"
    );
    assert_eq!(seen.borrow().connections, 1);
}

#[test]
fn a_failed_ehlo_marks_the_host_dead() {
    let (outcomes, seen) = run(async {
        let mut script = Script::new(&[]);
        script.ehlo = "550 5.7.1 no".to_owned();
        let seen = serve(MX1, script);
        let deliver = deliverer(one_mx(MX1), settings());
        let refused = simple(&deliver, "example.com").await;
        assert_eq!(answers(&refused), [TEMPORARY]);
        assert_eq!(reply(&refused[0]), "550 5.7.1 no");
        assert_eq!(deliver.dead_hosts(), 1);
        (simple(&deliver, "example.com").await, seen)
    });
    assert_eq!(answers(&outcomes), [TEMPORARY]);
    assert_eq!(
        reply(&outcomes[0]),
        "451 4.4.1 Mail server recently unreachable"
    );
    assert_eq!(seen.borrow().connections, 1);
}

#[test]
fn a_4xx_banner_does_not_mark_the_host_dead() {
    let seen = run(async {
        let mut script = Script::new(&[]);
        script.banner = "450 4.3.2 try later";
        let seen = serve(MX1, script);
        let deliver = deliverer(one_mx(MX1), settings());
        for _ in 0..3 {
            let outcomes = simple(&deliver, "example.com").await;
            assert_eq!(answers(&outcomes), [TEMPORARY]);
            assert_eq!(reply(&outcomes[0]), "450 4.3.2 try later");
        }
        assert_eq!(deliver.dead_hosts(), 0);
        seen
    });
    assert_eq!(seen.borrow().connections, 3);
}

#[test]
fn a_4xx_ehlo_does_not_mark_the_host_dead() {
    let seen = run(async {
        let mut script = Script::new(&[]);
        script.ehlo = "451 4.3.0 later".to_owned();
        let seen = serve(MX1, script);
        let deliver = deliverer(one_mx(MX1), settings());
        for _ in 0..2 {
            let outcomes = simple(&deliver, "example.com").await;
            assert_eq!(answers(&outcomes), [TEMPORARY]);
            assert_eq!(reply(&outcomes[0]), "451 4.3.0 later");
        }
        assert_eq!(deliver.dead_hosts(), 0);
        seen
    });
    assert_eq!(seen.borrow().connections, 2);
}

#[test]
fn a_5xx_banner_marks_the_host_dead_through_leases() {
    let (outcomes, seen, hosts) = run(async {
        let mut script = Script::new(&[]);
        script.banner = "554 5.7.1 go away";
        let seen = serve(MX1, script);
        let mesh = Mesh::new(1);
        let (leases, _done) = limits(mesh.take(0).expect("ends"), 100, &[], &[], [7; 16]);
        let deliver = limited(one_mx(MX1), settings(), Some(leases.clone()));
        let refused = simple(&deliver, "example.com").await;
        assert_eq!(answers(&refused), [TEMPORARY]);
        assert_eq!(reply(&refused[0]), "554 5.7.1 go away");
        assert_eq!(leases.dead_hosts(), 1);
        (
            simple(&deliver, "example.com").await,
            seen,
            deliver.dead_hosts(),
        )
    });
    assert_eq!(answers(&outcomes), [TEMPORARY]);
    assert_eq!(
        reply(&outcomes[0]),
        "451 4.4.1 Mail server recently unreachable"
    );
    assert_eq!(hosts, 1);
    assert_eq!(seen.borrow().connections, 1);
}

#[test]
fn waits_for_a_free_connection() {
    let (busy, waited, freed) = run(async {
        let script = Script::new(&["PIPELINING"]);
        script.stalls.set(1);
        serve(MX1, script);
        let mesh = Mesh::new(1);
        let (leases, _done) = limits(mesh.take(0).expect("ends"), 1, &[], &[], [7; 16]);
        let mut settings = settings();
        settings.deadline = Duration::from_secs(20);
        settings.wait = Duration::from_secs(1);
        let deliver = Rc::new(limited(zone(), settings, Some(leases)));
        let stuck = Rc::clone(&deliver);
        let first = spawn(async move { simple(&stuck, "example.com").await });
        sleep(Duration::from_millis(100)).await;
        let start = now();
        let busy = simple(&deliver, "example.com").await;
        let waited = now().saturating_duration_since(start);
        assert_eq!(answers(&first.await), [TEMPORARY]);
        let freed = simple(&deliver, "example.com").await;
        (busy, waited, freed)
    });
    assert_eq!(answers(&busy), [Answer::Later(1000)]);
    assert_eq!(reply(&busy[0]), "451 4.4.5 Connection limit reached");
    assert!(waited >= Duration::from_secs(1), "{waited:?}");
    assert!(waited < Duration::from_secs(2), "{waited:?}");
    assert_eq!(answers(&freed), [Answer::Delivered]);
}

#[test]
fn domains_with_the_same_mx_share_a_connection_limit() {
    let (shared, own) = run(async {
        let script = Script::new(&["PIPELINING"]);
        script.stalls.set(1);
        serve(MX1, script);
        let zone = zone();
        zone.set(
            "example.net",
            Type::Mx,
            mx(&[(5, "MX1.example.com"), (10, "mx2.example.com")]),
        );
        zone.set("example.org", Type::Mx, mx(&[(10, "mx1.example.com")]));
        let mesh = Mesh::new(1);
        let (leases, _done) = limits(mesh.take(0).expect("ends"), 1, &[], &[], [7; 16]);
        let mut settings = settings();
        settings.deadline = Duration::from_secs(20);
        settings.wait = Duration::from_millis(200);
        let deliver = Rc::new(limited(zone, settings, Some(leases)));
        let stuck = Rc::clone(&deliver);
        let first = spawn(async move { simple(&stuck, "example.com").await });
        sleep(Duration::from_millis(100)).await;
        let shared = simple(&deliver, "example.net").await;
        let own = simple(&deliver, "example.org").await;
        first.await;
        (shared, own)
    });
    assert_eq!(answers(&shared), [Answer::Later(200)]);
    assert_eq!(reply(&shared[0]), "451 4.4.5 Connection limit reached");
    assert_eq!(answers(&own), [Answer::Delivered]);
}

#[test]
fn keeps_the_egress_of_a_pooled_connection() {
    let seen = run(async {
        let seen = serve(MX1, Script::new(&[]));
        let deliver = deliverer(zone(), settings());
        let mut destination = destination("example.com");
        destination.egress.push((EGRESS2, 1));
        for _ in 0..3 {
            let outcomes = send(
                &deliver,
                &envelope(),
                &destination,
                &["a@example.com"],
                b"hello\r\n",
            )
            .await;
            assert_eq!(answers(&outcomes), [Answer::Delivered]);
        }
        seen
    });
    assert_eq!(seen.borrow().connections, 1);
}

#[test]
fn closes_after_421() {
    let seen = run(async {
        let mut script = Script::new(&[]);
        script.rcpt = Rc::new(|address| {
            if address.starts_with("busy@") {
                "421 4.7.0 too busy".to_owned()
            } else {
                "250 2.1.5 ok".to_owned()
            }
        });
        let seen = serve(MX1, script);
        let deliver = deliverer(zone(), settings());
        let outcomes = send(
            &deliver,
            &envelope(),
            &destination("example.com"),
            &["busy@example.com"],
            b"hello\r\n",
        )
        .await;
        assert_eq!(answers(&outcomes), [Answer::Deferred(Kind::Throttled)]);
        let outcomes = send(
            &deliver,
            &envelope(),
            &destination("example.com"),
            &["busy@example.com", "ok@example.com"],
            b"hello\r\n",
        )
        .await;
        assert_eq!(
            answers(&outcomes),
            [Answer::Deferred(Kind::Throttled), Answer::Delivered]
        );
        assert_eq!(deliver.pooled(), 0);
        seen
    });
    assert_eq!(seen.borrow().connections, 2);
}

#[test]
fn a_421_to_mail_cuts_the_window_and_closes_parked_links() {
    let (cuts, pooled, connections) = run(async {
        let script = Script::new(&[]);
        let mail = Rc::clone(&script.mail);
        let seen = serve(MX1, script);
        let zone = zone();
        zone.set(
            "example.net",
            Type::Mx,
            mx(&[(20, "mx2.example.com"), (10, "mx1.example.com")]),
        );
        let mesh = Mesh::new(1);
        let (leases, _done) = limits(mesh.take(0).expect("ends"), 100, &[], &[], [7; 16]);
        let deliver = limited(zone, settings(), Some(leases.clone()));
        let outcomes = simple(&deliver, "example.com").await;
        assert_eq!(answers(&outcomes), [Answer::Delivered]);
        assert_eq!(deliver.pooled(), 1);
        *mail.borrow_mut() = "421 4.7.0 too busy";
        let outcomes = simple(&deliver, "example.net").await;
        assert_eq!(answers(&outcomes), [Answer::Deferred(Kind::Throttled)]);
        sleep(Duration::from_millis(50)).await;
        (
            leases.stats().cuts,
            deliver.pooled(),
            seen.borrow().connections,
        )
    });
    assert_eq!(cuts, 1);
    assert_eq!(pooled, 0, "the throttle closed the parked link");
    assert_eq!(connections, 2);
}

#[test]
fn a_throttled_recipient_does_not_park_the_link() {
    let (cuts, pooled) = run(async {
        let mut script = Script::new(&[]);
        script.rcpt = Rc::new(|_| "451 4.7.28 unusual rate".to_owned());
        serve(MX1, script);
        let mesh = Mesh::new(1);
        let (leases, _done) = limits(mesh.take(0).expect("ends"), 100, &[], &[], [7; 16]);
        let deliver = limited(zone(), settings(), Some(leases.clone()));
        let outcomes = simple(&deliver, "example.com").await;
        assert_eq!(answers(&outcomes), [Answer::Deferred(Kind::Throttled)]);
        sleep(Duration::from_millis(50)).await;
        (leases.stats().cuts, deliver.pooled())
    });
    assert_eq!(cuts, 1);
    assert_eq!(pooled, 0, "a throttled link is not parked");
}

#[test]
fn a_5xx_banner_counts_a_failure_against_the_site() {
    let (deaths, later) = run(async {
        let mut script = Script::new(&[]);
        script.banner = "554 5.7.1 go away";
        serve(MX1, script);
        let zone = Zone::default();
        zone.set("example.com", Type::Mx, mx(&[(10, "mx1.example.com")]));
        zone.set("mx1.example.com", Type::A, a(&[MX1]));
        let mesh = Mesh::new(1);
        let (leases, _done) = limits(mesh.take(0).expect("ends"), 100, &[], &[], [7; 16]);
        let mut settings = settings();
        settings.dead = Duration::ZERO;
        let deliver = limited(zone, settings, Some(leases.clone()));
        for _ in 0..4 {
            let outcomes = simple(&deliver, "example.com").await;
            assert_eq!(answers(&outcomes), [TEMPORARY]);
            sleep(Duration::from_millis(50)).await;
        }
        let deaths = leases.stats().deaths;
        let later = simple(&deliver, "example.com").await;
        (deaths, later)
    });
    assert_eq!(deaths, 1);
    assert!(matches!(answers(&later).as_slice(), [Answer::Later(_)]));
}

fn site_rule(rate: Option<u32>, connect_rate: Option<u32>, reuse: Option<u32>) -> Site {
    Site {
        name: "example".to_owned(),
        suffixes: vec!["example.com".to_owned()],
        rate,
        burst: 1,
        connect_rate,
        reuse,
    }
}

#[test]
fn a_site_rate_holds_messages_over_the_limit() {
    let (first, second, seen) = run(async {
        let seen = serve(MX1, Script::new(&["PIPELINING"]));
        let sites = vec![site_rule(Some(1), None, None)];
        let mesh = Mesh::new(1);
        let (leases, _done) = limits(mesh.take(0).expect("ends"), 100, &sites, &[], [7; 16]);
        let mut settings = settings();
        settings.sites = sites;
        let deliver = limited(zone(), settings, Some(leases));
        let first = simple(&deliver, "example.com").await;
        let second = simple(&deliver, "example.com").await;
        (first, second, seen)
    });
    assert_eq!(answers(&first), [Answer::Delivered]);
    assert_eq!(answers(&second), [Answer::Later(5000)]);
    let mail = commands(&seen)
        .iter()
        .filter(|c| c.starts_with("MAIL"))
        .count();
    assert_eq!(mail, 1);
}

#[test]
fn a_held_message_keeps_its_reused_link_parked() {
    let (second, pooled, connections) = run(async {
        let seen = serve(MX1, Script::new(&["PIPELINING"]));
        let sites = vec![site_rule(Some(1), None, None)];
        let mesh = Mesh::new(1);
        let (leases, _done) = limits(mesh.take(0).expect("ends"), 100, &sites, &[], [7; 16]);
        let mut settings = settings();
        settings.sites = sites;
        let deliver = limited(zone(), settings, Some(leases));
        let first = simple(&deliver, "example.com").await;
        assert_eq!(answers(&first), [Answer::Delivered]);
        let second = simple(&deliver, "example.com").await;
        (second, deliver.pooled(), seen.borrow().connections)
    });
    assert_eq!(answers(&second), [Answer::Later(5000)]);
    assert_eq!(pooled, 1);
    assert_eq!(connections, 1);
}

#[test]
fn a_site_reuse_opens_a_new_connection_per_message() {
    let seen = run(async {
        let seen = serve(MX1, Script::new(&[]));
        let mut settings = settings();
        settings.sites = vec![site_rule(None, None, Some(1))];
        let deliver = deliverer(zone(), settings);
        for _ in 0..3 {
            let outcomes = simple(&deliver, "example.com").await;
            assert_eq!(answers(&outcomes), [Answer::Delivered]);
        }
        seen
    });
    assert_eq!(seen.borrow().connections, 3);
}

#[test]
fn a_connect_rate_holds_a_second_connection() {
    let (first, second, connections) = run(async {
        let seen = serve(MX1, Script::new(&[]));
        let sites = vec![site_rule(None, Some(1), Some(1))];
        let mesh = Mesh::new(1);
        let (leases, _done) = limits(mesh.take(0).expect("ends"), 100, &sites, &[], [7; 16]);
        let mut settings = settings();
        settings.sites = sites;
        let deliver = limited(zone(), settings, Some(leases));
        let first = simple(&deliver, "example.com").await;
        let second = simple(&deliver, "example.com").await;
        (first, second, seen.borrow().connections)
    });
    assert_eq!(answers(&first), [Answer::Delivered]);
    assert_eq!(answers(&second), [Answer::Later(5000)]);
    assert_eq!(connections, 1);
}

#[test]
fn a_paused_site_skips_parked_links() {
    let (later, resumed, seen) = run(async {
        let seen = serve(MX1, Script::new(&["PIPELINING"]));
        let sites = vec![site_rule(None, None, None)];
        let mesh = Mesh::new(1);
        let (leases, _done) = limits(mesh.take(0).expect("ends"), 100, &sites, &[], [7; 16]);
        let mut settings = settings();
        settings.sites = sites;
        let deliver = limited(zone(), settings, Some(leases));
        let first = simple(&deliver, "example.com").await;
        assert_eq!(answers(&first), [Answer::Delivered]);
        assert_eq!(deliver.pooled(), 1);
        let before = commands(&seen).len();
        assert!(deliver.pause_site(EGRESS, "example", true));
        sleep(Duration::from_millis(50)).await;
        let later = simple(&deliver, "example.com").await;
        assert_eq!(commands(&seen).len(), before);
        assert!(deliver.pause_site(EGRESS, "example", false));
        sleep(Duration::from_millis(50)).await;
        let resumed = simple(&deliver, "example.com").await;
        (later, resumed, seen)
    });
    assert_eq!(answers(&later), [Answer::Later(5000)]);
    assert_eq!(reply(&later[0]), "451 4.4.5 Connection limit reached");
    assert_eq!(answers(&resumed), [Answer::Delivered]);
    assert_eq!(seen.borrow().connections, 1);
}

#[test]
fn a_paused_site_with_a_held_slot_opens_no_connection() {
    let driver = Rc::new(SimDriver::new(7, Config::default()));
    let net = Rc::clone(&driver);
    let (outcomes, connections) = Runtime::new(driver).block_on(async move {
        net.set_reachable(MX1, false);
        let seen = serve(MX2, Script::new(&[]));
        let sites = vec![site_rule(None, None, None)];
        let mesh = Mesh::new(1);
        let (leases, _done) = limits(mesh.take(0).expect("ends"), 100, &sites, &[], [7; 16]);
        let mut settings = settings();
        settings.sites = sites;
        let zone = zone();
        zone.set("mx1.example.com", Type::A, a(&[MX1, MX2]));
        let deliver = Rc::new(limited(zone, settings, Some(leases)));
        let pausing = Rc::clone(&deliver);
        let pauser = spawn(async move {
            sleep(Duration::from_secs(1)).await;
            pausing.pause_site(EGRESS, "example", true);
        });
        let outcomes = simple(&deliver, "example.com").await;
        pauser.await;
        (outcomes, seen.borrow().connections)
    });
    assert_eq!(answers(&outcomes), [Answer::Later(5000)]);
    assert_eq!(reply(&outcomes[0]), "451 4.4.5 Connection limit reached");
    assert_eq!(connections, 0);
}

#[test]
fn a_connect_rate_holds_the_next_address_after_a_refused_connect() {
    let (outcomes, connections) = run(async {
        let seen = serve(MX2, Script::new(&[]));
        let sites = vec![site_rule(None, Some(1), None)];
        let mesh = Mesh::new(1);
        let (leases, _done) = limits(mesh.take(0).expect("ends"), 100, &sites, &[], [7; 16]);
        let mut settings = settings();
        settings.sites = sites;
        let zone = zone();
        zone.set("mx1.example.com", Type::A, a(&[MX1, MX2]));
        let deliver = limited(zone, settings, Some(leases));
        let outcomes = simple(&deliver, "example.com").await;
        (outcomes, seen.borrow().connections)
    });
    assert_eq!(answers(&outcomes), [Answer::Later(5000)]);
    assert_eq!(reply(&outcomes[0]), "451 4.4.5 Connection limit reached");
    assert_eq!(connections, 0);
}

#[test]
fn without_a_site_rule_behaviour_is_unchanged() {
    let (outcomes, connections) = run(async {
        let seen = serve(MX1, Script::new(&["PIPELINING"]));
        let mesh = Mesh::new(1);
        let (leases, _done) = limits(mesh.take(0).expect("ends"), 100, &[], &[], [7; 16]);
        let deliver = limited(zone(), settings(), Some(leases));
        let mut outcomes = simple(&deliver, "example.com").await;
        outcomes.extend(simple(&deliver, "example.com").await);
        (outcomes, seen.borrow().connections)
    });
    assert_eq!(answers(&outcomes), [Answer::Delivered; 2]);
    assert_eq!(connections, 1);
}

fn most_within(times: &[Instant], window: Duration) -> usize {
    let within = |start: usize| {
        let end = times[start] + window;
        times[start..].iter().take_while(|t| **t < end).count()
    };
    (0..times.len()).map(within).max().unwrap_or(0)
}

#[test]
fn mail_that_waits_for_the_warm_up_is_not_sent_above_the_rate() {
    run(async {
        let zone = one_mx(MX1);
        zone.set("example.net", Type::Mx, mx(&[(10, "mx.example.net")]));
        zone.set("mx.example.net", Type::A, a(&[MX2]));
        let times: Rc<RefCell<Vec<Instant>>> = Rc::default();
        let mut script = Script::new(&["PIPELINING"]);
        let sent = Rc::clone(&times);
        script.rcpt = Rc::new(move |_| {
            sent.borrow_mut().push(now());
            "250 2.1.5 ok".to_owned()
        });
        drop(serve(MX1, script));
        drop(serve(MX2, Script::new(&["PIPELINING"])));
        let mut settings = settings();
        let mut rule = site_rule(Some(7200), None, None);
        rule.suffixes = vec!["mx.example.com".to_owned()];
        settings.sites = vec![rule];
        settings.warmups = vec![Warmup {
            egress: EGRESS,
            from: rt::wall_ms() / 86_400_000,
            caps: vec![864_000],
        }];
        let ends = Mesh::new(1).take(0).expect("ends");
        let (sites, warmups) = (&settings.sites, &settings.warmups);
        let (leases, _done) = limits(ends, 100, sites, warmups, [7; 16]);
        let egress = Remote::Egress(EGRESS);
        let soon = Duration::from_millis(20);
        while leases.take_token_within(&egress, soon).await.is_ok() {}
        let deliver = Rc::new(limited(zone, settings, Some(leases)));
        let stopped = Rc::new(Cell::new(false));
        for sender in 0..65 {
            let (deliver, stopped) = (Rc::clone(&deliver), Rc::clone(&stopped));
            let (to, wait) = match sender {
                0..45 => ("example.net", Duration::from_secs(1)),
                _ => ("example.com", Duration::from_secs(5)),
            };
            drop(spawn(async move {
                sleep(Duration::from_millis(20 * sender)).await;
                while to == "example.com" || !stopped.get() {
                    if answers(&simple(&deliver, to).await) != [Answer::Delivered] {
                        sleep(wait).await;
                    }
                }
            }));
        }
        sleep(Duration::from_mins(1)).await;
        stopped.set(true);
        sleep(Duration::from_secs(30)).await;
        let times = times.borrow();
        for (seconds, most) in [(1, 3), (5, 11), (30, 61)] {
            let sent = most_within(&times, Duration::from_secs(seconds));
            assert!(sent <= most, "{sent} in {seconds} s");
        }
        assert!(times.len() >= 175, "{} in 90 s", times.len());
    });
}

#[test]
fn mail_that_may_not_start_gives_its_rate_tokens_back() {
    for warming in [false, true] {
        run(async move {
            let seen = serve(MX1, Script::new(&["PIPELINING"]));
            let mut settings = settings();
            if warming {
                settings.warmups = vec![Warmup {
                    egress: EGRESS,
                    from: rt::wall_ms() / 86_400_000,
                    caps: vec![24],
                }];
            } else {
                settings.sites = vec![site_rule(Some(1), None, None)];
            }
            let ends = Mesh::new(1).take(0).expect("ends");
            let (sites, warmups) = (&settings.sites, &settings.warmups);
            let (leases, _done) = limits(ends, 100, sites, warmups, [7; 16]);
            let deliver = limited(zone(), settings, Some(leases));
            let to = destination("example.com");
            let mail: (&[&str], &[u8]) = (&["a@example.com"], b"hello\r\n");
            let stopped = send_if(&deliver, &envelope(), &to, mail, &|| false).await;
            assert_eq!(answers(&stopped), [Answer::Later(5000)]);
            assert_eq!(seen.borrow().bodies.len(), 0);
            let sent = simple(&deliver, "example.com").await;
            assert_eq!(answers(&sent), [Answer::Delivered], "{warming}");
            let over = simple(&deliver, "example.com").await;
            assert_eq!(answers(&over), [Answer::Later(5000)], "{warming}");
        });
    }
}

#[test]
fn a_warming_egress_skips_to_the_next_address_at_its_daily_cap() {
    let (first, second, third, only, skips, seen) = run(async {
        let seen = serve(MX1, Script::new(&["PIPELINING"]));
        let mesh = Mesh::new(1);
        let warmups = vec![Warmup {
            egress: EGRESS,
            from: rt::wall_ms() / 86_400_000,
            caps: vec![24],
        }];
        let (leases, _done) = limits(mesh.take(0).expect("ends"), 100, &[], &warmups, [7; 16]);
        let mut settings = settings();
        settings.warmups = warmups;
        let deliver = limited(zone(), settings, Some(leases));
        let mut both = destination("example.com");
        both.egress.push((EGRESS2, 1));
        let first = send(
            &deliver,
            &envelope(),
            &both,
            &["a@example.com"],
            b"hello\r\n",
        )
        .await;
        let second = send(
            &deliver,
            &envelope(),
            &both,
            &["b@example.com"],
            b"hello\r\n",
        )
        .await;
        let third = send(
            &deliver,
            &envelope(),
            &both,
            &["c@example.com"],
            b"hello\r\n",
        )
        .await;
        let only = simple(&deliver, "example.com").await;
        let skips = deliver.stats().warmup_skips;
        (first, second, third, only, skips, seen)
    });
    assert_eq!(answers(&first), [Answer::Delivered]);
    assert_eq!(answers(&second), [Answer::Delivered]);
    assert_eq!(answers(&third), [Answer::Delivered]);
    assert_eq!(answers(&only), [Answer::Later(5000)]);
    assert_eq!(reply(&only[0]), "451 4.4.5 Egress warm-up cap reached");
    assert_eq!(skips, 2);
    let seen = seen.borrow();
    assert_eq!(seen.connections, 2);
    assert_eq!(seen.sources, [EGRESS, EGRESS2]);
}

#[test]
fn failed_lookups_do_not_spend_the_warmup_cap() {
    let (broken, delivered, skips, seen) = run(async {
        let seen = serve(MX1, Script::new(&["PIPELINING"]));
        let mesh = Mesh::new(1);
        let warmups = vec![Warmup {
            egress: EGRESS,
            from: rt::wall_ms() / 86_400_000,
            caps: vec![24],
        }];
        let (leases, _done) = limits(mesh.take(0).expect("ends"), 100, &[], &warmups, [7; 16]);
        let mut settings = settings();
        settings.warmups = warmups;
        let zone = zone();
        zone.fail("broken.example", Type::Mx);
        let deliver = limited(zone, settings, Some(leases));
        let mut broken = Vec::new();
        for _ in 0..3 {
            broken.extend(simple(&deliver, "broken.example").await);
        }
        let delivered = simple(&deliver, "example.com").await;
        let skips = deliver.stats().warmup_skips;
        (broken, delivered, skips, seen)
    });
    assert_eq!(answers(&broken), [TEMPORARY; 3]);
    assert_eq!(reply(&broken[0]), "451 4.4.3 MX lookup failed");
    assert_eq!(answers(&delivered), [Answer::Delivered]);
    assert_eq!(skips, 0);
    let seen = seen.borrow();
    assert_eq!(seen.connections, 1);
    assert_eq!(seen.sources, [EGRESS]);
}

#[test]
fn dane_checks_the_server_certificate() {
    let cases: [(Records, Answer); 5] = [
        (&[(3, 1, 1, LEAF)], Answer::Delivered),
        (&[(2, 0, 1, ROOT)], Answer::Delivered),
        (&[(3, 1, 1, ROOT), (3, 1, 1, LEAF)], Answer::Delivered),
        (&[(3, 1, 1, ROOT)], TEMPORARY),
        (&[(2, 0, 1, LEAF)], TEMPORARY),
    ];
    for (records, want) in cases {
        let (outcomes, seen) = run(async move {
            let seen = serve(MX1, Script::new(&["STARTTLS"]));
            let zone = signed(true);
            tlsa(&zone, "mx1.example.com", records);
            let deliver = deliverer(zone, settings());
            (simple(&deliver, "example.com").await, seen)
        });
        assert_eq!(answers(&outcomes), [want], "{records:?}");
        assert_eq!(mailed(&seen), want == Answer::Delivered, "{records:?}");
        if want == TEMPORARY {
            assert_eq!(reply(&outcomes[0]), "451 4.7.5 TLS negotiation failed");
        }
    }
}

#[test]
fn dane_never_falls_back_to_plaintext() {
    let cases: [(Records, &[&str], Answer); 4] = [
        (&[(3, 1, 1, LEAF)], &[], TEMPORARY),
        (&[(1, 1, 1, LEAF)], &[], TEMPORARY),
        (&[(1, 1, 1, ROOT)], &["STARTTLS"], Answer::Delivered),
        (&[(3, 9, 1, ROOT)], &["STARTTLS"], Answer::Delivered),
    ];
    for (records, extensions, want) in cases {
        let (outcomes, seen) = run(async move {
            let seen = serve(MX1, Script::new(extensions));
            let zone = signed(true);
            tlsa(&zone, "mx1.example.com", records);
            let deliver = deliverer(zone, settings());
            (simple(&deliver, "example.com").await, seen)
        });
        assert_eq!(answers(&outcomes), [want], "{records:?}");
        assert_eq!(seen.borrow().tls, want == Answer::Delivered, "{records:?}");
        if want == TEMPORARY {
            assert!(!mailed(&seen));
            assert!(reply(&outcomes[0]).starts_with("451 4.7.4"));
        }
    }
}

#[test]
fn dane_needs_signed_answers() {
    for (mx, host, records) in [
        (false, true, true),
        (true, false, true),
        (true, true, false),
    ] {
        let (outcomes, asked) = run(async move {
            drop(serve(MX1, Script::new(&["STARTTLS"])));
            let zone = zone();
            zone.set("example.com", Type::Mx, mx_one());
            if mx {
                zone.sign("example.com", Type::Mx);
            }
            if host {
                zone.sign("mx1.example.com", Type::A);
            }
            tlsa(&zone, "mx1.example.com", &[(3, 1, 1, ROOT)]);
            if !records {
                zone.unsign("_25._tcp.mx1.example.com", Type::Tlsa);
            }
            let asked = Rc::clone(&zone.asked);
            let deliver = deliverer(zone, settings());
            (simple(&deliver, "example.com").await, asked)
        });
        assert_eq!(answers(&outcomes), [Answer::Delivered]);
        let tlsa = asked.borrow().iter().any(|(_, kind)| *kind == Type::Tlsa);
        assert_eq!(tlsa, !records);
    }
}

fn mx_one() -> Found {
    mx(&[(10, "mx1.example.com")])
}

#[test]
fn tlsa_failure_tries_the_next_host() {
    let (outcomes, first, second) = run(async {
        let first = serve(MX1, Script::new(&["STARTTLS"]));
        let second = serve(MX2, Script::new(&["STARTTLS"]));
        let zone = signed(false);
        zone.fail("_25._tcp.mx1.example.com", Type::Tlsa);
        let deliver = deliverer(zone, settings());
        (simple(&deliver, "example.com").await, first, second)
    });
    assert_eq!(answers(&outcomes), [Answer::Delivered]);
    assert_eq!(first.borrow().connections, 0);
    assert_eq!(second.borrow().connections, 1);
}

#[test]
fn dane_follows_a_signed_alias() {
    let (outcomes, asked) = run(async {
        drop(serve(MX1, Script::new(&["STARTTLS"])));
        let zone = signed(true);
        zone.alias("mx1.example.com", "mx.hosting.example");
        tlsa(&zone, "mx.hosting.example", &[(2, 0, 1, ROOT)]);
        tlsa(&zone, "mx1.example.com", &[(3, 1, 1, ROOT)]);
        let asked = Rc::clone(&zone.asked);
        let deliver = deliverer(zone, settings());
        (simple(&deliver, "example.com").await, asked)
    });
    assert_eq!(answers(&outcomes), [Answer::Delivered]);
    let tlsa: Vec<String> = asked
        .borrow()
        .iter()
        .filter(|(_, kind)| *kind == Type::Tlsa)
        .map(|(name, _)| name.clone())
        .collect();
    assert_eq!(tlsa, ["_25._tcp.mx.hosting.example"]);
}

#[test]
fn pooled_connections_keep_their_tls_level() {
    let (outcomes, seen) = run(async {
        let seen = serve(MX1, Script::new(&["STARTTLS"]));
        let zone = signed(true);
        let deliver = deliverer(zone.clone(), settings());
        let first = simple(&deliver, "example.com").await;
        assert_eq!(answers(&first), [Answer::Delivered]);
        assert_eq!(deliver.pooled(), 1);
        tlsa(&zone, "mx1.example.com", &[(3, 1, 1, ROOT)]);
        (simple(&deliver, "example.com").await, seen)
    });
    assert_eq!(answers(&outcomes), [TEMPORARY]);
    assert_eq!(seen.borrow().connections, 2);
}

#[test]
fn mta_sts_enforce_limits_hosts() {
    let (outcomes, first, second, requests, policies) = run(async {
        let first = serve(MX1, Script::new(&["STARTTLS"]));
        let second = serve(MX2, Script::new(&["STARTTLS"]));
        let requests = serve_policy(WEB, Rc::new(RefCell::new(policy(ENFORCE))));
        let zone = zone();
        sts(&zone, "1");
        let deliver = verifying(zone, strict());
        let mut outcomes = simple(&deliver, "example.com").await;
        outcomes.extend(simple(&deliver, "example.com").await);
        (outcomes, first, second, requests, deliver.policies())
    });
    assert_eq!(answers(&outcomes), [Answer::Delivered, Answer::Delivered]);
    assert_eq!(first.borrow().connections, 0);
    assert!(second.borrow().tls);
    assert_eq!(policies, 1);
    let requests = requests.borrow();
    assert_eq!(requests.len(), 1);
    assert!(
        requests[0]
            .starts_with("GET /.well-known/mta-sts.txt HTTP/1.1\r\nHost: mta-sts.example.com\r\n")
    );
}

#[test]
fn mta_sts_policy_hosts_follow_the_address_rule() {
    let private = IpAddr::V4(Ipv4Addr::new(192, 168, 2, 9));
    let allowed = IpAddr::V4(Ipv4Addr::new(10, 0, 2, 9));
    for (web, owned, fetched) in [
        (private, Vec::new(), false),
        (allowed, Vec::new(), true),
        (WEB, vec![WEB], false),
    ] {
        let (outcomes, requests, policies) = run(async move {
            drop(serve(MX1, Script::new(&["STARTTLS"])));
            drop(serve(MX2, Script::new(&["STARTTLS"])));
            let requests = serve_policy(web, Rc::new(RefCell::new(policy(ENFORCE))));
            let zone = zone();
            sts(&zone, "1");
            zone.set("mta-sts.example.com", Type::A, a(&[web]));
            let deliver = owning(zone, strict(), owned);
            let outcomes = simple(&deliver, "example.com").await;
            (outcomes, requests, deliver.policies())
        });
        assert_eq!(answers(&outcomes), [Answer::Delivered], "{web}");
        assert_eq!(requests.borrow().len(), usize::from(fetched), "{web}");
        assert_eq!(policies, usize::from(fetched), "{web}");
    }
}

#[test]
fn mta_sts_fetch_skips_own_addresses() {
    let (outcomes, requests, refused, policies) = run(async {
        drop(serve(MX1, Script::new(&["STARTTLS"])));
        drop(serve(MX2, Script::new(&["STARTTLS"])));
        let refused = serve_policy(OWN, Rc::new(RefCell::new(policy(ENFORCE))));
        let requests = serve_policy(WEB, Rc::new(RefCell::new(policy(ENFORCE))));
        let zone = zone();
        sts(&zone, "1");
        zone.set("mta-sts.example.com", Type::A, a(&[OWN, WEB]));
        let deliver = owning(zone, strict(), vec![OWN]);
        let outcomes = simple(&deliver, "example.com").await;
        (outcomes, requests, refused, deliver.policies())
    });
    assert_eq!(answers(&outcomes), [Answer::Delivered]);
    assert!(refused.borrow().is_empty());
    assert_eq!(requests.borrow().len(), 1);
    assert_eq!(policies, 1);
}

#[test]
fn mta_sts_enforce_needs_verified_tls() {
    let cases = [
        ("mx2.example.com", &[][..], "451 4.7.4"),
        ("mx3.example.com", &["STARTTLS"][..], "451 4.7.5"),
    ];
    for (host, extensions, text) in cases {
        let (outcomes, seen) = run(async move {
            let seen = serve(MX2, Script::new(extensions));
            let text = format!("version: STSv1\nmode: enforce\nmx: {host}\nmax_age: 86400\n");
            drop(serve_policy(WEB, Rc::new(RefCell::new(policy(&text)))));
            let zone = zone();
            zone.set("example.com", Type::Mx, mx(&[(10, host)]));
            zone.set("mx3.example.com", Type::A, a(&[MX2]));
            sts(&zone, "1");
            let deliver = verifying(zone, strict());
            (simple(&deliver, "example.com").await, seen)
        });
        assert_eq!(answers(&outcomes), [TEMPORARY], "{host}");
        assert!(reply(&outcomes[0]).starts_with(text), "{host}");
        assert!(!mailed(&seen), "{host}");
    }
}

#[test]
fn mta_sts_without_enforce_does_not_block() {
    let testing = "version: STSv1\nmode: testing\nmx: mx2.example.com\nmax_age: 86400\n";
    let wrong = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{ENFORCE}",
        ENFORCE.len()
    );
    let cases = [
        (Some(policy(testing)), true),
        (Some(wrong), true),
        (None, true),
        (Some(policy(ENFORCE)), false),
    ];
    for (served, first) in cases {
        let (outcomes, seen) = run(async move {
            let seen = serve(MX1, Script::new(&[]));
            drop(serve(MX2, Script::new(&["STARTTLS"])));
            if let Some(served) = served {
                drop(serve_policy(WEB, Rc::new(RefCell::new(served))));
            }
            let zone = zone();
            sts(&zone, "1");
            let deliver = verifying(zone, strict());
            (simple(&deliver, "example.com").await, seen)
        });
        assert_eq!(answers(&outcomes), [Answer::Delivered]);
        assert_eq!(seen.borrow().connections == 1, first);
    }
}

#[test]
fn cached_policy_outlives_a_failed_fetch() {
    let (outcomes, first, requests) = run(async {
        let first = serve(MX1, Script::new(&["STARTTLS"]));
        drop(serve(MX2, Script::new(&["STARTTLS"])));
        let response = Rc::new(RefCell::new(policy(ENFORCE)));
        let requests = serve_policy(WEB, Rc::clone(&response));
        let zone = zone();
        sts(&zone, "1");
        let deliver = verifying(zone.clone(), strict());
        let mut outcomes = simple(&deliver, "example.com").await;
        *response.borrow_mut() = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_owned();
        sts(&zone, "2");
        outcomes.extend(simple(&deliver, "example.com").await);
        zone.fail("_mta-sts.example.com", Type::Txt);
        outcomes.extend(simple(&deliver, "example.com").await);
        (outcomes, first, requests)
    });
    assert_eq!(answers(&outcomes), [Answer::Delivered; 3]);
    assert_eq!(first.borrow().connections, 0);
    assert_eq!(requests.borrow().len(), 2);
}

#[derive(Default)]
struct Memory {
    rows: RefCell<BTreeMap<(u16, u32), Vec<u8>>>,
}

impl Saving for Memory {
    fn home(&self) -> u16 {
        1
    }

    fn put(&self, shard: u16, id: u32, data: Vec<u8>) -> Done<'_> {
        self.rows.borrow_mut().insert((shard, id), data);
        Box::pin(std::future::ready(Ok(())))
    }

    fn remove(&self, shard: u16, id: u32) -> Done<'_> {
        self.rows.borrow_mut().remove(&(shard, id));
        Box::pin(std::future::ready(Ok(())))
    }
}

fn restore(memory: &Rc<Memory>) -> Restore {
    let saved = memory
        .rows
        .borrow()
        .iter()
        .map(|(&(shard, id), data)| Saved {
            shard,
            id,
            data: data.clone(),
        })
        .collect();
    Restore {
        kind: control::KIND_STS,
        naming: [0; 16],
        saved,
        unread: 0,
        dropped: 0,
        records: Rc::clone(memory) as Rc<dyn Saving>,
    }
}

#[test]
fn saved_policy_is_enforced_after_a_restart_without_its_server() {
    let (outcomes, first, requests, stats) = run(async {
        let first = serve(MX1, Script::new(&["STARTTLS"]));
        drop(serve(MX2, Script::new(&["STARTTLS"])));
        let requests = serve_policy(WEB, Rc::new(RefCell::new(policy(ENFORCE))));
        let zone = zone();
        sts(&zone, "1");
        let memory = Rc::new(Memory::default());
        let deliver = verifying(zone.clone(), strict());
        deliver.restore(restore(&memory)).await;
        let mut outcomes = simple(&deliver, "example.com").await;
        drop(deliver);
        sleep(Duration::from_millis(1)).await;
        assert_eq!(memory.rows.borrow().len(), 1);
        sts(&zone, "2");
        zone.fail("mta-sts.example.com", Type::A);
        let again = verifying(zone, strict());
        again.restore(restore(&memory)).await;
        outcomes.extend(simple(&again, "example.com").await);
        (outcomes, first, requests, again.policy_stats())
    });
    assert_eq!(answers(&outcomes), [Answer::Delivered; 2]);
    assert_eq!(first.borrow().connections, 0);
    assert_eq!(requests.borrow().len(), 1);
    assert_eq!(stats.loaded, 1);
}

fn policy_for(mx: &str, max_age: u64) -> String {
    policy(&format!(
        "version: STSv1\nmode: enforce\n{mx}max_age: {max_age}\n"
    ))
}

async fn both<A: Future, B: Future>(a: A, b: B) -> (A::Output, B::Output) {
    let (mut a, mut b) = (pin!(a), pin!(b));
    let (mut x, mut y) = (None, None);
    poll_fn(|cx| {
        if x.is_none()
            && let Poll::Ready(out) = a.as_mut().poll(cx)
        {
            x = Some(out);
        }
        if y.is_none()
            && let Poll::Ready(out) = b.as_mut().poll(cx)
        {
            y = Some(out);
        }
        if x.is_some() && y.is_some() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    (x.expect("first"), y.expect("second"))
}

async fn ticks(deliver: &Deliver<Zone, Owns>, every: Duration, count: u32) {
    for _ in 0..count {
        deliver.tick().await;
        sleep(every).await;
    }
}

#[test]
fn concurrent_deliveries_share_one_policy_fetch() {
    let (outcomes, first, requests) = run(async {
        let first = serve(MX1, Script::new(&["STARTTLS"]));
        drop(serve(MX2, Script::new(&["STARTTLS"])));
        let requests = serve_policy(WEB, Rc::new(RefCell::new(policy(ENFORCE))));
        let zone = zone();
        sts(&zone, "1");
        let deliver = verifying(zone, strict());
        let (mut a, b) = Box::pin(both(
            simple(&deliver, "example.com"),
            simple(&deliver, "example.com"),
        ))
        .await;
        a.extend(b);
        (a, first, requests)
    });
    assert_eq!(answers(&outcomes), [Answer::Delivered; 2]);
    assert_eq!(first.borrow().connections, 0);
    assert_eq!(requests.borrow().len(), 1);
}

#[test]
fn daily_refresh_fetches_a_changed_policy_without_mail() {
    let (fetched, after) = run(async {
        drop(serve(MX2, Script::new(&["STARTTLS"])));
        let response = Rc::new(RefCell::new(policy_for("mx: mx2.example.com\n", 604_800)));
        let requests = serve_policy(WEB, Rc::clone(&response));
        let zone = zone();
        sts(&zone, "1");
        let deliver = verifying(zone.clone(), strict());
        simple(&deliver, "example.com").await;
        ticks(&deliver, Duration::from_mins(1), 5).await;
        assert_eq!(requests.borrow().len(), 1);
        *response.borrow_mut() = policy_for("mx: mx2.example.com\nmx: mx1.example.com\n", 604_800);
        sts(&zone, "2");
        sleep(Duration::from_hours(24)).await;
        ticks(&deliver, Duration::from_mins(1), 200).await;
        let fetched = requests.borrow().len();
        simple(&deliver, "example.com").await;
        let after = requests.borrow().len();
        (fetched, after)
    });
    assert_eq!(fetched, 2);
    assert_eq!(after, 2);
}

#[test]
fn scheduled_refresh_follows_the_address_rule() {
    let private = IpAddr::V4(Ipv4Addr::new(192, 168, 2, 9));
    for (blocked, owned) in [(private, Vec::new()), (OWN, vec![OWN])] {
        let (fetched, refused, policies) = run(async move {
            drop(serve(MX2, Script::new(&["STARTTLS"])));
            let text = policy_for("mx: mx2.example.com\n", 604_800);
            let requests = serve_policy(WEB, Rc::new(RefCell::new(text.clone())));
            let refused = serve_policy(blocked, Rc::new(RefCell::new(text)));
            let zone = zone();
            sts(&zone, "1");
            let deliver = owning(zone.clone(), strict(), owned);
            simple(&deliver, "example.com").await;
            ticks(&deliver, Duration::from_mins(1), 5).await;
            assert_eq!(requests.borrow().len(), 1);
            sts(&zone, "2");
            zone.set("mta-sts.example.com", Type::A, a(&[blocked]));
            sleep(Duration::from_hours(24)).await;
            ticks(&deliver, Duration::from_mins(1), 200).await;
            (
                requests.borrow().len(),
                refused.borrow().len(),
                deliver.policies(),
            )
        });
        assert_eq!((fetched, refused, policies), (1, 0, 1), "{blocked}");
    }
}

#[test]
fn refresh_uses_the_default_egress() {
    let sources = run(async {
        drop(serve(MX2, Script::new(&["STARTTLS"])));
        let response = Rc::new(RefCell::new(policy_for("mx: mx2.example.com\n", 604_800)));
        let (_, sources) = policy_server(WEB, Rc::clone(&response));
        let zone = zone();
        sts(&zone, "1");
        let mut settings = strict();
        settings.egress = Some(EGRESS2);
        let deliver = verifying(zone.clone(), settings);
        simple(&deliver, "example.com").await;
        sts(&zone, "2");
        sleep(Duration::from_hours(24)).await;
        ticks(&deliver, Duration::from_mins(1), 200).await;
        sources.borrow().clone()
    });
    assert_eq!(sources, [EGRESS, EGRESS2]);
}

#[test]
fn refresh_extends_a_policy_close_to_expiry() {
    let fetched = run(async {
        drop(serve(MX2, Script::new(&["STARTTLS"])));
        let response = Rc::new(RefCell::new(policy_for("mx: mx2.example.com\n", 345_600)));
        let requests = serve_policy(WEB, response);
        let zone = zone();
        sts(&zone, "1");
        let deliver = verifying(zone, strict());
        simple(&deliver, "example.com").await;
        let mut fetched = Vec::new();
        for _ in 0..4 {
            ticks(&deliver, Duration::from_mins(10), 144).await;
            fetched.push(requests.borrow().len());
        }
        fetched
    });
    assert_eq!(fetched, [1, 1, 1, 2]);
}

#[test]
fn policies_unused_for_half_a_year_are_dropped() {
    let (before, after) = run(async {
        drop(serve(MX2, Script::new(&["STARTTLS"])));
        let year = policy_for("mx: mx2.example.com\n", 31_557_600);
        drop(serve_policy(WEB, Rc::new(RefCell::new(year))));
        let zone = zone();
        sts(&zone, "1");
        let deliver = verifying(zone, strict());
        simple(&deliver, "example.com").await;
        deliver.tick().await;
        sleep(Duration::from_hours(24 * 179)).await;
        deliver.tick().await;
        let before = deliver.policies();
        sleep(Duration::from_hours(24 * 2)).await;
        deliver.tick().await;
        (before, deliver.policies())
    });
    assert_eq!((before, after), (1, 0));
}

#[test]
fn refreshes_do_not_keep_an_unused_policy() {
    let (refreshed, left) = run(async {
        drop(serve(MX2, Script::new(&["STARTTLS"])));
        let week = policy_for("mx: mx2.example.com\n", 604_800);
        let requests = serve_policy(WEB, Rc::new(RefCell::new(week)));
        let zone = zone();
        sts(&zone, "1");
        let deliver = verifying(zone, strict());
        simple(&deliver, "example.com").await;
        ticks(&deliver, Duration::from_hours(1), 24 * 181).await;
        let refreshed = requests.borrow().len();
        (refreshed, deliver.policies())
    });
    assert!(refreshed > 1, "{refreshed}");
    assert_eq!(left, 0);
}

fn one(taken: &[Taken]) -> (&str, &Applies) {
    assert_eq!(taken.len(), 1, "{taken:?}");
    assert_eq!(taken[0].policies.len(), 1, "{taken:?}");
    (&taken[0].domain, &taken[0].policies[0])
}

fn detail(result: ResultType, mx: &str, receiving: Option<IpAddr>) -> Detail {
    Detail {
        result,
        sending: EGRESS,
        mx: (!mx.is_empty()).then(|| mx.to_owned()),
        receiving,
        count: 1,
        reason: None,
    }
}

#[test]
fn sessions_count_successes_per_policy_domain() {
    let taken = run(async {
        drop(serve(MX2, Script::new(&["STARTTLS"])));
        drop(serve_policy(WEB, Rc::new(RefCell::new(policy(ENFORCE)))));
        let zone = zone();
        sts(&zone, "1");
        let deliver = verifying(zone, strict());
        simple(&deliver, "example.com").await;
        simple(&deliver, "example.com").await;
        deliver.take_results()
    });
    let (domain, applies) = one(&taken);
    assert_eq!(domain, "example.com");
    let lines = ENFORCE.lines().map(ToString::to_string).collect();
    let mx = vec!["mx2.example.com".to_owned()];
    assert_eq!(applies.policy, Applied::Sts { lines, mx });
    assert_eq!((applies.success, applies.failure), (1, 0));
}

#[test]
fn sessions_without_starttls_are_failures() {
    let (taken, again) = run(async {
        drop(serve(MX1, Script::new(&[])));
        let deliver = deliverer(zone(), settings());
        simple(&deliver, "example.com").await;
        (deliver.take_results(), deliver.take_results())
    });
    let (domain, applies) = one(&taken);
    assert_eq!(domain, "example.com");
    assert_eq!(applies.policy, Applied::None);
    assert_eq!((applies.success, applies.failure), (0, 1));
    let want = detail(
        ResultType::StarttlsNotSupported,
        "mx1.example.com",
        Some(MX1),
    );
    assert_eq!(applies.details, [want]);
    assert_eq!(again, []);
}

#[test]
fn certificate_and_policy_failures_are_named() {
    let (mismatch, fetch) = run(async {
        drop(serve(MX2, Script::new(&["STARTTLS"])));
        let text = "version: STSv1\nmode: enforce\nmx: mx3.example.com\nmax_age: 86400\n";
        drop(serve_policy(WEB, Rc::new(RefCell::new(policy(text)))));
        let zone = zone();
        zone.set("example.com", Type::Mx, mx(&[(10, "mx3.example.com")]));
        zone.set("mx3.example.com", Type::A, a(&[MX2]));
        sts(&zone, "1");
        let deliver = verifying(zone.clone(), strict());
        simple(&deliver, "example.com").await;
        let mismatch = deliver.take_results();
        let fresh = verifying(zone.clone(), strict());
        zone.fail("mta-sts.example.com", Type::A);
        simple(&fresh, "example.com").await;
        (mismatch, fresh.take_results())
    });
    let (_, applies) = one(&mismatch);
    let want = detail(
        ResultType::CertificateHostMismatch,
        "mx3.example.com",
        Some(MX2),
    );
    assert_eq!(applies.details, [want]);
    let failed = fetch
        .iter()
        .flat_map(|t| &t.policies)
        .find(|a| matches!(&a.policy, Applied::Sts { lines, .. } if lines.is_empty()))
        .expect("fetch failure");
    assert_eq!(
        failed.details,
        [detail(ResultType::StsPolicyFetchError, "", None)]
    );
}

#[test]
fn dane_sessions_report_to_the_mx_host() {
    let taken = run(async {
        drop(serve(MX1, Script::new(&["STARTTLS"])));
        let zone = signed(true);
        tlsa(&zone, "mx1.example.com", &[(3, 1, 1, LEAF)]);
        let deliver = deliverer(zone, settings());
        simple(&deliver, "example.com").await;
        deliver.take_results()
    });
    let (domain, applies) = one(&taken);
    assert_eq!(domain, "mx1.example.com");
    let records = vec![format!("3 1 1 {LEAF}")];
    assert_eq!(applies.policy, Applied::Tlsa { records });
    assert_eq!((applies.success, applies.failure), (1, 0));
}

#[test]
fn only_servfail_on_tlsa_counts_as_dnssec_invalid() {
    let mut found = Vec::new();
    for slow in [false, true] {
        let taken = run(async move {
            drop(serve(MX1, Script::new(&["STARTTLS"])));
            let zone = signed(true);
            tlsa(&zone, "mx1.example.com", &[(3, 1, 1, LEAF)]);
            let name = "_25._tcp.mx1.example.com";
            if slow {
                zone.time_out(name, Type::Tlsa);
            } else {
                zone.fail(name, Type::Tlsa);
            }
            let deliver = deliverer(zone, settings());
            simple(&deliver, "example.com").await;
            deliver.take_results()
        });
        found.push(taken);
    }
    let (domain, applies) = one(&found[0]);
    assert_eq!(domain, "mx1.example.com");
    let records = Vec::new();
    assert_eq!(applies.policy, Applied::Tlsa { records });
    let bogus = detail(ResultType::DnssecInvalid, "mx1.example.com", None);
    assert_eq!(applies.details, [bogus]);
    assert_eq!(found[1], []);
}

#[test]
fn testing_mode_observes_certificates_and_mx_names_without_blocking() {
    for reports in [true, false] {
        let (outcomes, taken) = run(async move {
            drop(serve(MX2, Script::new(&["STARTTLS"])));
            let text = "version: STSv1\nmode: testing\nmx: mx2.example.com\nmax_age: 86400\n";
            drop(serve_policy(WEB, Rc::new(RefCell::new(policy(text)))));
            let zone = zone();
            zone.set("example.com", Type::Mx, mx(&[(10, "mx3.example.com")]));
            zone.set("mx3.example.com", Type::A, a(&[MX2]));
            sts(&zone, "1");
            let mut settings = strict();
            settings.tlsrpt = reports;
            let deliver = verifying(zone, settings);
            (
                simple(&deliver, "example.com").await,
                deliver.take_results(),
            )
        });
        assert_eq!(answers(&outcomes), [Answer::Delivered], "{reports}");
        let (domain, applies) = one(&taken);
        assert_eq!(domain, "example.com");
        assert!(matches!(applies.policy, Applied::Sts { .. }));
        if reports {
            assert_eq!((applies.success, applies.failure), (0, 2));
            let mismatch = detail(ResultType::ValidationFailure, "mx3.example.com", None);
            let cert = detail(
                ResultType::CertificateHostMismatch,
                "mx3.example.com",
                Some(MX2),
            );
            assert_eq!(applies.details, [cert, mismatch]);
        } else {
            assert_eq!((applies.success, applies.failure), (1, 0));
        }
    }
}

fn reporting(zone: Zone) -> Deliver<Zone, Owns> {
    let mut settings = settings();
    settings.tlsrpt = true;
    deliverer(zone, settings)
}

async fn restored(deliver: &Deliver<Zone, Owns>, memory: &Rc<Memory>, naming: [u8; 16]) {
    let mut sts = restore(&Rc::new(Memory::default()));
    sts.naming = naming;
    deliver.restore(sts).await;
    let mut rpt = restore(memory);
    rpt.kind = control::KIND_RPT;
    rpt.naming = naming;
    deliver.restore(rpt).await;
}

#[test]
fn report_owners_merge_every_core_and_keep_records() {
    let naming = [7; 16];
    let (owned, again) = run(async move {
        drop(serve(MX1, Script::new(&[])));
        let mesh = Mesh::new(2);
        let memories = [Rc::new(Memory::default()), Rc::new(Memory::default())];
        let mut cores = Vec::new();
        for (core, memory) in memories.iter().enumerate() {
            let mut deliver = reporting(zone());
            let ends = mesh
                .take(u16::try_from(core).expect("small"))
                .expect("ends");
            drop(deliver.report_mesh(ends));
            restored(&deliver, memory, naming).await;
            deliver.tick().await;
            cores.push(deliver);
        }
        for deliver in &cores {
            simple(deliver, "example.com").await;
        }
        sleep(Duration::from_mins(11)).await;
        for deliver in &cores {
            deliver.tick().await;
        }
        sleep(Duration::from_millis(10)).await;
        let owned: Vec<Vec<Taken>> = cores.iter().map(Deliver::owned_reports).collect();
        let keeper = usize::from(owned[0].is_empty());
        let again = reporting(zone());
        restored(&again, &memories[keeper], naming).await;
        (owned, again.owned_reports())
    });
    let keeper = usize::from(owned[0].is_empty());
    assert_eq!(owned[1 - keeper], []);
    let (domain, applies) = one(&owned[keeper]);
    assert_eq!(domain, "example.com");
    assert_eq!((applies.success, applies.failure), (0, 2));
    assert_eq!(applies.details[0].count, 2);
    assert_eq!(again, owned[keeper]);
}

#[test]
fn tls_optional_mail_skips_policies_and_is_not_counted() {
    for optional in [true, false] {
        let (outcomes, first, requests, taken) = run(async move {
            let first = serve(MX1, Script::new(&[]));
            drop(serve(MX2, Script::new(&["STARTTLS"])));
            let requests = serve_policy(WEB, Rc::new(RefCell::new(policy(ENFORCE))));
            let zone = zone();
            sts(&zone, "1");
            let mut settings = strict();
            settings.tlsrpt = true;
            let deliver = verifying(zone, settings);
            let required = if optional {
                Required::report()
            } else {
                Required::default()
            };
            let envelope = Envelope {
                required,
                ..envelope()
            };
            let outcomes = send(
                &deliver,
                &envelope,
                &destination("example.com"),
                &["a@example.com"],
                b"hello\r\n",
            )
            .await;
            (outcomes, first, requests, deliver.take_results())
        });
        assert_eq!(answers(&outcomes), [Answer::Delivered], "{optional}");
        if optional {
            assert!(mailed(&first));
            assert_eq!(requests.borrow().len(), 0);
            assert_eq!(taken, []);
        } else {
            assert_eq!(first.borrow().connections, 0);
            assert_eq!(requests.borrow().len(), 1);
            assert_eq!(taken.len(), 1);
        }
    }
}

#[test]
fn due_reports_come_once_after_the_day_and_stay_sent() {
    let naming = [7; 16];
    let (early, due, again, restarted, stats) = run(async move {
        drop(serve(MX1, Script::new(&[])));
        let zone = zone();
        zone.set(
            "_smtp._tls.example.com",
            Type::Txt,
            Found::Records(vec![Record::Txt(
                b"v=TLSRPTv1; rua=mailto:tls@example.com,https://r.example/v1".to_vec(),
            )]),
        );
        let memory = Rc::new(Memory::default());
        let deliver = reporting(zone.clone());
        restored(&deliver, &memory, naming).await;
        deliver.tick().await;
        simple(&deliver, "example.com").await;
        sleep(Duration::from_mins(11)).await;
        deliver.tick().await;
        let early = deliver.due_reports().await;
        sleep(Duration::from_hours(29)).await;
        let due = deliver.due_reports().await;
        let again = deliver.due_reports().await;
        for one in &due {
            deliver.report_sent(one.report.day, &one.report.domain);
        }
        sleep(Duration::from_millis(1)).await;
        let fresh = reporting(zone);
        restored(&fresh, &memory, naming).await;
        let restarted = fresh.due_reports().await;
        (early, due, again, restarted, deliver.owner_stats())
    });
    assert_eq!(early, []);
    assert_eq!(due.len(), 1);
    let report = &due[0].report;
    assert_eq!(report.domain, "example.com");
    assert_eq!(due[0].rua.mailto, ["tls@example.com"]);
    assert_eq!(due[0].rua.https, ["https://r.example/v1"]);
    assert_eq!(report.policies[0].failure, 1);
    assert!(report.json().contains("starttls-not-supported"));
    assert_eq!(again, []);
    assert_eq!(restarted, []);
    assert_eq!(stats.sent, 1);
}

#[test]
fn report_mails_go_to_mailto_addresses_only() {
    let mut found = Vec::new();
    for record in [
        "v=TLSRPTv1; rua=mailto:tls@example.com",
        "v=TLSRPTv1; rua=https://r.example/v1",
    ] {
        let (mails, stats) = run(async move {
            drop(serve(MX1, Script::new(&[])));
            let zone = zone();
            let txt = Found::Records(vec![Record::Txt(record.as_bytes().to_vec())]);
            zone.set("_smtp._tls.example.com", Type::Txt, txt);
            let mut settings = settings();
            settings.tlsrpt = true;
            settings.reporter.from = "tlsrpt@sender.example".into();
            settings.reporter.submitter = "sender.example".into();
            let deliver = deliverer(zone, settings);
            restored(&deliver, &Rc::new(Memory::default()), [7; 16]).await;
            deliver.tick().await;
            simple(&deliver, "example.com").await;
            sleep(Duration::from_mins(11)).await;
            deliver.tick().await;
            sleep(Duration::from_hours(29)).await;
            let mails = deliver.reports().await;
            for mail in &mails {
                deliver.reported(mail.day, &mail.domain, Reported::Sent);
            }
            (mails, deliver.owner_stats())
        });
        found.push((mails, stats.sent));
    }
    let (mails, sent) = &found[0];
    assert_eq!(*sent, 1);
    assert_eq!(mails.len(), 1);
    assert_eq!(mails[0].domain, "example.com");
    assert_eq!(mails[0].from, "tlsrpt@sender.example");
    assert_eq!(mails[0].to, ["tls@example.com"]);
    let text = String::from_utf8_lossy(&mails[0].message);
    assert!(text.contains("TLS-Report-Domain: example.com\r\n"));
    assert_eq!(found[1], (Vec::new(), 0));
}

#[test]
fn https_reports_are_posted_and_retried() {
    let private = IpAddr::V4(Ipv4Addr::new(192, 168, 2, 9));
    let allowed = IpAddr::V4(Ipv4Addr::new(10, 0, 2, 9));
    for (web, owned, status, posts, sent, abandoned) in [
        (WEB, Vec::new(), "204 No Content", 1, 1, 0),
        (WEB, Vec::new(), "500 Oops", 3, 0, 1),
        (private, Vec::new(), "204 No Content", 0, 0, 1),
        (allowed, Vec::new(), "204 No Content", 1, 1, 0),
        (WEB, vec![WEB], "204 No Content", 0, 0, 1),
    ] {
        let (requests, stats) = run(async move {
            drop(serve(MX1, Script::new(&[])));
            let response = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
            let requests = serve_policy(web, Rc::new(RefCell::new(response)));
            let zone = zone();
            zone.set("mta-sts.example.com", Type::A, a(&[web]));
            let record = b"v=TLSRPTv1; rua=https://mta-sts.example.com/v1".to_vec();
            let txt = Found::Records(vec![Record::Txt(record)]);
            zone.set("_smtp._tls.example.com", Type::Txt, txt);
            let mut settings = settings();
            settings.tlsrpt = true;
            settings.reporter.submitter = "sender.example".into();
            let deliver = owning(zone, settings, owned);
            restored(&deliver, &Rc::new(Memory::default()), [7; 16]).await;
            deliver.tick().await;
            simple(&deliver, "example.com").await;
            sleep(Duration::from_mins(11)).await;
            deliver.tick().await;
            sleep(Duration::from_hours(29)).await;
            for _ in 0..5 {
                assert_eq!(deliver.reports().await, []);
                sleep(Duration::from_mins(31)).await;
            }
            (requests, deliver.owner_stats())
        });
        let requests = requests.borrow();
        assert_eq!(requests.len(), posts, "{web} {status}");
        assert!(requests.iter().all(|request| request.starts_with(
            "POST /v1 HTTP/1.1\r\nHost: mta-sts.example.com\r\nContent-Type: application/tlsrpt+gzip\r\n"
        )));
        assert_eq!(
            (stats.sent, stats.abandoned),
            (sent, abandoned),
            "{web} {status}"
        );
    }
}

#[test]
fn https_reports_skip_own_addresses() {
    let (requests, refused, stats) = run(async {
        drop(serve(MX1, Script::new(&[])));
        let response = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".to_owned();
        let refused = serve_policy(OWN, Rc::new(RefCell::new(response.clone())));
        let requests = serve_policy(WEB, Rc::new(RefCell::new(response)));
        let zone = zone();
        zone.set("mta-sts.example.com", Type::A, a(&[OWN, WEB]));
        let record = b"v=TLSRPTv1; rua=https://mta-sts.example.com/v1".to_vec();
        let txt = Found::Records(vec![Record::Txt(record)]);
        zone.set("_smtp._tls.example.com", Type::Txt, txt);
        let mut settings = settings();
        settings.tlsrpt = true;
        settings.reporter.submitter = "sender.example".into();
        let deliver = owning(zone, settings, vec![OWN]);
        restored(&deliver, &Rc::new(Memory::default()), [7; 16]).await;
        deliver.tick().await;
        simple(&deliver, "example.com").await;
        sleep(Duration::from_mins(11)).await;
        deliver.tick().await;
        sleep(Duration::from_hours(29)).await;
        assert_eq!(deliver.reports().await, []);
        (requests, refused, deliver.owner_stats())
    });
    assert!(refused.borrow().is_empty());
    assert_eq!(requests.borrow().len(), 1);
    assert_eq!((stats.sent, stats.abandoned), (1, 0));
}

#[test]
fn failed_reporting_lookups_are_retried_then_dropped() {
    let (found, stats) = run(async move {
        drop(serve(MX1, Script::new(&[])));
        let zone = zone();
        zone.time_out("_smtp._tls.example.com", Type::Txt);
        let deliver = reporting(zone);
        restored(&deliver, &Rc::new(Memory::default()), [7; 16]).await;
        deliver.tick().await;
        simple(&deliver, "example.com").await;
        sleep(Duration::from_mins(11)).await;
        deliver.tick().await;
        sleep(Duration::from_hours(29)).await;
        let mut found = 0;
        for _ in 0..8 {
            found += deliver.due_reports().await.len();
            sleep(Duration::from_mins(31)).await;
        }
        (found, deliver.owner_stats())
    });
    assert_eq!(found, 0);
    assert_eq!(stats.abandoned, 1);
}

#[test]
fn requiretls_needs_verified_tls() {
    let tls = Envelope {
        required: Required::new(false, true),
        ..envelope()
    };
    let cases: [(bool, Records, &[&str], Answer, bool); 4] = [
        (
            true,
            &[(3, 1, 1, LEAF)],
            &["STARTTLS", "REQUIRETLS"],
            Answer::Delivered,
            true,
        ),
        (
            true,
            &[(3, 1, 1, LEAF)],
            &["STARTTLS"],
            Answer::Failed,
            true,
        ),
        (
            true,
            &[],
            &["STARTTLS", "REQUIRETLS"],
            Answer::Failed,
            false,
        ),
        (
            false,
            &[],
            &["STARTTLS", "REQUIRETLS"],
            Answer::Delivered,
            true,
        ),
    ];
    for (dane, records, extensions, want, connects) in cases {
        let tls = tls.clone();
        let (outcomes, seen) = run(async move {
            let seen = serve(MX2, Script::new(extensions));
            drop(serve_policy(WEB, Rc::new(RefCell::new(policy(ENFORCE)))));
            let zone = if dane { signed(false) } else { zone() };
            zone.set("example.com", Type::Mx, mx(&[(10, "mx2.example.com")]));
            if !records.is_empty() {
                tlsa(&zone, "mx2.example.com", records);
            }
            let settings = if dane { settings() } else { strict() };
            if !dane {
                sts(&zone, "1");
            }
            let deliver = verifying(zone, settings);
            let outcomes = send(
                &deliver,
                &tls,
                &destination("example.com"),
                &["a@example.com"],
                b"hello\r\n",
            )
            .await;
            (outcomes, seen)
        });
        assert_eq!(answers(&outcomes), [want], "{records:?} {extensions:?}");
        assert_eq!(seen.borrow().connections > 0, connects, "{extensions:?}");
        if want == Answer::Failed {
            assert!(reply(&outcomes[0]).starts_with("550 5.7.30"));
            assert!(!mailed(&seen));
        } else {
            assert!(
                commands(&seen)
                    .iter()
                    .any(|c| c.starts_with("MAIL") && c.ends_with(" REQUIRETLS"))
            );
        }
    }
}

#[test]
fn requiretls_defers_when_the_host_is_down() {
    let tls = Envelope {
        required: Required::new(false, true),
        ..envelope()
    };
    let outcomes = run(async move {
        let zone = signed(false);
        tlsa(&zone, "mx1.example.com", &[(3, 1, 1, LEAF)]);
        let deliver = deliverer(zone, settings());
        send(
            &deliver,
            &tls,
            &destination("example.com"),
            &["a@example.com"],
            b"hello\r\n",
        )
        .await
    });
    assert_eq!(answers(&outcomes), [TEMPORARY]);
}
