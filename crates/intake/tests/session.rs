use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::future::poll_fn;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use aws_lc_rs::digest::{Digest, SHA256};
use aws_lc_rs::signature::{ED25519, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
use control::{Domain, Grant, Object, Pool, Scopes, State, Tenant, Verification};
use crypto::{DkimAlg, Ids, Token};
use dkim::BodyHash;
use intake::{
    Config as SessionConfig, Conn, End, Envelope, Failure, Guard, LOADS, Limits, Listener, Origin,
    Reports, Submission, data_hold, listen, message_limit,
};
use keys::{
    Audit, BatchSettings, Client as KeyClient, Connect, Ring, RingSettings, Server as KeyServer,
    Settings as KeySettings, Vault,
};
use rt::sim::{Config, Disk, Machine, SimDriver, Stalls, check};
use rt::{JoinHandle, Mesh, Runtime, TcpListener, TcpStream, sleep, spawn, timeout};
use sched::{
    Answer, Answered, Attempt, Body, Claimed, Clock, EventBody, EventKind, EventRead, Fault,
    Keyring, Keys, Meshes, Node, Parts, Refusal, Running, Settings, Transport,
};
use spool::MessageId;
use store::{Client, Committer, DataFile, Options, SLOT_SIZE, Setup, boot};
use tls::rustls::client::Resumption;
use tls::rustls::crypto::CryptoProvider;
use tls::rustls::pki_types::pem::PemObject;
use tls::rustls::pki_types::{CertificateDer, ServerName};
use tls::rustls::{ClientConfig, ClientConnection, RootCertStore};
use tls::{Acceptor, Certs, Clock as TlsClock, Stream, simulated};

const PATH: &str = "/data/store";
const SHARDS: u16 = 8;
const OPTIONS: Options = Options {
    journal_size: 8 * SLOT_SIZE,
    region_size: 8 * SLOT_SIZE,
    region_count: 96,
    shards: SHARDS as u32,
};
const NAMING: [u8; 16] = *b"naming key 16 by";
const KEYS_DIR: &str = "/keys";
const KEY_START_DAY: u32 = 20_000;
const KEYS_AT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)), 7000);
const HOST: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const SUBMIT: u16 = 587;
const IMPLICIT: u16 = 465;
const MX: u16 = 25;
const CA: &[u8] = include_bytes!("data/ca.pem");
const CERT: &[u8] = include_bytes!("data/a.pem");
const KEY: &str = "302e020100300506032b65700422042098cded488e5305ce6644e0188d522eac4a19a7722043c25e621026562f2dda6d";

#[derive(Default)]
struct Seen {
    publics: RefCell<BTreeMap<String, Vec<u8>>>,
    verified: RefCell<BTreeMap<MessageId, usize>>,
    delivered: RefCell<BTreeSet<MessageId>>,
    routed: RefCell<BTreeSet<String>>,
    faults: RefCell<Vec<&'static str>>,
    deliver: Cell<bool>,
    record_delivery: Cell<bool>,
    hold: Cell<bool>,
}

struct Idle(Rc<Seen>);

impl Transport for Idle {
    async fn send(&self, attempt: Attempt) -> Vec<Answered> {
        let seen = &self.0;
        let claimed = attempt.recipients.clone();
        if seen.hold.get() {
            return answered(&claimed, Answer::Later(1_000));
        }
        let mut prepared = match attempt.outgoing.prepare().await {
            Ok(prepared) => prepared,
            Err(fault) => {
                seen.faults.borrow_mut().push(match fault {
                    Fault::Unopened { .. } => "unopened",
                    Fault::Keys => "keys",
                    Fault::Busy => "busy",
                    Fault::Signer(_) => "signer",
                    Fault::Format(_) => "format",
                    Fault::Recipients(_) => "recipients",
                });
                return fault.answers(&claimed);
            }
        };
        assert!(prepared.envelope.smtp);
        let indexes: Vec<u32> = prepared.recipients.iter().map(|(r, _)| *r).collect();
        let claimed_indexes: Vec<u32> = claimed.iter().map(|c| c.recipient).collect();
        assert_eq!(indexes, claimed_indexes);
        let destination = &attempt.destination;
        assert_eq!(destination.pool, 1);
        assert_eq!(destination.egress, [(IpAddr::from([192, 0, 2, 1]), 1)]);
        for (_, recipient) in &prepared.recipients {
            let domain = recipient.address.rsplit_once('@').map(|(_, d)| d);
            assert_eq!(domain, Some(&*destination.domain));
            seen.routed.borrow_mut().insert(recipient.address.clone());
        }
        let mut hash = BodyHash::new();
        match &mut prepared.body {
            Body::Inline(body) => hash.update(body),
            Body::Chain(plain) => {
                while let Some(chunk) = plain.next().await.expect("plain chunk") {
                    hash.update(&chunk);
                }
            }
        }
        let count = verified(
            prepared.header().expect("signed"),
            &hash.finish(),
            &seen.publics.borrow(),
        );
        seen.verified.borrow_mut().insert(attempt.message, count);
        if !seen.deliver.get() {
            return Vec::new();
        }
        seen.delivered.borrow_mut().insert(attempt.message);
        let mut answers = answered(&claimed, Answer::Delivered);
        if seen.record_delivery.get() {
            let time = rt::wall_ms();
            for ((answer, claim), (_, recipient)) in
                answers.iter_mut().zip(&claimed).zip(&prepared.recipients)
            {
                let body = EventBody {
                    kind: EventKind::Delivered,
                    time,
                    address: recipient.address.as_bytes().to_vec(),
                    reply: b"250 OK".to_vec(),
                    attempts: claim.attempts.saturating_add(1),
                    class: claim.class,
                };
                answer.event = Some(
                    prepared
                        .opener
                        .event(claim.recipient, claim.stamp, &body)
                        .expect("delivery event"),
                );
            }
        }
        answers
    }
}

fn answered(claimed: &[Claimed], answer: Answer) -> Vec<Answered> {
    claimed
        .iter()
        .map(|c| Answered {
            recipient: c.recipient,
            answer,
            reply: Vec::new(),
            event: None,
            bounced: None,
        })
        .collect()
}

fn verified(header: &[u8], body: &[u8; 32], publics: &BTreeMap<String, Vec<u8>>) -> usize {
    let fields = dkim::parse(header).expect("header");
    assert!(fields[0].is("received"), "received first");
    let mut count = 0;
    for at in 0..fields.len() {
        if !fields[at].is("dkim-signature") {
            continue;
        }
        let check = dkim::check(&fields, at, body).expect("signature");
        if let Some(public) = publics.get(&check.selector) {
            let valid = match check.alg {
                DkimAlg::Ed25519Sha256 => UnparsedPublicKey::new(&ED25519, public)
                    .verify(&check.digest, &check.signature)
                    .is_ok(),
                DkimAlg::RsaSha256 => {
                    let digest = Digest::import_less_safe(&check.digest, &SHA256).expect("digest");
                    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, public)
                        .verify_digest(&digest, &check.signature)
                        .is_ok()
                }
            };
            assert!(valid, "signature by {}", check.selector);
        }
        count += 1;
    }
    count
}

struct Cluster {
    seen: Rc<Seen>,
    keys: Rc<RefCell<Vec<SocketAddr>>>,
    keyrings: Vec<Rc<dyn Keys>>,
    replacement_vault: Rc<RefCell<Option<KeyServer>>>,
    machine: Machine,
    nodes: Vec<Node<Idle>>,
    runnings: Vec<Running>,
    client: Client,
    committer: JoinHandle<Committer>,
}

impl Cluster {
    fn run<T: 'static>(&self, future: impl Future<Output = T> + 'static) -> T {
        self.machine.block_on(1, future)
    }

    fn stop(self) {
        let Self {
            seen: _,
            keys: _,
            keyrings,
            replacement_vault: _,
            machine,
            nodes,
            runnings,
            client,
            committer,
        } = self;
        machine.block_on(0, async move {
            timeout(Duration::from_secs(60), async move {
                for node in &nodes {
                    node.close();
                }
                for running in runnings {
                    drop(running.stop().await);
                }
                drop(nodes);
                drop(keyrings);
                drop(client);
                drop(committer.await);
            })
            .await
            .expect("cluster shutdown timed out");
        });
    }
}

fn created(seed: u64) -> Disk {
    let setup = Rc::new(SimDriver::new(seed, Config::default()));
    Runtime::new(setup.clone()).block_on(async move {
        DataFile::create(PATH, &OPTIONS).await.expect("create");
    });
    setup.crash()
}

fn settings() -> Settings {
    Settings {
        node: 3,
        spool: spool::Limits {
            recipients: 100,
            inline: 2048,
            body: 1024 * 1024,
            read: 1024 * 1024,
        },
        naming: control::Naming {
            key: NAMING,
            shards: u32::from(SHARDS),
            cache: 16,
        },
        sched: sched::Config::new(u32::from(SHARDS)),
        budget: usize::try_from(OPTIONS.region_size / 2).expect("fits"),
        watched: Vec::new(),
    }
}

fn keys_up(
    machine: &Machine,
    replacement: Rc<RefCell<Option<KeyServer>>>,
) -> Rc<RefCell<Vec<SocketAddr>>> {
    let peers = Rc::new(RefCell::new(Vec::new()));
    let seen = Rc::clone(&peers);
    drop(machine.spawn_on(0, async move {
        let dir = Path::new(KEYS_DIR);
        let vault = match Vault::open(dir).await {
            Ok(vault) => vault,
            Err(_) => Vault::init(dir, KEY_START_DAY).await.expect("init"),
        };
        let audit = Audit::open(dir).await.expect("audit");
        let server = KeyServer::start(vault, audit, KeySettings::default());
        let listener = TcpListener::bind(KEYS_AT, 16).await.expect("bind");
        while let Ok((stream, peer)) = listener.accept().await {
            seen.borrow_mut().push(peer);
            replacement
                .borrow()
                .as_ref()
                .unwrap_or(&server)
                .serve(stream);
        }
    }));
    peers
}

fn keyring(settings: RingSettings) -> Rc<dyn Keys> {
    let connect: Connect =
        Rc::new(|| Box::pin(async { Ok(KeyClient::new(TcpStream::connect(KEYS_AT).await?)) }));
    Rc::new(Keyring::new(
        Ring::new(connect, settings),
        30,
        BatchSettings::default(),
    ))
}

fn started(driver: &Rc<SimDriver>, cores: u16) -> Option<Cluster> {
    started_with_key_settings(driver, cores, RingSettings::new(1))
}

fn started_with_key_settings(
    driver: &Rc<SimDriver>,
    cores: u16,
    key_settings: RingSettings,
) -> Option<Cluster> {
    started_limited(driver, cores, key_settings, sched::QUEUE_MEMORY)
}

fn started_limited(
    driver: &Rc<SimDriver>,
    cores: u16,
    key_settings: RingSettings,
    memory: u64,
) -> Option<Cluster> {
    let machine = Machine::new(Rc::clone(driver), usize::from(cores) + 1, Stalls::default());
    let setup = Setup {
        cores,
        credits: 4,
        reserve: 4,
        flush: 1,
    };
    let booted = machine
        .block_on(0, async move {
            timeout(Duration::from_secs(60), boot(PATH, setup)).await
        })
        .ok()?
        .ok()?;
    let committer = machine.spawn_on(0, booted.committer.run());
    let replacement_vault = Rc::default();
    let keys = keys_up(&machine, Rc::clone(&replacement_vault));
    let seen = Rc::new(Seen::default());
    let meshes = Arc::new(Meshes::limited(cores, memory));
    let mut tasks = Vec::new();
    for start in booted.starts {
        let index = start.index();
        let links = meshes.take(index).expect("links");
        let transport = Idle(Rc::clone(&seen));
        tasks.push(machine.spawn_on(usize::from(index) + 1, async move {
            let core = timeout(Duration::from_secs(60), start.open())
                .await
                .ok()?
                .ok()?;
            let keys = keyring(key_settings);
            let parts = Parts {
                keys: Rc::clone(&keys),
                transport,
                clock: Clock::at(rt::wall_ms(), rt::now()),
            };
            let started = Node::start(core, links, settings(), parts);
            let started = timeout(Duration::from_secs(60), started).await.ok()?.ok()?;
            Some((started, keys))
        }));
    }
    let started = machine.block_on(0, async move {
        let mut started = Vec::new();
        for task in tasks {
            started.push(task.await);
        }
        started
    });
    let (started, keyrings): (Vec<_>, Vec<_>) = started
        .into_iter()
        .collect::<Option<Vec<_>>>()?
        .into_iter()
        .unzip();
    let (nodes, runnings) = started.into_iter().unzip();
    Some(Cluster {
        seen,
        keys,
        keyrings,
        replacement_vault,
        machine,
        nodes,
        runnings,
        client: booted.client,
        committer,
    })
}

fn control_of(nodes: &[Node<Idle>]) -> &Node<Idle> {
    nodes.iter().find(|n| n.controls()).expect("control core")
}

async fn until(name: &str, what: impl Fn() -> bool) {
    within(name, Duration::from_secs(50), what).await;
}

async fn within(name: &str, limit: Duration, what: impl Fn() -> bool) {
    let step = Duration::from_millis(5);
    for _ in 0..limit.as_millis() / step.as_millis() {
        if what() {
            return;
        }
        sleep(step).await;
    }
    panic!("{name} not reached");
}

struct Tokens {
    first: Vec<u8>,
    second: Vec<u8>,
    publics: BTreeMap<String, Vec<u8>>,
    domain: Domain,
}

async fn prepare(nodes: &[Node<Idle>]) -> Tokens {
    for _ in 0..100 {
        if TcpStream::connect(KEYS_AT).await.is_ok() {
            break;
        }
        sleep(Duration::from_millis(10)).await;
    }
    let control = control_of(nodes);
    let objects = [
        Object::Pool(Pool {
            id: 1,
            addresses: vec![(IpAddr::from([192, 0, 2, 1]), 1)],
        }),
        tenant(1),
        tenant(2),
    ];
    for object in objects {
        control.write(object).await.expect("write");
    }
    until("tenants", || {
        nodes.iter().all(|n| n.table().tenant(2).is_some())
    })
    .await;
    let ed = control
        .dkim_new(1, DkimAlg::Ed25519Sha256, "example.org", "e1")
        .await
        .expect("ed25519");
    let rsa = control
        .dkim_new(1, DkimAlg::RsaSha256, "example.org", "r1")
        .await
        .expect("rsa");
    until("dkim", || {
        nodes.iter().all(|n| n.table().dkim(1, rsa.id).is_some())
    })
    .await;
    let domain = control.domain_new(1, "example.org").await.expect("domain");
    let domain = control
        .domain_write(Domain {
            return_path: false,
            state: Verification::Verified,
            rsa: rsa.id,
            ed25519: ed.id,
            ..domain
        })
        .await
        .expect("verify");
    let other = control.domain_new(2, "example.net").await.expect("domain");
    control
        .domain_write(Domain {
            return_path: false,
            state: Verification::Verified,
            ..other
        })
        .await
        .expect("verify");
    let smtp = Scopes {
        smtp: true,
        api: false,
        hooks: false,
    };
    let (first, first_token) = control.access_new(1, smtp, 0).await.expect("access");
    let (second, second_token) = control.access_new(2, smtp, 0).await.expect("access");
    until("records", || {
        nodes.iter().all(|n| {
            let table = n.table();
            table.access(first.id).is_some()
                && table.access(second.id).is_some()
                && table.sender(1, "example.org").is_some_and(|d| d.rsa != 0)
                && table.sender(2, "example.net").is_some()
        })
    })
    .await;
    Tokens {
        first: first_token.to_vec(),
        second: second_token.to_vec(),
        publics: [("e1".into(), ed.public), ("r1".into(), rsa.public)].into(),
        domain,
    }
}

fn tenant(id: u32) -> Object {
    Object::Tenant(Tenant {
        id,
        generation: 1,
        state: State::Active,
        default_pool: 1,
        pools: vec![1],
        limits: control::Limits {
            queued: 1000,
            ..control::Limits::default()
        },
    })
}

fn pem(hex: &str) -> Vec<u8> {
    let der: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect();
    let kind = "PRIVATE KEY";
    let body = dkim::base64::encode(&der);
    format!("-----BEGIN {kind}-----\n{body}\n-----END {kind}-----\n").into_bytes()
}

fn acceptor(seed: u64) -> Rc<Acceptor> {
    let certs = Arc::new(Certs::new(CERT, &pem(KEY)).expect("certs"));
    Rc::new(Acceptor::new(simulated(seed), certs).expect("acceptor"))
}

fn client_config(provider: Arc<CryptoProvider>) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(CA).expect("ca"))
        .expect("root");
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&tls::rustls::version::TLS13])
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.resumption = Resumption::disabled();
    config.time_provider = Arc::new(TlsClock);
    Arc::new(config)
}

struct Ports(Vec<Listener>);

impl Ports {
    fn ended(&self, end: End) -> u64 {
        self.0.iter().map(|l| l.ended(end)).sum()
    }

    fn refused(&self) -> u64 {
        self.0.iter().map(Listener::refused).sum()
    }

    async fn close(self) {
        for listener in self.0 {
            listener.close().await;
        }
    }
}

fn guard(limits: Limits) -> Guard {
    let mesh = Mesh::new(1);
    let ends = mesh.take(0).expect("ends");
    Guard::start(ends, [7; 16], limits).0
}

async fn listen_with(node: &Node<Idle>, seed: u64, config: SessionConfig, guard: Guard) -> Ports {
    let config = Rc::new(config);
    let acceptor = acceptor(seed);
    let mut listeners = Vec::new();
    for (port, implicit) in [(SUBMIT, false), (IMPLICIT, true)] {
        let socket = TcpListener::bind(SocketAddr::from((HOST, port)), 64)
            .await
            .expect("bind");
        listeners.push(listen(
            node.clone(),
            socket,
            Rc::clone(&acceptor),
            Rc::clone(&config),
            guard.clone(),
            implicit,
            None,
        ));
    }
    Ports(listeners)
}

async fn listen_on(node: &Node<Idle>, seed: u64) -> Ports {
    let config = SessionConfig::new("mx1.example.net".into());
    listen_with(node, seed, config, guard(Limits::default())).await
}

struct Smtp {
    conn: Option<Conn>,
    input: Vec<u8>,
    tls: Arc<ClientConfig>,
}

impl Smtp {
    async fn connect(port: u16, tls: &Arc<ClientConfig>) -> Self {
        let io = TcpStream::connect(SocketAddr::from((HOST, port)))
            .await
            .expect("connect");
        let conn = if port == IMPLICIT {
            Conn::tls(handshake(io, tls).await)
        } else {
            Conn::plain(io)
        };
        let mut smtp = Self {
            conn: Some(conn),
            input: Vec::new(),
            tls: Arc::clone(tls),
        };
        assert!(smtp.reply().await.starts_with("220 "));
        smtp
    }

    async fn send(&mut self, data: &[u8]) {
        let conn = self.conn.as_mut().expect("conn");
        conn.write_all(data).await.expect("write");
    }

    async fn reply(&mut self) -> String {
        loop {
            if let Some(end) = self.input.windows(2).position(|w| w == b"\r\n") {
                let line: Vec<u8> = self.input.drain(..end + 2).collect();
                let line = String::from_utf8(line).expect("ascii");
                if line.as_bytes().get(3) != Some(&b'-') {
                    return line.trim_end().to_string();
                }
                continue;
            }
            let mut more = Vec::new();
            match self.conn.as_mut().expect("conn").read(&mut more).await {
                Ok(0) | Err(_) => return String::new(),
                Ok(_) => self.input.extend_from_slice(&more),
            }
        }
    }

    async fn command(&mut self, line: &str) -> String {
        self.send(format!("{line}\r\n").as_bytes()).await;
        self.reply().await
    }

    async fn login(&mut self, token: &[u8]) -> String {
        if !self.conn.as_ref().is_some_and(Conn::secure) {
            assert!(self.command("EHLO client.test").await.starts_with("250 "));
            assert!(self.command("STARTTLS").await.starts_with("220 "));
            let Some(Conn::Plain { io, .. }) = self.conn.take() else {
                unreachable!()
            };
            self.conn = Some(Conn::tls(handshake(io, &self.tls).await));
        }
        assert!(self.command("EHLO client.test").await.starts_with("250 "));
        let mut plain = vec![0];
        plain.extend_from_slice(b"user\0");
        plain.extend_from_slice(token);
        self.command(&format!("AUTH PLAIN {}", dkim::base64::encode(&plain)))
            .await
    }

    async fn transaction(&mut self, from: &str, to: &[&str]) -> Vec<String> {
        let mut replies = vec![self.command(&format!("MAIL FROM:<{from}>")).await];
        for rcpt in to {
            replies.push(self.command(&format!("RCPT TO:<{rcpt}>")).await);
        }
        replies
    }

    async fn data(&mut self, message: &[u8]) -> String {
        let go = self.command("DATA").await;
        if !go.starts_with("354") {
            return go;
        }
        self.send(&stuffed(message)).await;
        self.reply().await
    }
}

async fn handshake(io: TcpStream, config: &Arc<ClientConfig>) -> Stream {
    let name = ServerName::try_from("mail.test").expect("name");
    let conn = ClientConnection::new(Arc::clone(config), name).expect("client");
    let mut stream = Stream::new(io, conn.into());
    stream.handshake().await.expect("handshake");
    stream
}

fn stuffed(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.len() + 8);
    for line in message.split_inclusive(|&b| b == b'\n') {
        if line.first() == Some(&b'.') {
            out.push(b'.');
        }
        out.extend_from_slice(line);
    }
    out.extend_from_slice(b".\r\n");
    out
}

fn message(from: &str, extra: &str, body: usize, seed: u64) -> Vec<u8> {
    let mut out = format!("From: {from}\r\nTo: a@example.com\r\nSubject: s{seed}\r\n{extra}\r\n")
        .into_bytes();
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    while out.len() < body {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let width = 1 + usize::try_from(state % 76).expect("small");
        let line: Vec<u8> = (0..width)
            .map(|i| {
                b"abcdefghij.KLMNOP 0123456789"
                    [(usize::try_from(state >> (i % 50)).expect("fits")) % 28]
            })
            .collect();
        out.extend_from_slice(&line);
        out.extend_from_slice(b"\r\n");
    }
    out
}

fn opaque_id(node: &Node<Idle>, reply: &str) -> MessageId {
    let text = reply.strip_prefix("250 2.0.0 ").expect("accepted");
    let ids = Ids::new(&node.ids().expect("ids")).expect("ids");
    MessageId::from_bytes(ids.decode(text.as_bytes()).expect("opaque id"))
}

fn stored(nodes: &[Node<Idle>]) -> BTreeSet<MessageId> {
    nodes
        .iter()
        .flat_map(|n| n.spool().messages_of(1))
        .collect()
}

async fn forget_during_spool_write(
    mut write: Pin<&mut impl Future>,
    keys: &dyn Keys,
    grant: Grant,
) {
    poll_fn(|cx| {
        assert!(
            write.as_mut().poll(cx).is_pending(),
            "spool write must yield"
        );
        keys.forget(grant.tenant, grant.generation);
        Poll::Ready(())
    })
    .await;
}

#[test]
fn streamed_submission_refuses_forgotten_keys() {
    enum Forget {
        Never,
        DuringPush,
        BeforeFinish,
        DuringFinish,
    }

    check(0..1, |seed| {
        for forget in [
            Forget::DuringPush,
            Forget::BeforeFinish,
            Forget::DuringFinish,
            Forget::Never,
        ] {
            let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
            let cluster = started(&driver, 1).expect("start");
            let nodes = cluster.nodes.clone();
            let keys = Rc::clone(&cluster.keyrings[0]);
            cluster.run(async move {
                timeout(Duration::from_secs(60), async {
                    prepare(&nodes).await;
                    let node = &nodes[0];
                    let grant = Grant {
                        access: 0,
                        tenant: 1,
                        generation: 1,
                        pool: 1,
                    };
                    let mut draft = node.draft(grant.tenant, Some(grant.pool)).expect("draft");
                    let recipients = ["a@example.com".to_owned()];
                    node.recipient(&mut draft, &recipients[0])
                        .await
                        .expect("recipient");
                    let shard = node.spool().shards()[0];
                    let mut submission = Submission::open(node, &mut draft, shard)
                        .await
                        .expect("open");
                    let chunk = node.spool().stream_chunk();
                    let size = node.spool().limits().inline + chunk;
                    let body = message("ann@example.org", "", size, seed);
                    submission
                        .push(node, grant, &body)
                        .await
                        .expect("first push");

                    let refused = Failure::Refused(Refusal::Tenant);
                    let line = b"more body\r\n";
                    let more = line.repeat((2 * chunk).div_ceil(line.len()));
                    if matches!(forget, Forget::DuringPush) {
                        let mut push = pin!(submission.push(node, grant, &more));
                        forget_during_spool_write(push.as_mut(), keys.as_ref(), grant).await;
                        assert_eq!(push.await, Err(refused));
                        assert!(stored(&nodes).is_empty());
                        return;
                    }
                    submission
                        .push(node, grant, &more)
                        .await
                        .expect("next push");

                    let origin = Origin {
                        node: "mx.example.org",
                        with: "ESMTPSA",
                        lifetime: 1_000_000,
                    };
                    let envelope = Envelope {
                        sender: "ann@example.org".to_owned(),
                        smtp: true,
                        ..Envelope::default()
                    };
                    if matches!(forget, Forget::BeforeFinish) {
                        keys.forget(grant.tenant, grant.generation);
                    }
                    let mut finish =
                        pin!(submission.finish(node, grant, &origin, draft, envelope, &recipients));
                    if matches!(forget, Forget::DuringFinish) {
                        forget_during_spool_write(finish.as_mut(), keys.as_ref(), grant).await;
                    }
                    let finished = finish.await;
                    if matches!(forget, Forget::Never) {
                        let id = finished.expect("accept");
                        let ids = Ids::new(&node.ids().expect("ids")).expect("ids");
                        let id = MessageId::from_bytes(ids.decode(id.as_bytes()).expect("id"));
                        assert_eq!(stored(&nodes), BTreeSet::from([id]));
                    } else {
                        assert_eq!(finished, Err(refused));
                        assert!(stored(&nodes).is_empty());
                    }
                })
                .await
                .expect("submission timed out");
            });
            cluster.stop();
        }
    });
}

#[test]
fn inline_submission_refuses_forgotten_keys() {
    check(0..1, |seed| {
        let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
        let cluster = started(&driver, 1).expect("start");
        let nodes = cluster.nodes.clone();
        let keys = Rc::clone(&cluster.keyrings[0]);
        cluster.run(async move {
            timeout(Duration::from_secs(60), async {
                prepare(&nodes).await;
                let node = &nodes[0];
                let grant = Grant {
                    access: 0,
                    tenant: 1,
                    generation: 1,
                    pool: 1,
                };
                let mut draft = node.draft(grant.tenant, Some(grant.pool)).expect("draft");
                let recipients = ["a@example.com".to_owned()];
                node.recipient(&mut draft, &recipients[0])
                    .await
                    .expect("recipient");
                let shard = node.spool().shards()[0];
                let mut submission = Submission::open(node, &mut draft, shard)
                    .await
                    .expect("open");
                let mail = message("ann@example.org", "", 100, seed);
                assert!(mail.len() + crypto::TAG <= node.spool().limits().inline);
                submission.push(node, grant, &mail).await.expect("push");

                let origin = Origin {
                    node: "mx.example.org",
                    with: "ESMTPSA",
                    lifetime: 1_000_000,
                };
                let envelope = Envelope {
                    sender: "ann@example.org".to_owned(),
                    smtp: true,
                    ..Envelope::default()
                };
                keys.forget(grant.tenant, grant.generation);
                let finished = submission
                    .finish(node, grant, &origin, draft, envelope, &recipients)
                    .await;
                assert_eq!(finished, Err(Failure::Refused(Refusal::Tenant)));
                assert!(stored(&nodes).is_empty());
            })
            .await
            .expect("submission timed out");
        });
        cluster.stop();
    });
}

#[test]
fn accepted_messages_survive_a_restart_and_refusals_store_nothing() {
    check(0..3, |seed| {
        let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
        let cluster = started(&driver, 2).expect("start");
        let nodes = cluster.nodes.clone();
        let (accepted, used) = cluster.run(async move {
            let tokens = prepare(&nodes).await;
            let listening = listen_on(&nodes[0], seed).await;
            let tls = client_config(simulated(seed + 100));
            let mut accepted = BTreeSet::new();
            let mut smtp = Smtp::connect(SUBMIT, &tls).await;
            assert!(smtp.login(&tokens.first).await.starts_with("235 "));
            for (n, size) in [200, 1990, 2100, 70_000, 300_000].into_iter().enumerate() {
                let to = ["a@example.com", "b@example.net", "c@example.com"];
                let replies = smtp.transaction("bounce@example.org", &to).await;
                assert!(replies.iter().all(|r| r.starts_with("250 ")), "{replies:?}");
                let body = message("Ann <ann@example.org>", "", size, seed * 10 + n as u64);
                let reply = smtp.data(&body).await;
                assert!(reply.starts_with("250 2.0.0 "), "{size}: {reply}");
                accepted.insert(opaque_id(&nodes[0], &reply));
            }
            let refusals = [
                ("Ann <ann@example.com>", "", "550 5.7.1"),
                ("ann@example.org", "Bcc: x@example.com\r\n", "554 5.6.0"),
                ("a@example.org, b@example.org", "", "554 5.6.0"),
            ];
            for (from, extra, code) in refusals {
                smtp.transaction("bounce@example.org", &["a@example.com"])
                    .await;
                let reply = smtp.data(&message(from, extra, 90_000, seed)).await;
                assert!(reply.starts_with(code), "{from}: {reply}");
            }
            let replies = smtp.transaction("bounce@example.com", &[]).await;
            assert!(replies[0].starts_with("550 5.7.1"), "{replies:?}");
            smtp.transaction("bounce@example.org", &["a@example.com"])
                .await;
            let body = message("ann@sub.example.org", "", 500, seed);
            smtp.send(format!("BDAT {} LAST\r\n", body.len()).as_bytes())
                .await;
            smtp.send(&body).await;
            let reply = smtp.reply().await;
            assert!(reply.starts_with("250 2.0.0 "), "{reply}");
            accepted.insert(opaque_id(&nodes[0], &reply));
            assert!(smtp.command("QUIT").await.starts_with("221 "));

            let mut wrong = Smtp::connect(SUBMIT, &tls).await;
            let mut bad = tokens.first.clone();
            let last = bad.len() - 1;
            bad[last] = if bad[last] == b'A' { b'B' } else { b'A' };
            assert!(wrong.login(&bad).await.starts_with("535 5.7.8"));
            assert!(wrong.command("QUIT").await.starts_with("221 "));

            let mut other = Smtp::connect(IMPLICIT, &tls).await;
            assert!(other.login(&tokens.second).await.starts_with("235 "));
            let replies = other.transaction("bounce@example.org", &[]).await;
            assert!(replies[0].starts_with("550 5.7.1"), "{replies:?}");
            assert!(other.command("QUIT").await.starts_with("221 "));

            let mut implicit = Smtp::connect(IMPLICIT, &tls).await;
            assert!(implicit.login(&tokens.first).await.starts_with("235 "));
            implicit
                .transaction("bounce@example.org", &["d@example.com"])
                .await;
            let reply = implicit
                .data(&message("ann@example.org", "", 5000, seed))
                .await;
            assert!(reply.starts_with("250 2.0.0 "), "{reply}");
            accepted.insert(opaque_id(&nodes[0], &reply));
            assert!(implicit.command("QUIT").await.starts_with("221 "));
            assert_eq!(listening.ended(End::Io), 0, "seed {seed}");
            listening.close().await;
            assert_eq!(stored(&nodes), accepted, "seed {seed}");
            (accepted, nodes[0].leases().used(&1))
        });
        assert_eq!(used, 17, "seed {seed}: slots kept");
        cluster.stop();
        let driver = Rc::new(SimDriver::with_disk(
            seed + 1,
            Config::default(),
            driver.crash(),
        ));
        let restarted = started(&driver, 2).expect("restart");
        let nodes = restarted.nodes.clone();
        restarted.run(async move {
            assert_eq!(stored(&nodes), accepted, "seed {seed}");
            for id in &accepted {
                let node = nodes.iter().find(|n| n.spool().messages_of(1).contains(id));
                assert!(node.expect("owner").spool().recipient(*id, 0).is_some());
            }
        });
        restarted.stop();
    });
}

fn attempts(nodes: &[Node<Idle>], id: MessageId) -> Option<u16> {
    let node = nodes
        .iter()
        .find(|n| n.spool().messages_of(1).contains(&id))?;
    let spool = node.spool();
    Some(spool.recipient(id, 0)?.attempts + spool.recipient(id, 1)?.attempts)
}

#[test]
fn attempts_carry_verified_signatures_and_wait_for_keys() {
    check(0..2, |seed| {
        let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
        let cluster = started(&driver, 2).expect("start");
        let nodes = cluster.nodes.clone();
        let seen = Rc::clone(&cluster.seen);
        let peers = Rc::clone(&cluster.keys);
        let sim = Rc::clone(&driver);
        cluster.run(async move {
            let tokens = prepare(&nodes).await;
            seen.publics.replace(tokens.publics.clone());
            seen.deliver.set(true);
            let listening = listen_on(&nodes[0], seed).await;
            let tls = client_config(simulated(seed + 100));
            let mut smtp = Smtp::connect(SUBMIT, &tls).await;
            assert!(smtp.login(&tokens.first).await.starts_with("235 "));
            let to = ["a@example.com", "b@example.net"];
            let mut sent = Vec::new();
            for (n, size) in [200, 70_000, 300_000].into_iter().enumerate() {
                smtp.transaction("bounce@example.org", &to).await;
                let body = message("Ann <ann@example.org>", "", size, seed * 10 + n as u64);
                let reply = smtp.data(&body).await;
                assert!(reply.starts_with("250 2.0.0 "), "{reply}");
                sent.push(opaque_id(&nodes[0], &reply));
            }
            until("signed and delivered", || {
                let verified = seen.verified.borrow();
                sent.iter().all(|id| verified.get(id) == Some(&2)) && stored(&nodes).is_empty()
            })
            .await;
            assert!(to.iter().all(|a| seen.routed.borrow().contains(*a)));

            seen.hold.set(true);
            smtp.transaction("bounce@example.org", &to).await;
            let reply = smtp.data(&message("ann@example.org", "", 9000, seed)).await;
            let waiting = opaque_id(&nodes[0], &reply);
            sim.set_reachable(KEYS_AT.ip(), false);
            for peer in peers.borrow().iter() {
                sim.reset_connection(*peer);
            }
            seen.hold.set(false);
            until("keys down", || seen.faults.borrow().contains(&"keys")).await;
            assert_eq!(attempts(&nodes, waiting), Some(0), "seed {seed}");
            assert!(!seen.verified.borrow().contains_key(&waiting));
            sim.set_reachable(KEYS_AT.ip(), true);
            within(
                "signed after keys came back",
                Duration::from_secs(300),
                || seen.verified.borrow().get(&waiting) == Some(&2) && stored(&nodes).is_empty(),
            )
            .await;

            seen.deliver.set(false);
            smtp.transaction("bounce@example.org", &to).await;
            let reply = smtp.data(&message("ann@example.org", "", 300, seed)).await;
            let orphan = opaque_id(&nodes[0], &reply);
            until("signed once", || {
                seen.verified.borrow().contains_key(&orphan)
            })
            .await;
            let control = control_of(&nodes);
            let old = tokens.domain.rsa;
            let fresh = control
                .dkim_new(1, DkimAlg::RsaSha256, "example.org", "r2")
                .await
                .expect("rsa");
            control
                .domain_write(Domain {
                    return_path: false,
                    rsa: fresh.id,
                    ..tokens.domain.clone()
                })
                .await
                .expect("rotate");
            control.dkim_remove(1, old).await.expect("remove");
            until("removed", || {
                nodes.iter().all(|n| n.table().dkim(1, old).is_none())
            })
            .await;
            seen.deliver.set(true);
            within(
                "failed with the removed key",
                Duration::from_secs(300),
                || stored(&nodes).is_empty(),
            )
            .await;
            assert!(seen.faults.borrow().contains(&"signer"), "seed {seed}");
            assert!(!seen.delivered.borrow().contains(&orphan), "seed {seed}");
            assert!(nodes.iter().all(|n| n.sched().unsigned() == 0));
            let cached: usize = nodes.iter().map(|n| n.sched().signed_cached()).sum();
            assert!(cached <= sent.len() + 2, "seed {seed}: {cached}");
            assert!(smtp.command("QUIT").await.starts_with("221 "));
            listening.close().await;
        });
        cluster.stop();
    });
}

#[test]
fn idle_sessions_close_without_a_reply() {
    check(0..2, |seed| {
        let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
        let cluster = started(&driver, 1).expect("start");
        let nodes = cluster.nodes.clone();
        cluster.run(async move {
            prepare(&nodes).await;
            let listening = listen_on(&nodes[0], seed).await;
            let tls = client_config(simulated(seed + 100));
            let mut idle = Smtp::connect(SUBMIT, &tls).await;
            let started = rt::now();
            assert_eq!(idle.reply().await, "");
            let waited = rt::now().saturating_duration_since(started);
            assert!(
                waited >= Duration::from_secs(59) && waited <= Duration::from_secs(61),
                "{waited:?}"
            );
            until("ended", || listening.ended(End::Timeout) == 1).await;
            assert_eq!(
                listening.ended(End::Done) + listening.ended(End::Dropped),
                0
            );
            listening.close().await;
        });
        cluster.stop();
    });
}

#[test]
fn close_ends_idle_sessions_at_once() {
    check(0..2, |seed| {
        let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
        let cluster = started(&driver, 1).expect("start");
        let nodes = cluster.nodes.clone();
        cluster.run(async move {
            let tokens = prepare(&nodes).await;
            let listening = listen_on(&nodes[0], seed).await;
            let (reports, _) = listen_mx(&nodes[0], seed, MX, LOADS).await;
            let tls = client_config(simulated(seed + 100));
            let mut idle = Vec::new();
            for port in [SUBMIT, IMPLICIT, MX] {
                idle.push(Smtp::connect(port, &tls).await);
            }
            for port in [SUBMIT, IMPLICIT] {
                let mut smtp = Smtp::connect(port, &tls).await;
                assert!(smtp.login(&tokens.first).await.starts_with("235 "));
                let replies = smtp
                    .transaction("bounce@example.org", &["a@example.com"])
                    .await;
                assert!(replies.iter().all(|r| r.starts_with("250 ")), "{replies:?}");
                assert!(smtp.command("RSET").await.starts_with("250 "));
                idle.push(smtp);
            }
            let silent = TcpStream::connect(SocketAddr::from((HOST, IMPLICIT)))
                .await
                .expect("connect");
            sleep(Duration::from_secs(1)).await;
            let started = rt::now();
            listening.close().await;
            reports.close().await;
            let waited = rt::now().saturating_duration_since(started);
            assert!(waited < Duration::from_secs(1), "{waited:?}");
            for mut smtp in idle {
                assert_eq!(smtp.reply().await, "421 4.3.2 Service shutting down");
                assert_eq!(smtp.reply().await, "");
            }
            let mut seen = Vec::new();
            assert!(matches!(
                Conn::plain(silent).read(&mut seen).await,
                Ok(0) | Err(_)
            ));
        });
        cluster.stop();
    });
}

#[test]
fn close_accepts_a_message_finished_within_the_drain_and_drops_an_unfinished_one() {
    check(0..2, |seed| {
        let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
        let cluster = started(&driver, 1).expect("start");
        let nodes = cluster.nodes.clone();
        cluster.run(async move {
            let tokens = prepare(&nodes).await;
            let mut config = SessionConfig::new("mx1.example.net".into());
            config.drain = Duration::from_secs(5);
            let listening = listen_with(&nodes[0], seed, config, guard(Limits::default())).await;
            let tls = client_config(simulated(seed + 100));
            let body = stuffed(&message("Ann <ann@example.org>", "", 20_000, seed));
            let (head, tail) = body.split_at(body.len() / 2);
            let mut finishing = Smtp::connect(SUBMIT, &tls).await;
            let mut stalled = Smtp::connect(SUBMIT, &tls).await;
            for smtp in [&mut finishing, &mut stalled] {
                assert!(smtp.login(&tokens.first).await.starts_with("235 "));
                let replies = smtp
                    .transaction("bounce@example.org", &["a@example.com"])
                    .await;
                assert!(replies.iter().all(|r| r.starts_with("250 ")), "{replies:?}");
                assert!(smtp.command("DATA").await.starts_with("354"));
                smtp.send(head).await;
            }
            let tail = tail.to_vec();
            let finished = spawn(async move {
                sleep(Duration::from_secs(2)).await;
                finishing.send(&tail).await;
                let reply = finishing.reply().await;
                (reply, finishing.reply().await, rt::now())
            });
            let started = rt::now();
            listening.close().await;
            let waited = rt::now().saturating_duration_since(started);
            assert!(
                waited >= Duration::from_secs(5) && waited <= Duration::from_secs(6),
                "{waited:?}"
            );
            let (reply, leaving, left) = finished.await;
            assert!(reply.starts_with("250 2.0.0 "), "{reply}");
            assert_eq!(leaving, "421 4.3.2 Service shutting down");
            let left = left.saturating_duration_since(started);
            assert!(left < Duration::from_secs(3), "{left:?}");
            assert_eq!(stalled.reply().await, "");
            let accepted = opaque_id(&nodes[0], &reply);
            assert_eq!(stored(&nodes), BTreeSet::from([accepted]));
        });
        cluster.stop();
    });
}

#[derive(Default)]
struct Load {
    accepted: BTreeSet<MessageId>,
    ended: usize,
}

async fn client(
    node: Node<Idle>,
    token: Vec<u8>,
    tls: Arc<ClientConfig>,
    n: u64,
    load: Rc<RefCell<Load>>,
) {
    let port = if n.is_multiple_of(2) {
        SUBMIT
    } else {
        IMPLICIT
    };
    let mut smtp = Smtp::connect(port, &tls).await;
    if !smtp.login(&token).await.starts_with("235 ") {
        return;
    }
    for m in 0..5u64 {
        let replies = smtp
            .transaction("bounce@example.org", &["a@example.com", "b@example.net"])
            .await;
        if !replies.iter().all(|r| r.starts_with("250 ")) {
            return;
        }
        let size = [300, 3000, 90_000, 200_000, 1000][usize::try_from((n + m) % 5).expect("small")];
        let body = stuffed(&message("ann@example.org", "", size, n * 100 + m));
        if !smtp.command("DATA").await.starts_with("354") {
            return;
        }
        if n == 3 && m == 2 {
            smtp.send(&body[..body.len() / 2]).await;
            return;
        }
        smtp.send(&body).await;
        load.borrow_mut().ended += 1;
        let reply = smtp.reply().await;
        if reply.starts_with("250 ") {
            let id = opaque_id(&node, &reply);
            load.borrow_mut().accepted.insert(id);
        }
    }
    smtp.command("QUIT").await;
}

async fn halted(driver: Rc<SimDriver>) {
    while !driver.is_halted() {
        sleep(Duration::from_millis(50)).await;
    }
}

#[test]
fn answered_messages_survive_a_crash_during_sessions() {
    let crashed_with_mail = Rc::new(Cell::new(0u32));
    let counted = Rc::clone(&crashed_with_mail);
    check(0..8, move |seed| {
        let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
        let cluster = started(&driver, 2).expect("start");
        let nodes = cluster.nodes.clone();
        let tokens = cluster.run(async move { prepare(&nodes).await });
        cluster.stop();

        let config = Config {
            halt_after: Some(60 + seed * 37 % 150),
            ..Config::default()
        };
        let driver = Rc::new(SimDriver::with_disk(seed + 1, config, driver.crash()));
        let load: Rc<RefCell<Load>> = Rc::default();
        if let Some(cluster) = started(&driver, 2) {
            let nodes = cluster.nodes.clone();
            let (seen, power, token) = (Rc::clone(&load), Rc::clone(&driver), tokens.first);
            cluster.run(async move {
                let _listening = listen_on(&nodes[0], seed).await;
                let tls = client_config(simulated(seed + 100));
                let clients: Vec<_> = (0..4)
                    .map(|n| {
                        spawn(client(
                            nodes[0].clone(),
                            token.clone(),
                            Arc::clone(&tls),
                            n,
                            Rc::clone(&seen),
                        ))
                    })
                    .collect();
                let mut all = pin!(async move {
                    for task in clients {
                        task.await;
                    }
                });
                let mut halt = pin!(halted(power));
                let race = poll_fn(|cx| {
                    if all.as_mut().poll(cx).is_ready() || halt.as_mut().poll(cx).is_ready() {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                });
                let _ = timeout(Duration::from_secs(3600), race).await;
            });
        }
        let halted = driver.is_halted();
        let driver = Rc::new(SimDriver::with_disk(
            seed + 2,
            Config::default(),
            driver.crash(),
        ));
        let restarted = started(&driver, 2).expect("restart");
        let nodes = restarted.nodes.clone();
        let load = Rc::try_unwrap(load).ok().expect("one owner").into_inner();
        if halted && !load.accepted.is_empty() {
            counted.set(counted.get() + 1);
        }
        restarted.run(async move {
            let stored = stored(&nodes);
            assert!(
                load.accepted.is_subset(&stored),
                "seed {seed}: answered message lost"
            );
            assert!(
                stored.len() <= load.ended,
                "seed {seed}: {} stored, {} sent",
                stored.len(),
                load.ended
            );
        });
        restarted.stop();
    });
    assert!(
        crashed_with_mail.get() > 0,
        "no crash after an accepted message"
    );
}

#[test]
fn listeners_cap_connections_time_out_handshakes_and_close() {
    check(0..2, |seed| {
        let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
        let cluster = started(&driver, 1).expect("start");
        let nodes = cluster.nodes.clone();
        cluster.run(async move {
            prepare(&nodes).await;
            let config = SessionConfig::new("mx1.example.net".into());
            let limits = Limits {
                sessions: 3,
                ..Limits::default()
            };
            let listening = listen_with(&nodes[0], seed, config, guard(limits)).await;
            let tls = client_config(simulated(seed + 100));
            let first = Smtp::connect(SUBMIT, &tls).await;
            let second = Smtp::connect(SUBMIT, &tls).await;
            let silent = TcpStream::connect(SocketAddr::from((HOST, IMPLICIT)))
                .await
                .expect("connect");
            let started = rt::now();
            let io = TcpStream::connect(SocketAddr::from((HOST, SUBMIT)))
                .await
                .expect("connect");
            let mut third = Conn::plain(io);
            let mut seen = Vec::new();
            assert!(matches!(third.read(&mut seen).await, Ok(0) | Err(_)));
            assert_eq!(listening.refused(), 1);

            until("handshake", || listening.ended(End::Tls) == 1).await;
            let waited = rt::now().saturating_duration_since(started);
            assert!(
                waited >= Duration::from_secs(9) && waited <= Duration::from_secs(11),
                "{waited:?}"
            );
            drop((first, second, silent, third));
            until("dropped", || listening.ended(End::Dropped) == 2).await;
            listening.close().await;
            let late = TcpStream::connect(SocketAddr::from((HOST, SUBMIT))).await;
            assert!(late.is_err());
        });
        cluster.stop();
    });
}

#[test]
fn abuse_limits_refuse_at_connect_auth_and_data() {
    check(0..2, |seed| {
        let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
        let cluster = started(&driver, 1).expect("start");
        let nodes = cluster.nodes.clone();
        cluster.run(async move {
            let tokens = prepare(&nodes).await;
            let Object::Tenant(mut first) = tenant(1) else {
                unreachable!()
            };
            first.limits.connections = 1;
            control_of(&nodes)
                .write(Object::Tenant(first))
                .await
                .expect("write");
            until("limit", || {
                nodes[0]
                    .table()
                    .tenant(1)
                    .is_some_and(|t| t.limits.connections == 1)
            })
            .await;
            let limits = Limits {
                per_net: 2,
                net_failures: 2,
                budget: data_hold(&nodes[0]),
                ..Limits::default()
            };
            let guard = guard(limits);
            let config = SessionConfig::new("mx1.example.net".into());
            let listening = listen_with(&nodes[0], seed, config, guard.clone()).await;
            let tls = client_config(simulated(seed + 100));

            let mut a = Smtp::connect(SUBMIT, &tls).await;
            let mut b = Smtp::connect(IMPLICIT, &tls).await;
            assert_eq!(refusal(SUBMIT).await, "421 4.7.0 Too many connections");
            assert_eq!(refusal(IMPLICIT).await, "");
            assert_eq!(listening.ended(End::Refused), 2);

            assert!(a.login(&tokens.first).await.starts_with("235 "));
            assert_eq!(
                b.login(&tokens.first).await,
                "421 4.7.0 Too many connections"
            );
            let mut d = Smtp::connect(SUBMIT, &tls).await;
            assert!(d.login(&tokens.second).await.starts_with("235 "));

            let replies = a
                .transaction("bounce@example.org", &["x@example.com"])
                .await;
            assert!(replies.iter().all(|r| r.starts_with("250 ")), "{replies:?}");
            assert!(a.command("DATA").await.starts_with("354 "));
            d.transaction("bounce@example.net", &["x@example.com"])
                .await;
            assert_eq!(d.command("DATA").await, "451 4.3.2 System busy");
            a.send(&stuffed(&message("ann@example.org", "", 500, seed)))
                .await;
            assert!(a.reply().await.starts_with("250 2.0.0 "));
            d.transaction("bounce@example.net", &["x@example.com"])
                .await;
            let reply = d.data(&message("ann@example.net", "", 500, seed)).await;
            assert!(reply.starts_with("550 5.7.1"), "{reply}");
            assert_eq!(guard.stats().busy, 1);

            let mut c = Smtp::connect(SUBMIT, &tls).await;
            assert!(c.login(b"bz_wrong").await.starts_with("535 "));
            let wrong = format!("AUTH PLAIN {}", dkim::base64::encode(b"\0user\0bz_wrong"));
            assert!(c.command(&wrong).await.starts_with("535 "));
            assert_eq!(
                c.command(&wrong).await,
                "421 4.7.0 Too many authentication failures"
            );
            assert_eq!(
                refusal(SUBMIT).await,
                "421 4.7.0 Too many authentication failures"
            );

            drop((a, b, c, d));
            listening.close().await;
            let stats = guard.stats();
            assert_eq!((stats.sessions, stats.reserved), (0, 0));
            within("slots", Duration::from_secs(1), || {
                let owner = guard.stats().owner;
                owner.open == 0 && owner.tenant_open == 0
            })
            .await;
        });
        cluster.stop();
    });
}

#[test]
fn a_tenant_with_an_open_upload_leaves_memory_for_others() {
    let driver = Rc::new(SimDriver::with_disk(4, Config::default(), created(4)));
    let cluster = started(&driver, 1).expect("start");
    let nodes = cluster.nodes.clone();
    cluster.run(async move {
        let tokens = prepare(&nodes).await;
        let guard = guard(Limits {
            budget: 2 * data_hold(&nodes[0]),
            ..Limits::default()
        });
        let config = SessionConfig::new("mx1.example.net".into());
        let listening = listen_with(&nodes[0], 4, config, guard.clone()).await;
        let tls = client_config(simulated(104));
        let mut clients = Vec::new();
        for (token, from, answer) in [
            (&tokens.first, "bounce@example.org", "354 "),
            (&tokens.first, "bounce@example.org", "451 4.3.2 System busy"),
            (&tokens.second, "bounce@example.net", "354 "),
        ] {
            let mut client = Smtp::connect(SUBMIT, &tls).await;
            assert!(client.login(token).await.starts_with("235 "));
            client.transaction(from, &["x@example.com"]).await;
            let reply = client.command("DATA").await;
            assert!(reply.starts_with(answer), "{reply}");
            clients.push(client);
        }
        assert_eq!((guard.stats().busy, guard.stats().over_share), (0, 1));
        drop(clients);
        listening.close().await;
        assert_eq!(guard.stats().reserved, 0);
    });
    cluster.stop();
}

#[test]
fn a_full_queue_answers_451_and_keeps_the_accepted_recipients() {
    check(0..2, |seed| {
        let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
        let cluster = started_limited(&driver, 2, RingSettings::new(1), 80_000).expect("start");
        let nodes = cluster.nodes.clone();
        cluster.seen.hold.set(true);
        cluster.run(async move {
            let tokens = prepare(&nodes).await;
            let listening = listen_on(&nodes[0], seed).await;
            let tls = client_config(simulated(seed + 100));
            let mut first = Smtp::connect(SUBMIT, &tls).await;
            assert!(first.login(&tokens.first).await.starts_with("235 "));
            let mut second = Smtp::connect(IMPLICIT, &tls).await;
            assert!(second.login(&tokens.second).await.starts_with("235 "));
            let to = ["a@example.com", "b@example.com", "c@example.com"];
            let memory = nodes[1].memory().clone();
            for sent in 1..=5 {
                first.transaction("bounce@example.org", &to).await;
                let reply = first.data(&message("ann@example.org", "", 500, seed)).await;
                assert!(reply.starts_with("250 2.0.0 "), "{reply}");
                assert_eq!(memory.stats().used, sched::queue_cost(sent, 3 * sent));
            }
            let replies = first.transaction("bounce@example.org", &to).await;
            let codes: Vec<&str> = replies.iter().map(|r| &r[..9]).collect();
            assert_eq!(codes, ["250 2.1.0", "250 2.1.5", "250 2.1.5", "451 4.3.0"]);
            let reply = first.data(&message("ann@example.org", "", 500, seed)).await;
            assert!(reply.starts_with("250 2.0.0 "), "{reply}");
            assert_eq!(memory.held(1), sched::queue_cost(6, 17));
            let replies = first.transaction("bounce@example.org", &to[..1]).await;
            assert!(replies[1].starts_with("451 4.3.0"), "{replies:?}");

            let replies = second.transaction("bounce@example.net", &to).await;
            let codes: Vec<&str> = replies.iter().map(|r| &r[..9]).collect();
            assert_eq!(codes, ["250 2.1.0", "250 2.1.5", "250 2.1.5", "250 2.1.5"]);
            assert_eq!(memory.held(2), sched::queue_cost(1, 3));
            assert!(second.command("RSET").await.starts_with("250 "));
            assert_eq!(memory.held(2), 0);
            drop((first, second));
            listening.close().await;
            assert_eq!(memory.stats().used, sched::queue_cost(6, 17));
        });
        cluster.stop();
    });
}

async fn refusal(port: u16) -> String {
    let io = TcpStream::connect(SocketAddr::from((HOST, port)))
        .await
        .expect("connect");
    let mut conn = Conn::plain(io);
    let mut seen = Vec::new();
    while matches!(conn.read(&mut seen).await, Ok(n) if n > 0) {}
    String::from_utf8(seen)
        .expect("ascii")
        .trim_end()
        .to_string()
}

async fn listen_mx(
    node: &Node<Idle>,
    seed: u64,
    port: u16,
    loads: usize,
) -> (Listener, Rc<Reports>) {
    let config = SessionConfig::new("mx1.example.net".into());
    listen_mx_with(node, seed, port, loads, (config, Limits::default())).await
}

async fn listen_mx_with(
    node: &Node<Idle>,
    seed: u64,
    port: u16,
    loads: usize,
    (config, limits): (SessionConfig, Limits),
) -> (Listener, Rc<Reports>) {
    let socket = TcpListener::bind(SocketAddr::from((HOST, port)), 64)
        .await
        .expect("bind");
    let reports = Rc::new(Reports::new(loads));
    let listener = listen(
        node.clone(),
        socket,
        acceptor(seed),
        Rc::new(config),
        guard(limits),
        false,
        Some(Rc::clone(&reports)),
    );
    (listener, reports)
}

fn public_id(node: &Node<Idle>, node_id: u32) -> [u8; 16] {
    let id = MessageId {
        node: node_id,
        shard: 0,
        key: 7,
    };
    hidden(node, id.bytes())
}

fn hidden(node: &Node<Idle>, raw: [u8; 16]) -> [u8; 16] {
    Ids::new(&node.ids().expect("ids")).expect("ids").hide(&raw)
}

async fn rcpt(port: u16, tls: &Arc<ClientConfig>, to: &str) -> String {
    let mut smtp = Smtp::connect(port, tls).await;
    assert!(smtp.command("EHLO relay.test").await.starts_with("250 "));
    assert!(smtp.command("MAIL FROM:<>").await.starts_with("250 "));
    let reply = smtp.command(&format!("RCPT TO:<{to}>")).await;
    assert!(smtp.command("QUIT").await.starts_with("221 "));
    reply
}

async fn enable_report_domain(nodes: &[Node<Idle>], tenant: u32, name: &str) {
    let control = control_of(nodes);
    let id = control
        .table()
        .sender(tenant, name)
        .expect("verified domain")
        .id;
    control
        .return_path_set(tenant, id, true)
        .await
        .expect("enable return path");
    until("return path enabled", || {
        nodes.iter().all(|node| {
            node.table()
                .sender(tenant, name)
                .is_some_and(|domain| domain.return_path)
        })
    })
    .await;
}

fn refuses_report_domain(domain: &'static str) {
    let seed = 0;
    let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
    let cluster = started(&driver, 2).expect("start");
    let nodes = cluster.nodes.clone();
    cluster.run(async move {
        timeout(Duration::from_secs(60), async {
            prepare(&nodes).await;
            enable_report_domain(&nodes, 2, "example.net").await;
            let control = control_of(&nodes);
            let other = nodes.iter().find(|n| !n.controls()).expect("second core");
            let keys = control.load_keys(2, 1).await.expect("keys");
            let token = Token::sign(&keys, 0, public_id(control, other.spool().node())).text();
            let (listening, _) = listen_mx(other, seed, MX, LOADS).await;
            let tls = client_config(simulated(seed + 100));
            assert!(other.cached_keys(2, 1).is_none());
            let reply = rcpt(MX, &tls, &format!("b{token}@{domain}")).await;
            assert_eq!(reply, "550 5.1.1 No such recipient");
            assert!(other.cached_keys(2, 1).is_none());
            listening.close().await;
        })
        .await
        .expect("report domain test timed out");
    });
    cluster.stop();
}

#[test]
fn mx_accepts_a_token_for_a_verified_domain_after_the_flag_is_off() {
    let seed = 0;
    let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
    let cluster = started(&driver, 2).expect("start");
    let nodes = cluster.nodes.clone();
    cluster.run(async move {
        timeout(Duration::from_secs(60), async {
            prepare(&nodes).await;
            enable_report_domain(&nodes, 2, "example.net").await;
            let control = control_of(&nodes);
            let other = nodes.iter().find(|n| !n.controls()).expect("second core");
            let keys = control.load_keys(2, 1).await.expect("keys");
            let token = Token::sign(&keys, 0, public_id(control, other.spool().node())).text();
            let id = control
                .table()
                .sender(2, "example.net")
                .expect("verified domain")
                .id;
            control
                .return_path_set(2, id, false)
                .await
                .expect("disable return path");
            until("return path disabled", || {
                nodes.iter().all(|node| {
                    node.table()
                        .sender(2, "example.net")
                        .is_some_and(|domain| !domain.return_path)
                })
            })
            .await;
            let (listening, _) = listen_mx(other, seed, MX, LOADS).await;
            let tls = client_config(simulated(seed + 100));
            assert!(other.cached_keys(2, 1).is_none());
            let reply = rcpt(MX, &tls, &format!("b{token}@bounce.example.net")).await;
            assert!(reply.starts_with("250 "), "{reply}");
            assert!(other.cached_keys(2, 1).is_some());
            listening.close().await;
        })
        .await
        .expect("report domain test timed out");
    });
    cluster.stop();
}

#[test]
fn mx_refuses_a_misspelled_return_path_prefix() {
    refuses_report_domain("bounc.example.net");
}

#[test]
fn mx_refuses_a_valid_token_for_another_tenants_flagged_domain() {
    let seed = 0;
    let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
    let key_settings = RingSettings {
        tenants: 1,
        ..RingSettings::new(1)
    };
    let cluster = started_with_key_settings(&driver, 2, key_settings).expect("start");
    let nodes = cluster.nodes.clone();
    cluster.seen.hold.set(true);
    cluster.run(async move {
        timeout(Duration::from_secs(60), async {
            let tokens = prepare(&nodes).await;
            enable_report_domain(&nodes, 1, "example.org").await;
            let control = control_of(&nodes);
            let dkim = control
                .dkim_new(2, DkimAlg::Ed25519Sha256, "example.net", "e1")
                .await
                .expect("ed25519");
            let domain = control
                .table()
                .sender(2, "example.net")
                .cloned()
                .expect("verified domain");
            control
                .domain_write(Domain {
                    ed25519: dkim.id,
                    ..domain
                })
                .await
                .expect("add signing key");
            enable_report_domain(&nodes, 2, "example.net").await;
            let other = nodes.iter().find(|n| !n.controls()).expect("second core");
            let submission = listen_on(control, seed).await;
            let tls = client_config(simulated(seed + 100));
            let mut smtp = Smtp::connect(SUBMIT, &tls).await;
            assert!(smtp.login(&tokens.second).await.starts_with("235 "));
            let replies = smtp
                .transaction("bounce@example.net", &["a@example.com"])
                .await;
            assert!(replies.iter().all(|r| r.starts_with("250 ")), "{replies:?}");
            let reply = smtp.data(&message("ann@example.net", "", 500, seed)).await;
            assert!(reply.starts_with("250 2.0.0 "), "{reply}");
            let id = opaque_id(control, &reply);
            assert!(control.spool().messages_of(2).contains(&id));
            assert!(smtp.command("QUIT").await.starts_with("221 "));
            submission.close().await;

            let keys = control.load_keys(2, 1).await.expect("keys");
            let token = Token::sign(&keys, 0, hidden(control, id.bytes())).text();
            assert!(other.load_ids().await.is_some());
            let (listening, _) = listen_mx(other, seed, MX, LOADS).await;
            other.load_keys(1, 1).await.expect("evict tenant 2 keys");
            assert!(other.cached_keys(2, 1).is_none());
            let reply = rcpt(MX, &tls, &format!("b{token}@bounce.example.org")).await;
            assert_eq!(reply, "550 5.1.1 No such recipient");
            assert!(other.cached_keys(2, 1).is_none());
            let reply = rcpt(MX, &tls, &format!("b{token}@bounce.example.net")).await;
            assert!(reply.starts_with("250 "), "{reply}");
            assert!(other.cached_keys(2, 1).is_some());
            listening.close().await;
        })
        .await
        .expect("report domain test timed out");
    });
    cluster.stop();
}

#[test]
fn mx_accepts_only_verified_return_path_tokens() {
    check(0..2, |seed| {
        let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
        let cluster = started(&driver, 2).expect("start");
        let nodes = cluster.nodes.clone();
        cluster.run(async move {
            timeout(Duration::from_secs(60), async {
                prepare(&nodes).await;
                enable_report_domain(&nodes, 1, "example.org").await;
                enable_report_domain(&nodes, 2, "example.net").await;
                let control = control_of(&nodes);
                let other = nodes.iter().find(|n| !n.controls()).expect("second core");
                let (listening, reports) = listen_mx(control, seed, MX, LOADS).await;
                let (capped, _) = listen_mx(other, seed, MX + 1, 0).await;
                let tls = client_config(simulated(seed + 100));
                let own = control.spool().node();
                let first = control.load_keys(1, 1).await.expect("keys");
                let second = control.load_keys(2, 1).await.expect("keys");
                let token = Token::sign(&first, 0, public_id(control, own)).text();
                let good = format!("b{token}@bounce.example.org");

                let mut smtp = Smtp::connect(MX, &tls).await;
                assert!(smtp.command("EHLO relay.test").await.starts_with("250 "));
                assert!(
                    smtp.command("AUTH PLAIN AHVzZXIAeA==")
                        .await
                        .starts_with("502 ")
                );
                assert!(smtp.command("MAIL FROM:<>").await.starts_with("250 "));
                let reply = smtp.command(&format!("RCPT TO:<{good}>")).await;
                assert!(reply.starts_with("250 "), "{reply}");
                let reply = smtp.command(&format!("RCPT TO:<{good}>")).await;
                assert!(reply.starts_with("452 4.5.3"), "{reply}");
                let size = usize::try_from(message_limit(control)).expect("fits") * 9 / 10;
                assert!(size > intake::KEEP, "limit {size}");
                let report = vec![b'x'; size * 70 / 72];
                let mut body = b"Subject: report\r\n\r\n".to_vec();
                for line in report.chunks(70) {
                    body.extend_from_slice(line);
                    body.extend_from_slice(b"\r\n");
                }
                let reply = smtp.data(&body).await;
                assert_eq!(reply, "250 2.0.0 OK");
                assert!(smtp.command("QUIT").await.starts_with("221 "));

                let swapped = Token::sign(&second, 0, public_id(control, own)).text();
                let swapped = format!("b{}{}@bounce.example.org", &token[..7], &swapped[7..]);
                let mut flipped = token.clone().into_bytes();
                let last = flipped.len() - 1;
                flipped[last] = if flipped[last] == b'a' { b'b' } else { b'a' };
                let flipped = format!(
                    "b{}@bounce.example.org",
                    String::from_utf8(flipped).expect("ascii")
                );
                let foreign = Token::sign(&first, 0, public_id(control, own + 1)).text();
                let refused = [
                    "postmaster@bounce.example.org".to_owned(),
                    format!("c{token}@bounce.example.org"),
                    format!("b{}@bounce.example.org", &token[1..]),
                    flipped,
                    swapped,
                    format!("b{foreign}@bounce.example.org"),
                ];
                for to in &refused {
                    let reply = rcpt(MX, &tls, to).await;
                    assert!(reply.starts_with("550 5.1.1"), "{to}: {reply}");
                }
                let upper = format!("b{}@BOUNCE.EXAMPLE.ORG", token.to_ascii_uppercase());
                assert!(rcpt(MX, &tls, &upper).await.starts_with("250 "));

                let pending = Token::sign(&second, 0, public_id(control, own)).text();
                assert!(other.load_ids().await.is_some());
                assert!(other.cached_keys(2, 1).is_none());
                let reply = rcpt(MX + 1, &tls, &format!("b{pending}@bounce.example.net")).await;
                assert!(reply.starts_with("451 4.3.2"), "{reply}");

                let mut suspended = tenant(2);
                if let Object::Tenant(t) = &mut suspended {
                    t.state = State::Suspended;
                }
                control.write(suspended).await.expect("suspend");
                until("suspended", || {
                    control
                        .table()
                        .tenant(2)
                        .is_some_and(|t| t.state == State::Suspended)
                })
                .await;
                let reply = rcpt(MX, &tls, &format!("b{pending}@bounce.example.net")).await;
                assert!(reply.starts_with("250 "), "{reply}");

                let stats = reports.stats();
                assert_eq!(stats.accepted, 3, "seed {seed}");
                assert_eq!(stats.refused, 6, "seed {seed}");
                assert_eq!(stats.held, 1, "seed {seed}");
                assert_eq!(listening.ended(End::Io), 0, "seed {seed}");
                listening.close().await;
                capped.close().await;
            })
            .await
            .expect("report domain test timed out");
        });
        cluster.stop();
    });
}

#[test]
fn mx_sessions_have_their_own_limits_and_no_auth_deadline() {
    check(0..2, |seed| {
        let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
        let cluster = started(&driver, 2).expect("start");
        let nodes = cluster.nodes.clone();
        cluster.run(async move {
            timeout(Duration::from_secs(60), async {
                prepare(&nodes).await;
                enable_report_domain(&nodes, 2, "example.net").await;
                let control = control_of(&nodes);
                let mut config = SessionConfig::new("mx1.example.net".into());
                config.auth = Duration::from_secs(1);
                let (listening, reports) =
                    listen_mx_with(control, seed, MX, LOADS, (config, Limits::default())).await;
                let small = Limits {
                    budget: intake::HOLD - 1,
                    ..Limits::default()
                };
                let config = SessionConfig::new("mx1.example.net".into());
                let (tight, _) =
                    listen_mx_with(control, seed, MX + 1, LOADS, (config, small)).await;
                let tls = client_config(simulated(seed + 100));
                let own = control.spool().node();
                let keys = control.load_keys(2, 1).await.expect("keys");
                let token = Token::sign(&keys, 0, public_id(control, own)).text();
                let upper = format!("B{}@bounce.example.net", token.to_ascii_uppercase());

                let mut smtp = Smtp::connect(MX, &tls).await;
                assert!(smtp.command("EHLO relay.test").await.starts_with("250 "));
                sleep(Duration::from_secs(3)).await;
                assert!(smtp.command("NOOP").await.starts_with("250 "));
                assert!(smtp.command("MAIL FROM:<>").await.starts_with("250 "));
                let reply = smtp.command(&format!("RCPT TO:<{upper}>")).await;
                assert!(reply.starts_with("250 "), "{reply}");
                let body = b"Subject: report\r\n\r\nfailed\r\n";
                smtp.send(format!("BDAT {} LAST\r\n", body.len()).as_bytes())
                    .await;
                smtp.send(body).await;
                let reply = smtp.reply().await;
                assert_eq!(reply, "250 2.0.0 OK");
                assert!(smtp.command("QUIT").await.starts_with("221 "));

                let mut raw = MessageId {
                    node: own,
                    shard: 0,
                    key: 7,
                }
                .bytes();
                raw[6] = 1;
                let reserved = Token::sign(&keys, 0, hidden(control, raw)).text();
                let reply = rcpt(MX, &tls, &format!("b{reserved}@bounce.example.net")).await;
                assert!(reply.starts_with("550 5.1.1"), "{reply}");

                let mut smtp = Smtp::connect(MX + 1, &tls).await;
                assert!(smtp.command("EHLO relay.test").await.starts_with("250 "));
                assert!(smtp.command("MAIL FROM:<>").await.starts_with("250 "));
                let reply = smtp
                    .command(&format!("RCPT TO:<b{token}@bounce.example.net>"))
                    .await;
                assert!(reply.starts_with("250 "), "{reply}");
                let reply = smtp.command("DATA").await;
                assert!(reply.starts_with("451 4.3.2"), "{reply}");
                assert!(smtp.command("QUIT").await.starts_with("221 "));

                control.delete_tenant(2).await.expect("delete");
                until("deleting", || {
                    control.table().tenant(2).is_none_or(|t| t.state.deleted())
                })
                .await;
                let reply = rcpt(MX, &tls, &format!("b{token}@bounce.example.net")).await;
                assert!(reply.starts_with("550 5.1.1"), "{reply}");

                let stats = reports.stats();
                assert_eq!((stats.accepted, stats.held), (1, 1), "seed {seed}");
                assert_eq!(listening.ended(End::Timeout), 0, "seed {seed}");
                listening.close().await;
                tight.close().await;
            })
            .await
            .expect("report domain test timed out");
        });
        cluster.stop();
    });
}

const BOUNCE_REPORT: &[u8] = b"From: Mail Delivery System <mailer-daemon@example.com>\r\n\
Subject: Delivery failed\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/report; report-type=delivery-status; boundary=dsn\r\n\
\r\n\
--dsn\r\n\
Content-Type: text/plain\r\n\
\r\n\
Delivery failed.\r\n\
--dsn\r\n\
Content-Type: message/delivery-status\r\n\
\r\n\
Reporting-MTA: dns; mx.example.com\r\n\
\r\n\
Final-Recipient: rfc822; a@example.com\r\n\
Action: failed\r\n\
Status: 5.1.1\r\n\
Diagnostic-Code: smtp; 550 mailbox gone\r\n\
--dsn--\r\n";

async fn report_events(node: &Node<Idle>, id: MessageId) -> Vec<EventRead> {
    let page = node.events(1, None, 10).await.expect("event page");
    assert!(!page.more, "expected all events on one page");
    assert!(
        page.events
            .iter()
            .any(|read| read.event.message == id && read.event.kind == EventKind::Delivered),
        "missing delivery event for {id:?}"
    );
    let reports: Vec<_> = page
        .events
        .into_iter()
        .filter(|read| matches!(read.event.kind, EventKind::Bounced | EventKind::Complained))
        .collect();
    for read in &reports {
        assert_eq!(read.event.message, id);
    }
    reports
}

fn mx_report_cluster(seed: u64) -> Cluster {
    let config = Config {
        wall_start_ms: u64::from(KEY_START_DAY) * sched::DAY + 3_600_000,
        ..Config::default()
    };
    let driver = Rc::new(SimDriver::with_disk(seed, config, created(seed)));
    started(&driver, 2).expect("start")
}

async fn mx_report_source(
    nodes: &[Node<Idle>],
    transport: &Seen,
    seed: u64,
    tls: &Arc<ClientConfig>,
) -> (MessageId, String) {
    let tokens = prepare(nodes).await;
    enable_report_domain(nodes, 1, "example.org").await;
    transport.publics.replace(tokens.publics);
    transport.deliver.set(true);
    transport.record_delivery.set(true);
    let control = control_of(nodes);
    let submission = listen_on(control, seed).await;
    let mut smtp = Smtp::connect(SUBMIT, tls).await;
    assert!(smtp.login(&tokens.first).await.starts_with("235 "));
    let replies = smtp
        .transaction("bounce@example.org", &["a@example.com"])
        .await;
    assert!(replies.iter().all(|r| r.starts_with("250 ")), "{replies:?}");
    let reply = smtp.data(&message("ann@example.org", "", 300, seed)).await;
    let id = opaque_id(control, &reply);
    assert!(smtp.command("QUIT").await.starts_with("221 "));
    submission.close().await;
    until("source message delivered", || {
        transport.delivered.borrow().contains(&id) && stored(nodes).is_empty()
    })
    .await;
    assert_eq!(report_events(control, id).await, [] as [EventRead; 0]);

    let keys = control.load_keys(1, 1).await.expect("keys");
    let token = Token::sign(&keys, 0, hidden(control, id.bytes())).text();
    (id, format!("b{token}@bounce.example.org"))
}

fn mx_report_events(bodies: &'static [&'static [u8]]) -> Vec<Vec<EventRead>> {
    let seed = 0;
    let cluster = mx_report_cluster(seed);
    let nodes = cluster.nodes.clone();
    let transport = Rc::clone(&cluster.seen);
    let events = cluster.run(async move {
        timeout(Duration::from_secs(60), async {
            let tls = client_config(simulated(seed + 100));
            let (id, to) = mx_report_source(&nodes, &transport, seed, &tls).await;
            let control = control_of(&nodes);
            let (listener, _) = listen_mx(control, seed, MX, LOADS).await;
            let mut smtp = Smtp::connect(MX, &tls).await;
            assert!(smtp.command("EHLO relay.test").await.starts_with("250 "));
            let mut events = Vec::new();
            for body in bodies {
                let replies = smtp.transaction("", &[&to]).await;
                assert!(replies.iter().all(|r| r.starts_with("250 ")), "{replies:?}");
                assert_eq!(smtp.data(body).await, "250 2.0.0 OK");
                assert!(stored(&nodes).is_empty());
                events.push(report_events(control, id).await);
            }
            assert!(smtp.command("QUIT").await.starts_with("221 "));
            listener.close().await;
            events
        })
        .await
        .expect("MX report test timed out")
    });
    cluster.stop();
    events
}

#[test]
fn mx_stores_a_bounce_report() {
    let events = mx_report_events(&[BOUNCE_REPORT]);
    assert_eq!(events[0].len(), 1);
    let read = &events[0][0];
    assert_eq!(read.event.kind, EventKind::Bounced);
    assert_eq!(read.event.recipient, 0);
    let body = read.body.as_ref().expect("bounce event body");
    assert_eq!(body.address, b"a@example.com");
    assert_eq!(body.reply, b"550 mailbox gone");
}

#[test]
fn mx_accepts_a_duplicate_report() {
    let events = mx_report_events(&[BOUNCE_REPORT, BOUNCE_REPORT]);
    assert_eq!(events[0].len(), 1);
    assert_eq!(events[0][0].event.kind, EventKind::Bounced);
    assert_eq!(events[1], events[0]);
}

#[test]
fn mx_accepts_a_plain_body_without_storing() {
    let events = mx_report_events(&[b"Subject: Message\r\n\r\nPlain text.\r\n"]);
    assert_eq!(events[0], [] as [EventRead; 0]);
}

#[test]
fn mx_refuses_a_report_when_cached_ids_outlive_the_ring() {
    let seed = 0;
    let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
    let cluster = started(&driver, 2).expect("start");
    let nodes = cluster.nodes.clone();
    let peers = Rc::clone(&cluster.keys);
    let replacement = Rc::clone(&cluster.replacement_vault);
    cluster.run(async move {
        timeout(Duration::from_secs(60), async {
            prepare(&nodes).await;
            enable_report_domain(&nodes, 1, "example.org").await;
            let node = control_of(&nodes);
            let keys = node.load_keys(1, 1).await.expect("keys");
            let token = Token::sign(&keys, 0, public_id(node, node.spool().node())).text();
            let (listener, _) = listen_mx(node, seed, MX, LOADS).await;
            let tls = client_config(simulated(seed + 100));
            let mut smtp = Smtp::connect(MX, &tls).await;
            assert!(smtp.command("EHLO relay.test").await.starts_with("250 "));
            let replies = smtp
                .transaction("", &[&format!("b{token}@bounce.example.org")])
                .await;
            assert!(replies.iter().all(|r| r.starts_with("250 ")), "{replies:?}");

            let dir = Path::new("/replacement-vault");
            let vault = Vault::init(dir, KEY_START_DAY)
                .await
                .expect("replacement vault");
            let audit = Audit::open(dir).await.expect("replacement audit");
            replacement.replace(Some(KeyServer::start(vault, audit, KeySettings::default())));
            for peer in peers.borrow().iter() {
                driver.reset_connection(*peer);
            }
            while node.ids().is_some() {
                let _ = node.load_keys(1, 2).await;
                sleep(Duration::from_millis(100)).await;
            }

            let reply = smtp.data(b"Subject: Report\r\n\r\nPlain text.\r\n").await;
            assert_eq!(reply, "451 4.3.0 Temporary failure");
            listener.close().await;
        })
        .await
        .expect("MX cached ids test timed out");
    });
    cluster.stop();
}

#[test]
fn mx_drops_a_report_for_a_deleted_tenant() {
    let seed = 0;
    let cluster = mx_report_cluster(seed);
    let nodes = cluster.nodes.clone();
    let transport = Rc::clone(&cluster.seen);
    cluster.run(async move {
        timeout(Duration::from_secs(60), async {
            let tls = client_config(simulated(seed + 100));
            let (id, to) = mx_report_source(&nodes, &transport, seed, &tls).await;
            let control = control_of(&nodes);
            let (listener, reports) = listen_mx(control, seed, MX, LOADS).await;
            let mut smtp = Smtp::connect(MX, &tls).await;
            assert!(smtp.command("EHLO relay.test").await.starts_with("250 "));
            let replies = smtp.transaction("", &[&to]).await;
            assert!(replies.iter().all(|r| r.starts_with("250 ")), "{replies:?}");
            assert!(smtp.command("DATA").await.starts_with("354 "));
            smtp.send(BOUNCE_REPORT).await;

            control.delete_tenant(1).await.expect("delete tenant");
            until("tenant deleted", || {
                nodes.iter().all(|node| {
                    node.table()
                        .tenant(1)
                        .is_none_or(|tenant| tenant.state == State::Deleted)
                })
            })
            .await;
            assert_eq!(smtp.command(".").await, "250 2.0.0 OK");
            assert!(smtp.command("QUIT").await.starts_with("221 "));
            listener.close().await;
            let stats = reports.stats();
            assert_eq!((stats.gone, stats.unmatched), (1, 0));

            let owner = nodes
                .iter()
                .find(|node| node.spool().shards().contains(&id.shard))
                .expect("message shard owner");
            let entries = owner
                .spool()
                .changes()
                .scan(
                    id.shard,
                    (sched::KIND_EVENT, KEY_START_DAY),
                    [0; 20]..[0xff; 20],
                    usize::MAX,
                )
                .await
                .expect("event index");
            let kinds: Vec<_> = entries
                .iter()
                .map(|entry| sched::Event::decode(&entry.value).expect("event"))
                .filter(|event| event.message == id)
                .map(|event| event.kind)
                .collect();
            assert_eq!(kinds, [EventKind::Delivered]);
        })
        .await
        .expect("MX deleted tenant test timed out");
    });
    cluster.stop();
}
