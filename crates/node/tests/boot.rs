use std::cell::RefCell;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use intake::Conn;
use keys::{Audit, Server, Settings, Vault};
use node::{Config, Error, Plan, naming, parse, run};
use rt::sim::{Config as SimConfig, Machine, SimDriver, Stalls, check};
use rt::{Buf, JoinHandle, Signal, TcpStream, UnixListener, sleep, spawn, timeout};
use sched::{Answer, Answered, Attempt, Bounced, OwnStats, Transport};
use spool::MessageId;
use store::{Committer, DataFile, Options, SLOT_SIZE, Setup, boot};
use tls::rustls::client::Resumption;
use tls::rustls::pki_types::pem::PemObject;
use tls::rustls::pki_types::{CertificateDer, ServerName};
use tls::rustls::{ClientConfig, ClientConnection, RootCertStore};
use tls::{Certs, Clock as TlsClock, Stream, simulated};

use crate::packets;

pub(crate) const PATH: &str = "/data/store";
pub(crate) const KEYS: &str = "/keys";
const SOCKET: &str = "/run/keys.sock";
pub(crate) const UID: u32 = 1000;
const SHARED: &str = "shared@example.com";
pub(crate) const CORES: u16 = 2;
const SMTP: &str = "10.0.0.1:587";
pub(crate) const API: &str = "127.0.0.1:8080";
const METRICS: &str = "127.0.0.1:9464";
pub(crate) const ADMIN: &str = "/run/admin.sock";
pub(crate) const WAIT: Duration = Duration::from_secs(5);
const STOPS_IN: Duration = Duration::from_secs(30);
pub(crate) const OPTIONS: Options = Options {
    journal_size: 8 * SLOT_SIZE,
    region_size: 8 * SLOT_SIZE,
    region_count: 96,
    shards: 8,
};
const CHAIN: &[u8] = include_bytes!("data/a.pem");
const KEY: &[u8] = include_bytes!("data/a.key");
const CA: &[u8] = include_bytes!("data/ca.pem");

struct Idle;

impl Transport for Idle {
    fn send(&self, _: Attempt) -> impl Future<Output = Vec<Answered>> {
        std::future::ready(Vec::new())
    }
}

struct Refusing;

impl Transport for Refusing {
    fn send(&self, attempt: Attempt) -> impl Future<Output = Vec<Answered>> {
        let refused = attempt.destination.domain.as_ref() == "example.com";
        let answered = attempt.recipients.iter().map(|claimed| Answered {
            recipient: claimed.recipient,
            answer: if refused {
                Answer::Failed
            } else {
                Answer::Delivered
            },
            reply: Vec::new(),
            event: None,
            bounced: refused.then(|| Bounced {
                generation: 1,
                address: recipient(attempt.tenant, claimed.recipient).into(),
            }),
        });
        std::future::ready(answered.collect())
    }
}

pub(crate) struct Keeping;

impl Transport for Keeping {
    async fn send(&self, attempt: Attempt) -> Vec<Answered> {
        if attempt.destination.domain.as_ref() == "example.com" {
            return Refusing.send(attempt).await;
        }
        Vec::new()
    }
}

pub(crate) fn recipient(tenant: u32, n: u32) -> String {
    match n {
        0 => SHARED.to_owned(),
        n => format!("t{tenant}n{n}@example.com"),
    }
}

type Sent = Arc<Mutex<Vec<(MessageId, u32)>>>;

struct Slow {
    begun: Arc<AtomicUsize>,
    sent: Sent,
    held: Duration,
}

impl Transport for Slow {
    async fn send(&self, attempt: Attempt) -> Vec<Answered> {
        let prepared = match attempt.outgoing.prepare().await {
            Ok(prepared) => prepared,
            Err(fault) => return fault.answers(&attempt.recipients),
        };
        if attempt.destination.domain.starts_with("held") {
            sleep(self.held).await;
        }
        let begun = prepared.begin();
        if begun {
            self.begun.fetch_add(1, Ordering::Relaxed);
            sleep(Duration::from_secs(1)).await;
        }
        let answered = attempt.recipients.iter().map(|claimed| {
            if begun {
                let sent = (attempt.message, claimed.recipient);
                self.sent.lock().expect("sent").push(sent);
            }
            Answered {
                recipient: claimed.recipient,
                answer: if begun {
                    Answer::Delivered
                } else {
                    Answer::Later(1_000)
                },
                reply: Vec::new(),
                event: None,
                bounced: None,
            }
        });
        answered.collect()
    }
}

struct Probed {
    calls: Arc<AtomicUsize>,
}

impl Transport for Probed {
    fn send(&self, _: Attempt) -> impl Future<Output = Vec<Answered>> {
        std::future::ready(Vec::new())
    }

    fn probe_own(&self) -> impl Future<Output = OwnStats> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        std::future::ready(OwnStats {
            ipv4_off: false,
            ipv6_off: true,
            unclear: 5,
            partly_refused: 0,
        })
    }
}

fn config(id: u32) -> Config {
    config_with(id, "")
}

pub(crate) fn config_with(id: u32, extra: &str) -> Config {
    let text = format!(
        "[node]\nid = {id}\nname = \"mx1.example.net\"\ncores = {CORES}\nboot_deadline = \"30s\"\n\
         [store]\npath = \"{PATH}\"\n\
         [keys]\nsocket = \"{SOCKET}\"\nserver = {UID}\n\
         [tls]\nchain = \"/etc/a.pem\"\nkey = \"/etc/a.key\"\n\
         [intake]\ndrain = \"2s\"\n\
         [api]\nplain = [\"{API}\"]\ndrain = \"2s\"\n\
         [metrics]\nlisten = [\"{METRICS}\"]\n\
         [dns]\nservers = [\"127.0.0.1\"]\n\
         [[listen]]\naddress = \"{SMTP}\"\n{extra}"
    );
    parse(&text).expect("config")
}

pub(crate) fn created(seed: u64) -> Rc<SimDriver> {
    created_with(seed, SimConfig::default())
}

fn created_with(seed: u64, config: SimConfig) -> Rc<SimDriver> {
    let driver = Rc::new(SimDriver::new(seed, config));
    driver.set_uid(UID);
    let erased: Rc<dyn rt::Driver> = driver.clone();
    rt::Runtime::new(erased).block_on(async {
        DataFile::create(PATH, &OPTIONS).await.expect("create");
    });
    driver
}

fn private(dir: &Path, owner: u32) -> Result<(), String> {
    assert_eq!(owner, UID);
    if dir.starts_with("/open") {
        return Err(format!("{} must have mode 0700", dir.display()));
    }
    Ok(())
}

fn keys_up(machine: &Machine) {
    let (server, listener) = machine.block_on(0, async {
        let dir = Path::new(KEYS);
        let vault = match Vault::open(dir).await {
            Ok(vault) => vault,
            Err(_) => Vault::init(dir, 20_000).await.expect("init"),
        };
        let audit = Audit::open(dir).await.expect("audit");
        let server = Server::start(vault, audit, Settings::default());
        let listener = UnixListener::bind(Path::new(SOCKET)).await.expect("bind");
        (server, listener)
    });
    drop(machine.spawn_on(0, async move {
        server.listen(listener, UID).await;
    }));
}

pub(crate) struct Booted {
    pub(crate) machine: Machine,
    cores: Vec<JoinHandle<Result<(), Error>>>,
    committer: JoinHandle<Committer>,
}

fn booted(driver: &Rc<SimDriver>, config: Config, cores: u16) -> Booted {
    booted_with(driver, config, cores, || Idle)
}

fn probed(driver: &Rc<SimDriver>, config: Config, cores: u16, calls: &Arc<AtomicUsize>) -> Booted {
    let calls = Arc::clone(calls);
    booted_with(driver, config, cores, move || Probed {
        calls: Arc::clone(&calls),
    })
}

pub(crate) fn booted_with<T: Transport + 'static>(
    driver: &Rc<SimDriver>,
    config: Config,
    cores: u16,
    transport: impl Fn() -> T + Clone + Send + 'static,
) -> Booted {
    let machine = Machine::new(Rc::clone(driver), usize::from(CORES) + 1, Stalls::default());
    keys_up(&machine);
    let probe = config.clone();
    let naming = machine
        .block_on(0, async move { naming(&probe).await })
        .expect("naming");
    let setup = Setup {
        cores: config.cores,
        credits: 4,
        reserve: 4,
        flush: 1,
    };
    let store = machine.block_on(0, boot(PATH, setup)).expect("boot");
    let certs = Arc::new(Certs::new(CHAIN, KEY).expect("certs"));
    let plan = Arc::new(
        Plan::new(config, certs, simulated(5), naming, [7; 16])
            .with_engine(UID)
            .with_private(private),
    );
    let mut committer = store.committer;
    if let Some(slab) = plan.metrics().and_then(|board| board.node()) {
        committer.observe(Arc::clone(slab));
    }
    let committer = machine.spawn_on(0, committer.run());
    drop(store.client);
    let cores = store
        .starts
        .into_iter()
        .take(usize::from(cores))
        .map(|start| {
            let plan = Arc::clone(&plan);
            let transport = transport.clone();
            let core = usize::from(start.index()) + 1;
            machine.spawn_on(core, async move {
                let core = start.open().await.map_err(Error::Store)?;
                run(core, plan, transport()).await
            })
        })
        .collect();
    Booted {
        machine,
        cores,
        committer,
    }
}

async fn banner(stream: &TcpStream) -> String {
    let (read, buf) = stream.read(Buf::new(512)).await;
    let read = read.expect("read");
    String::from_utf8_lossy(&buf[..read]).into_owned()
}

fn smtp() -> SocketAddr {
    SMTP.parse().expect("address")
}

async fn health() -> String {
    let stream = TcpStream::connect(API.parse().expect("address"))
        .await
        .expect("connect");
    let request = b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n";
    stream
        .write_all(Buf::from_slice(request))
        .await
        .0
        .expect("write");
    let (read, buf) = stream.read(Buf::new(512)).await;
    let n = read.expect("read");
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

pub(crate) async fn scrape(request: &str) -> String {
    exchange(METRICS, request).await
}

pub(crate) async fn exchange(address: &str, request: &str) -> String {
    let stream = TcpStream::connect(address.parse().expect("address"))
        .await
        .expect("connect");
    stream
        .write_all(Buf::from_slice(request.as_bytes()))
        .await
        .0
        .expect("write");
    let mut out = Vec::new();
    loop {
        let (read, buf) = stream.read(Buf::new(4096)).await;
        let n = read.expect("read");
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    String::from_utf8(out).expect("utf-8")
}

pub(crate) async fn serving() -> TcpStream {
    for _ in 0..600 {
        if let Ok(stream) = TcpStream::connect(smtp()).await {
            return stream;
        }
        sleep(Duration::from_millis(100)).await;
    }
    panic!("never served");
}

pub(crate) fn stopped(driver: &Rc<SimDriver>, node: Booted) {
    let Booted {
        machine,
        cores,
        committer,
    } = node;
    let signals = Rc::clone(driver);
    machine.block_on(0, async move {
        let first = serving().await;
        assert!(banner(&first).await.starts_with("220 "));
        drop(first);
        signals.raise(Signal::Terminate);
        for core in cores {
            core.await.expect("stopped");
        }
        drop(committer.await);
    });
}

#[test]
fn a_node_boots_serves_and_drains_on_sigterm() {
    let driver = created(1);
    let node = booted(&driver, config(7), CORES);
    let signals = Rc::clone(&driver);
    let Booted {
        machine,
        cores,
        committer,
    } = node;
    machine.block_on(0, async move {
        let first = serving().await;
        assert!(banner(&first).await.starts_with("220 mx1.example.net"));
        drop(first);
        assert!(health().await.starts_with("HTTP/1.1 200 OK\r\n"));
        let open = TcpStream::connect(smtp()).await.expect("connect");
        assert!(banner(&open).await.starts_with("220 "));
        let web = TcpStream::connect(API.parse().expect("address"))
            .await
            .expect("connect");
        let asked = rt::now();
        signals.raise(Signal::Terminate);
        assert_eq!(banner(&open).await, "421 4.3.2 Service shutting down\r\n");
        assert_eq!(banner(&open).await, "");
        assert_eq!(banner(&web).await, "");
        for core in cores {
            core.await.expect("stopped");
        }
        let waited = rt::now().saturating_duration_since(asked);
        assert!(waited < Duration::from_secs(1), "{waited:?}");
        drop(committer.await);
        assert!(TcpStream::connect(smtp()).await.is_err());
        assert!(
            TcpStream::connect(API.parse().expect("address"))
                .await
                .is_err()
        );
    });
}

#[test]
fn boot_probes_own_addresses_on_every_core() {
    let driver = created(11);
    let calls = Arc::new(AtomicUsize::new(0));
    let Booted {
        machine,
        cores,
        committer,
    } = probed(&driver, config(7), CORES, &calls);
    let signals = Rc::clone(&driver);
    machine.block_on(0, async move {
        drop(serving().await);
        assert_eq!(calls.load(Ordering::Relaxed), usize::from(CORES));
        signals.raise(Signal::Terminate);
        for core in cores {
            core.await.expect("stopped");
        }
        drop(committer.await);
    });
}

#[test]
fn a_core_that_fails_to_start_fails_the_boot() {
    let driver = created(2);
    stopped(&driver, booted(&driver, config(7), CORES));
    let driver = Rc::new(SimDriver::with_disk(
        3,
        SimConfig::default(),
        driver.crash(),
    ));
    driver.set_uid(UID);
    let Booted {
        machine, mut cores, ..
    } = booted(&driver, config(8), CORES);
    let first = cores.remove(0);
    let failed = machine.block_on(0, first);
    assert!(
        matches!(&failed, Err(Error::Core(_, message)) if message.contains("node id")),
        "{failed:?}"
    );
}

#[test]
fn a_core_that_never_starts_fails_the_boot_at_the_deadline() {
    let driver = created(4);
    let Booted {
        machine, mut cores, ..
    } = booted(&driver, config(7), 1);
    let first = cores.remove(0);
    let (failed, waited) = machine.block_on(0, async move {
        let started = rt::now();
        (first.await, rt::now().saturating_duration_since(started))
    });
    assert!(matches!(failed, Err(Error::Deadline)), "{failed:?}");
    assert!(waited >= Duration::from_secs(29), "{waited:?}");
}

#[test]
fn boot_stops_when_keys_does_not_answer() {
    let driver = created(6);
    let machine = Machine::new(Rc::clone(&driver), 1, Stalls::default());
    let config = config(7);
    let failed = machine.block_on(0, async move {
        timeout(Duration::from_secs(60), naming(&config)).await
    });
    assert!(matches!(failed, Ok(Err(Error::Keys(_)))), "{failed:?}");
}

#[test]
fn a_failed_signal_watch_stops_the_node_with_the_error() {
    let driver = created(8);
    let signals = Rc::clone(&driver);
    let Booted {
        machine,
        cores,
        committer,
    } = booted(&driver, config(7), CORES);
    machine.block_on(0, async move {
        drop(serving().await);
        signals.fail_signals();
        let mut cores = cores.into_iter();
        let first = cores.next().expect("core 0").await;
        assert!(matches!(first, Err(Error::Io(_))), "{first:?}");
        for core in cores {
            core.await.expect("stopped");
        }
        drop(committer.await);
        assert!(TcpStream::connect(smtp()).await.is_err());
        assert!(
            TcpStream::connect(API.parse().expect("address"))
                .await
                .is_err()
        );
    });
}

#[test]
fn a_store_failure_stops_every_core_with_the_error() {
    let driver = created(9);
    let faults = Rc::clone(&driver);
    let extra = format!("[admin]\nsocket = \"{ADMIN}\"\n");
    let Booted {
        machine,
        cores,
        committer,
    } = booted(&driver, config_with(7, &extra), CORES);
    let ended = machine.block_on(0, async move {
        drop(serving().await);
        faults.fail_sync(faults.syncs() + 1);
        let pool = admin::PoolSpec {
            id: 1,
            addresses: vec![("192.0.2.1".parse().expect("ip"), 1)],
        };
        let (code, _) = ask(admin::Request::PoolSet(pool)).await;
        assert_ne!(code, admin::Code::Ok);
        timeout(STOPS_IN, async move {
            let mut cores = cores.into_iter();
            let first = cores.next().expect("core 0").await;
            assert!(
                matches!(first, Err(Error::Store(store::Error::Failed))),
                "{first:?}"
            );
            for core in cores {
                core.await.expect("stopped");
            }
            assert!(committer.await.is_failed());
        })
        .await
    });
    ended.expect("every core stops in time");
}

#[test]
fn a_connection_queued_during_boot_waits_for_every_core() {
    check(0..10, |seed| {
        let slow = SimConfig {
            io_latency: (Duration::from_millis(1), Duration::from_millis(50)),
            ..SimConfig::default()
        };
        let driver = created_with(seed, slow);
        let probe = Rc::clone(&driver);
        let Booted {
            machine,
            cores,
            committer,
        } = booted(&driver, config(7), CORES);
        let machine = Rc::new(machine);
        let threads = Rc::clone(&machine);
        machine.block_on(0, async move {
            while probe.listening(smtp()) == 0 {
                sleep(Duration::from_micros(100)).await;
            }
            assert_eq!(probe.listening(smtp()), 1);
            let held = rt::now();
            threads.pause(1, Duration::from_secs(5));
            while probe.listening(smtp()) < 2 {
                sleep(Duration::from_micros(100)).await;
            }
            let mut served = Vec::new();
            for _ in 0..8 {
                let queued = TcpStream::connect(smtp()).await.expect("connect");
                served.push(spawn(async move {
                    assert!(banner(&queued).await.starts_with("220 mx1.example.net"));
                    rt::now()
                }));
            }
            for at in served {
                assert!(at.await.saturating_duration_since(held) >= Duration::from_secs(5));
            }
            probe.raise(Signal::Terminate);
            for core in cores {
                core.await.expect("stopped");
            }
            drop(committer.await);
        });
    });
}

#[test]
fn metrics_are_served_for_every_core() {
    let driver = created(9);
    let node = booted(
        &driver,
        config_with(7, "[queue]\nmemory = \"64MiB\"\n"),
        CORES,
    );
    let machine = &node.machine;
    machine.block_on(0, async {
        drop(serving().await);
        sleep(Duration::from_secs(2)).await;
        let text = scrape("GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await;
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.contains("bunzzle_queue_memory_limit_bytes{core=\"0\"} 67108864\n"));
        assert!(text.contains("bunzzle_queue_memory_bytes{core=\"0\"} 0\n"));
        assert!(text.contains("bunzzle_queue_over_share_total{core=\"0\"} 0\n"));
        assert!(text.contains("bunzzle_queue_full_total{core=\"0\"} 0\n"));
        assert!(text.contains("Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"));
        for core in 0..CORES {
            assert!(text.contains(&format!("bunzzle_core_up{{core=\"{core}\"}} 1\n")));
            assert!(text.contains(&format!("bunzzle_queue_recipients{{core=\"{core}\"}} 0\n")));
        }
        assert!(text.contains("# TYPE bunzzle_smtp_refused_total counter\n"));
        assert!(text.contains("bunzzle_recipients_delivered_total{core=\"0\"} 0\n"));
        assert!(text.contains("# TYPE bunzzle_paths_down gauge\n"));
        assert!(text.contains("# TYPE bunzzle_store_commit_seconds histogram\n"));
        assert!(text.contains("bunzzle_store_sync_seconds_bucket{le=\"+Inf\"} "));
        assert!(text.contains("bunzzle_store_failed 0\n"));
        assert!(text.contains("bunzzle_store_write_started_seconds 0\n"));
        assert!(!text.contains("store_commits_total{"));
        assert!(!text.contains("# EOF"));

        let open = scrape(
            "GET /metrics HTTP/1.1\r\nHost: x\r\nAccept: application/openmetrics-text;version=1.0.0\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(open.contains("Content-Type: application/openmetrics-text; version=1.0.0; charset=utf-8\r\n"));
        assert!(open.contains("# TYPE bunzzle_smtp_refused counter\n"));
        assert!(open.ends_with("# EOF\n"));

        let head = scrape("HEAD /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await;
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(head.ends_with("\r\n\r\n"));
        let missing = scrape("GET /other HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await;
        assert!(missing.starts_with("HTTP/1.1 404 "));
        let posted = scrape("POST /metrics HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        assert!(posted.starts_with("HTTP/1.1 405 "));
        assert!(posted.contains("Allow: GET, HEAD\r\n"));
        let piped = scrape(
            "GET /metrics HTTP/1.1\r\nHost: x\r\n\r\nGET /metrics HTTP/1.1\r\nHost: x\r\n\r\nGET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(piped.matches("HTTP/1.1 200 OK\r\n").count(), 3);
        assert_eq!(piped.matches("bunzzle_core_up{core=\"0\"} 1\n").count(), 3);
        let broken = scrape("GARBAGE\r\n\r\n").await;
        assert!(broken.starts_with("HTTP/1.1 400 "));
    });
    stopped(&driver, node);
}

#[test]
fn guard_and_webhook_metrics_follow_open_sessions() {
    let driver = created(10);
    let node = booted(&driver, config(7), CORES);
    let machine = &node.machine;
    machine.block_on(0, async {
        let held = serving().await;
        assert!(banner(&held).await.starts_with("220 "));
        sleep(Duration::from_secs(2)).await;
        let text = scrape("GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await;
        let sessions: u64 = text
            .lines()
            .filter_map(|line| line.strip_prefix("bunzzle_guard_sessions{"))
            .filter_map(|rest| rest.split(' ').nth(1)?.parse::<u64>().ok())
            .sum();
        assert_eq!(sessions, 1, "{text}");
        for family in [
            "# TYPE bunzzle_guard_reserved_bytes gauge\n",
            "# TYPE bunzzle_guard_open_limit_total counter\n",
            "# TYPE bunzzle_guard_session_limit_total counter\n",
            "# TYPE bunzzle_guard_over_share_total counter\n",
            "# TYPE bunzzle_webhook_acked_total counter\n",
            "# TYPE bunzzle_webhook_streams gauge\n",
            "# TYPE bunzzle_webhooks_disabled_gone_total counter\n",
        ] {
            assert!(text.contains(family), "{family}");
        }
        drop(held);
        sleep(Duration::from_secs(2)).await;
        let text = scrape("GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await;
        for core in 0..CORES {
            assert!(text.contains(&format!("bunzzle_guard_sessions{{core=\"{core}\"}} 0\n")));
        }
    });
    stopped(&driver, node);
}

#[test]
fn a_connection_over_the_address_limit_is_counted() {
    let driver = created(11);
    let node = booted(&driver, config_with(7, "[guard]\nper_net = 1\n"), CORES);
    let machine = &node.machine;
    machine.block_on(0, async {
        let held = serving().await;
        assert!(banner(&held).await.starts_with("220 "));
        let over = TcpStream::connect(smtp()).await.expect("connect");
        assert!(!banner(&over).await.starts_with("220 "));
        sleep(Duration::from_secs(2)).await;
        let text = scrape("GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await;
        let total = |family: &str| -> u64 {
            text.lines()
                .filter_map(|line| line.strip_prefix(family)?.strip_prefix('{'))
                .filter_map(|rest| rest.split(' ').nth(1)?.parse::<u64>().ok())
                .sum()
        };
        assert_eq!(total("bunzzle_guard_open_limit_total"), 1, "{text}");
        assert_eq!(total("bunzzle_guard_session_limit_total"), 0);
        assert_eq!(total("bunzzle_smtp_refused_total"), 1);
        drop((held, over));
        sleep(Duration::from_secs(2)).await;
    });
    stopped(&driver, node);
}

#[test]
fn key_ring_metrics_count_the_first_key_server_connect() {
    let driver = created(12);
    let node = booted(&driver, config(7), CORES);
    let machine = &node.machine;
    machine.block_on(0, async {
        drop(serving().await);
        let connects = |text: &str| -> u64 {
            text.lines()
                .filter_map(|line| line.strip_prefix("bunzzle_keys_connects_total{"))
                .filter_map(|rest| rest.split(' ').nth(1)?.parse::<u64>().ok())
                .sum()
        };
        let mut text = String::new();
        for _ in 0..60 {
            sleep(Duration::from_secs(10)).await;
            text = scrape("GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await;
            if connects(&text) > 0 {
                break;
            }
        }
        assert!(connects(&text) >= 1, "{text}");
        for core in 0..CORES {
            assert!(text.contains(&format!(
                "bunzzle_keys_refused_total{{core=\"{core}\"}} 0\n"
            )));
            assert!(text.contains(&format!("bunzzle_keys_drops_total{{core=\"{core}\"}} 0\n")));
            assert!(text.contains(&format!(
                "bunzzle_batches_mismatched_total{{core=\"{core}\"}} 0\n"
            )));
        }
        for family in [
            "# TYPE bunzzle_keys_days_behind gauge\n",
            "# TYPE bunzzle_keys_tenant_cache_hits_total counter\n",
            "# TYPE bunzzle_batch_cache_evicted_total counter\n",
            "# TYPE bunzzle_batch_floors_evicted_total counter\n",
        ] {
            assert!(text.contains(family), "{family}");
        }
    });
    stopped(&driver, node);
}

#[test]
fn listed_tenants_get_their_own_series() {
    let driver = created(12);
    let mut settings = config(7);
    settings.metrics.as_mut().expect("metrics").tenants = vec![42, 5];
    let node = booted(&driver, settings, CORES);
    let machine = &node.machine;
    machine.block_on(0, async {
        drop(serving().await);
        sleep(Duration::from_secs(2)).await;
        let text = scrape("GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await;
        assert!(
            text.contains("# TYPE bunzzle_tenant_queue_recipients gauge\n"),
            "{text}"
        );
        assert!(text.contains("# TYPE bunzzle_tenant_messages_accepted_total counter\n"));
        for core in 0..CORES {
            for tenant in [42, 5] {
                let labels = format!("{{core=\"{core}\",tenant=\"{tenant}\"}}");
                assert!(text.contains(&format!("bunzzle_tenant_queue_recipients{labels} 0\n")));
                assert!(text.contains(&format!("bunzzle_tenant_queue_memory_bytes{labels} 0\n")));
                assert!(text.contains(&format!(
                    "bunzzle_tenant_recipients_later_total{labels} 0\n"
                )));
            }
        }
        assert_eq!(
            text.matches("tenant=\"").count(),
            2 * 7 * usize::from(CORES)
        );
    });
    stopped(&driver, node);
}

#[test]
fn queue_memory_is_reported_by_one_core_only() {
    let driver = created(49);
    let mut settings = config_with(7, &format!("[admin]\nsocket = \"{ADMIN}\"\n"));
    settings.metrics.as_mut().expect("metrics").tenants = vec![5];
    let node = booted_with(&driver, settings, CORES, || Keeping);
    node.machine.block_on(0, async {
        drop(serving().await);
        let zone = dns_up().await;
        let pool = admin::PoolSpec {
            id: 1,
            addresses: vec![("192.0.2.1".parse().expect("ip"), 1)],
        };
        let made = ask(admin::Request::PoolSet(pool)).await;
        assert_eq!(made.0, admin::Code::Ok);
        let secret = sender(&zone, 5, "example.org").await;
        let to = ["a@example.net".to_owned(), "b@example.net".to_owned()];
        let reply = post(&secret, "ann@example.org", &to).await;
        assert!(reply.starts_with("HTTP/1.1 200 "), "{reply}");
        sleep(Duration::from_secs(2)).await;
        let text = scrape("GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await;
        let values = |name: &str| -> Vec<u64> {
            let lines = text.lines().filter(|line| line.starts_with(name));
            lines
                .map(|line| {
                    line.rsplit(' ')
                        .next()
                        .expect("value")
                        .parse()
                        .expect("number")
                })
                .collect()
        };
        let mut expected = vec![0; usize::from(CORES)];
        expected[0] = 8_000;
        assert_eq!(values("bunzzle_queue_memory_bytes{"), expected);
        assert_eq!(values("bunzzle_tenant_queue_memory_bytes{"), expected);
        expected[0] = 1 << 30;
        assert_eq!(values("bunzzle_queue_memory_limit_bytes{"), expected);
    });
    stopped(&driver, node);
}

struct Held {
    waiting: Arc<AtomicUsize>,
    go: Arc<AtomicBool>,
}

impl Transport for Held {
    async fn send(&self, attempt: Attempt) -> Vec<Answered> {
        self.waiting.fetch_add(1, Ordering::Relaxed);
        while !self.go.load(Ordering::Relaxed) {
            sleep(Duration::from_millis(1)).await;
        }
        match attempt.outgoing.prepare().await {
            Ok(_) => Vec::new(),
            Err(fault) => fault.answers(&attempt.recipients),
        }
    }
}

#[test]
fn signing_is_reported_by_one_core_only() {
    const MESSAGES: usize = 12;
    let values = |text: &str| {
        ["places", "waiting", "waited_total", "given_up_total"].map(|name| {
            let name = format!("bunzzle_signing_{name}{{");
            let lines = text.lines().filter(|line| line.starts_with(&name));
            lines
                .map(|line| line.rsplit(' ').next().expect("value"))
                .map(|value| value.parse().expect("number"))
                .collect::<Vec<usize>>()
        })
    };
    let on_first = |value| {
        let mut cores = vec![0; usize::from(CORES)];
        cores[0] = value;
        cores
    };
    let get = "GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let driver = created(50);
    let (waiting, go) = (Arc::<AtomicUsize>::default(), Arc::<AtomicBool>::default());
    let held = (Arc::clone(&waiting), Arc::clone(&go));
    let extra = format!("[admin]\nsocket = \"{ADMIN}\"\n");
    let node = booted_with(&driver, config_with(7, &extra), CORES, move || Held {
        waiting: Arc::clone(&held.0),
        go: Arc::clone(&held.1),
    });
    let idle = node.machine.block_on(0, async move {
        drop(serving().await);
        let zone = dns_up().await;
        let pool = admin::PoolSpec {
            id: 1,
            addresses: vec![("192.0.2.1".parse().expect("ip"), 1)],
        };
        let made = ask(admin::Request::PoolSet(pool)).await;
        assert_eq!(made.0, admin::Code::Ok);
        let secret = sender(&zone, 5, "example.org").await;
        for n in 0..MESSAGES {
            let reply = post(&secret, "ann@example.org", &[format!("a@held{n}.example")]).await;
            assert!(reply.starts_with("HTTP/1.1 200 "), "{reply}");
        }
        while waiting.load(Ordering::Relaxed) < MESSAGES {
            sleep(Duration::from_millis(1)).await;
        }
        sleep(Duration::from_secs(2)).await;
        scrape(get).await
    });
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    assert_eq!(values(&idle), [3 * threads, 0, 0, 0].map(on_first));
    node.machine.pause(0, Duration::from_secs(5));
    go.store(true, Ordering::Relaxed);
    let full = node.machine.block_on(1, async move {
        sleep(Duration::from_millis(1_500)).await;
        scrape(get).await
    });
    let waiting = values(&full)[1][0];
    assert!((1..=MESSAGES - 4).contains(&waiting), "{waiting} waiting");
    assert_eq!(values(&full), [4, waiting, waiting, 0].map(on_first));
    stopped(&driver, node);
}

#[test]
fn unlisted_tenants_add_no_series() {
    let driver = created(13);
    let node = booted(&driver, config(7), CORES);
    let machine = &node.machine;
    machine.block_on(0, async {
        drop(serving().await);
        sleep(Duration::from_secs(2)).await;
        let text = scrape("GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await;
        assert!(text.contains("bunzzle_core_up{core=\"0\"} 1\n"), "{text}");
        assert!(!text.contains("bunzzle_tenant_"));
    });
    stopped(&driver, node);
}

#[test]
fn a_silent_metrics_client_is_dropped() {
    let driver = created(10);
    let node = booted(&driver, config(7), CORES);
    let machine = &node.machine;
    machine.block_on(0, async {
        drop(serving().await);
        let stream = TcpStream::connect(METRICS.parse().expect("address"))
            .await
            .expect("connect");
        let started = rt::now();
        let (read, _) = stream.read(Buf::new(64)).await;
        assert_eq!(read.expect("read"), 0);
        let waited = rt::now().saturating_duration_since(started);
        assert!(waited >= Duration::from_secs(10) && waited < Duration::from_secs(12));
    });
    stopped(&driver, node);
}

#[test]
fn the_admin_socket_answers_status_on_the_control_core() {
    let driver = created(21);
    let extra = format!("[admin]\nsocket = \"{ADMIN}\"\n");
    let node = booted(&driver, config_with(7, &extra), CORES);
    let control = Rc::clone(&driver);
    node.machine.block_on(0, async move {
        drop(serving().await);
        let socket = Path::new(ADMIN);
        let reply = admin::call(socket, UID, &admin::Request::Status, WAIT)
            .await
            .expect("status");
        assert_eq!(reply.code, admin::Code::Ok);
        assert!(
            reply.text.starts_with("node 7\ncores 2\ncontrol version "),
            "{}",
            reply.text
        );
        control.set_uid(UID + 1);
        assert!(
            admin::call(socket, UID, &admin::Request::Status, WAIT)
                .await
                .is_err()
        );
        control.set_uid(UID);
    });
    stopped(&driver, node);
    let machine = Machine::new(Rc::clone(&driver), 1, Stalls::default());
    machine.block_on(0, async {
        let refused = rt::UnixStream::connect(Path::new(ADMIN)).await;
        assert!(refused.is_err());
    });
}

pub(crate) async fn ask(request: admin::Request) -> (admin::Code, String) {
    let reply = admin::call(Path::new(ADMIN), UID, &request, WAIT)
        .await
        .expect("reply");
    (reply.code, reply.text)
}

pub(crate) fn tenant(id: u32, pools: &[u32]) -> admin::Request {
    admin::Request::TenantCreate(admin::TenantSpec {
        id,
        pools: pools.to_vec(),
        queued: 100,
        ..admin::TenantSpec::default()
    })
}

fn tls_client() -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(CA).expect("ca"))
        .expect("root");
    let mut config = ClientConfig::builder_with_provider(simulated(105))
        .with_protocol_versions(&[&tls::rustls::version::TLS13])
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.resumption = Resumption::disabled();
    config.time_provider = Arc::new(TlsClock);
    Arc::new(config)
}

async fn handshake(io: TcpStream, tls: &Arc<ClientConfig>) -> Stream {
    let name = ServerName::try_from("mail.test").expect("name");
    let conn = ClientConnection::new(Arc::clone(tls), name).expect("client");
    let mut stream = Stream::new(io, conn.into());
    stream.handshake().await.expect("handshake");
    stream
}

struct Smtp {
    conn: Conn,
    input: Vec<u8>,
    tls: Arc<ClientConfig>,
}

impl Smtp {
    async fn connect(tls: &Arc<ClientConfig>) -> Self {
        let io = TcpStream::connect(smtp()).await.expect("connect");
        let mut smtp = Self {
            conn: Conn::plain(io),
            input: Vec::new(),
            tls: Arc::clone(tls),
        };
        assert!(smtp.reply().await.starts_with("220 "));
        smtp
    }

    async fn send(&mut self, data: &[u8]) {
        self.conn.write_all(data).await.expect("write");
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
            match self.conn.read(&mut more).await {
                Ok(0) | Err(_) => return String::new(),
                Ok(_) => self.input.extend_from_slice(&more),
            }
        }
    }

    async fn command(&mut self, line: &str) -> String {
        self.send(format!("{line}\r\n").as_bytes()).await;
        self.reply().await
    }

    async fn login(mut self, token: &str) -> String {
        assert!(self.command("EHLO client.test").await.starts_with("250 "));
        assert!(self.command("STARTTLS").await.starts_with("220 "));
        let Conn::Plain { io, .. } = self.conn else {
            unreachable!()
        };
        self.conn = Conn::tls(handshake(io, &self.tls).await);
        assert!(self.command("EHLO client.test").await.starts_with("250 "));
        let mut plain = vec![0];
        plain.extend_from_slice(b"user\0");
        plain.extend_from_slice(token.as_bytes());
        self.command(&format!("AUTH PLAIN {}", dkim::base64::encode(&plain)))
            .await
    }
}

async fn unknown_queues() {
    use admin::Code::{NotFound, Ok};
    use admin::Request::{QueueList, QueueRebind, QueueRetry};
    assert_eq!(
        ask(QueueList { tenant: 5, from: 0 }).await,
        (Ok, String::new())
    );
    assert_eq!(
        ask(QueueList { tenant: 7, from: 0 }).await,
        (NotFound, "tenant 7 not found".into())
    );
    assert_eq!(
        ask(QueueRetry {
            tenant: 5,
            queue: 1
        })
        .await,
        (NotFound, "queue 1 of tenant 5 not found".into())
    );
    let rebind = QueueRebind {
        tenant: 5,
        queue: 1,
        pool: 1,
    };
    assert_eq!(ask(rebind).await.0, NotFound);
}

#[test]
fn admin_creates_lists_and_revokes_keys() {
    use admin::Code::{NotFound, Ok, Refused};
    use admin::Request::{KeyCreate, KeyList, KeyRevoke, PoolSet, TenantResume, TenantSuspend};
    let driver = created(23);
    let extra = format!("[admin]\nsocket = \"{ADMIN}\"\n");
    let node = booted(&driver, config_with(7, &extra), CORES);
    node.machine.block_on(0, async move {
        drop(serving().await);
        let key = |tenant, smtp, api, hooks, pool| KeyCreate {
            tenant,
            smtp,
            api,
            hooks,
            pool,
        };
        assert_eq!(
            ask(key(7, true, false, false, 0)).await,
            (NotFound, "tenant 7 not found".into())
        );
        assert_eq!(
            ask(KeyList { tenant: 7, from: 0 }).await,
            (NotFound, "tenant 7 not found".into())
        );
        assert_eq!(
            ask(KeyRevoke { tenant: 7, id: 1 }).await,
            (NotFound, "tenant 7 not found".into())
        );

        let pool = admin::PoolSpec {
            id: 1,
            addresses: vec![("192.0.2.1".parse().expect("ip"), 1)],
        };
        assert_eq!(ask(PoolSet(pool)).await.0, Ok);
        assert_eq!(ask(tenant(5, &[1])).await.0, Ok);
        assert_eq!(ask(tenant(6, &[1])).await.0, Ok);
        assert_eq!(ask(TenantSuspend(5)).await.0, Ok);
        assert_eq!(
            ask(key(5, true, false, false, 1)).await,
            (Refused, "tenant 5 is not active".into())
        );
        assert_eq!(ask(TenantResume(5)).await.0, Ok);
        assert_eq!(
            ask(key(5, false, false, false, 0)).await,
            (Refused, "invalid scopes".into())
        );
        assert_eq!(
            ask(key(5, false, false, true, 1)).await,
            (Refused, "invalid scopes".into())
        );
        assert_eq!(
            ask(key(5, true, false, false, 2)).await,
            (Refused, "invalid pool".into())
        );

        let (code, text) = ask(key(5, true, true, false, 1)).await;
        assert_eq!(code, Ok);
        let secret = text
            .strip_prefix("key 1 secret ")
            .and_then(|text| text.strip_suffix('\n'))
            .expect("create reply");
        assert!(secret.starts_with("bz_"));
        assert_eq!(
            ask(KeyList { tenant: 5, from: 0 }).await,
            (Ok, "key 1 scopes smtp,api pool 1 generation 1\n".into())
        );

        assert_eq!(ask(key(6, false, false, true, 0)).await.0, Ok);
        assert_eq!(
            ask(KeyRevoke { tenant: 5, id: 2 }).await,
            (NotFound, "key 2 of tenant 5 not found".into())
        );
        assert_eq!(ask(KeyRevoke { tenant: 5, id: 1 }).await.0, Ok);
        assert_eq!(
            ask(KeyList { tenant: 5, from: 0 }).await,
            (Ok, String::new())
        );
        assert_eq!(
            ask(KeyRevoke { tenant: 5, id: 1 }).await,
            (NotFound, "key 1 of tenant 5 not found".into())
        );
        assert_eq!(
            ask(KeyList { tenant: 6, from: 0 }).await,
            (Ok, "key 2 scopes hooks pool 0 generation 1\n".into())
        );
    });
    stopped(&driver, node);
}

#[test]
fn an_admin_key_signs_in_until_revoked() {
    use admin::Code::Ok;
    use admin::Request::{KeyCreate, KeyRevoke, PoolSet};
    let driver = created(26);
    let extra = format!("[admin]\nsocket = \"{ADMIN}\"\n");
    let node = booted(&driver, config_with(7, &extra), CORES);
    node.machine.block_on(0, async move {
        drop(serving().await);
        let pool = admin::PoolSpec {
            id: 1,
            addresses: vec![("192.0.2.1".parse().expect("ip"), 1)],
        };
        assert_eq!(ask(PoolSet(pool)).await.0, Ok);
        assert_eq!(ask(tenant(5, &[1])).await.0, Ok);
        let key = |smtp, hooks, pool| KeyCreate {
            tenant: 5,
            smtp,
            api: false,
            hooks,
            pool,
        };
        let secret_of = |id: u32, text: String| {
            text.strip_prefix(&format!("key {id} secret "))
                .and_then(|text| text.strip_suffix('\n'))
                .expect("create reply")
                .to_owned()
        };
        let (code, text) = ask(key(true, false, 1)).await;
        assert_eq!(code, Ok);
        let secret = secret_of(1, text);
        assert!(secret.starts_with("bz_"));
        let tls = tls_client();

        let reply = Smtp::connect(&tls).await.login(&secret).await;
        assert!(reply.starts_with("235 "), "{reply}");

        let (code, text) = ask(key(false, true, 0)).await;
        assert_eq!(code, Ok);
        let hooks_only = secret_of(2, text);
        let reply = Smtp::connect(&tls).await.login(&hooks_only).await;
        assert!(reply.starts_with("535 "), "{reply}");

        assert_eq!(ask(KeyRevoke { tenant: 5, id: 1 }).await.0, Ok);
        let reply = Smtp::connect(&tls).await.login(&secret).await;
        assert!(reply.starts_with("535 "), "{reply}");
    });
    stopped(&driver, node);
}

#[test]
fn key_list_pages_by_bytes() {
    use admin::Code::Ok;
    use admin::Request::{KeyCreate, KeyList, PoolSet};
    const TOTAL: u32 = 1700;
    let driver = created(27);
    let extra = format!("[admin]\nsocket = \"{ADMIN}\"\n");
    let node = booted(&driver, config_with(7, &extra), CORES);
    node.machine.block_on(0, async move {
        drop(serving().await);
        let pool = admin::PoolSpec {
            id: 1,
            addresses: vec![("192.0.2.1".parse().expect("ip"), 1)],
        };
        assert_eq!(ask(PoolSet(pool)).await.0, Ok);
        assert_eq!(ask(tenant(5, &[1])).await.0, Ok);
        for _ in 0..TOTAL {
            let key = KeyCreate {
                tenant: 5,
                smtp: true,
                api: false,
                hooks: false,
                pool: 1,
            };
            assert_eq!(ask(key).await.0, Ok);
        }
        let ids = |page: &str| -> Vec<u32> {
            page.lines()
                .filter_map(|line| line.strip_prefix("key "))
                .map(|rest| {
                    rest.split(' ')
                        .next()
                        .and_then(|id| id.parse().ok())
                        .expect("key id")
                })
                .collect()
        };
        let first = ask(KeyList { tenant: 5, from: 0 }).await.1;
        let more = first.lines().last().expect("page");
        let from: u32 = more
            .strip_prefix("more from ")
            .expect("paged")
            .parse()
            .expect("id");
        let head = ids(&first);
        assert_eq!(head.len() + 1, usize::try_from(from).expect("fits"));
        let second = ask(KeyList { tenant: 5, from }).await.1;
        assert!(!second.contains("more from"), "{second}");
        let mut listed = head;
        listed.extend(ids(&second));
        let expected: Vec<u32> = (1..=TOTAL).collect();
        assert_eq!(listed, expected);
    });
    stopped(&driver, node);
}

#[test]
fn admin_creates_suspends_and_resumes_tenants() {
    use admin::Code::{NotFound, Ok, Refused};
    use admin::Request::{PoolList, PoolSet, TenantList, TenantResume, TenantSuspend};
    let driver = created(22);
    let extra = format!("[admin]\nsocket = \"{ADMIN}\"\n");
    let node = booted(&driver, config_with(7, &extra), CORES);
    node.machine.block_on(0, async move {
        drop(serving().await);
        let (code, text) = ask(tenant(5, &[1])).await;
        assert_eq!((code, text.as_str()), (NotFound, "pool 1 not found"));
        let pool = admin::PoolSpec {
            id: 1,
            addresses: vec![("192.0.2.1".parse().expect("ip"), 1)],
        };
        assert_eq!(ask(PoolSet(pool)).await.0, Ok);
        let bad = admin::PoolSpec {
            id: 2,
            addresses: vec![("192.0.2.2".parse().expect("ip"), 0)],
        };
        assert_eq!(ask(PoolSet(bad)).await, (Refused, "invalid addresses".into()));
        let twice = admin::PoolSpec {
            id: 2,
            addresses: vec![
                ("192.0.2.2".parse().expect("ip"), 1),
                ("::ffff:192.0.2.2".parse().expect("ip"), 1),
            ],
        };
        assert_eq!(ask(PoolSet(twice)).await, (Refused, "invalid addresses".into()));
        let unspecified = admin::PoolSpec {
            id: 2,
            addresses: vec![("::".parse().expect("ip"), 1)],
        };
        assert_eq!(ask(PoolSet(unspecified)).await.0, Refused);
        let mapped = admin::PoolSpec {
            id: 2,
            addresses: vec![("::ffff:192.0.2.3".parse().expect("ip"), 2)],
        };
        assert_eq!(ask(PoolSet(mapped)).await.0, Ok);
        assert_eq!(
            ask(PoolList(0)).await.1,
            "pool 1 addresses 192.0.2.1=1\npool 2 addresses 192.0.2.3=2\n"
        );
        assert_eq!(ask(PoolList(2)).await.1, "pool 2 addresses 192.0.2.3=2\n");

        assert_eq!(ask(tenant(5, &[1])).await.0, Ok);
        assert_eq!(ask(tenant(6, &[1])).await.0, Ok);
        assert_eq!(
            ask(tenant(5, &[1])).await,
            (Ok, "tenant 5 exists with this spec".into())
        );
        assert_eq!(ask(tenant(5, &[2])).await, (Refused, "tenant 5 exists".into()));
        assert_eq!(ask(tenant(8, &[1, 1])).await, (Refused, "invalid pools".into()));
        assert_eq!(ask(tenant(0, &[1])).await, (Refused, "invalid tenant id".into()));
        assert_eq!(ask(tenant(9, &[])).await, (Refused, "invalid pools".into()));

        assert_eq!(ask(TenantSuspend(5)).await.0, Ok);
        let listed = ask(TenantList(0)).await.1;
        assert_eq!(
            listed,
            "tenant 5 suspended generation 1 pools 1 default 1 connections 0 queued 100 rate 0 burst 0\n\
             tenant 6 active generation 1 pools 1 default 1 connections 0 queued 100 rate 0 burst 0\n"
        );
        assert_eq!(ask(TenantSuspend(5)).await, (Ok, "tenant 5 already suspended".into()));
        assert_eq!(ask(TenantResume(6)).await, (Ok, "tenant 6 already active".into()));
        assert_eq!(ask(TenantSuspend(7)).await, (NotFound, "tenant 7 not found".into()));
        assert_eq!(ask(TenantResume(7)).await, (NotFound, "tenant 7 not found".into()));
        assert_eq!(ask(TenantResume(5)).await.0, Ok);
        assert!(ask(TenantList(0)).await.1.starts_with("tenant 5 active generation 1"));
        assert!(ask(TenantList(6)).await.1.starts_with("tenant 6 active generation 1"));
        unknown_queues().await;
        assert_eq!(ask(TenantSuspend(6)).await.0, Ok);
    });
    stopped(&driver, node);

    let node = booted(&driver, config_with(7, &extra), CORES);
    node.machine.block_on(0, async move {
        drop(serving().await);
        assert_eq!(
            ask(TenantList(0)).await.1,
            "tenant 5 active generation 1 pools 1 default 1 connections 0 queued 100 rate 0 burst 0\n\
             tenant 6 suspended generation 1 pools 1 default 1 connections 0 queued 100 rate 0 burst 0\n"
        );
        assert_eq!(
            ask(PoolList(0)).await.1,
            "pool 1 addresses 192.0.2.1=1\npool 2 addresses 192.0.2.3=2\n"
        );
    });
    stopped(&driver, node);

    let machine = Machine::new(Rc::clone(&driver), 1, Stalls::default());
    machine.block_on(0, async {
        let vault = Vault::open(Path::new(KEYS)).await.expect("vault");
        let mut tenants: Vec<u32> = vault.listed().iter().map(|l| l.tenant).collect();
        tenants.sort_unstable();
        assert_eq!(tenants, [5, 6]);
    });
}

#[test]
fn admin_lists_and_pauses_sites() {
    use admin::Code::{Ok, Refused};
    use admin::Request::{SiteList, SitePause, SiteResume};
    let driver = created(25);
    let extra = format!("[admin]\nsocket = \"{ADMIN}\"\n");
    let node = booted(&driver, config_with(7, &extra), CORES);
    node.machine.block_on(0, async move {
        drop(serving().await);
        assert_eq!(ask(SiteList { from: None }).await, (Ok, String::new()));
        let egress = "192.0.2.1".parse().expect("ip");
        let site = || "example.com".to_owned();
        assert_eq!(
            ask(SitePause {
                egress,
                site: site()
            })
            .await,
            (Refused, "site control is off".into())
        );
        assert_eq!(
            ask(SiteResume {
                egress,
                site: site()
            })
            .await,
            (Refused, "site control is off".into())
        );
    });
    stopped(&driver, node);
}

#[test]
fn the_admin_simulation_runs_every_command_and_stops() {
    use admin::Code::{NotFound, Ok};
    use admin::Request::{
        KeyCreate, KeyList, KeyRevoke, PoolList, PoolSet, QueueList, QueueRebind, QueueRetry,
        Status, TenantList, TenantResume, TenantSuspend,
    };
    let driver = created(24);
    let extra = format!("[admin]\nsocket = \"{ADMIN}\"\n");
    let node = booted(&driver, config_with(7, &extra), CORES);
    let machine = &node.machine;
    machine.block_on(0, async {
        drop(serving().await);
        assert_eq!(ask(Status).await.0, Ok);
        let pool = admin::PoolSpec {
            id: 1,
            addresses: vec![("192.0.2.1".parse().expect("ip"), 1)],
        };
        assert_eq!(ask(PoolSet(pool)).await.0, Ok);
        assert_eq!(ask(PoolList(0)).await.0, Ok);
        assert_eq!(ask(tenant(5, &[1])).await.0, Ok);
        assert_eq!(ask(TenantList(0)).await.0, Ok);
        assert_eq!(ask(TenantSuspend(5)).await.0, Ok);
        assert_eq!(ask(TenantResume(5)).await.0, Ok);
        let key = KeyCreate {
            tenant: 5,
            smtp: true,
            api: false,
            hooks: false,
            pool: 1,
        };
        assert_eq!(ask(key).await.0, Ok);
        assert_eq!(ask(KeyList { tenant: 5, from: 0 }).await.0, Ok);
        assert_eq!(ask(KeyRevoke { tenant: 5, id: 1 }).await.0, Ok);
        assert_eq!(ask(QueueList { tenant: 5, from: 0 }).await.0, Ok);
        assert_eq!(
            ask(QueueRetry {
                tenant: 5,
                queue: 1
            })
            .await
            .0,
            NotFound
        );
        let rebind = QueueRebind {
            tenant: 5,
            queue: 1,
            pool: 1,
        };
        assert_eq!(ask(rebind).await.0, NotFound);

        sleep(Duration::from_secs(2)).await;
        let text = scrape("GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await;
        let total = |family: &str| -> u64 {
            text.lines()
                .filter_map(|line| line.strip_prefix(family)?.strip_prefix('{'))
                .filter_map(|rest| rest.split(' ').nth(1)?.parse::<u64>().ok())
                .sum()
        };
        assert_eq!(total("bunzzle_admin_requests_total"), 13, "{text}");
        assert_eq!(total("bunzzle_admin_requests_malformed_total"), 0);
        assert_eq!(total("bunzzle_admin_connections_accepted_total"), 13);
        assert_eq!(total("bunzzle_admin_connections_refused_total"), 0);
        assert_eq!(total("bunzzle_admin_connections_full_total"), 0);
    });
    stopped(&driver, node);
    let machine = Machine::new(Rc::clone(&driver), 1, Stalls::default());
    machine.block_on(0, async {
        let refused = rt::UnixStream::connect(Path::new(ADMIN)).await;
        assert!(refused.is_err());
    });
}

pub(crate) type Zone = Rc<RefCell<BTreeMap<Vec<u8>, Vec<Vec<u8>>>>>;

type Others = Rc<RefCell<Vec<packets::Rr>>>;

fn chain(others: &[packets::Rr], owner: &[u8], kind: &[u8]) -> Vec<packets::Rr> {
    const CNAME: u16 = 5;
    let of = |owner: &[u8], kind: u16| {
        let found = others
            .iter()
            .filter(|rr| rr.owner == owner && rr.kind == kind);
        found.cloned().collect::<Vec<_>>()
    };
    let kind = u16::from_be_bytes([kind[0], kind[1]]);
    let mut out = of(owner, CNAME);
    let target = out.first().map_or(owner, |rr| &rr.data).to_vec();
    out.extend(of(&target, kind));
    out
}

pub(crate) async fn dns_up() -> Zone {
    dns_with(Others::default()).await
}

async fn dns_with(others: Others) -> Zone {
    let zone = Zone::default();
    let records = Rc::clone(&zone);
    let socket = rt::UdpSocket::bind("127.0.0.1:53".parse().expect("address"))
        .await
        .expect("bind DNS");
    drop(spawn(async move {
        loop {
            let (got, query) = socket.recv_from(Buf::new(512)).await;
            let Ok((_, from)) = got else {
                return;
            };
            let end = packets::question_end(&query);
            let owner = query[12..end - 4].to_vec();
            let mut answers: Vec<packets::Rr> = records
                .borrow()
                .get(&owner)
                .into_iter()
                .flatten()
                .map(|text| packets::Rr {
                    owner: owner.clone(),
                    kind: dns::Type::Txt.code(),
                    ttl: 300,
                    data: text
                        .chunks(200)
                        .flat_map(|part| {
                            let len = u8::try_from(part.len()).expect("short");
                            std::iter::once(len).chain(part.iter().copied())
                        })
                        .collect(),
                })
                .collect();
            let kind = &query[end - 4..end - 2];
            answers.extend(chain(&others.borrow(), &owner, kind));
            let packet = packets::reply(&query, 0, &answers, &[]);
            let _ = socket.send_to(Buf::from_slice(&packet), from).await;
        }
    }));
    zone
}

fn record_of(line: &str) -> (Vec<u8>, Vec<u8>) {
    let (name, text) = line.split_once(" IN TXT ").expect("record");
    let text: Vec<u8> = text
        .split('"')
        .skip(1)
        .step_by(2)
        .inspect(|part| assert!(part.len() <= 255))
        .flat_map(str::bytes)
        .collect();
    (packets::wire(name), text)
}

#[test]
fn admin_adds_and_verifies_domains_of_one_tenant() {
    use admin::Code::{NotFound, Ok, Refused};
    use admin::Request::{DomainAdd, DomainList, DomainVerify, PoolSet, TenantSuspend};
    let driver = created(41);
    let extra = format!("[admin]\nsocket = \"{ADMIN}\"\n");
    let node = booted(&driver, config_with(7, &extra), CORES);
    node.machine.block_on(0, async move {
        drop(serving().await);
        let zone = dns_up().await;
        let add = |tenant, name: &str| DomainAdd {
            tenant,
            name: name.into(),
        };
        let verify = |tenant| DomainVerify {
            tenant,
            name: "Example.com".into(),
        };
        assert_eq!(ask(add(5, "example.com")).await.0, NotFound);
        let pool = admin::PoolSpec {
            id: 1,
            addresses: vec![("192.0.2.1".parse().expect("ip"), 1)],
        };
        assert_eq!(ask(PoolSet(pool)).await.0, Ok);
        assert_eq!(ask(tenant(5, &[1])).await.0, Ok);
        assert_eq!(ask(tenant(6, &[1])).await.0, Ok);
        let long = format!("{}com", "abcdefghi.".repeat(24));
        for bad in ["com", "co.uk", "a..com", "münchen.de", "-a.com", &long] {
            assert_eq!(ask(add(5, bad)).await.0, Refused, "{bad}");
        }

        let (code, added) = ask(add(5, "Example.COM")).await;
        assert_eq!(code, Ok);
        let lines: Vec<&str> = added.lines().collect();
        assert_eq!(lines[0], "domain 1 example.com unverified");
        assert_eq!(lines.len(), 3);
        assert!(lines[1].contains("v=DKIM1; k=rsa; p="));
        assert!(lines[2].contains("v=DKIM1; k=ed25519; p="));
        assert_eq!(ask(add(5, "example.com")).await, (Ok, added.clone()));

        assert_eq!(ask(verify(6)).await.0, NotFound);
        let empty = ask(DomainList { tenant: 6, from: 0 }).await;
        assert_eq!(empty, (Ok, String::new()));

        let (code, text) = ask(verify(5)).await;
        assert_eq!(code, Refused);
        assert!(text.contains(lines[1]) && text.contains(lines[2]), "{text}");
        let (rsa, rsa_text) = record_of(lines[1]);
        zone.borrow_mut().insert(rsa, vec![rsa_text.clone()]);
        let (code, text) = ask(verify(5)).await;
        assert_eq!(code, Refused);
        assert!(
            !text.contains(lines[1]) && text.contains(lines[2]),
            "{text}"
        );
        let (ed25519, ed25519_text) = record_of(lines[2]);
        zone.borrow_mut().insert(ed25519.clone(), vec![rsa_text]);
        assert_eq!(ask(verify(5)).await.0, Refused);

        let (code, other) = ask(add(6, "example.com")).await;
        assert_eq!(code, Ok);
        zone.borrow_mut().insert(
            ed25519.clone(),
            vec![b"other".to_vec(), ed25519_text.clone()],
        );
        let (code, text) = ask(verify(6)).await;
        assert_eq!(code, Refused);
        assert!(other.lines().skip(1).all(|line| text.contains(line)));

        let (code, text) = ask(verify(5)).await;
        assert_eq!(code, Refused);
        assert!(
            !text.contains(lines[1]) && text.contains(lines[2]),
            "{text}"
        );
        zone.borrow_mut().insert(ed25519, vec![ed25519_text]);
        let verified = "domain 1 example.com verified\n".to_owned();
        assert_eq!(ask(verify(5)).await, (Ok, verified.clone()));
        assert_eq!(ask(DomainList { tenant: 5, from: 0 }).await, (Ok, verified));
        assert_eq!(
            ask(DomainList { tenant: 6, from: 0 }).await,
            (Ok, "domain 2 example.com unverified\n".into())
        );
        assert_eq!(ask(TenantSuspend(5)).await.0, Ok);
        assert_eq!(ask(add(5, "example.org")).await.0, Refused);
        assert_eq!(ask(verify(5)).await.0, Refused);
    });
    stopped(&driver, node);
}

const MX: &str = "[[listen]]\naddress = \"127.0.0.1:25\"\nmx = true\n";

async fn bounces(tenant: u32, name: &str, on: bool) -> (admin::Code, String) {
    let name = name.to_owned();
    ask(admin::Request::DomainBounces { tenant, on, name }).await
}

async fn domains(tenant: u32) -> String {
    let (code, text) = ask(admin::Request::DomainList { tenant, from: 0 }).await;
    assert_eq!(code, admin::Code::Ok);
    text
}

#[test]
fn admin_turns_bounces_on_only_for_a_ready_domain_of_one_tenant() {
    use admin::Code::{NotFound, Ok, Refused};
    use admin::Request::{DomainAdd, PoolSet, TenantResume, TenantSuspend};
    const HOST: &str = "mx1.example.net";
    let driver = created(47);
    let extra = format!("[admin]\nsocket = \"{ADMIN}\"\n");
    let node = booted(&driver, config_with(7, &format!("{MX}{extra}")), CORES);
    node.machine.block_on(0, async move {
        drop(serving().await);
        let others = Others::default();
        let zone = dns_with(Rc::clone(&others)).await;
        let pool = admin::PoolSpec {
            id: 1,
            addresses: vec![("192.0.2.1".parse().expect("ip"), 1)],
        };
        assert_eq!(ask(PoolSet(pool)).await.0, Ok);
        sender(&zone, 5, "example.com").await;
        sender(&zone, 6, "example.org").await;
        let name = "new.example.com".to_owned();
        assert_eq!(ask(DomainAdd { tenant: 5, name }).await.0, Ok);
        let before = (domains(5).await, domains(6).await);

        let (code, text) = bounces(5, "new.example.com", true).await;
        assert_eq!(code, Refused);
        assert!(text.contains("not verified"), "{text}");
        for (tenant, name) in [(5, "example.org"), (6, "example.com"), (9, "example.com")] {
            for on in [true, false] {
                assert_eq!(
                    bounces(tenant, name, on).await.0,
                    NotFound,
                    "{tenant} {name}"
                );
            }
        }
        let needed = "bounce.example.com. IN CNAME mx1.example.net.\n\
                      mx1.example.net. IN MX 10 mx1.example.net.\n\
                      mx1.example.net. IN TXT \"v=spf1 ...\" with every sending address\n\
                      mx1.example.net. IN A or AAAA with the public address of this server\n";
        let spf = |text: &[u8]| {
            let len = u8::try_from(text.len()).expect("short");
            packets::rr(HOST, 16, 300, [&[len], text].concat())
        };
        for (why, next) in [
            (
                "bounce.example.com is not a CNAME of mx1.example.net",
                packets::rr("bounce.example.com", 5, 300, packets::wire(HOST)),
            ),
            (
                "the MX records of mx1.example.net must name only mx1.example.net",
                packets::rr(HOST, 15, 300, packets::mx(10, HOST)),
            ),
            (
                "mx1.example.net must have exactly one SPF record",
                spf(b"v=spf1 ip4:192.0.2.1 -all"),
            ),
            (
                "mx1.example.net has no address record",
                packets::rr(HOST, 1, 300, vec![192, 0, 2, 1]),
            ),
        ] {
            let reply = bounces(5, "example.com", true).await;
            let text = format!("{why}, bounces need these records:\n{needed}");
            assert_eq!(reply, (Refused, text));
            others.borrow_mut().push(next);
        }
        assert_eq!((domains(5).await, domains(6).await), before);

        let on = "domain 1 example.com verified bounces on\n";
        assert_eq!(bounces(5, "Example.COM", true).await, (Ok, on.into()));
        assert!(domains(5).await.starts_with(on));
        assert_eq!(domains(6).await, before.1);
        assert_eq!(bounces(6, "example.com", false).await.0, NotFound);
        others.borrow_mut().clear();
        assert_eq!(bounces(5, "example.com", true).await.0, Refused);
        assert!(domains(5).await.starts_with(on));
        assert_eq!(ask(TenantSuspend(5)).await.0, Ok);
        for on in [true, false] {
            assert_eq!(bounces(5, "example.com", on).await.0, Refused);
        }
        assert_eq!(ask(TenantResume(5)).await.0, Ok);
        assert!(domains(5).await.starts_with(on));
    });
    stopped(&driver, node);

    let node = booted(&driver, config_with(7, &extra), CORES);
    node.machine.block_on(0, async move {
        drop(serving().await);
        let no_listener = "the config has no [[listen]] with mx = true";
        let on = format!("domain 1 example.com verified bounces on, but {no_listener}\n");
        assert!(domains(5).await.starts_with(&on));
        let refused = (Refused, no_listener.to_owned());
        assert_eq!(bounces(5, "example.com", true).await, refused);
        let off = "domain 1 example.com verified\n";
        assert_eq!(bounces(5, "example.com", false).await, (Ok, off.into()));
        assert!(domains(5).await.starts_with(off));
    });
    stopped(&driver, node);
}

#[test]
fn bounces_stay_off_when_they_are_turned_off_during_a_dns_check() {
    use admin::Code::{Busy, Failed, Ok};
    let driver = created(48);
    let config = || config_with(7, &format!("{MX}[admin]\nsocket = \"{ADMIN}\"\n"));
    let node = booted(&driver, config(), CORES);
    node.machine.block_on(0, async move {
        drop(serving().await);
        let zone = dns_up().await;
        let pool = admin::PoolSpec {
            id: 1,
            addresses: vec![("192.0.2.1".parse().expect("ip"), 1)],
        };
        assert_eq!(ask(admin::Request::PoolSet(pool)).await.0, Ok);
        sender(&zone, 5, "example.com").await;
    });
    stopped(&driver, node);

    let node = booted(&driver, config(), CORES);
    node.machine.block_on(0, async move {
        drop(serving().await);
        let on = admin::Request::DomainBounces {
            tenant: 5,
            on: true,
            name: "example.com".to_owned(),
        };
        let checking = spawn(async move {
            let reply = admin::call(Path::new(ADMIN), UID, &on, WAIT * 12).await;
            reply.expect("reply").code
        });
        sleep(Duration::from_secs(1)).await;
        assert_eq!(bounces(5, "example.com", false).await.0, Busy);
        assert_eq!(checking.await, Failed);
        assert_eq!(bounces(5, "example.com", false).await.0, Ok);
        assert_eq!(domains(5).await, "domain 1 example.com verified\n");
    });
    stopped(&driver, node);
}

pub(crate) async fn sender(zone: &Zone, id: u32, domain: &str) -> String {
    use admin::Code::Ok;
    let tenant = admin::Request::TenantCreate(admin::TenantSpec {
        id,
        pools: vec![1],
        queued: 1000,
        ..admin::TenantSpec::default()
    });
    assert_eq!(ask(tenant).await.0, Ok);
    let key = admin::Request::KeyCreate {
        tenant: id,
        smtp: false,
        api: true,
        hooks: false,
        pool: 1,
    };
    let (code, key) = ask(key).await;
    assert_eq!(code, Ok);
    let name = domain.to_owned();
    let (code, added) = ask(admin::Request::DomainAdd { tenant: id, name }).await;
    assert_eq!(code, Ok);
    for line in added.lines().skip(1) {
        let (name, text) = record_of(line);
        zone.borrow_mut().insert(name, vec![text]);
    }
    let name = domain.to_owned();
    let verified = ask(admin::Request::DomainVerify { tenant: id, name }).await;
    assert_eq!(verified.0, Ok, "{}", verified.1);
    let (_, secret) = key.trim_end().split_once(" secret ").expect("secret");
    secret.to_owned()
}

pub(crate) async fn post(secret: &str, from: &str, to: &[String]) -> String {
    let to = to.join("\",\"");
    let body = format!(r#"{{"from":"{from}","to":["{to}"],"text":"x"}}"#);
    let request = format!(
        "POST /v1/messages HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\
         Authorization: Bearer {secret}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    exchange(API, &request).await
}

async fn suppressed(tenant: u32) -> Vec<String> {
    let mut addresses = Vec::new();
    let mut after = None;
    loop {
        let (code, page) = ask(admin::Request::SuppressionList { tenant, after }).await;
        assert_eq!(code, admin::Code::Ok, "{page}");
        after = None;
        for line in page.lines() {
            if let Some(last) = line.strip_prefix("more after ") {
                assert_eq!(addresses.last().map(String::as_str), Some(last));
                after = Some(last.to_owned());
                continue;
            }
            assert!(
                line.starts_with("suppression reason bounce created "),
                "{line}"
            );
            let (_, address) = line.split_once(" address ").expect("address");
            assert!(!addresses.iter().any(|a| a == address), "{address} twice");
            addresses.push(address.to_owned());
        }
        if after.is_none() {
            return addresses;
        }
    }
}

pub(crate) async fn settled(tenant: u32, count: usize) -> Vec<String> {
    for _ in 0..600 {
        let found = suppressed(tenant).await;
        if found.len() >= count {
            return found;
        }
        sleep(Duration::from_millis(100)).await;
    }
    panic!("tenant {tenant} never had {count} suppressions");
}

#[test]
fn admin_lists_shows_and_removes_suppressions_of_one_tenant() {
    use admin::Code::{NotFound, Ok, Refused};
    use admin::Request::{
        PoolSet, SuppressionList, SuppressionRemove, SuppressionShow, TenantSuspend,
    };
    const FIRST: u32 = 230;
    const SECOND: u32 = 2;
    let driver = created(43);
    let extra = format!("[admin]\nsocket = \"{ADMIN}\"\n");
    let node = booted_with(&driver, config_with(7, &extra), CORES, || Refusing);
    node.machine.block_on(0, async move {
        drop(serving().await);
        let zone = dns_up().await;
        let pool = admin::PoolSpec {
            id: 1,
            addresses: vec![("192.0.2.1".parse().expect("ip"), 1)],
        };
        assert_eq!(ask(PoolSet(pool)).await.0, Ok);
        let list = |tenant, after: Option<&str>| SuppressionList {
            tenant,
            after: after.map(str::to_owned),
        };
        let show = |tenant, address: &str| SuppressionShow {
            tenant,
            address: address.to_owned(),
        };
        let remove = |tenant, address: &str| SuppressionRemove {
            tenant,
            address: address.to_owned(),
        };
        for request in [list(5, None), show(5, SHARED), remove(5, SHARED)] {
            let missing = "tenant 5 not found".to_owned();
            assert_eq!(ask(request).await, (NotFound, missing));
        }
        let first = sender(&zone, 5, "example.org").await;
        let second = sender(&zone, 6, "example.net").await;
        assert_eq!(ask(list(5, None)).await, (Ok, String::new()));

        let named =
            |tenant, count| -> Vec<String> { (0..count).map(|n| recipient(tenant, n)).collect() };
        let sent = post(&first, "ann@example.org", &named(5, FIRST)).await;
        assert!(sent.starts_with("HTTP/1.1 200 "), "{sent}");
        let sent = post(&second, "ann@example.net", &named(6, SECOND)).await;
        assert!(sent.starts_with("HTTP/1.1 200 "), "{sent}");
        let sorted = |mut addresses: Vec<String>| {
            addresses.sort_unstable();
            addresses
        };
        let mine = sorted(settled(5, FIRST as usize).await);
        assert_eq!(mine, sorted(named(5, FIRST)));
        let theirs = sorted(settled(6, SECOND as usize).await);
        assert_eq!(theirs, sorted(named(6, SECOND)));

        for (tenant, address) in [(6, recipient(5, 1)), (5, recipient(6, 1))] {
            let unknown = format!("address {address:?} of tenant {tenant} is not suppressed");
            for request in [show(tenant, &address), remove(tenant, &address)] {
                assert_eq!(ask(request).await, (NotFound, unknown.clone()));
            }
        }
        assert_eq!(sorted(suppressed(5).await), mine);
        assert_eq!(sorted(suppressed(6).await), theirs);

        let (code, shown) = ask(show(5, "Shared@Example.COM")).await;
        assert_eq!(code, Ok);
        assert!(
            shown.starts_with("suppression reason bounce created ")
                && shown.ends_with("Z address shared@example.com\n"),
            "{shown}"
        );
        for bad in ["shared", "@example.com", "shared@", "a@b..c"] {
            for request in [list(5, Some(bad)), show(5, bad), remove(5, bad)] {
                assert_eq!(ask(request).await.0, Refused, "{bad}");
            }
        }

        let shared = [SHARED.to_owned()];
        let refused = post(&first, "ann@example.org", &shared).await;
        assert!(refused.contains("\"suppressed\""), "{refused}");
        let removed = "suppression shared@example.com removed\n".to_owned();
        assert_eq!(ask(remove(5, "Shared@Example.COM")).await, (Ok, removed));
        assert_eq!(ask(show(5, SHARED)).await.0, NotFound);
        assert_eq!(ask(remove(5, SHARED)).await.0, NotFound);
        assert_eq!(suppressed(5).await.len(), mine.len() - 1);
        assert_eq!(sorted(suppressed(6).await), theirs);
        let refused = post(&second, "ann@example.net", &shared).await;
        assert!(refused.contains("\"suppressed\""), "{refused}");
        let sent = post(&first, "ann@example.org", &shared).await;
        assert!(sent.starts_with("HTTP/1.1 200 "), "{sent}");

        assert_eq!(ask(TenantSuspend(6)).await.0, Ok);
        for request in [list(6, None), show(6, SHARED), remove(6, SHARED)] {
            let refused = "tenant 6 is not active".to_owned();
            assert_eq!(ask(request).await, (Refused, refused));
        }
    });
    stopped(&driver, node);
}

pub(crate) fn delete(tenant: u32, domain: Option<&str>) -> admin::Request {
    admin::Request::TenantDelete {
        tenant,
        domain: domain.map(str::to_owned),
    }
}

pub(crate) async fn tenant_is(id: u32, state: &str) {
    let line = format!("tenant {id} {state} ");
    for _ in 0..600 {
        let (_, tenants) = ask(admin::Request::TenantList(id)).await;
        if tenants.starts_with(&line) {
            return;
        }
        sleep(Duration::from_millis(100)).await;
    }
    panic!("tenant {id} never {state}");
}

async fn belongings(tenant: u32) -> Vec<String> {
    use admin::Request::{DomainList, KeyList, QueueList, SuppressionList, TenantList};
    let mut found = Vec::new();
    for request in [
        TenantList(tenant),
        QueueList { tenant, from: 0 },
        KeyList { tenant, from: 0 },
        DomainList { tenant, from: 0 },
        SuppressionList {
            tenant,
            after: None,
        },
    ] {
        let (code, text) = ask(request).await;
        assert_eq!(code, admin::Code::Ok, "{text}");
        found.push(text.lines().next().expect("a line").to_owned());
    }
    found
}

async fn refused_deletes() {
    use admin::Code::{NotFound, Ok, Refused};
    for domain in [Some("example.org"), None] {
        let missing = (NotFound, "tenant 9 not found".to_owned());
        assert_eq!(ask(delete(9, domain)).await, missing);
        let active = (Refused, "tenant 5 is active, suspend it first".to_owned());
        assert_eq!(ask(delete(5, domain)).await, active);
    }
    assert_eq!(ask(admin::Request::TenantSuspend(5)).await.0, Ok);
    for name in ["example.net", "example.edu", "org", "a..b"] {
        let unknown = format!("domain {name:?} of tenant 5 not found");
        assert_eq!(ask(delete(5, Some(name))).await, (NotFound, unknown));
    }
    let named = (Refused, "tenant 5 has domains, name one of them".to_owned());
    assert_eq!(ask(delete(5, None)).await, named);
    tenant_is(5, "suspended").await;
}

async fn deleted_for_good(id: u32) {
    use admin::Code::{NotFound, Ok, Refused};
    use admin::Request::{DomainList, KeyList, TenantResume, TenantSuspend};
    for domain in [Some("example.org"), Some("example.net"), None] {
        let already = format!("tenant {id} already deleted");
        assert_eq!(ask(delete(id, domain)).await, (Ok, already));
    }
    for request in [TenantResume(id), TenantSuspend(id)] {
        let deleted = format!("tenant {id} is deleted");
        assert_eq!(ask(request).await, (Refused, deleted));
    }
    let used = format!("tenant {id} is deleted, its id cannot be used again");
    assert_eq!(ask(tenant(id, &[1])).await, (Refused, used));
    let missing = format!("tenant {id} not found");
    for request in [
        KeyList {
            tenant: id,
            from: 0,
        },
        DomainList {
            tenant: id,
            from: 0,
        },
    ] {
        assert_eq!(ask(request).await, (NotFound, missing.clone()));
    }
}

#[test]
fn admin_deletes_a_suspended_tenant_and_nothing_of_another() {
    use admin::Code::{NotFound, Ok};
    use admin::Request::{PoolSet, TenantSuspend};
    let driver = created(45);
    let extra = format!("[admin]\nsocket = \"{ADMIN}\"\n");
    let node = booted_with(&driver, config_with(7, &extra), CORES, || Keeping);
    let kept = node.machine.block_on(0, async move {
        drop(serving().await);
        let zone = dns_up().await;
        let pool = admin::PoolSpec {
            id: 1,
            addresses: vec![("192.0.2.1".parse().expect("ip"), 1)],
        };
        assert_eq!(ask(PoolSet(pool)).await.0, Ok);
        let first = sender(&zone, 5, "example.org").await;
        let second = sender(&zone, 6, "example.net").await;
        let to = |tenant| [recipient(tenant, 0), "bob@later.example".to_owned()];
        for (tenant, secret, from) in [
            (5, &first, "ann@example.org"),
            (6, &second, "ann@example.net"),
        ] {
            let sent = post(secret, from, &to(tenant)).await;
            assert!(sent.starts_with("HTTP/1.1 200 "), "{sent}");
            settled(tenant, 1).await;
        }
        let kept = belongings(6).await;
        belongings(5).await;

        refused_deletes().await;
        let (code, text) = ask(delete(5, Some("Example.ORG"))).await;
        assert_eq!(code, Ok);
        assert!(text.starts_with("tenant 5 deleting, version "), "{text}");
        tenant_is(5, "deleted").await;
        deleted_for_good(5).await;
        let denied = post(&first, "ann@example.org", &to(5)).await;
        assert!(denied.starts_with("HTTP/1.1 401 "), "{denied}");
        assert_eq!(belongings(6).await, kept);

        assert_eq!(ask(tenant(7, &[1])).await.0, Ok);
        assert_eq!(ask(TenantSuspend(7)).await.0, Ok);
        assert_eq!(ask(delete(7, Some("example.net"))).await.0, NotFound);
        assert_eq!(ask(delete(7, None)).await.0, Ok);
        tenant_is(7, "deleted").await;
        deleted_for_good(7).await;
        assert_eq!(belongings(6).await, kept);
        kept
    });
    stopped(&driver, node);

    let node = booted_with(&driver, config_with(7, &extra), CORES, || Keeping);
    node.machine.block_on(0, async move {
        drop(serving().await);
        for id in [5, 7] {
            deleted_for_good(id).await;
        }
        assert_eq!(belongings(6).await, kept);
        assert_eq!(ask(TenantSuspend(6)).await.0, Ok);
        assert_eq!(ask(admin::Request::TenantResume(6)).await.0, Ok);
    });
    stopped(&driver, node);

    let machine = Machine::new(Rc::clone(&driver), 1, Stalls::default());
    machine.block_on(0, async {
        let vault = Vault::open(Path::new(KEYS)).await.expect("vault");
        let tenants: Vec<u32> = vault.listed().iter().map(|l| l.tenant).collect();
        assert_eq!(tenants, [6]);
    });
}

#[test]
fn a_full_last_page_of_suppressions_names_no_next_page() {
    use admin::Code::Ok;
    let driver = created(44);
    let extra = format!("[admin]\nsocket = \"{ADMIN}\"\n");
    let mut config = config_with(7, &extra);
    config.cores = 1;
    let node = booted_with(&driver, config, 1, || Refusing);
    node.machine.block_on(0, async move {
        drop(serving().await);
        let zone = dns_up().await;
        let pool = admin::PoolSpec {
            id: 1,
            addresses: vec![("192.0.2.1".parse().expect("ip"), 1)],
        };
        assert_eq!(ask(admin::Request::PoolSet(pool)).await.0, Ok);
        for (id, domain, count) in [(5, "example.org", 100), (6, "example.net", 101)] {
            let secret = sender(&zone, id, domain).await;
            let to: Vec<String> = (0..count).map(|n| recipient(id, n)).collect();
            let sent = post(&secret, &format!("ann@{domain}"), &to).await;
            assert!(sent.starts_with("HTTP/1.1 200 "), "{sent}");
            assert_eq!(settled(id, to.len()).await.len(), to.len());
        }
        let page = |tenant| admin::Request::SuppressionList {
            tenant,
            after: None,
        };
        let (_, full) = ask(page(5)).await;
        assert_eq!(full.lines().count(), 100);
        assert!(!full.contains("more after"), "{full}");
        let (_, first) = ask(page(6)).await;
        assert_eq!(first.lines().count(), 101);
        assert!(first.contains("\nmore after "), "{first}");
    });
    stopped(&driver, node);
}

#[test]
fn a_failed_dns_lookup_is_not_a_missing_record() {
    use admin::Code::{Failed, Ok};
    use admin::Request::{DomainAdd, DomainVerify, PoolSet};
    let driver = created(42);
    let extra = format!("[admin]\nsocket = \"{ADMIN}\"\n");
    let node = booted(&driver, config_with(7, &extra), CORES);
    node.machine.block_on(0, async move {
        drop(serving().await);
        let pool = admin::PoolSpec {
            id: 1,
            addresses: vec![("192.0.2.1".parse().expect("ip"), 1)],
        };
        assert_eq!(ask(PoolSet(pool)).await.0, Ok);
        assert_eq!(ask(tenant(5, &[1])).await.0, Ok);
        let name = "example.com".to_owned();
        let add = DomainAdd {
            tenant: 5,
            name: name.clone(),
        };
        assert_eq!(ask(add).await.0, Ok);
        let verify = DomainVerify { tenant: 5, name };
        let reply = admin::call(Path::new(ADMIN), UID, &verify, WAIT * 12)
            .await
            .expect("reply");
        assert_eq!(reply.code, Failed);
        assert!(reply.text.starts_with("DNS lookup of bz"), "{}", reply.text);
    });
    stopped(&driver, node);
}

#[test]
fn a_stop_sends_every_message_once_across_a_restart() {
    const MESSAGES: usize = 12;
    let driver = created(41);
    let extra = format!("[admin]\nsocket = \"{ADMIN}\"\n");
    let sent = Sent::default();
    let up = |held| {
        let (begun, sent) = (Arc::default(), Arc::clone(&sent));
        let count = Arc::clone(&begun);
        let transport = move || Slow {
            begun: Arc::clone(&count),
            sent: Arc::clone(&sent),
            held,
        };
        let node = booted_with(&driver, config_with(7, &extra), CORES, transport);
        (node, begun)
    };
    let (node, begun) = up(Duration::from_secs(100));
    let (signals, finished) = (Rc::clone(&driver), Arc::clone(&sent));
    let Booted {
        machine,
        cores,
        committer,
    } = node;
    machine.block_on(0, async move {
        drop(serving().await);
        let zone = dns_up().await;
        let pool = admin::PoolSpec {
            id: 1,
            addresses: vec![("192.0.2.1".parse().expect("ip"), 1)],
        };
        assert_eq!(ask(admin::Request::PoolSet(pool)).await.0, admin::Code::Ok);
        let secret = sender(&zone, 5, "example.org").await;
        for n in 0..MESSAGES {
            let to = [format!("a@now{n}.example"), format!("a@held{n}.example")];
            let reply = post(&secret, "ann@example.org", &to).await;
            assert!(reply.starts_with("HTTP/1.1 200 "), "{reply}");
        }
        while begun.load(Ordering::Relaxed) < MESSAGES {
            sleep(Duration::from_millis(1)).await;
        }
        assert!(finished.lock().expect("sent").len() < MESSAGES);
        let asked = rt::now();
        signals.raise(Signal::Terminate);
        for core in cores {
            core.await.expect("stopped");
        }
        let waited = rt::now().saturating_duration_since(asked);
        assert!(waited < Duration::from_secs(2), "{waited:?}");
        drop(committer.await);
    });
    drop(machine);
    assert_eq!(sent.lock().expect("sent").len(), MESSAGES);

    let (node, _) = up(Duration::ZERO);
    let resumed = Arc::clone(&sent);
    node.machine.block_on(0, async move {
        drop(serving().await);
        for _ in 0..600 {
            if resumed.lock().expect("sent").len() >= 2 * MESSAGES {
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
        sleep(Duration::from_secs(120)).await;
    });
    stopped(&driver, node);
    let mut sent = sent.lock().expect("sent").clone();
    assert_eq!(sent.len(), 2 * MESSAGES);
    sent.sort_unstable();
    sent.dedup();
    assert_eq!(sent.len(), 2 * MESSAGES);
}
