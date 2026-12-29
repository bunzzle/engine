use std::cell::Cell;
use std::future::poll_fn;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::pin::pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use crypto::{BatchKey, DkimAlg, Plain, Secret, Wrap, seal_batch};
use keys::proto::{Answer, Frames, Request};
use keys::{
    Audit, BatchSettings, Batches, Client, Connect, EVENT_DAYS, Error, Fault, Floor, Group,
    PendingRetention, Ring, RingSettings, Server, Settings, Stream, Vault, wall_day,
};
use rt::sim::{Config, SimDriver};
use rt::{Buf, Runtime, TcpListener, TcpStream, sleep, spawn};

const DAY: u32 = 20_833;
const RETENTION_DELAY: Duration = Duration::from_secs(5);

fn at(host: u8) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(10, 0, 0, host), 7000))
}

fn quiet() -> Config {
    let mut config = Config::default();
    config.faults.crash_keep = 0;
    config
}

fn run<T: 'static>(driver: &Rc<SimDriver>, future: impl Future<Output = T> + 'static) -> T {
    Runtime::new(driver.clone()).block_on(future)
}

async fn serve(dir: &str, host: u8) -> Rc<Server> {
    serve_with_settings(dir, host, Settings::default()).await
}

fn slow_vault_settings() -> Settings {
    Settings {
        tick: Duration::from_mins(15),
        day_hold: Duration::from_mins(31),
        ..Settings::default()
    }
}

fn fast_vault_settings() -> Settings {
    Settings {
        tick: Duration::from_secs(10),
        day_hold: Duration::from_secs(22),
        ..Settings::default()
    }
}

async fn serve_with_settings(dir: &str, host: u8, settings: Settings) -> Rc<Server> {
    serve_on_day(dir, host, settings, DAY).await
}

async fn serve_on_day(dir: &str, host: u8, settings: Settings, day: u32) -> Rc<Server> {
    let vault = Vault::init(Path::new(dir), day).await.expect("init");
    let audit = Audit::open(Path::new(dir)).await.expect("audit");
    let server = Rc::new(Server::start(vault, audit, settings));
    let listener = TcpListener::bind(at(host), 16).await.expect("bind");
    let accepting = Rc::clone(&server);
    spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            accepting.serve(stream);
        }
    });
    server
}

struct DropFourthReply {
    stream: TcpStream,
    replies: Cell<u32>,
}

impl Stream for DropFourthReply {
    async fn read(&self, buf: Buf) -> (io::Result<usize>, Buf) {
        self.stream.read(buf).await
    }

    async fn write_all(&self, buf: Buf) -> (io::Result<()>, Buf) {
        let reply = self.replies.get() + 1;
        self.replies.set(reply);
        if reply == 4 {
            return (Ok(()), buf);
        }
        self.stream.write_all(buf).await
    }

    async fn shutdown(&self) -> io::Result<()> {
        self.stream.shutdown().await
    }
}

struct HeldReply {
    stream: TcpStream,
    opcode: u8,
    started: rt::Sender<()>,
    release: Rc<Cell<Option<rt::Receiver<()>>>>,
}

impl Stream for HeldReply {
    async fn read(&self, buf: Buf) -> (io::Result<usize>, Buf) {
        self.stream.read(buf).await
    }

    async fn write_all(&self, buf: Buf) -> (io::Result<()>, Buf) {
        if buf.get(4) == Some(&self.opcode)
            && let Some(mut release) = self.release.take()
        {
            self.started.send(()).expect("reply held");
            rt::timeout(Duration::from_mins(3), release.recv())
                .await
                .expect("held reply timed out")
                .expect("release held reply");
        }
        self.stream.write_all(buf).await
    }

    async fn shutdown(&self) -> io::Result<()> {
        self.stream.shutdown().await
    }
}

async fn hold_reply(
    server: Rc<Server>,
    opcode: u8,
    started: rt::Sender<()>,
    release: Rc<Cell<Option<rt::Receiver<()>>>>,
) {
    let listener = TcpListener::bind(at(2), 4).await.expect("bind");
    spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        server.serve(HeldReply {
            stream,
            opcode,
            started,
            release,
        });
    });
}

async fn create(host: u8, tenant: u32) {
    let client = Client::new(TcpStream::connect(at(host)).await.expect("connect"));
    let create = Request::Create {
        tenant,
        generation: 1,
        retention: 30,
    };
    assert!(matches!(
        client.call(&create).await.expect("create"),
        Answer::Keys { .. }
    ));
    client.close();
}

async fn hello(host: u8) -> (Secret<16>, Secret<16>) {
    let client = Client::new(TcpStream::connect(at(host)).await.expect("connect"));
    let answer = client
        .call(&Request::Hello { node: 1 })
        .await
        .expect("hello");
    client.close();
    match answer {
        Answer::Hello { naming, ids, .. } => (naming, ids),
        _ => panic!("expected hello"),
    }
}

fn hosts(order: &[u8]) -> (Connect, Rc<Cell<usize>>) {
    let order: Rc<[u8]> = order.into();
    let tries = Rc::new(Cell::new(0));
    let counted = Rc::clone(&tries);
    let connect: Connect = Rc::new(move || {
        let n = counted.get();
        counted.set(n + 1);
        let host = order[n.min(order.len() - 1)];
        Box::pin(async move { Ok(Client::new(TcpStream::connect(at(host)).await?)) })
    });
    (connect, tries)
}

fn settings() -> RingSettings {
    RingSettings {
        deadline: Duration::from_secs(1),
        ..RingSettings::new(1)
    }
}

#[derive(Clone)]
enum Fake {
    Silent,
    Closes,
    Answers(u32, u8),
    MovesOldest(Rc<Cell<u32>>),
    HoldsUnwrap {
        started: rt::Sender<()>,
        finish: Rc<Cell<Option<rt::Receiver<()>>>>,
    },
    DelaysRetention,
    Signs(u32),
    CrossesMidnight(Rc<SimDriver>),
    CrossesForceTime(Rc<SimDriver>),
}

impl Fake {
    fn keys_answer(&self) -> Answer {
        let (day, oldest, count, retention) = match self {
            Self::Answers(oldest, count) => (DAY, *oldest, *count, 30),
            Self::MovesOldest(oldest) => {
                let oldest = oldest.get();
                let count = u8::try_from(DAY + 2 - oldest).expect("search count");
                (DAY, oldest, count, 30)
            }
            Self::CrossesMidnight(driver) => {
                assert_eq!(wall_day(), DAY);
                driver.jump_wall_clock(10_000);
                (DAY + 1, DAY + 1, 2, 30)
            }
            Self::CrossesForceTime(_) => (DAY, DAY - 2, 4, 1),
            _ => (DAY, DAY, 2, 30),
        };
        Answer::Keys {
            day,
            oldest,
            retention,
            pending_retention: None,
            version: 1,
            data: Secret::new([5; 32]),
            hash: Secret::new([6; 16]),
            ret: Secret::new([0x52; 16]),
            today: [7; 32],
            tomorrow: [8; 32],
            search: (0..count).map(|n| Secret::new([n; 16])).collect(),
        }
    }

    fn closes_after(&self, answer: &Answer) -> bool {
        matches!(self, Self::Closes)
            && matches!(
                answer,
                Answer::Keys { .. } | Answer::Key(_) | Answer::Dkim { .. } | Answer::Done
            )
    }
}

async fn fake(host: u8, keys: (Secret<16>, Secret<16>), mode: Fake) -> Rc<Cell<u32>> {
    let listener = TcpListener::bind(at(host), 4).await.expect("bind");
    let keys = Rc::new(keys);
    let closed = Rc::new(Cell::new(0));
    let counted = Rc::clone(&closed);
    spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let keys = Rc::clone(&keys);
            let closed = Rc::clone(&counted);
            let mode = mode.clone();
            spawn(async move {
                let stream = Rc::new(stream);
                let mut frames = Frames::default();
                let mut greeted = false;
                loop {
                    let (read, buf) = stream.read(Buf::new(4096)).await;
                    let Ok(n @ 1..) = read else {
                        closed.set(closed.get() + 1);
                        return;
                    };
                    frames.push(&buf[..n]);
                    while let Ok(Some((op, id, body))) = frames.pop() {
                        let answer = match Request::decode(op, &body) {
                            Ok(Request::Hello { .. }) if !greeted => {
                                greeted = true;
                                Answer::Hello {
                                    day: DAY,
                                    naming: keys.0.copy(),
                                    ids: keys.1.copy(),
                                    version: 1,
                                    system: Secret::new([3; 32]),
                                    system_hash: Secret::new([4; 16]),
                                }
                            }
                            Ok(Request::Open { .. } | Request::Create { .. })
                                if !matches!(mode, Fake::Silent) =>
                            {
                                mode.keys_answer()
                            }
                            Ok(Request::RetentionKeys { .. })
                                if matches!(mode, Fake::DelaysRetention) =>
                            {
                                sleep(RETENTION_DELAY).await;
                                mode.keys_answer()
                            }
                            Ok(Request::RetentionKeys { .. })
                                if matches!(mode, Fake::MovesOldest(_)) =>
                            {
                                Answer::Refused(Error::Busy)
                            }
                            Ok(Request::Hook { .. } | Request::Unwrap { .. })
                                if matches!(mode, Fake::Closes) =>
                            {
                                Answer::Key(Secret::new([9; 32]))
                            }
                            Ok(Request::Signing) => match &mode {
                                Fake::Signs(places) => Answer::Signing { places: *places },
                                _ => Answer::Refused(Error::Bad),
                            },
                            Ok(Request::Unwrap { .. }) => {
                                hold_unwrap(&mode, &stream, id);
                                continue;
                            }
                            Ok(Request::DkimNew { .. }) if matches!(mode, Fake::Closes) => {
                                Answer::Dkim {
                                    public: vec![1; 32],
                                    blob: vec![2; 48],
                                }
                            }
                            Ok(Request::Load { .. }) if matches!(mode, Fake::Closes) => {
                                Answer::Done
                            }
                            _ => continue,
                        };
                        if let (Fake::CrossesForceTime(driver), Answer::Keys { .. }) =
                            (&mode, &answer)
                        {
                            driver.jump_wall_clock(10_000);
                        }
                        write_fake_answer(&stream, id, &answer).await;
                        if mode.closes_after(&answer) {
                            drop(stream.shutdown().await);
                        }
                    }
                }
            });
        }
    });
    closed
}

fn hold_unwrap(mode: &Fake, stream: &Rc<TcpStream>, id: u32) {
    if let Fake::HoldsUnwrap { started, finish } = mode {
        let mut finish = finish.take().expect("unwrap gate");
        let stream = Rc::clone(stream);
        started.send(()).expect("unwrap started");
        spawn(async move {
            rt::timeout(Duration::from_secs(5), finish.recv())
                .await
                .expect("unwrap gate timed out")
                .expect("finish unwrap");
            write_fake_answer(&stream, id, &Answer::Key(Secret::new([9; 32]))).await;
        });
    }
}

async fn write_fake_answer(stream: &TcpStream, id: u32, answer: &Answer) {
    let mut out = Plain::with_capacity(answer.size());
    answer.encode(id, &mut out);
    let (written, _) = stream.write_all(Buf::from_slice(&out)).await;
    written.expect("write");
}

#[test]
fn tenant_keys_open_once_on_first_use_and_stay_cached() {
    let driver = Rc::new(SimDriver::new(1, quiet()));
    run(&driver, async {
        let _server = serve("/a", 1).await;
        create(1, 4).await;
        let (connect, tries) = hosts(&[1]);
        let ring = Ring::new(connect, settings());
        assert_eq!(ring.naming(), None);
        assert!(ring.system().is_none());
        assert!(ring.get(4, 1).is_none());
        let mut tasks = Vec::new();
        for _ in 0..20 {
            let ring = ring.clone();
            tasks.push(spawn(async move { ring.open(4, 1).await }));
        }
        let mut opened = Vec::new();
        for task in tasks {
            opened.push(task.await.expect("open"));
        }
        let label = [&4u32.to_le_bytes()[..], &1u32.to_le_bytes()].concat();
        let sealed = opened[0].keys.seal(&label, b"mail").expect("seal");
        for working in &opened {
            assert_eq!(working.keys.open(&label, &sealed).expect("open"), b"mail");
            assert_eq!((working.day, working.oldest), (DAY, DAY));
        }
        assert_eq!(ring.stats().opens, 1);
        assert_eq!(tries.get(), 1);
        assert_eq!(ring.day(), DAY);
        let (naming, ids) = hello(1).await;
        assert_eq!(Some(*naming.expose()), ring.naming());
        assert!(ring.ids() == Some(ids));
        assert!(crypto::id_key(&naming) == hello(1).await.1);
        let system = ring.system().expect("system keys");
        assert_eq!((system.tenant(), system.generation()), (0, 0));
        assert_ne!(system.return_key().expose(), system.hash_key().expose());
        let other = Ring::new(hosts(&[1]).0, settings());
        assert!(other.open(4, 1).await.is_ok());
        let other = other.system().expect("system keys");
        assert_ne!(system.return_key().expose(), other.return_key().expose());
        assert_ne!(
            opened[0].keys.return_key().expose(),
            opened[0].keys.hash_key().expose()
        );
        let zero = [&0u32.to_le_bytes()[..], &0u32.to_le_bytes()].concat();
        let kept = system.seal(&zero, b"policy").expect("seal");
        assert_eq!(system.open(&zero, &kept).expect("open"), b"policy");
        assert!(system.seal(&label, b"policy").is_err());
        assert!(opened[0].keys.open(&zero, &kept).is_err());
        let cached = ring.get(4, 1).expect("cached");
        assert_eq!(cached.keys.open(&label, &sealed).expect("open"), b"mail");
        assert_eq!(ring.open(9, 1).await.err(), Some(Fault::Unknown));
        assert_eq!(ring.open(4, 2).await.err(), Some(Fault::Unknown));
        assert_eq!(ring.stats().unknown, 2);
    });
}

#[test]
fn a_new_wall_day_refetches_a_lagging_vault_once() {
    let mut config = quiet();
    config.wall_start_ms = u64::from(DAY) * DAY_MS as u64;
    let clock = Rc::new(SimDriver::new(1, config));
    run(&Rc::clone(&clock), async move {
        rt::timeout(Duration::from_secs(5), async {
            fake(
                2,
                (Secret::new([1; 16]), Secret::new([2; 16])),
                Fake::Answers(DAY, 2),
            )
            .await;
            let ring = Ring::new(hosts(&[2]).0, settings());
            let held = ring.open(4, 1).await.expect("open on D");
            let opens = ring.stats().opens;
            clock.jump_wall_clock(2 * DAY_MS);
            let prior_policy = (ring.fresh_policy(4, 1), ring.recent_policy(4, 1));

            let working = ring.open(4, 1).await.expect("open on D+2");
            assert_eq!(
                (working.day, working.seen, ring.stats().opens - opens),
                (DAY, DAY + 2, 1)
            );
            assert_eq!(prior_policy, (false, false));
            assert!(held.search_key(DAY, DAY + 2).is_none());
            assert!(ring.fresh_policy(4, 1));
            assert!(ring.recent_policy(4, 1));
            for _ in 0..3 {
                assert_eq!(ring.open(4, 1).await.expect("cached open").day, DAY);
                assert_eq!(ring.sealing(4, 1).await.expect("cached sealing").day, DAY);
                assert!(ring.get(4, 1).is_some());
            }
            assert_eq!(ring.stats().opens - opens, 1);
        })
        .await
        .expect("lagging vault test timed out");
    });
}

#[test]
fn expired_working_refetches_a_decrease_scheduled_by_another_ring() {
    let mut config = quiet();
    config.wall_start_ms = u64::from(DAY) * DAY_MS as u64;
    let driver = Rc::new(SimDriver::new(8, config));
    run(&driver, async {
        rt::timeout(Duration::from_hours(53), async {
            let force_after = Duration::from_hours(2);
            let server = serve_with_settings(
                "/a",
                1,
                Settings {
                    force_after,
                    ..slow_vault_settings()
                },
            )
            .await;
            let (started, mut held) = rt::channel();
            let (release, gate) = rt::channel();
            let reply_gate = Rc::new(Cell::new(None));
            hold_reply(server, 0x82, started, Rc::clone(&reply_gate)).await;
            let settings = RingSettings {
                force_after,
                slow: Duration::from_mins(20),
                ..settings()
            };
            let writer = Ring::new(hosts(&[1]).0, settings);
            let reader = Ring::new(hosts(&[2]).0, settings);
            writer.create(4, 1, 3).await.expect("create tenant");
            let old = reader.open(4, 1).await.expect("read original retention");
            assert_eq!((old.retention, old.pending_retention()), (3, None));
            assert!(old.search_key(DAY, DAY).is_some());
            let wrap =
                seal_batch(&old.today, 4, 1, DAY, 2, 77, &Secret::new([3; 32])).expect("wrap");
            writer.create(4, 1, 1).await.expect("schedule decrease");

            sleep(Duration::from_hours(51)).await;
            assert_eq!(wall_day(), DAY + 2);
            let current = writer.fresh(4, 1).await.expect("read after shredding");
            assert_eq!((current.oldest, current.retention), (DAY + 1, 1));
            let opens = reader.stats().opens;
            let unwraps = reader.stats().unwraps;
            reply_gate.set(Some(gate));
            reader.refresh(4, 1);
            held.recv().await.expect("refresh reply held");
            assert!(
                reader.get(4, 1).is_none(),
                "expired Working served during refresh"
            );
            assert!(old.search_key(DAY, wall_day()).is_none());

            let opening = spawn({
                let reader = reader.clone();
                async move { reader.open(4, 1).await }
            });
            let sealing = spawn({
                let reader = reader.clone();
                async move { reader.sealing(4, 1).await }
            });
            let fresh = spawn({
                let reader = reader.clone();
                async move { reader.fresh(4, 1).await }
            });
            let unwrapping = spawn({
                let reader = reader.clone();
                async move { reader.unwrap(4, 1, 2, 77, &wrap).await }
            });
            sleep(Duration::from_millis(100)).await;
            release.send(()).expect("release refresh reply");
            for working in [
                opening.await.expect("open"),
                sealing.await.expect("sealing"),
                fresh.await.expect("fresh"),
                reader.get(4, 1).expect("cached refresh"),
            ] {
                assert_eq!((working.oldest, working.retention), (DAY + 1, 1));
                assert!(working.search_key(DAY, wall_day()).is_none());
                assert!(working.search_key(DAY + 1, wall_day()).is_some());
            }
            assert_eq!(unwrapping.await.err(), Some(Fault::Gone));
            assert_eq!(reader.stats().opens - opens, 1);
            assert_eq!(reader.stats().unwraps, unwraps);
        })
        .await
        .expect("expired policy refresh timed out");
    });
}

#[test]
fn expired_working_is_unavailable_when_the_vault_is_down() {
    let driver = Rc::new(SimDriver::new(1, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_hours(13), async {
            fake(
                2,
                (Secret::new([1; 16]), Secret::new([2; 16])),
                Fake::Closes,
            )
            .await;
            let ring = Ring::new(hosts(&[2, 3]).0, settings());
            let old = ring.open(4, 1).await.expect("initial open");
            let floor = ring.floor(4, 1);
            sleep(Duration::from_hours(12) + Duration::from_mins(1)).await;

            assert_eq!(
                (ring.open(4, 1).await.err(), ring.get(4, 1).is_none()),
                (Some(Fault::Unavailable), true)
            );
            assert!(old.search_key(DAY, wall_day()).is_none());
            assert_eq!(ring.floor(4, 1), floor);
        })
        .await
        .expect("expired policy with vault down timed out");
    });
}

#[test]
fn working_stays_cached_until_the_monotonic_age_limit() {
    let mut config = quiet();
    config.wall_start_ms = u64::from(DAY) * DAY_MS as u64;
    let driver = Rc::new(SimDriver::new(1, config));
    let clock = Rc::clone(&driver);
    run(&driver, async move {
        rt::timeout(Duration::from_hours(13), async {
            fake(
                2,
                (Secret::new([1; 16]), Secret::new([2; 16])),
                Fake::Answers(DAY, 2),
            )
            .await;
            let ring = Ring::new(hosts(&[2]).0, settings());
            assert!(!ring.fresh_policy(4, 1));
            let old = ring.open(4, 1).await.expect("initial open");
            sleep(Duration::from_mins(12 * 60 - 1)).await;
            assert!(ring.get(4, 1).is_some());
            assert!(ring.fresh_policy(4, 1));
            assert!(old.search_key(DAY, wall_day()).is_some());
            ring.open(4, 1).await.expect("unexpired cached open");
            assert_eq!(ring.stats().opens, 1);

            sleep(Duration::from_mins(2)).await;
            clock.jump_wall_clock(-(12 * 60 + 1) * 60_000);
            assert_eq!(wall_day(), DAY);
            assert!(
                ring.get(4, 1).is_none(),
                "cached past the monotonic age limit"
            );
            assert!(!ring.fresh_policy(4, 1));
            ring.open(4, 1).await.expect("refetch expired working");
            assert_eq!(ring.stats().opens, 2);
            assert!(ring.fresh_policy(4, 1));
        })
        .await
        .expect("monotonic age test timed out");
    });
}

#[test]
fn fresh_never_joins_an_open_in_flight() {
    let driver = Rc::new(SimDriver::new(1, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let _server = serve("/a", 1).await;
            let ring = Ring::new(
                hosts(&[1]).0,
                RingSettings {
                    tenants: 1,
                    ..settings()
                },
            );
            ring.create(4, 1, 30).await.expect("create");
            ring.fresh(4, 1).await.expect("refresh cached keys");
            ring.create(5, 1, 30).await.expect("evict cached keys");
            assert!(ring.get(4, 1).is_none());

            let opens = ring.stats().opens;
            let opening = {
                let ring = ring.clone();
                spawn(async move { ring.open(4, 1).await })
            };
            rt::yield_now().await;
            rt::yield_now().await;
            assert_eq!(ring.stats().opens - opens, 1);
            assert!(ring.get(4, 1).is_none());

            ring.fresh(4, 1).await.expect("independent fresh open");
            opening.await.expect("original open");
            assert_eq!(ring.stats().opens - opens, 2);
        })
        .await
        .expect("fresh open test timed out");
    });
}

#[test]
fn gap_open_does_not_join_an_open_for_expired_working() {
    let driver = Rc::new(SimDriver::new(1, quiet()));
    let clock = Rc::clone(&driver);
    run(&driver, async move {
        rt::timeout(Duration::from_secs(5), async {
            let server = serve("/a", 1).await;
            let (started, mut held) = rt::channel();
            let (release, gate) = rt::channel();
            let reply_gate = Rc::new(Cell::new(None));
            hold_reply(server, 0x82, started, Rc::clone(&reply_gate)).await;
            let ring = Ring::new(hosts(&[2]).0, settings());
            ring.create(4, 1, 30).await.expect("create tenant");
            clock.jump_wall_clock(DAY_MS);
            assert!(ring.get(4, 1).is_none(), "working did not expire");

            let opens = ring.stats().opens;
            reply_gate.set(Some(gate));
            let opening = spawn({
                let ring = ring.clone();
                async move { ring.open(4, 1).await }
            });
            held.recv().await.expect("first Open reply held");
            let gap = spawn({
                let ring = ring.clone();
                async move { ring.open_after_tick_gap(4, 1).await }
            });
            for _ in 0..64 {
                if ring.stats().opens == opens + 2 {
                    break;
                }
                rt::yield_now().await;
            }
            assert_eq!(
                ring.stats().opens - opens,
                2,
                "gap read joined the first Open"
            );
            release.send(()).expect("release first Open reply");
            opening.await.expect("first Open");
            gap.await.expect("gap Open");
            assert!(ring.get(4, 1).is_some(), "gap Open left no working");
        })
        .await
        .expect("independent gap Open test timed out");
    });
}

#[test]
fn a_dropped_fresh_still_caches_its_answer() {
    let driver = Rc::new(SimDriver::new(1, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let _server = serve("/a", 1).await;
            let ring = Ring::new(hosts(&[1]).0, settings());
            ring.create(4, 1, 30).await.expect("create");
            ring.open(4, 1).await.expect("open");
            let opens = ring.stats().opens;
            let cut = rt::timeout(Duration::from_micros(1), ring.fresh(4, 1)).await;
            assert!(cut.is_err(), "fresh finished before the cut");
            assert!(ring.get(4, 1).is_none());
            sleep(Duration::from_millis(200)).await;
            assert_eq!(ring.stats().opens - opens, 1);
            assert!(ring.get(4, 1).is_some(), "dropped fresh left no working");
            ring.open(4, 1).await.expect("open");
            assert_eq!(ring.stats().opens - opens, 1, "open refetched");
        })
        .await
        .expect("fresh test timed out");
    });
}

#[test]
fn a_tenant_forgotten_during_fresh_is_gone_and_not_cached() {
    let driver = Rc::new(SimDriver::new(1, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let _server = serve("/a", 1).await;
            let ring = Ring::new(hosts(&[1]).0, settings());
            ring.create(4, 1, 30).await.expect("create");
            let task = {
                let ring = ring.clone();
                spawn(async move { ring.fresh(4, 1).await })
            };
            rt::yield_now().await;
            rt::yield_now().await;
            ring.forget(4, 1);
            assert_eq!(task.await.err(), Some(Fault::Gone));
            assert!(ring.get(4, 1).is_none());
            sleep(Duration::from_millis(200)).await;
            assert!(ring.get(4, 1).is_none());
        })
        .await
        .expect("fresh test timed out");
    });
}

#[test]
fn floor_survives_fresh_failing_with_the_vault_down() {
    let driver = Rc::new(SimDriver::new(1, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            fake(
                2,
                (Secret::new([1; 16]), Secret::new([2; 16])),
                Fake::Closes,
            )
            .await;
            let ring = Ring::new(hosts(&[2, 3]).0, settings());
            ring.open(4, 1).await.expect("open");
            let floor = Floor {
                oldest: DAY,
                projected: None,
                retention: 30,
                day: DAY,
                seen: DAY,
            };
            assert_eq!(ring.floor(4, 1), Some(floor));
            assert_eq!(ring.fresh(4, 1).await.err(), Some(Fault::Unavailable));
            assert!(ring.get(4, 1).is_none());
            assert_eq!(ring.floor(4, 1), Some(floor));
        })
        .await
        .expect("fresh with vault down timed out");
    });
}

#[test]
fn gap_open_keeps_working_when_the_vault_is_down() {
    let driver = Rc::new(SimDriver::new(1, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            fake(
                2,
                (Secret::new([1; 16]), Secret::new([2; 16])),
                Fake::Closes,
            )
            .await;
            let ring = Ring::new(hosts(&[2, 3]).0, settings());
            let working = ring.open(4, 1).await.expect("initial Open");
            assert_eq!(
                ring.open_after_tick_gap(4, 1).await.err(),
                Some(Fault::Unavailable)
            );
            let cached = ring.get(4, 1).expect("gap Open removed cached working");
            assert_eq!((cached.day, cached.oldest), (working.day, working.oldest));
        })
        .await
        .expect("gap Open with vault down timed out");
    });
}

#[test]
fn floor_keeps_the_higher_oldest_after_refetch() {
    let driver = Rc::new(SimDriver::new(1, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let oldest = Rc::new(Cell::new(DAY));
            fake(
                2,
                (Secret::new([1; 16]), Secret::new([2; 16])),
                Fake::MovesOldest(Rc::clone(&oldest)),
            )
            .await;
            let ring = Ring::new(hosts(&[2]).0, settings());
            ring.open(4, 1).await.expect("open");
            let floor = ring.floor(4, 1).expect("initial floor");
            assert_eq!(floor.oldest, DAY);

            oldest.set(DAY - 1);
            assert_eq!(ring.fresh(4, 1).await.expect("fresh").oldest, DAY - 1);
            assert_eq!(ring.floor(4, 1), Some(floor));
        })
        .await
        .expect("refetch with lower oldest timed out");
    });
}

#[test]
fn floor_refuses_unwrap_before_sending_with_the_vault_down() {
    let driver = Rc::new(SimDriver::new(1, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            fake(
                2,
                (Secret::new([1; 16]), Secret::new([2; 16])),
                Fake::Closes,
            )
            .await;
            let ring = Ring::new(hosts(&[2, 3]).0, settings());
            let working = ring.open(4, 1).await.expect("open");
            assert_eq!(working.oldest, DAY);
            assert_eq!(ring.fresh(4, 1).await.err(), Some(Fault::Unavailable));
            let wrap = seal_batch(&working.today, 4, 1, DAY - 1, 2, 77, &Secret::new([3; 32]))
                .expect("wrap");

            let stats = ring.stats();
            assert_eq!(
                ring.unwrap(4, 1, 2, 77, &wrap).await.err(),
                Some(Fault::Gone)
            );
            assert_eq!(ring.stats().gone, stats.gone + 1);
            assert_eq!(ring.stats().unwraps, stats.unwraps);
        })
        .await
        .expect("unwrap with the vault down timed out");
    });
}

#[test]
fn floor_learned_during_create_survives_retention_failure() {
    let driver = Rc::new(SimDriver::new(1, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let oldest = Rc::new(Cell::new(DAY - 1));
            fake(
                2,
                (Secret::new([1; 16]), Secret::new([2; 16])),
                Fake::MovesOldest(Rc::clone(&oldest)),
            )
            .await;
            let ring = Ring::new(hosts(&[2]).0, settings());
            let working = ring.open(4, 1).await.expect("open");
            assert_eq!(ring.floor(4, 1).expect("initial floor").oldest, DAY - 1);
            let wrap = seal_batch(&working.today, 4, 1, DAY - 1, 2, 77, &Secret::new([3; 32]))
                .expect("wrap");

            oldest.set(DAY);
            assert_eq!(ring.create(4, 1, 30).await, Err(Fault::Busy));
            let unwraps = ring.stats().unwraps;
            assert_eq!(
                ring.unwrap(4, 1, 2, 77, &wrap).await.err(),
                Some(Fault::Gone)
            );
            assert_eq!(ring.stats().unwraps, unwraps);
            assert_eq!(ring.floor(4, 1).expect("raised floor").oldest, DAY);
        })
        .await
        .expect("create with failed retention timed out");
    });
}

#[test]
fn floor_is_forgotten_through_the_requested_generation() {
    let driver = Rc::new(SimDriver::new(1, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            fake(
                2,
                (Secret::new([1; 16]), Secret::new([2; 16])),
                Fake::Answers(DAY, 2),
            )
            .await;
            let ring = Ring::new(hosts(&[2]).0, settings());
            for (tenant, generation) in [(4, 1), (4, 2), (4, 3), (5, 1)] {
                ring.open(tenant, generation).await.expect("open");
                assert!(ring.floor(tenant, generation).is_some());
            }

            ring.forget(4, 2);
            assert_eq!(ring.floor(4, 1), None);
            assert_eq!(ring.floor(4, 2), None);
            assert!(ring.floor(4, 3).is_some());
            assert!(ring.floor(5, 1).is_some());
        })
        .await
        .expect("forget floors timed out");
    });
}

#[test]
fn floor_learned_during_unwrap_rejects_the_answer() {
    let driver = Rc::new(SimDriver::new(1, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let (started, mut unwrapping) = rt::channel();
            let (finish, release) = rt::channel();
            fake(
                2,
                (Secret::new([1; 16]), Secret::new([2; 16])),
                Fake::HoldsUnwrap {
                    started,
                    finish: Rc::new(Cell::new(Some(release))),
                },
            )
            .await;
            let ring = Ring::new(hosts(&[2]).0, settings());
            let wrap = Wrap {
                day: DAY - 1,
                shard: 2,
                generation: 1,
                enc: [0; 32],
                sealed: [0; 32 + crypto::TAG],
            };
            let pending = {
                let ring = ring.clone();
                spawn(async move { ring.unwrap(4, 1, 2, 77, &wrap).await })
            };
            unwrapping.recv().await.expect("unwrap request received");
            assert_eq!(ring.floor(4, 1), None);
            ring.open(4, 1).await.expect("open");
            assert_eq!(ring.floor(4, 1).expect("new floor").oldest, DAY);

            finish.send(()).expect("release unwrap");
            assert_eq!(pending.await.err(), Some(Fault::Gone));
            assert_eq!(ring.stats().gone, 1);
        })
        .await
        .expect("unwrap with a new floor timed out");
    });
}

#[test]
fn create_sets_retention_adopts_a_retry_and_refuses_another_generation() {
    let driver = Rc::new(SimDriver::new(8, quiet()));
    run(&driver, {
        let driver = Rc::clone(&driver);
        async move {
            let _server = serve("/a", 1).await;
            let ring = Ring::new(hosts(&[1]).0, settings());
            assert_eq!(ring.create(4, 1, 30).await, Ok(()));
            let first = ring.get(4, 1).expect("cached");
            assert_eq!(ring.stats().opens, 0);
            assert_eq!(ring.create(4, 1, 60).await, Ok(()));
            let again = ring.open(4, 1).await.expect("open");
            let label = [&4u32.to_le_bytes()[..], &1u32.to_le_bytes()].concat();
            let sealed = first.keys.seal(&label, b"mail").expect("seal");
            assert_eq!(again.keys.open(&label, &sealed).expect("open"), b"mail");
            assert_eq!(ring.create(4, 2, 30).await, Err(Fault::Conflict));
            sleep(Duration::from_secs(1)).await;
            let disk = driver.disk();
            let audit = disk
                .contents(&Path::new("/a").join("audit"))
                .expect("audit");
            let text = String::from_utf8(audit.to_vec()).expect("text");
            assert_eq!(text.matches(" retention 4 1 ").count(), 2, "{text}");
        }
    });
}

#[test]
fn create_retry_updates_cached_retention() {
    let driver = Rc::new(SimDriver::new(8, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let _server = serve("/a", 1).await;
            let ring = Ring::new(hosts(&[1]).0, settings());
            ring.create(4, 1, 30).await.expect("create");
            assert_eq!(ring.get(4, 1).expect("cached").retention, 30);
            ring.create(4, 1, 7).await.expect("create retry");
            let pending = Some(PendingRetention {
                days: 7,
                effective_day: DAY + 2,
            });
            let cached = ring.get(4, 1).expect("cached retry");
            assert_eq!(
                (cached.retention, cached.pending_retention()),
                (30, pending)
            );
            let fresh = ring.fresh(4, 1).await.expect("fresh");
            assert_eq!((fresh.retention, fresh.pending_retention()), (30, pending));
            let next = fresh.next_day();
            assert_eq!((next.retention, next.pending_retention()), (30, pending));

            ring.create(4, 1, 60).await.expect("raise retention");
            let raised = ring.get(4, 1).expect("cached raise");
            assert_eq!((raised.retention, raised.pending_retention()), (60, None));
            let fresh = ring.fresh(4, 1).await.expect("fresh raise");
            assert_eq!((fresh.retention, fresh.pending_retention()), (60, None));
        })
        .await
        .expect("retention test timed out");
    });
}

#[test]
fn retention_create_survives_a_dropped_followup_reply_without_moving_the_deadline() {
    let mut config = quiet();
    config.wall_start_ms = 100 * DAY_MS as u64;
    let driver = Rc::new(SimDriver::new(8, config));
    run(&driver, async {
        rt::timeout(Duration::from_hours(26), async {
            let server = serve_on_day("/a", 1, Settings::default(), 100).await;
            create(1, 4).await;
            let listener = TcpListener::bind(at(2), 4).await.expect("bind");
            spawn(async move {
                let (stream, _) = listener.accept().await.expect("accept");
                server.serve(DropFourthReply {
                    stream,
                    replies: Cell::new(0),
                });
            });

            let ring = Ring::new(hosts(&[2]).0, settings());
            let first = ring.create(4, 1, 1).await;
            sleep(Duration::from_hours(25)).await;
            assert_eq!(wall_day(), 101);
            let retry = Ring::new(hosts(&[1]).0, settings());
            retry.create(4, 1, 1).await.expect("retry decrease");
            let cached = retry.get(4, 1).expect("cached retry");
            let effective_day = cached
                .pending_retention()
                .map(|pending| pending.effective_day);
            assert_eq!((first, effective_day), (Ok(()), Some(102)));
        })
        .await
        .expect("retention retry timed out");
    });
}

#[test]
fn open_refetches_stale_pending_retention_for_a_live_tenant() {
    let mut config = quiet();
    config.wall_start_ms = u64::from(DAY) * DAY_MS as u64;
    let driver = Rc::new(SimDriver::new(8, config));
    run(&driver, async {
        rt::timeout(Duration::from_hours(75), async {
            serve_with_settings("/a", 1, slow_vault_settings()).await;
            let ring = Ring::new(
                hosts(&[1]).0,
                RingSettings {
                    slow: Duration::from_mins(20),
                    ..settings()
                },
            );
            ring.create(4, 1, 3).await.expect("create tenant");
            ring.create(4, 1, 1).await.expect("schedule decrease");
            let cached = ring.get(4, 1).expect("cached decrease");
            assert_eq!(cached.day, DAY);
            assert!(cached.pending_retention().is_some());

            sleep(Duration::from_hours(73)).await;
            assert_eq!(wall_day(), DAY + 3);
            assert!(ring.get(4, 1).is_none());
            assert!(cached.search_key(DAY, wall_day()).is_none());

            let opens = ring.stats().opens;
            let working = ring.open(4, 1).await.expect("open live tenant");
            assert_eq!((working.day, working.retention), (DAY + 3, 1));
            assert_eq!(working.pending_retention(), None);
            assert_eq!(ring.stats().opens - opens, 1);
        })
        .await
        .expect("stale open test timed out");
    });
}

#[test]
fn stale_key_reads_share_one_open_when_the_vault_is_behind() {
    let mut config = quiet();
    config.wall_start_ms = u64::from(DAY) * DAY_MS as u64;
    let driver = Rc::new(SimDriver::new(8, config));
    let clock = Rc::clone(&driver);
    run(&driver, async move {
        rt::timeout(Duration::from_mins(1), async {
            let server = serve("/a", 1).await;
            let (started, mut held) = rt::channel();
            let (release, gate) = rt::channel();
            let reply_gate = Rc::new(Cell::new(None));
            hold_reply(server, 0x82, started, Rc::clone(&reply_gate)).await;
            let ring = Ring::new(hosts(&[2]).0, settings());
            ring.create(4, 1, 3).await.expect("create tenant");
            ring.create(4, 1, 1).await.expect("schedule decrease");
            let cached = ring.get(4, 1).expect("cached decrease");
            let key = Secret::new([3; 32]);
            let wrap = seal_batch(&cached.today, 4, 1, DAY, 2, 77, &key).expect("wrap");
            clock.jump_wall_clock(3 * DAY_MS);
            assert_eq!(wall_day(), DAY + 3);
            assert!(ring.get(4, 1).is_none());
            assert!(cached.search_key(DAY, wall_day()).is_none());

            let opens = ring.stats().opens;
            reply_gate.set(Some(gate));
            let opened = {
                let ring = ring.clone();
                spawn(async move { ring.open(4, 1).await })
            };
            let sealing = {
                let ring = ring.clone();
                spawn(async move { ring.sealing(4, 1).await })
            };
            let fresh = {
                let ring = ring.clone();
                spawn(async move { ring.fresh(4, 1).await })
            };
            held.recv().await.expect("stale Open reply held");
            sleep(Duration::from_millis(100)).await;
            release.send(()).expect("release stale reply");

            assert_eq!(opened.await.err(), Some(Fault::Unavailable));
            assert_eq!(sealing.await.err(), Some(Fault::Unavailable));
            assert_eq!(fresh.await.err(), Some(Fault::Unavailable));
            assert_eq!(ring.stats().opens - opens, 1);
            assert!(ring.get(4, 1).is_none());
            assert_eq!(ring.open(4, 1).await.err(), Some(Fault::Unavailable));
            assert_eq!(ring.sealing(4, 1).await.err(), Some(Fault::Unavailable));
            assert_eq!(ring.fresh(4, 1).await.err(), Some(Fault::Unavailable));
            assert_eq!(ring.stats().opens - opens, 1, "same-day Open count");
            assert_eq!(
                ring.unwrap(4, 1, 2, 77, &wrap).await.err(),
                Some(Fault::Unavailable)
            );
            clock.jump_wall_clock(DAY_MS);
            assert_eq!(ring.open(4, 1).await.err(), Some(Fault::Unavailable));
            assert_eq!(ring.stats().opens - opens, 2);
        })
        .await
        .expect("stale reply test timed out");
    });
}

#[test]
fn pending_retention_rejects_an_unwrap_reply_after_force_time() {
    let mut config = quiet();
    config.wall_start_ms = u64::from(DAY) * DAY_MS as u64;
    let driver = Rc::new(SimDriver::new(8, config));
    let clock = Rc::clone(&driver);
    run(&driver, async move {
        rt::timeout(Duration::from_hours(45), async {
            let force_after = Duration::from_mins(1);
            let server = serve_with_settings(
                "/a",
                1,
                Settings {
                    force_after,
                    tick: Duration::from_secs(1),
                    ..Settings::default()
                },
            )
            .await;
            let (started, mut held) = rt::channel();
            let (release, gate) = rt::channel();
            hold_reply(server, 0x83, started, Rc::new(Cell::new(Some(gate)))).await;
            let ring = Ring::new(
                hosts(&[2]).0,
                RingSettings {
                    force_after,
                    deadline: Duration::from_mins(3),
                    ..settings()
                },
            );
            ring.create(4, 1, 3).await.expect("create tenant");
            ring.create(4, 1, 1).await.expect("schedule decrease");
            let initial = ring.get(4, 1).expect("initial keys");
            let key = Secret::new([3; 32]);
            let wrap = seal_batch(&initial.today, 4, 1, DAY, 2, 77, &key).expect("wrap");

            sleep(Duration::from_secs(44 * 3600 - 15)).await;
            clock.jump_wall_clock(4 * 3_600_000 + 45_000);
            assert_eq!(wall_day(), DAY + 2);
            assert!(rt::wall_ms() % (DAY_MS as u64) < 60_000);
            let client = Client::new(TcpStream::connect(at(1)).await.expect("connect"));
            assert!(matches!(
                client.call(&Request::Open { tenant: 4, generation: 1 }).await,
                Ok(Answer::Keys { day, oldest: DAY, .. }) if day == DAY + 1
            ));
            let working = ring.fresh(4, 1).await.expect("open before force time");
            assert_eq!(working.day, DAY + 1);
            assert_eq!(
                working.pending_retention().map(|pending| pending.days),
                Some(1)
            );

            let unwrapping = {
                let ring = ring.clone();
                let wrap = wrap.clone();
                spawn(async move { ring.unwrap(4, 1, 2, 77, &wrap).await })
            };
            held.recv().await.expect("successful unwrap reply held");
            sleep(Duration::from_mins(2)).await;
            assert_eq!(wall_day(), DAY + 2);
            assert!(rt::wall_ms() % DAY_MS as u64 >= 60_000);
            assert!(matches!(
                client.call(&Request::Open { tenant: 4, generation: 1 }).await,
                Ok(Answer::Keys { day, oldest, .. }) if (day, oldest) == (DAY + 2, DAY + 1)
            ));
            release.send(()).expect("release unwrap reply");
            assert_eq!(unwrapping.await.err(), Some(Fault::Unavailable));
            assert_eq!(
                ring.unwrap(4, 1, 2, 77, &wrap).await.err(),
                Some(Fault::Gone)
            );
        })
        .await
        .expect("late unwrap test timed out");
    });
}

#[test]
fn sealing_reuses_an_in_flight_pending_retention_refresh() {
    let mut config = quiet();
    config.wall_start_ms = u64::from(DAY) * DAY_MS as u64;
    let driver = Rc::new(SimDriver::new(8, config));
    let clock = Rc::clone(&driver);
    run(&driver, async move {
        rt::timeout(Duration::from_mins(1), async {
            let server = serve("/a", 1).await;
            let (started, mut held) = rt::channel();
            let (release, gate) = rt::channel();
            let reply_gate = Rc::new(Cell::new(None));
            hold_reply(server, 0x82, started, Rc::clone(&reply_gate)).await;
            let ring = Ring::new(hosts(&[2]).0, settings());
            ring.create(4, 1, 3).await.expect("create tenant");
            ring.create(4, 1, 2).await.expect("schedule decrease");
            clock.jump_wall_clock(2 * DAY_MS);
            assert_eq!(wall_day(), DAY + 2);

            let opens = ring.stats().opens;
            reply_gate.set(Some(gate));
            ring.refresh(4, 1);
            held.recv().await.expect("background Open reply held");
            let sealing = {
                let ring = ring.clone();
                spawn(async move { ring.sealing(4, 1).await })
            };
            sleep(Duration::from_millis(100)).await;
            release.send(()).expect("release background Open reply");
            sealing.await.expect("sealing after refresh");
            let opened = ring.stats().opens - opens;
            assert!(opened <= 1, "sealing during refresh sent {opened} Opens");
        })
        .await
        .expect("sealing during refresh timed out");
    });
}

#[test]
fn a_retention_raise_at_rollover_keeps_search_keys_until_force_time() {
    let mut config = quiet();
    config.wall_start_ms = 100 * DAY_MS as u64;
    let driver = Rc::new(SimDriver::new(8, config));
    run(&driver, async {
        rt::timeout(Duration::from_hours(100), async {
            let force_after = Duration::from_hours(2);
            let vault_settings = Settings {
                force_after,
                ..fast_vault_settings()
            };
            let after_force = rt::now()
                + Duration::from_hours(96)
                + vault_settings.day_hold
                + 2 * vault_settings.tick
                + force_after;
            serve_on_day("/a", 1, vault_settings, 100).await;
            let ring = Ring::new(
                hosts(&[1]).0,
                RingSettings {
                    force_after,
                    slow: Duration::from_mins(20),
                    ..settings()
                },
            );
            ring.create(4, 1, 3).await.expect("create tenant");
            sleep(Duration::from_hours(49)).await;
            ring.create(4, 1, 1).await.expect("schedule decrease");
            sleep(Duration::from_hours(24)).await;
            let cached = ring.fresh(4, 1).await.expect("fetch on day 103");
            assert_eq!((cached.day, cached.oldest), (103, 100));
            assert!(cached.pending_retention().is_some());

            sleep(Duration::from_hours(24)).await;
            assert_eq!(wall_day(), 104);
            ring.create(4, 1, 3).await.expect("raise retention");
            let raised = ring.get(4, 1).expect("cached raise");
            assert_eq!((raised.day, raised.oldest, raised.retention), (104, 100, 3));
            assert_eq!(raised.pending_retention(), None);
            assert_eq!(ring.floor(4, 1).expect("raised floor").projected, None);
            assert!(raised.search_key(100, 104).is_some(), "lost live day 100");

            rt::sleep_until(after_force).await;
            assert_eq!(wall_day(), 104);
            let client = Client::new(TcpStream::connect(at(1)).await.expect("connect"));
            let reply = client
                .call(&Request::Open {
                    tenant: 4,
                    generation: 1,
                })
                .await;
            assert!(matches!(
                reply,
                Ok(Answer::Keys {
                    day: 104,
                    oldest: 101,
                    ..
                })
            ));
            let forced = ring.get(4, 1).expect("cached keys after force time");
            assert!(forced.search_key(100, 104).is_none());
            assert!(forced.search_key(101, 104).is_some());
        })
        .await
        .expect("rollover raise test timed out");
    });
}

#[test]
fn retention_search_keys_stay_above_the_floor_after_local_settled() {
    check_retention_search_after_settled(false);
}

#[test]
fn retention_search_keys_stay_above_the_floor_after_another_client_settles() {
    check_retention_search_after_settled(true);
}

fn check_retention_search_after_settled(another_client: bool) {
    let mut config = quiet();
    config.wall_start_ms = 100 * DAY_MS as u64;
    let driver = Rc::new(SimDriver::new(8, config));
    let clock = Rc::clone(&driver);
    run(&driver, async move {
        rt::timeout(Duration::from_hours(122), async {
            let force_after = Duration::from_hours(2);
            let _server = serve_on_day(
                "/a",
                1,
                Settings {
                    force_after,
                    ..slow_vault_settings()
                },
                100,
            )
            .await;
            let ring = Ring::new(
                hosts(&[1]).0,
                RingSettings {
                    force_after,
                    slow: Duration::from_mins(20),
                    ..settings()
                },
            );
            ring.create(4, 1, 3).await.expect("initial create");
            sleep(Duration::from_hours(49)).await;
            assert_eq!(wall_day(), 102);
            ring.create(4, 1, 1).await.expect("schedule decrease");
            sleep(Duration::from_hours(42)).await;
            let cached = ring.fresh(4, 1).await.expect("fetch on day 103");
            assert_eq!((cached.day, cached.oldest), (103, 100));
            assert!(cached.search_key(100, 103).is_some());

            clock.jump_wall_clock(5 * 3_600_000);
            ring.open(4, 1)
                .await
                .expect("read pending policy on wall day 104");
            sleep(Duration::from_mins(110)).await;
            assert_eq!(wall_day(), 104);
            let before = ring.get(4, 1).expect("cached before settled");
            assert_eq!((before.day, before.oldest), (103, 100));
            let floor = ring.floor(4, 1).expect("tenant floor");
            assert_eq!((floor.oldest, floor.projected), (100, Some(103)));
            assert!(before.pending_retention().is_some());
            assert!(before.search_key(100, 104).is_none());
            let settled = Request::Settled { day: 102 };
            let answer = if another_client {
                let client = Client::new(TcpStream::connect(at(1)).await.expect("connect"));
                client.call(&settled).await
            } else {
                ring.call(&settled).await
            };
            assert!(matches!(answer, Ok(Answer::Done)));
            assert!(matches!(
                ring.call(&Request::Open {
                    tenant: 4,
                    generation: 1
                })
                .await,
                Ok(Answer::Keys {
                    day: 104,
                    oldest: 103,
                    ..
                })
            ));
            let working = ring.sealing(4, 1).await.expect("sealing on day 104");
            assert!(
                working.search_key(100, 104).is_none(),
                "served search key for shredded day 100 at wall day 104"
            );
            assert!(working.search_key(103, 104).is_some());
            assert!(before.search_key(100, 104).is_none());
            assert!(cached.search_key(100, 104).is_none());

            assert!(matches!(
                ring.call(&Request::Settled { day: 103 }).await,
                Ok(Answer::Done)
            ));
            sleep(Duration::from_hours(24)).await;
            assert!(matches!(
                ring.call(&Request::Open {
                    tenant: 4,
                    generation: 1
                })
                .await,
                Ok(Answer::Keys {
                    day: 105,
                    oldest: 104,
                    ..
                })
            ));
            assert!(before.search_key(103, 105).is_none());
            ring.fresh(4, 1).await.expect("observe the new vault floor");
            let working = ring.sealing(4, 1).await.expect("sealing after rollover");
            assert!(working.search_key(103, 105).is_none());
            assert!(working.search_key(104, 105).is_some());
        })
        .await
        .expect("settled retention test timed out");
    });
}

#[test]
fn pending_retention_filters_unwraps_and_searches_without_extra_opens() {
    let mut config = quiet();
    config.wall_start_ms = u64::from(DAY) * DAY_MS as u64;
    let driver = Rc::new(SimDriver::new(8, config));
    let clock = Rc::clone(&driver);
    run(&driver, async move {
        rt::timeout(Duration::from_hours(26), async {
            let force_after = Duration::from_hours(9);
            serve_with_settings(
                "/a",
                1,
                Settings {
                    force_after,
                    ..slow_vault_settings()
                },
            )
            .await;
            let ring = Ring::new(
                hosts(&[1]).0,
                RingSettings {
                    force_after,
                    slow: Duration::from_mins(20),
                    ..settings()
                },
            );
            ring.create(4, 1, 3).await.expect("initial create");
            ring.create(4, 1, 1).await.expect("schedule decrease");
            let working = ring.get(4, 1).expect("cached decrease");
            let key = Secret::new([3; 32]);
            let wrap = seal_batch(&working.today, 4, 1, DAY, 2, 77, &key).expect("wrap");
            let kept =
                seal_batch(&working.tomorrow, 4, 1, DAY + 1, 2, 78, &key).expect("wrap tomorrow");
            sleep(Duration::from_hours(25)).await;
            clock.jump_wall_clock(DAY_MS);
            assert_eq!(wall_day(), DAY + 2);
            let working = ring.fresh(4, 1).await.expect("fetch on the gap day");
            assert_eq!(working.day, DAY + 1);
            let oldest = ring.floor(4, 1).expect("tenant floor").oldest;
            let fault = ring.unwrap(4, 1, 2, 77, &wrap).await.err();
            assert_eq!(
                (working.oldest, oldest, fault),
                (DAY, DAY, Some(Fault::Unavailable))
            );

            let before = ring.stats().opens;
            let mut unwraps = Vec::new();
            let mut searches = Vec::new();
            for _ in 0..8 {
                let reader = ring.clone();
                let wrap = wrap.clone();
                unwraps.push(spawn(
                    async move { reader.unwrap(4, 1, 2, 77, &wrap).await },
                ));
                let reader = ring.clone();
                searches.push(spawn(async move { reader.sealing(4, 1).await }));
            }
            for unwrapped in unwraps {
                assert_eq!(unwrapped.await.err(), Some(Fault::Unavailable));
            }
            for searched in searches {
                let found = searched.await.expect("search keys");
                assert!(found.search_key(DAY, DAY + 2).is_none());
                assert!(found.search_key(DAY + 1, DAY + 2).is_some());
                assert!(found.pending_retention().is_some());
            }
            sleep(Duration::from_mins(11)).await;
            clock.jump_wall_clock(3_600_000);
            assert_eq!(wall_day(), DAY + 2);
            for _ in 0..8 {
                assert_eq!(
                    ring.unwrap(4, 1, 2, 77, &wrap).await.err(),
                    Some(Fault::Unavailable)
                );
                assert_eq!(
                    ring.unwrap(4, 1, 2, 78, &kept)
                        .await
                        .expect("unwrap")
                        .expose(),
                    key.expose()
                );
                assert!(
                    ring.sealing(4, 1)
                        .await
                        .expect("search keys")
                        .search_key(DAY, DAY + 2)
                        .is_none()
                );
            }
            assert_eq!(ring.stats().opens, before);
        })
        .await
        .expect("pending retention test timed out");
    });
}

#[test]
fn cached_working_filters_keys_at_the_pending_retention_floor() {
    let mut config = quiet();
    config.wall_start_ms = u64::from(DAY) * DAY_MS as u64;
    let driver = Rc::new(SimDriver::new(8, config));
    let clock = Rc::clone(&driver);
    run(&driver, async move {
        rt::timeout(Duration::from_hours(130), async {
            let force_after = Duration::from_hours(2);
            let vault_settings = Settings {
                force_after,
                ..fast_vault_settings()
            };
            let rollover_wait = (vault_settings.day_hold + 2 * vault_settings.tick).as_secs();
            let _server = serve_with_settings("/a", 1, vault_settings).await;
            let ring_settings = RingSettings {
                force_after,
                slow: Duration::from_mins(20),
                ..settings()
            };
            let ring = Ring::new(hosts(&[1]).0, ring_settings);
            let rollover = Ring::new(hosts(&[1]).0, ring_settings);
            ring.create(4, 1, 3).await.expect("create tenant");
            let first = ring.get(4, 1).expect("initial keys");
            let key = Secret::new([3; 32]);
            let first_wrap = seal_batch(&first.today, 4, 1, DAY, 2, 77, &key).expect("wrap");

            sleep(Duration::from_hours(51)).await;
            let decrease_day = DAY + 2;
            let effective_day = decrease_day + 2;
            assert_eq!(wall_day(), decrease_day);
            assert!(matches!(
                ring.call(&Request::Retention {
                    tenant: 4,
                    generation: 1,
                    days: 1,
                })
                .await
                .expect("schedule decrease"),
                Answer::Done
            ));
            let cached = ring.fresh(4, 1).await.expect("fetch pending decrease");
            assert_eq!(cached.day, decrease_day);
            let wraps = [
                first_wrap,
                seal_batch(&cached.tomorrow, 4, 1, decrease_day + 1, 2, 78, &key)
                    .expect("wrap tomorrow"),
            ];
            for (wait, jump, after_refetch, day, oldest, retention) in [
                (0, 0, 0, decrease_day, DAY, 3),
                (24, 0, 0, decrease_day + 1, DAY, 3),
                (17, 4, rollover_wait, effective_day, DAY, 1),
                (2, 0, 0, effective_day, DAY + 3, 1),
                (24, 0, 0, effective_day + 1, DAY + 4, 1),
            ] {
                let wait = Duration::from_hours(wait);
                sleep(wait).await;
                clock.jump_wall_clock(jump * 3_600_000);
                if wait >= keys::MAX_CACHE_AGE {
                    assert!(ring.get(4, 1).is_none());
                    ring.open(4, 1).await.expect("refetch expired keys");
                }
                sleep(Duration::from_secs(after_refetch)).await;
                assert_eq!(wall_day(), day);
                assert!(matches!(
                    ring.call(&Request::Open { tenant: 4, generation: 1 }).await,
                    Ok(Answer::Keys { oldest: vault_oldest, .. }) if vault_oldest == oldest
                ));
                check_retention_search_eviction(&rollover, day, oldest, effective_day).await;
                let floor = oldest.max(day - u32::from(retention));
                let working = ring.get(4, 1).expect("still cached");
                assert_eq!(working.retention, retention);
                let sealed = ring
                    .sealing(4, 1)
                    .await
                    .expect("search keys for current day");
                for (id, wrap) in (77..).zip(&wraps) {
                    let above_projection = wrap.day >= floor;
                    check_retention_batch(&ring, id, wrap, oldest, floor, &key).await;
                    assert_eq!(
                        working.search.days().contains(&wrap.day),
                        above_projection,
                        "cached search on day {day} at floor {oldest}"
                    );
                    assert_eq!(
                        cached.search_key(wrap.day, day).is_some(),
                        day == decrease_day && above_projection,
                        "held search on day {day} at floor {oldest}"
                    );
                    assert_eq!(
                        sealed.search_key(wrap.day, day).is_some(),
                        above_projection,
                        "sealing search on day {day} at floor {oldest}"
                    );
                }
            }
        })
        .await
        .expect("cached retention test timed out");
    });
}

#[test]
fn a_retention_lowered_on_another_ring_trims_search_keys_on_every_ring() {
    let mut config = quiet();
    config.wall_start_ms = u64::from(DAY) * DAY_MS as u64;
    let driver = Rc::new(SimDriver::new(8, config));
    let clock = Rc::clone(&driver);
    run(&driver, async move {
        rt::timeout(Duration::from_hours(130), async {
            let force_after = Duration::from_hours(2);
            let vault_settings = Settings {
                force_after,
                ..fast_vault_settings()
            };
            let rollover_wait = (vault_settings.day_hold + 2 * vault_settings.tick).as_secs();
            let _server = serve_with_settings("/a", 1, vault_settings).await;
            let ring_settings = || RingSettings {
                force_after,
                slow: Duration::from_mins(20),
                ..settings()
            };
            let a = Ring::new(hosts(&[1]).0, ring_settings());
            let b = Ring::new(hosts(&[1]).0, ring_settings());

            a.create(4, 1, 3).await.expect("create tenant on a");
            let first = a.get(4, 1).expect("initial keys on a");
            assert_eq!(first.retention, 3);
            assert!(first.pending_retention().is_none());
            let key = Secret::new([3; 32]);
            let old = seal_batch(&first.today, 4, 1, DAY, 2, 77, &key).expect("wrap old batch");
            let next = seal_batch(&first.tomorrow, 4, 1, DAY + 1, 2, 78, &key)
                .expect("wrap batch on day after create");

            sleep(Duration::from_hours(51)).await;
            let decrease_day = DAY + 2;
            let effective_day = decrease_day + 2;
            assert_eq!(wall_day(), decrease_day);
            b.create(4, 1, 1).await.expect("schedule decrease on b");
            assert!(a.get(4, 1).is_none(), "initial cache expired");
            let pending = a.open(4, 1).await.expect("refetch expired keys on a");
            let decrease = pending.pending_retention().expect("pending decrease on a");
            assert_eq!((decrease.days, decrease.effective_day), (1, effective_day));
            let lowered = seal_batch(&pending.today, 4, 1, decrease_day, 2, 79, &key)
                .expect("wrap batch on decrease day");
            let kept = seal_batch(&pending.tomorrow, 4, 1, effective_day - 1, 2, 80, &key)
                .expect("wrap retained batch");

            for (wait, jump, after_refetch, day, oldest, retention) in [
                (0, 0, 0, decrease_day, DAY, 3),
                (24, 0, 0, effective_day - 1, DAY, 3),
                (17, 4, rollover_wait, effective_day, DAY, 1),
                (2, 0, 0, effective_day, effective_day - 1, 1),
                (24, 0, 0, effective_day + 1, effective_day, 1),
            ] {
                let wait = Duration::from_hours(wait);
                sleep(wait).await;
                clock.jump_wall_clock(jump * 3_600_000);
                if wait >= keys::MAX_CACHE_AGE {
                    assert!(a.get(4, 1).is_none(), "cache expired on wall day {day}");
                    a.open(4, 1).await.expect("refetch expired keys on a");
                }
                sleep(Duration::from_secs(after_refetch)).await;
                assert_eq!(wall_day(), day);

                let vault = b.call(&Request::Open { tenant: 4, generation: 1 }).await;
                assert!(
                    matches!(vault, Ok(Answer::Keys { oldest: vault_oldest, .. }) if vault_oldest == oldest),
                    "vault floor on wall day {day} should be {oldest}"
                );
                check_retention_search_eviction(&b, day, oldest, effective_day).await;
                let floor = oldest.max(day - u32::from(retention));
                let cached = a.get(4, 1).expect("cached keys on a");
                assert_eq!(cached.retention, retention, "retention on wall day {day}");
                let sealing = a.sealing(4, 1).await.expect("sealing keys on a");
                for (id, wrap) in [(77, &old), (78, &next), (79, &lowered), (80, &kept)] {
                    let live = wrap.day >= floor;
                    assert_eq!(
                        cached.search.days().contains(&wrap.day),
                        live,
                        "cached search for batch day {} on wall day {day} at floor {floor}",
                        wrap.day
                    );
                    assert_eq!(
                        sealing.search_key(wrap.day, day).is_some(),
                        live,
                        "sealing search for batch day {} on wall day {day} at floor {floor}",
                        wrap.day
                    );
                    check_retention_batch(&a, id, wrap, oldest, floor, &key).await;
                }
            }
        })
        .await
        .expect("two-ring retention test timed out");
    });
}

async fn check_retention_search_eviction(ring: &Ring, day: u32, oldest: u32, effective_day: u32) {
    if day != effective_day {
        return;
    }
    let expires = effective_day - 2;
    let live = expires >= oldest;
    let working = if live {
        ring.fresh(4, 1).await.expect("cache confirmed retention")
    } else {
        ring.get(4, 1).expect("cached keys after force time")
    };
    assert_eq!(
        (working.day, working.pending_retention()),
        (effective_day, None)
    );
    assert_eq!(
        working.search.days().contains(&expires),
        live,
        "cached search key for day {expires} at vault floor {oldest}"
    );
}

async fn check_retention_batch(
    ring: &Ring,
    id: u64,
    wrap: &Wrap,
    oldest: u32,
    projected: u32,
    key: &Secret<32>,
) {
    let result = ring.unwrap(4, 1, 2, id, wrap).await;
    if wrap.day >= projected {
        assert_eq!(result.expect("live batch").expose(), key.expose());
    } else {
        let fault = if wrap.day < oldest {
            Fault::Gone
        } else {
            Fault::Unavailable
        };
        assert_eq!(
            result.err(),
            Some(fault),
            "batch day {} at observed floor {oldest} and projected floor {projected}",
            wrap.day
        );
    }
}

#[test]
fn unwrap_answers_once_per_batch_and_maps_refusals() {
    let driver = Rc::new(SimDriver::new(9, quiet()));
    run(&driver, async {
        let _server = serve("/a", 1).await;
        let ring = Ring::new(hosts(&[1]).0, settings());
        ring.create(4, 1, 30).await.expect("create");
        let working = ring.open(4, 1).await.expect("open");
        let mut batches = Batches::new(BatchSettings::default());
        let batch = batches.seal(&working, 2, 77, rt::now()).expect("seal");
        let wrap = Wrap::decode(&batch.wrap).expect("wrap");
        let mut tasks = Vec::new();
        for _ in 0..10 {
            let ring = ring.clone();
            let wrap = wrap.clone();
            tasks.push(spawn(async move { ring.unwrap(4, 1, 2, 77, &wrap).await }));
        }
        let message = [7; 16];
        let aad = crypto::aad(4, 1, &message, 0, 1);
        let sealed = batch.key.record(&message, 0, 1).seal_one(&aad, b"mail");
        for task in tasks {
            let key = BatchKey::new(&task.await.expect("unwrap"));
            let opened = key.record(&message, 0, 1).open_one(&aad, &sealed);
            assert_eq!(opened.expect("open"), b"mail");
        }
        assert_eq!(ring.stats().unwraps, 1);
        let ninety = batches.seal(&working, 3, 90, rt::now()).expect("seal");
        let ninety = Wrap::decode(&ninety.wrap).expect("wrap");
        let mut tampered = ninety.clone();
        tampered.enc[0] ^= 1;
        let joined = {
            let ring = ring.clone();
            let wrap = ninety.clone();
            spawn(async move { ring.unwrap(4, 1, 3, 90, &wrap).await })
        };
        while ring.stats().unwraps < 2 {
            rt::yield_now().await;
        }
        let other = {
            let ring = ring.clone();
            let wrap = ninety.clone();
            spawn(async move { ring.unwrap(5, 1, 3, 90, &wrap).await })
        };
        assert_eq!(
            ring.unwrap(4, 1, 3, 90, &tampered).await.err(),
            Some(Fault::Bad)
        );
        assert!(joined.await.is_ok());
        assert_eq!(other.await.err(), Some(Fault::Unknown));
        assert_eq!(
            ring.unwrap(4, 2, 2, 77, &wrap).await.err(),
            Some(Fault::Bad)
        );
        assert_eq!(
            ring.unwrap(4, 1, 3, 77, &wrap).await.err(),
            Some(Fault::Bad)
        );
        assert_eq!(ring.stats().unwraps, 3);
        assert_eq!(
            ring.unwrap(4, 1, 2, 78, &wrap).await.err(),
            Some(Fault::Bad)
        );
        assert_eq!(
            ring.unwrap(9, 1, 2, 77, &wrap).await.err(),
            Some(Fault::Unknown)
        );
        let old =
            seal_batch(&working.today, 4, 1, DAY - 5, 2, 80, &Secret::new([3; 32])).expect("wrap");
        assert_eq!(
            ring.unwrap(4, 1, 2, 80, &old).await.err(),
            Some(Fault::Gone)
        );
        assert_eq!(ring.stats().gone, 1);
    });
}

#[test]
fn keys_down_is_unavailable_and_retries_back_off() {
    let driver = Rc::new(SimDriver::new(2, quiet()));
    run(&driver, async {
        let (connect, tries) = hosts(&[9]);
        let ring = Ring::new(connect, settings());
        assert_eq!(ring.open(4, 1).await.err(), Some(Fault::Unavailable));
        assert_eq!(ring.open(4, 1).await.err(), Some(Fault::Unavailable));
        assert_eq!(tries.get(), 1);
        sleep(Duration::from_millis(150)).await;
        assert_eq!(ring.open(4, 1).await.err(), Some(Fault::Unavailable));
        assert_eq!(tries.get(), 2);
        sleep(Duration::from_millis(150)).await;
        assert_eq!(ring.open(4, 1).await.err(), Some(Fault::Unavailable));
        assert_eq!(tries.get(), 2);
        assert!(!ring.failed());
    });
}

#[test]
fn a_stuck_connection_times_out_and_the_ring_reconnects() {
    let driver = Rc::new(SimDriver::new(3, quiet()));
    run(&driver, async {
        let _server = serve("/a", 1).await;
        create(1, 4).await;
        let closed = fake(2, hello(1).await, Fake::Silent).await;
        let (connect, tries) = hosts(&[2, 1]);
        let ring = Ring::new(connect, settings());
        let begin = rt::now();
        assert_eq!(ring.open(4, 1).await.err(), Some(Fault::Unavailable));
        assert!(rt::now().saturating_duration_since(begin) >= Duration::from_secs(1));
        assert_eq!(ring.stats().drops, 1);
        sleep(Duration::from_millis(200)).await;
        assert_eq!(closed.get(), 1);
        let working = ring.open(4, 1).await.expect("open after reconnect");
        assert_eq!(working.day, DAY);
        assert_eq!(tries.get(), 2);
        assert_eq!(ring.stats().connects, 2);
    });
}

#[test]
fn a_fresh_in_flight_when_the_ring_fails_is_failed() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        let _first = serve("/a", 1).await;
        let _second = serve("/b", 3).await;
        fake(2, hello(1).await, Fake::Closes).await;
        let (connect, _) = hosts(&[2, 3]);
        let ring = Ring::new(connect, settings());
        assert!(ring.open(4, 1).await.is_ok());
        sleep(Duration::from_millis(200)).await;
        rt::timeout(Duration::from_secs(5), async {
            let reconnecting = ring.clone();
            let opening = spawn(async move { reconnecting.open(4, 2).await });
            rt::yield_now().await;
            rt::yield_now().await;
            assert!(!ring.failed());
            let fresh = ring.fresh(4, 3).await;
            assert_eq!(opening.await.err(), Some(Fault::Failed));
            assert_eq!(fresh.err(), Some(Fault::Failed));
        })
        .await
        .expect("fresh timed out");
        assert!(ring.failed());
    });
}

#[test]
fn an_open_answer_queued_before_ring_failure_is_refused() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            fake(
                2,
                (Secret::new([1; 16]), Secret::new([2; 16])),
                Fake::Closes,
            )
            .await;
            fake(
                3,
                (Secret::new([3; 16]), Secret::new([2; 16])),
                Fake::Silent,
            )
            .await;
            let ring = Ring::new(hosts(&[2, 3]).0, settings());
            let mut pending = pin!(ring.open(4, 1));
            poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            ring.open(4, 1).await.expect("other waiter received keys");
            assert_eq!(ring.stats().opens, 1);
            sleep(Duration::from_millis(200)).await;
            assert_eq!(ring.hello().await, Err(Error::Changed));
            assert!(ring.failed());

            let refused = ring.stats().refused;
            assert_eq!(pending.await.err(), Some(Fault::Failed));
            assert_eq!(ring.stats().refused, refused + 1);
        })
        .await
        .expect("queued open test timed out");
    });
}

async fn closing_ring() -> Ring {
    fake(
        2,
        (Secret::new([1; 16]), Secret::new([2; 16])),
        Fake::Closes,
    )
    .await;
    fake(
        3,
        (Secret::new([3; 16]), Secret::new([2; 16])),
        Fake::Silent,
    )
    .await;
    Ring::new(hosts(&[2, 3]).0, settings())
}

async fn check_failed_after_forget<T>(
    ring: &Ring,
    pending: impl Future<Output = Result<T, Fault>>,
) {
    assert_eq!(ring.hello().await, Err(Error::Changed));
    assert!(ring.failed());
    ring.forget(4, 1);
    assert!(ring.forgotten(4, 1));

    let before = ring.stats();
    assert_eq!(pending.await.err(), Some(Fault::Failed));
    let after = ring.stats();
    assert_eq!(after.refused, before.refused + 1);
    assert_eq!(after.gone, before.gone);
}

#[test]
fn an_open_answer_queued_before_ring_failure_and_tenant_forget_is_failed() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let ring = closing_ring().await;
            let mut pending = pin!(ring.open(4, 1));
            poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            ring.open(4, 1).await.expect("other waiter received keys");
            assert_eq!(ring.stats().opens, 1);
            sleep(Duration::from_millis(200)).await;

            check_failed_after_forget(&ring, pending).await;
        })
        .await
        .expect("queued open test timed out");
    });
}

#[test]
fn a_changed_naming_key_fails_other_rings_in_the_group() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            fake(
                1,
                (Secret::new([1; 16]), Secret::new([2; 16])),
                Fake::Answers(DAY, 2),
            )
            .await;
            fake(
                2,
                (Secret::new([1; 16]), Secret::new([2; 16])),
                Fake::Closes,
            )
            .await;
            fake(
                3,
                (Secret::new([3; 16]), Secret::new([2; 16])),
                Fake::Silent,
            )
            .await;
            let group = Group::default();
            let a = Ring::grouped(hosts(&[2, 3]).0, settings(), group.clone());
            let (connect, tries) = hosts(&[1]);
            let b = Ring::grouped(connect, settings(), group);
            assert_eq!(a.hello().await, Ok(()));
            assert_eq!(b.hello().await, Ok(()));
            b.open(4, 1).await.expect("cache tenant");
            assert_eq!(b.stats().held_tenants, 1);
            assert!(!b.failed());

            a.open(4, 1).await.expect("open before link closes");
            sleep(Duration::from_millis(200)).await;
            assert_eq!(a.hello().await, Err(Error::Changed));
            assert!(b.failed());
            assert_eq!(b.open(4, 1).await.err(), Some(Fault::Failed));
            assert_eq!(b.stats().held_tenants, 0);
            assert_eq!(b.stats().drops, 1);
            assert_eq!(tries.get(), 1);
        })
        .await
        .expect("group failure test timed out");
    });
}

#[test]
fn hello_finished_after_a_group_failure_keeps_no_naming_keys() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            fake(
                1,
                (Secret::new([1; 16]), Secret::new([2; 16])),
                Fake::Closes,
            )
            .await;
            fake(
                3,
                (Secret::new([3; 16]), Secret::new([2; 16])),
                Fake::Silent,
            )
            .await;
            let server = serve("/held", 4).await;
            let (started, mut held) = rt::channel();
            let (release, gate) = rt::channel();
            hold_reply(server, 0x81, started, Rc::new(Cell::new(Some(gate)))).await;

            let group = Group::default();
            let a = Ring::grouped(hosts(&[1, 3]).0, settings(), group.clone());
            let b = Ring::grouped(hosts(&[2]).0, settings(), group);
            assert_eq!(a.hello().await, Ok(()));
            assert!(a.stats().held_naming);
            a.open(4, 1).await.expect("open before link closes");
            sleep(Duration::from_millis(200)).await;

            let connecting = b.clone();
            let hello = spawn(async move { connecting.hello().await });
            held.recv().await.expect("hello reply held");
            let connects = b.stats().connects;
            assert!(!b.failed());
            assert_eq!(a.hello().await, Err(Error::Changed));
            assert!(!a.stats().held_naming);
            assert!(b.failed());
            b.adopt();
            release.send(()).expect("release hello reply");

            let result = hello.await;
            let after = b.stats();
            assert!(!after.held_naming);
            assert_eq!(result, Err(Error::Failed));
            assert_eq!(after.connects, connects);
        })
        .await
        .expect("late hello test timed out");
    });
}

#[test]
fn a_ring_learns_the_signing_limit_and_works_with_a_server_that_has_none() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        let settings_with = |signers| Settings {
            signers,
            ..Settings::default()
        };
        let _server = serve_with_settings("/signing", 1, settings_with(3)).await;
        let ring = Ring::new(hosts(&[1]).0, settings());
        assert_eq!(ring.signing_places(), None);
        ring.hello().await.expect("hello");
        sleep(Duration::from_millis(100)).await;
        assert_eq!(ring.signing_places(), Some(12));

        let naming = (Secret::new([1; 16]), Secret::new([2; 16]));
        let closed = fake(2, naming, Fake::Answers(DAY, 2)).await;
        let old = Ring::new(hosts(&[2]).0, settings());
        old.hello().await.expect("hello");
        sleep(Duration::from_millis(100)).await;
        assert_eq!(old.signing_places(), None);
        old.open(4, 1).await.expect("still connected");
        assert_eq!((closed.get(), old.stats().connects), (0, 1));
    });
}

#[test]
fn a_ring_asks_for_the_signing_limit_again_after_a_reconnect() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    let network = Rc::clone(&driver);
    run(&driver, async move {
        let naming = || (Secret::new([1; 16]), Secret::new([2; 16]));
        let _first = fake(1, naming(), Fake::Signs(12)).await;
        let _second = fake(2, naming(), Fake::Signs(4)).await;
        let ring = Ring::new(hosts(&[1, 2]).0, settings());
        ring.hello().await.expect("hello");
        sleep(Duration::from_millis(100)).await;
        assert_eq!(ring.signing_places(), Some(12));

        network.set_reachable(at(1).ip(), false);
        network.reset_connection(at(1));
        rt::timeout(Duration::from_secs(30), async {
            while ring.open(4, 1).await.is_err() {
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("connected again");
        sleep(Duration::from_millis(100)).await;
        assert_eq!(ring.signing_places(), Some(4));
    });
}

async fn group_failure_peer(group: Group) -> Ring {
    fake(
        1,
        (Secret::new([1; 16]), Secret::new([2; 16])),
        Fake::Closes,
    )
    .await;
    fake(
        3,
        (Secret::new([3; 16]), Secret::new([2; 16])),
        Fake::Silent,
    )
    .await;
    let ring = Ring::grouped(hosts(&[1, 3]).0, settings(), group);
    ring.open(4, 1).await.expect("open before link closes");
    sleep(Duration::from_millis(200)).await;
    ring
}

#[test]
fn hello_joined_before_a_group_failure_returns_failed() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let group = Group::default();
            let a = group_failure_peer(group.clone()).await;
            let server = serve("/held", 4).await;
            let (started, mut held) = rt::channel();
            let (release, gate) = rt::channel();
            hold_reply(server, 0x81, started, Rc::new(Cell::new(Some(gate)))).await;
            let (connect, tries) = hosts(&[2]);
            let b = Ring::grouped(connect, settings(), group);

            let connecting = b.clone();
            let hello = spawn(async move { connecting.hello().await });
            held.recv().await.expect("hello reply held");
            let mut joined = pin!(b.hello());
            poll_fn(|cx| {
                assert!(joined.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            let connects = b.stats().connects;
            assert!(!b.failed());
            assert_eq!(a.hello().await, Err(Error::Changed));
            assert!(b.failed());
            b.adopt();
            release.send(()).expect("release hello reply");

            let result = hello.await;
            let joined_result = joined.await;
            let after = b.stats();
            assert_eq!(
                after.connects, connects,
                "connecting hello: {result:?}, joined hello: {joined_result:?}"
            );
            assert!(!after.held_naming);
            assert_eq!(b.hello().await, Err(Error::Failed));
            assert_eq!(tries.get(), 1);
            assert_eq!(b.stats().connects, connects);
            assert_eq!(result, Err(Error::Failed), "connecting hello");
            assert_eq!(joined_result, Err(Error::Failed), "joined hello");
        })
        .await
        .expect("joined hello test timed out");
    });
}

#[test]
fn hello_finished_after_a_group_failure_keeps_no_hook_or_tenant_keys() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let group = Group::default();
            let a = group_failure_peer(group.clone()).await;
            let server = serve("/held", 4).await;
            fake(5, hello(4).await, Fake::Closes).await;
            let (started, mut held) = rt::channel();
            let (release, gate) = rt::channel();
            hold_reply(server, 0x81, started, Rc::new(Cell::new(Some(gate)))).await;
            let b = Ring::grouped(hosts(&[5, 5, 2]).0, settings(), group);
            b.open(4, 1).await.expect("cache tenant");
            sleep(Duration::from_millis(200)).await;
            b.hook_secret(4, 1, 1, 1).await.expect("cache hook secret");
            sleep(Duration::from_millis(200)).await;

            let connecting = b.clone();
            let hello = spawn(async move { connecting.hello().await });
            held.recv().await.expect("hello reply held");
            let before = b.stats();
            assert_eq!(before.held_hooks, 1);
            assert_eq!(before.held_tenants, 1);
            assert!(!b.failed());
            assert_eq!(a.hello().await, Err(Error::Changed));
            assert!(b.failed());
            b.adopt();
            release.send(()).expect("release hello reply");

            let result = hello.await;
            let after = b.stats();
            assert_eq!(after.held_hooks, 0);
            assert_eq!(after.held_tenants, 0);
            assert_eq!(result, Err(Error::Failed), "connecting hello");
            assert_eq!(after.connects, before.connects);
            assert!(!after.held_naming);
        })
        .await
        .expect("late hello cache test timed out");
    });
}

#[test]
fn a_changed_naming_key_leaves_other_groups_live() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let a = closing_ring().await;
            let b = Ring::grouped(hosts(&[2]).0, settings(), Group::default());
            assert_eq!(a.hello().await, Ok(()));
            assert_eq!(b.hello().await, Ok(()));

            a.open(4, 1).await.expect("open before link closes");
            sleep(Duration::from_millis(200)).await;
            assert_eq!(a.hello().await, Err(Error::Changed));
            assert!(!b.failed());
            assert_eq!(b.hello().await, Ok(()));
        })
        .await
        .expect("group isolation test timed out");
    });
}

#[test]
fn an_open_answer_queued_before_tenant_forget_is_refused() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let ring = closing_ring().await;
            let mut pending = pin!(ring.open(4, 1));
            poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            ring.open(4, 1).await.expect("other waiter received keys");
            assert_eq!(ring.stats().opens, 1);
            ring.forget(4, 1);

            let gone = ring.stats().gone;
            assert_eq!(pending.await.err(), Some(Fault::Gone));
            assert_eq!(ring.stats().gone, gone + 1);
        })
        .await
        .expect("queued open test timed out");
    });
}

#[test]
fn a_hook_secret_answer_queued_before_ring_failure_is_refused() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let ring = closing_ring().await;
            let mut pending = pin!(ring.hook_secret(4, 1, 1, 1));
            poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            ring.hook_secret(4, 1, 1, 1)
                .await
                .expect("other waiter received secret");
            assert_eq!(ring.stats().hook_secrets, 1);
            sleep(Duration::from_millis(200)).await;
            assert_eq!(ring.hello().await, Err(Error::Changed));

            assert_eq!(pending.await.err(), Some(Fault::Failed));
        })
        .await
        .expect("queued hook secret test timed out");
    });
}

#[test]
fn a_hook_secret_answer_queued_before_ring_failure_and_tenant_forget_is_failed() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let ring = closing_ring().await;
            let mut pending = pin!(ring.hook_secret(4, 1, 1, 1));
            poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            ring.hook_secret(4, 1, 1, 1)
                .await
                .expect("other waiter received secret");
            assert_eq!(ring.stats().hook_secrets, 1);
            sleep(Duration::from_millis(200)).await;

            check_failed_after_forget(&ring, pending).await;
        })
        .await
        .expect("queued hook secret test timed out");
    });
}

#[test]
fn a_hook_secret_answer_queued_before_tenant_forget_is_refused() {
    check_hook_secret_forgotten_after_answer(false);
}

#[test]
fn a_hook_secret_answer_queued_before_hook_forget_is_refused() {
    check_hook_secret_forgotten_after_answer(true);
}

#[test]
fn forgetting_an_older_tenant_generation_keeps_a_removed_hook_gone() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let _server = serve("/a", 1).await;
            let ring = Ring::new(hosts(&[1]).0, settings());
            ring.create(4, 2, 30).await.expect("create");
            let mut pending = pin!(ring.hook_secret(4, 2, 1, 1));
            poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            ring.hook_secret(4, 2, 1, 1)
                .await
                .expect("other waiter received secret");
            assert_eq!(ring.stats().hook_secrets, 1);
            assert_eq!(ring.stats().held_hooks, 1);

            ring.forget_hook(4, 2, 1);
            ring.forget(4, 1);

            assert_eq!(pending.await.err(), Some(Fault::Gone));
            assert_eq!(ring.stats().gone_hooks, 0);
            assert_eq!(ring.stats().held_hooks, 0);
            assert_eq!(ring.stats().hook_secrets, 1);
        })
        .await
        .expect("queued hook secret test timed out");
    });
}

#[test]
fn forgetting_the_removed_hooks_generation_clears_it() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let _server = serve("/a", 1).await;
            let ring = Ring::new(hosts(&[1]).0, settings());
            ring.create(4, 3, 30).await.expect("create");
            let mut older = pin!(ring.hook_secret(4, 2, 1, 1));
            let mut current = pin!(ring.hook_secret(4, 3, 1, 1));
            poll_fn(|cx| {
                assert!(older.as_mut().poll(cx).is_pending());
                assert!(current.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            ring.hook_secret(4, 3, 1, 1)
                .await
                .expect("other waiter received secret");

            ring.forget_hook(4, 2, 1);
            ring.forget_hook(4, 1, 1);
            ring.forget(4, 1);
            assert_eq!(ring.stats().gone_hooks, 1);
            assert_eq!(older.await.err(), Some(Fault::Gone));
            assert_eq!(ring.stats().gone_hooks, 1);

            ring.forget(4, 2);
            assert_eq!(ring.stats().gone_hooks, 0);
            assert_eq!(ring.hook_secret(4, 2, 1, 1).await.err(), Some(Fault::Gone));
            current.await.expect("secret");
        })
        .await
        .expect("forget hook test timed out");
    });
}

fn check_hook_secret_forgotten_after_answer(hook_only: bool) {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async move {
        rt::timeout(Duration::from_secs(5), async {
            let ring = closing_ring().await;
            let mut pending = pin!(ring.hook_secret(4, 1, 1, 1));
            poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            ring.hook_secret(4, 1, 1, 1)
                .await
                .expect("other waiter received secret");
            assert_eq!(ring.stats().hook_secrets, 1);
            if hook_only {
                ring.forget_hook(4, 1, 1);
            } else {
                ring.forget(4, 1);
            }

            let gone = ring.stats().gone;
            assert_eq!(pending.await.err(), Some(Fault::Gone));
            assert_eq!(ring.stats().gone, gone + 1);
        })
        .await
        .expect("queued hook secret test timed out");
    });
}

#[test]
fn an_unwrap_answer_queued_before_ring_failure_is_refused() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let ring = closing_ring().await;
            let wrap = Wrap {
                day: DAY,
                shard: 2,
                generation: 1,
                enc: [0; 32],
                sealed: [0; 32 + crypto::TAG],
            };
            let mut pending = pin!(ring.unwrap(4, 1, 2, 77, &wrap));
            poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            ring.unwrap(4, 1, 2, 77, &wrap)
                .await
                .expect("other waiter received key");
            assert_eq!(ring.stats().unwraps, 1);
            sleep(Duration::from_millis(200)).await;
            assert_eq!(ring.hello().await, Err(Error::Changed));

            assert_eq!(pending.await.err(), Some(Fault::Failed));
        })
        .await
        .expect("queued unwrap test timed out");
    });
}

#[test]
fn an_unwrap_answer_queued_before_ring_failure_and_tenant_forget_is_failed() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let ring = closing_ring().await;
            let wrap = Wrap {
                day: DAY,
                shard: 2,
                generation: 1,
                enc: [0; 32],
                sealed: [0; 32 + crypto::TAG],
            };
            let mut pending = pin!(ring.unwrap(4, 1, 2, 77, &wrap));
            poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            ring.unwrap(4, 1, 2, 77, &wrap)
                .await
                .expect("other waiter received key");
            assert_eq!(ring.stats().unwraps, 1);
            sleep(Duration::from_millis(200)).await;

            check_failed_after_forget(&ring, pending).await;
        })
        .await
        .expect("queued unwrap test timed out");
    });
}

#[test]
fn an_unwrap_answer_queued_before_tenant_forget_is_refused() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let ring = closing_ring().await;
            let wrap = Wrap {
                day: DAY,
                shard: 2,
                generation: 1,
                enc: [0; 32],
                sealed: [0; 32 + crypto::TAG],
            };
            let mut pending = pin!(ring.unwrap(4, 1, 2, 77, &wrap));
            poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            ring.unwrap(4, 1, 2, 77, &wrap)
                .await
                .expect("other waiter received key");
            assert_eq!(ring.stats().unwraps, 1);
            ring.forget(4, 1);

            let gone = ring.stats().gone;
            assert_eq!(pending.await.err(), Some(Fault::Gone));
            assert_eq!(ring.stats().gone, gone + 1);
        })
        .await
        .expect("queued unwrap test timed out");
    });
}

#[test]
fn a_fresh_answer_queued_before_ring_failure_is_refused() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let ring = closing_ring().await;
            let mut pending = pin!(ring.fresh(4, 1));
            poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            sleep(Duration::from_millis(200)).await;
            ring.get(4, 1).expect("fresh worker cached its answer");

            let mut hello = pin!(ring.hello());
            let late = poll_fn(|cx| {
                let mut late = Box::pin(ring.fresh(4, 2));
                assert!(late.as_mut().poll(cx).is_pending());
                hello.as_mut().poll(cx).map(|result| {
                    assert_eq!(result, Err(Error::Changed));
                    late
                })
            })
            .await;

            let refused = ring.stats().refused;
            assert_eq!(pending.await.err(), Some(Fault::Failed));
            assert_eq!(ring.stats().refused, refused + 1);
            assert_eq!(late.await.err(), Some(Fault::Failed));
            assert_eq!(ring.stats().refused, refused + 2);
        })
        .await
        .expect("queued fresh test timed out");
    });
}

#[test]
fn a_fresh_answer_queued_before_ring_failure_and_tenant_forget_is_failed() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let ring = closing_ring().await;
            let mut pending = pin!(ring.fresh(4, 1));
            poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            sleep(Duration::from_millis(200)).await;
            ring.get(4, 1).expect("fresh worker cached its answer");

            check_failed_after_forget(&ring, pending).await;
        })
        .await
        .expect("queued fresh test timed out");
    });
}

#[test]
fn a_fresh_answer_queued_before_tenant_forget_is_refused() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let ring = closing_ring().await;
            let mut pending = pin!(ring.fresh(4, 1));
            poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            sleep(Duration::from_millis(200)).await;
            ring.get(4, 1).expect("fresh worker cached its answer");
            ring.forget(4, 1);

            let gone = ring.stats().gone;
            assert_eq!(pending.await.err(), Some(Fault::Gone));
            assert_eq!(ring.stats().gone, gone + 1);
        })
        .await
        .expect("queued fresh test timed out");
    });
}

#[test]
fn a_create_reply_from_the_old_connection_is_refused_after_ring_failure() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(10), async {
            fake(
                2,
                (Secret::new([1; 16]), Secret::new([2; 16])),
                Fake::DelaysRetention,
            )
            .await;
            fake(
                3,
                (Secret::new([3; 16]), Secret::new([2; 16])),
                Fake::Silent,
            )
            .await;
            let ring = Ring::new(hosts(&[2, 3]).0, settings());
            ring.hello().await.expect("initial connection");
            let started = rt::now();
            let refused = ring.stats().refused;
            let creating = ring.clone();
            let creation = spawn(async move { creating.create(4, 1, 30).await });
            assert_eq!(
                ring.call(&Request::Hello { node: 1 }).await.err(),
                Some(Error::Timeout)
            );
            assert!(!ring.failed());
            assert_eq!(ring.hello().await, Err(Error::Changed));
            assert!(ring.failed());
            assert!(rt::now().saturating_duration_since(started) < RETENTION_DELAY);
            assert_eq!(creation.await, Err(Fault::Failed));
            assert_eq!(ring.stats().refused, refused + 1);
        })
        .await
        .expect("old connection test timed out");
    });
}

#[test]
fn a_shared_dkim_load_counts_each_refusal_after_ring_failure() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let ring = closing_ring().await;
            ring.open(4, 1).await.expect("open before failure");
            sleep(Duration::from_millis(200)).await;
            assert_eq!(ring.hello().await, Err(Error::Changed));

            let refused = ring.stats().refused;
            let alg = DkimAlg::Ed25519Sha256;
            let mut first = pin!(ring.load(4, 1, 1, alg, b"blob"));
            poll_fn(|cx| {
                assert!(first.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            assert_eq!(ring.load(4, 1, 1, alg, b"blob").await, Err(Fault::Failed));
            assert_eq!(first.await, Err(Fault::Failed));
            assert_eq!(ring.stats().loads, 1);
            assert_eq!(ring.stats().refused, refused + 2);
        })
        .await
        .expect("shared DKIM load test timed out");
    });
}

#[test]
fn a_changed_naming_key_fails_the_ring_for_good() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        let _first = serve("/a", 1).await;
        let _second = serve("/b", 3).await;
        fake(2, hello(1).await, Fake::Closes).await;
        let (connect, _) = hosts(&[2, 3]);
        let ring = Ring::new(connect, settings());
        assert!(ring.open(4, 1).await.is_ok());
        assert!(ring.naming().is_some());
        assert!(ring.system().is_some());
        assert!(ring.ids().is_some());
        sleep(Duration::from_millis(200)).await;
        assert!(ring.get(4, 1).is_some());
        assert!(ring.stats().held_floors > 0);
        rt::timeout(Duration::from_secs(5), async {
            let reconnecting = ring.clone();
            let opening = spawn(async move { reconnecting.open(4, 2).await });
            rt::yield_now().await;
            rt::yield_now().await;
            assert_eq!(ring.stats().opens, 2);
            assert!(!ring.failed());

            let pending = ring.open(4, 3).await;
            assert_eq!(opening.await.err(), Some(Fault::Failed));
            assert_eq!(ring.stats().opens, 3);
            assert_eq!(pending.err(), Some(Fault::Failed));
        })
        .await
        .expect("concurrent opens timed out");
        assert!(ring.failed());
        assert!(ring.naming().is_none());
        assert!(ring.system().is_none());
        assert!(ring.ids().is_none());
        assert!(ring.get(4, 1).is_none());
        assert_eq!(ring.stats().held_floors, 0);
        assert_eq!(ring.open(4, 1).await.err(), Some(Fault::Failed));
        sleep(Duration::from_secs(10)).await;
        assert_eq!(ring.open(4, 1).await.err(), Some(Fault::Failed));
        assert_eq!(ring.hello().await.err(), Some(Error::Failed));
        assert!(ring.stats().refused >= 3);
        assert_eq!(ring.stats().failed, 2);
    });
}

#[test]
fn a_changed_id_key_fails_the_ring_for_good() {
    let driver = Rc::new(SimDriver::new(8, quiet()));
    run(&driver, async {
        let _first = serve("/a", 1).await;
        let (naming, ids) = hello(1).await;
        fake(2, (naming.copy(), ids), Fake::Closes).await;
        fake(3, (naming, Secret::new([0; 16])), Fake::Closes).await;
        let (connect, _) = hosts(&[2, 3]);
        let ring = Ring::new(connect, settings());
        let working = ring.open(4, 1).await.expect("open");
        assert_eq!(working.keys.return_key().expose(), &[0x52; 16]);
        assert_eq!(working.keys.hash_key().expose(), &[6; 16]);
        assert!(ring.naming().is_some());
        assert!(ring.system().is_some());
        assert!(ring.ids().is_some());
        sleep(Duration::from_millis(200)).await;
        assert_eq!(ring.open(4, 2).await.err(), Some(Fault::Failed));
        assert!(ring.failed());
        assert!(ring.naming().is_none());
        assert!(ring.system().is_none());
        assert!(ring.ids().is_none());
        assert_eq!(ring.stats().failed, 1);
    });
}

#[test]
fn a_slow_vault_write_keeps_the_connection() {
    let driver = Rc::new(SimDriver::new(6, quiet()));
    run(&driver, async {
        let _server = serve("/a", 1).await;
        create(1, 4).await;
        let (connect, tries) = hosts(&[1]);
        let ring = Ring::new(
            connect,
            RingSettings {
                slow: Duration::from_millis(300),
                ..settings()
            },
        );
        assert!(ring.open(4, 1).await.is_ok());
        let slow = Request::Create {
            tenant: 5,
            generation: 1,
            retention: 30,
        };
        assert_eq!(ring.call(&slow).await.err(), Some(Error::Timeout));
        assert_eq!(ring.stats().slow, 1);
        assert_eq!(ring.stats().drops, 0);
        let patient = Ring::new(hosts(&[1]).0, settings());
        let created = patient.call(&slow).await.expect("create");
        assert!(matches!(created, Answer::Keys { .. }));
        assert!(ring.open(5, 1).await.is_ok());
        assert_eq!(tries.get(), 1);
    });
}

#[test]
fn a_dropped_client_closes_its_connection() {
    let driver = Rc::new(SimDriver::new(7, quiet()));
    run(&driver, async {
        let closed = fake(
            2,
            (Secret::new([1; 16]), Secret::new([2; 16])),
            Fake::Silent,
        )
        .await;
        let client = Client::new(TcpStream::connect(at(2)).await.expect("connect"));
        assert!(matches!(
            client.call(&Request::Hello { node: 1 }).await,
            Ok(Answer::Hello { .. })
        ));
        drop(client);
        sleep(Duration::from_millis(200)).await;
        assert_eq!(closed.get(), 1);
    });
}

#[test]
fn a_cancelled_open_leaves_the_ring_usable() {
    let driver = Rc::new(SimDriver::new(5, quiet()));
    run(&driver, async {
        let _server = serve("/a", 1).await;
        create(1, 4).await;
        let silent = TcpListener::bind(at(2), 4).await.expect("bind");
        let _held = spawn(async move {
            let mut kept = Vec::new();
            while let Ok((stream, _)) = silent.accept().await {
                kept.push(stream);
            }
        });
        let (connect, _) = hosts(&[2, 1]);
        let ring = Ring::new(connect, settings());
        let cut = rt::timeout(Duration::from_millis(100), ring.hello()).await;
        assert!(cut.is_err());
        sleep(Duration::from_millis(10)).await;
        ring.hello().await.expect("hello");
        assert!(ring.open(4, 1).await.is_ok());
    });
}

const DAY_MS: i64 = 86_400_000;

#[test]
fn sealing_uses_tomorrow_after_open_refetches_at_midnight() {
    let mut config = quiet();
    config.wall_start_ms = u64::from(DAY) * DAY_MS as u64;
    let clock = Rc::new(SimDriver::new(1, config));
    run(&Rc::clone(&clock), async move {
        rt::timeout(Duration::from_secs(30), async {
            let server = serve_with_settings(
                "/a",
                1,
                Settings {
                    tick: Duration::from_secs(5),
                    day_hold: Duration::from_secs(11),
                    ..Settings::default()
                },
            )
            .await;
            create(1, 4).await;
            create(1, 5).await;
            let ring = Ring::new(hosts(&[1]).0, settings());
            ring.create(5, 1, 1)
                .await
                .expect("schedule a retention decrease");
            let cached = ring.open(4, 1).await.expect("open before midnight");
            assert_eq!(cached.day, DAY);

            clock.jump_wall_clock(DAY_MS);
            assert_eq!(wall_day(), DAY + 1);
            let opened = ring
                .open(4, 1)
                .await
                .expect("refetch before the vault tick");
            assert_eq!((opened.day, opened.seen), (DAY, DAY + 1));
            let sealed = ring.sealing(4, 1).await.expect("seal from cached reply");
            assert_eq!(sealed.day, DAY + 1);
            assert_eq!(sealed.today, opened.tomorrow);
            assert_eq!(ring.get(4, 1).expect("cached vault reply").day, DAY);

            let sealed = ring.sealing(5, 1).await.expect("seal from a fresh reply");
            assert_eq!(sealed.day, DAY + 1);
            assert!(sealed.pending_retention().is_some());
            assert_eq!(
                sealed.today,
                ring.get(5, 1).expect("cached fresh reply").tomorrow
            );
            assert_eq!(server.stats().days, 0);
            assert_eq!(ring.stats().opens, 3);
        })
        .await
        .expect("midnight sealing test timed out");
    });
}

#[test]
fn sealing_labels_with_the_vault_day_when_the_answer_crosses_midnight() {
    let mut config = quiet();
    config.wall_start_ms = u64::from(DAY + 1) * DAY_MS as u64 - 5_000;
    let driver = Rc::new(SimDriver::new(12, config));
    let jumps = Rc::clone(&driver);
    run(&driver, async move {
        rt::timeout(Duration::from_secs(2), async {
            fake(
                2,
                (Secret::new([1; 16]), Secret::new([2; 16])),
                Fake::CrossesMidnight(jumps),
            )
            .await;
            let ring = Ring::new(hosts(&[2]).0, settings());
            let working = ring.sealing(4, 1).await.expect("sealing");
            assert_eq!(wall_day(), DAY + 1);
            assert_eq!(working.day, DAY + 1);
        })
        .await
        .expect("sealing timed out");
    });
}

#[test]
fn sealing_steps_one_day_and_refetches_keys_more_than_a_day_old() {
    let driver = Rc::new(SimDriver::new(12, quiet()));
    let jumps = Rc::clone(&driver);
    run(&driver, async move {
        let _server = serve("/a", 1).await;
        create(1, 4).await;
        create(1, 5).await;
        let (connect, _) = hosts(&[1]);
        let ring = Ring::new(connect, settings());
        let opened = ring.open(4, 1).await.expect("open");
        let today = ring.sealing(4, 1).await.expect("sealing");
        assert_eq!((today.day, today.today), (DAY, opened.today));
        let stale = ring.open(5, 1).await.expect("open");
        assert_eq!(ring.stats().refreshes, 0);

        jumps.jump_wall_clock(DAY_MS);
        let next = ring.sealing(4, 1).await.expect("sealing");
        assert_eq!((next.day, next.today), (DAY + 1, opened.tomorrow));
        assert_eq!(ring.stats().behind, 1);
        assert_eq!(ring.stats().refreshes, 1);
        ring.sealing(4, 1).await.expect("sealing");
        assert_eq!(ring.stats().refreshes, 1);

        sleep(Duration::from_millis(50)).await;
        jumps.jump_wall_clock(2 * DAY_MS);
        let opens = ring.stats().opens;
        let fetched = ring.sealing(5, 1).await.expect("sealing");
        assert_eq!(ring.stats().opens, opens + 1);
        let cached = ring.get(5, 1).expect("cached");
        assert!(cached.day >= stale.day);
        assert_eq!(cached.seen, stale.seen + 3);
        assert_eq!((fetched.day, fetched.today), (cached.day, cached.today));
    });
}

#[test]
fn search_keys_are_cached_and_evicted_by_the_ring_itself() {
    let driver = Rc::new(SimDriver::new(13, quiet()));
    let jumps = Rc::clone(&driver);
    run(&driver, async move {
        let _server = serve("/a", 1).await;
        create(1, 4).await;
        let (connect, _) = hosts(&[1]);
        let ring = Ring::new(connect, settings());
        let opened = ring.open(4, 1).await.expect("open");
        assert_eq!(opened.search.days(), DAY..DAY + 2);
        let today = *opened.search_key(DAY, DAY).expect("today").expose();
        let tomorrow = *opened.search_key(DAY + 1, DAY).expect("tomorrow").expose();
        assert_ne!(today, tomorrow);
        assert!(opened.search_key(DAY - 1, DAY).is_none());
        assert!(opened.search_key(DAY + 2, DAY).is_none());
        assert!(opened.search_key(DAY, DAY + EVENT_DAYS).is_none());
        assert!(opened.search_key(DAY + 1, DAY + EVENT_DAYS).is_some());

        jumps.jump_wall_clock(i64::from(EVENT_DAYS - 1) * DAY_MS);
        ring.open(4, 1)
            .await
            .expect("revalidate cached search policy");
        let kept = ring.get(4, 1).expect("cached");
        assert_eq!(kept.search.days(), DAY..DAY + 2);
        assert_eq!(ring.stats().search_evicted, 0);

        jumps.jump_wall_clock(DAY_MS);
        ring.open(4, 1)
            .await
            .expect("revalidate and trim search keys");
        let evicted = ring.get(4, 1).expect("cached");
        assert_eq!(evicted.search.days(), DAY + 1..DAY + 2);
        assert_eq!(
            *evicted
                .search_key(DAY + 1, DAY + EVENT_DAYS)
                .expect("kept")
                .expose(),
            tomorrow
        );
        assert_eq!(ring.stats().search_evicted, 1);
        ring.get(4, 1).expect("cached");
        assert_eq!(ring.stats().search_evicted, 1);

        jumps.jump_wall_clock(DAY_MS);
        ring.open(4, 1)
            .await
            .expect("revalidate after the last search key expires");
        let empty = ring.get(4, 1).expect("cached");
        assert!(empty.search.days().is_empty());
        assert_eq!(ring.stats().search_evicted, 2);
        ring.get(4, 1).expect("cached");
        assert_eq!(ring.stats().search_evicted, 2);
    });
}

#[test]
fn cached_search_keys_are_kept_until_force_time_then_evicted() {
    let mut config = quiet();
    config.wall_start_ms = u64::from(DAY) * DAY_MS as u64;
    let driver = Rc::new(SimDriver::new(13, config));
    run(&driver, async {
        rt::timeout(Duration::from_hours(52), async {
            let force_after = Duration::from_hours(2);
            let vault_settings = Settings {
                force_after,
                ..fast_vault_settings()
            };
            let server = serve_with_settings("/a", 1, vault_settings).await;
            let client = Client::new(TcpStream::connect(at(1)).await.expect("connect"));
            let create = Request::Create {
                tenant: 4,
                generation: 1,
                retention: 1,
            };
            assert!(matches!(
                client.call(&create).await.expect("create"),
                Answer::Keys { .. }
            ));
            client.close();
            let ring = Ring::new(
                hosts(&[1]).0,
                RingSettings {
                    force_after,
                    ..settings()
                },
            );

            let before_force = force_after
                .checked_sub(2 * vault_settings.tick)
                .expect("force delay exceeds two ticks");
            sleep(Duration::from_hours(48) + before_force).await;
            assert_eq!(wall_day(), DAY + 2);
            assert_eq!(server.stats().days, 2);
            assert_eq!(server.stats().forced, 0);
            ring.open(4, 1).await.expect("open");
            let kept = ring.open(4, 1).await.expect("cached open");
            assert_eq!(kept.search.days(), DAY..DAY + 4);
            assert!(kept.search_key(DAY, wall_day()).is_some());
            assert_eq!(ring.stats().search_evicted, 0);

            sleep(4 * vault_settings.tick + vault_settings.day_hold).await;
            assert_eq!(wall_day(), DAY + 2);
            assert_eq!(server.stats().forced, 1);
            let evicted = ring.sealing(4, 1).await.expect("cached sealing");
            assert_eq!(evicted.search.days(), DAY + 1..DAY + 4);
            assert!(evicted.search_key(DAY, wall_day()).is_none());
            assert!(evicted.search_key(DAY + 1, wall_day()).is_some());
            let cached = ring.get(4, 1).expect("cached");
            assert_eq!(cached.search.days(), evicted.search.days());
            assert_eq!(ring.stats().opens, 1);
            assert_eq!(ring.stats().refreshes, 0);
            assert_eq!(ring.stats().search_evicted, 1);
        })
        .await
        .expect("force shred test timed out");
    });
}

#[test]
fn idle_cached_entry_drops_search_keys_of_shredded_days_on_sweep() {
    let mut config = quiet();
    config.wall_start_ms = u64::from(DAY) * DAY_MS as u64;
    let driver = Rc::new(SimDriver::new(13, config));
    run(&driver, async {
        rt::timeout(Duration::from_hours(52), async {
            let force_after = Duration::from_hours(2);
            let sweep = Duration::from_secs(60);
            let before_force = (Duration::from_hours(48) + force_after)
                .checked_sub(sweep / 4)
                .expect("sweep before forced shred");
            let first_sweep = rt::now() + before_force;
            let server = serve_with_settings(
                "/a",
                1,
                Settings {
                    force_after,
                    tick: Duration::from_secs(10),
                    day_hold: Duration::from_secs(22),
                    ..Settings::default()
                },
            )
            .await;
            let a = Ring::new(
                hosts(&[1]).0,
                RingSettings {
                    force_after,
                    slow: Duration::from_mins(20),
                    ..settings()
                },
            );
            a.create(4, 1, 1).await.expect("create tenant");
            let before = a.stats();
            assert_eq!(before.held_tenants, 1);

            rt::sleep_until(first_sweep).await;
            assert_eq!(server.stats().forced, 0);
            a.sweep();
            assert_eq!(a.stats().search_evicted, before.search_evicted);

            rt::sleep_until(first_sweep + sweep.saturating_sub(Duration::from_secs(5))).await;
            assert_eq!(server.stats().forced, 1);
            a.sweep();
            assert_eq!(a.stats().search_evicted, before.search_evicted);

            rt::sleep_until(first_sweep + sweep).await;
            a.sweep();
            let after = a.stats();
            assert_eq!(after.search_evicted, before.search_evicted + 1);
            assert_eq!(after.held_tenants, before.held_tenants);
            assert_eq!(after.tenants, before.tenants);
        })
        .await
        .expect("idle cache sweep test timed out");
    });
}

#[test]
fn cold_open_trims_search_keys_when_the_reply_crosses_force_time() {
    check_reply_crossing_force_time(false);
}

#[test]
fn fresh_trims_search_keys_when_the_reply_crosses_force_time() {
    check_reply_crossing_force_time(true);
}

fn check_reply_crossing_force_time(fresh: bool) {
    let force_after = Duration::from_hours(2);
    let force_ms =
        u64::try_from(force_after.as_millis()).expect("force delay fits in milliseconds");
    let force_at = u64::from(DAY) * DAY_MS as u64 + force_ms;
    let mut config = quiet();
    config.wall_start_ms = force_at - 5_000;
    let driver = Rc::new(SimDriver::new(13, config));
    let jumps = Rc::clone(&driver);
    run(&driver, async move {
        rt::timeout(Duration::from_secs(2), async {
            fake(
                2,
                (Secret::new([1; 16]), Secret::new([2; 16])),
                Fake::CrossesForceTime(jumps),
            )
            .await;
            let ring = Ring::new(
                hosts(&[2]).0,
                RingSettings {
                    force_after,
                    ..settings()
                },
            );
            assert!(rt::wall_ms() < force_at);
            let working = if fresh {
                ring.fresh(4, 1).await.expect("fresh")
            } else {
                ring.open(4, 1).await.expect("cold open")
            };
            assert!(rt::wall_ms() >= force_at);
            assert_eq!(wall_day(), DAY);
            assert_eq!(ring.stats().opens, 1);
            assert_eq!(working.search.days(), DAY - 1..DAY + 2);
            assert!(working.search_key(DAY - 2, DAY).is_none());
            assert_eq!(
                working.search_key(DAY - 1, DAY).expect("kept").expose(),
                &[1; 16]
            );
        })
        .await
        .expect("vault reply timed out");
    });
}

#[test]
fn keys_with_the_wrong_number_of_search_keys_are_refused() {
    let driver = Rc::new(SimDriver::new(14, quiet()));
    run(&driver, async {
        fake(
            2,
            (Secret::new([1; 16]), Secret::new([2; 16])),
            Fake::Answers(DAY, 1),
        )
        .await;
        let ring = Ring::new(hosts(&[2]).0, settings());
        assert_eq!(ring.open(4, 1).await.err(), Some(Fault::Unavailable));
        assert!(ring.get(4, 1).is_none());
    });
}

#[test]
fn search_keys_start_at_oldest_or_seven_days_back() {
    let driver = Rc::new(SimDriver::new(15, quiet()));
    run(&driver, async {
        let keys = || (Secret::new([1; 16]), Secret::new([2; 16]));
        fake(2, keys(), Fake::Answers(DAY - 10, 8)).await;
        fake(3, keys(), Fake::Answers(DAY - 3, 5)).await;
        fake(4, keys(), Fake::Answers(DAY - 3, 8)).await;
        let full = Ring::new(hosts(&[2]).0, settings());
        let opened = full.open(4, 1).await.expect("open");
        assert_eq!(opened.search.days(), DAY - 6..DAY + 2);
        assert!(opened.search_key(DAY - 6, DAY).is_some());
        assert!(opened.search_key(DAY - 7, DAY).is_none());
        let short = Ring::new(hosts(&[3]).0, settings());
        let opened = short.open(4, 1).await.expect("open");
        assert_eq!(opened.search.days(), DAY - 3..DAY + 2);
        assert!(opened.search_key(DAY - 3, DAY).is_some());
        assert!(opened.search_key(DAY - 4, DAY).is_none());
        assert_eq!(short.stats().search_evicted, 0);
        let wrong = Ring::new(hosts(&[4]).0, settings());
        assert_eq!(wrong.open(4, 1).await.err(), Some(Fault::Unavailable));
    });
}

#[test]
fn settled_stat_keeps_the_highest_day() {
    let driver = Rc::new(SimDriver::new(13, quiet()));
    run(&driver, async {
        let _server = serve("/a", 1).await;
        let (connect, _) = hosts(&[1]);
        let ring = Ring::new(connect, settings());
        ring.hello().await.expect("hello");
        ring.settled(DAY - 2);
        sleep(Duration::from_millis(50)).await;
        assert_eq!(ring.stats().settled, DAY - 2);
        let calls = ring.stats().unavailable;
        ring.settled(DAY - 5);
        ring.settled(DAY - 2);
        sleep(Duration::from_millis(50)).await;
        assert_eq!(ring.stats().settled, DAY - 2);
        ring.settled(DAY - 1);
        sleep(Duration::from_millis(50)).await;
        assert_eq!(ring.stats().settled, DAY - 1);
        assert_eq!(ring.stats().unavailable, calls);
    });
}

#[test]
fn a_fresh_settled_report_can_repeat_a_clamped_day() {
    assert_eq!(settled_after_vault_day_moves(DAY + 1), Err(Error::Gone));
}

#[test]
fn a_lower_settled_report_keeps_the_day_ahead_of_it_readable() {
    assert_eq!(settled_after_vault_day_moves(DAY - 1), Ok(()));
}

fn settled_after_vault_day_moves(day: u32) -> Result<(), Error> {
    let config = Config {
        wall_start_ms: u64::from(DAY) * DAY_MS as u64 + 23 * 3_600_000,
        ..quiet()
    };
    let driver = Rc::new(SimDriver::new(109, config));
    run(&driver, async move {
        rt::timeout(Duration::from_hours(26), async {
            let vault_settings = Settings {
                force_after: Duration::from_hours(48),
                ..fast_vault_settings()
            };
            let server = serve_with_settings("/a", 1, vault_settings).await;
            let (started, mut reply_started) = rt::channel();
            let reply_gate = Rc::new(Cell::new(None));
            hold_reply(Rc::clone(&server), 0x80, started, Rc::clone(&reply_gate)).await;
            let ring = Ring::new(hosts(&[2]).0, settings());
            ring.create(4, 1, 1).await.expect("create");
            let working = ring.sealing(4, 1).await.expect("sealing on DAY");
            assert_eq!(working.day, DAY);

            ring.settled(DAY + 1);
            rt::timeout(Duration::from_secs(5), async {
                while ring.stats().settled != DAY + 1 {
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("first settled report timed out");
            assert_eq!(server.stats().days, 0);

            let batch = Secret::new([9; 32]);
            let wrap = seal_batch(&working.today, 4, 1, DAY, 0, 7, &batch).expect("wrap");
            let unwrap = Request::Unwrap {
                tenant: 4,
                batch: 7,
                wrap,
            };
            sleep(Duration::from_hours(25) + vault_settings.day_hold + 2 * vault_settings.tick)
                .await;
            assert_eq!(server.stats().days, 2);
            assert_eq!(ring.day(), DAY);
            assert!(matches!(
                ring.call(&unwrap).await.expect("unwrap before fresh report"),
                Answer::Key(key) if key == batch
            ));

            let (release, gate) = rt::channel();
            reply_gate.set(Some(gate));
            ring.settled(day);
            rt::timeout(Duration::from_secs(5), reply_started.recv())
                .await
                .expect("fresh settled report timed out")
                .expect("fresh settled reply");
            release.send(()).expect("release settled reply");
            assert_eq!(server.stats().forced, 0);
            match ring.call(&unwrap).await.expect("unwrap after fresh report") {
                Answer::Key(key) => {
                    assert!(key == batch);
                    Ok(())
                }
                Answer::Refused(error) => Err(error),
                _ => panic!("expected a key or refusal"),
            }
        })
        .await
        .expect("settled day move timed out")
    })
}

#[test]
fn dkim_keys_are_made_loaded_and_sign_through_the_ring() {
    let driver = Rc::new(SimDriver::new(5, quiet()));
    run(&driver, async {
        let _server = serve("/a", 1).await;
        create(1, 4).await;
        let (connect, _) = hosts(&[1]);
        let ring = Ring::new(connect, settings());
        let ed = DkimAlg::Ed25519Sha256;
        let (public, blob) = ring.dkim_new(4, 1, 1, ed).await.expect("new");
        let digest = [6; 32];
        let signed = ring.sign(4, 1, 1, ed, digest).await.expect("sign");
        UnparsedPublicKey::new(&ED25519, &public)
            .verify(&digest, &signed)
            .expect("verify");
        assert_eq!(ring.sign(4, 1, 2, ed, digest).await, Err(Fault::Unknown));
        assert_eq!(ring.load(4, 1, 2, ed, &blob).await, Err(Fault::Bad));
        assert_eq!(ring.load(4, 1, 1, ed, &blob).await, Ok(()));
        let (_, other) = ring.dkim_new(4, 1, 3, ed).await.expect("new");
        assert_eq!(ring.load(4, 1, 1, ed, &other).await, Err(Fault::Conflict));
        assert_eq!(ring.dkim_new(9, 1, 1, ed).await, Err(Fault::Unknown));
        let stats = ring.stats();
        assert_eq!((stats.dkim_new, stats.loads, stats.signs), (3, 3, 2));
    });
}

#[test]
fn a_dkim_new_answer_queued_before_tenant_forget_is_refused() {
    let driver = Rc::new(SimDriver::new(5, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let _server = serve("/a", 1).await;
            create(1, 4).await;
            let ring = Ring::new(hosts(&[1]).0, settings());
            ring.hello().await.expect("hello");
            let mut pending = pin!(ring.dkim_new(4, 1, 1, DkimAlg::Ed25519Sha256));
            poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            sleep(Duration::from_millis(200)).await;
            ring.forget(4, 1);

            let gone = ring.stats().gone;
            assert_eq!(pending.await.err(), Some(Fault::Gone));
            assert_eq!(ring.stats().gone, gone + 1);
        })
        .await
        .expect("queued dkim new test timed out");
    });
}

#[test]
fn a_dkim_new_answer_queued_before_ring_failure_and_tenant_forget_is_failed() {
    let driver = Rc::new(SimDriver::new(5, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let ring = closing_ring().await;
            ring.hello().await.expect("initial connection");
            let mut pending = pin!(ring.dkim_new(4, 1, 1, DkimAlg::Ed25519Sha256));
            poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            sleep(Duration::from_millis(200)).await;

            check_failed_after_forget(&ring, pending).await;
        })
        .await
        .expect("queued dkim new test timed out");
    });
}

#[test]
fn a_load_answer_queued_before_ring_failure_and_tenant_forget_is_failed() {
    let driver = Rc::new(SimDriver::new(5, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let ring = closing_ring().await;
            ring.hello().await.expect("initial connection");
            let blob = [2; 48];
            let mut pending = pin!(ring.load(4, 1, 1, DkimAlg::Ed25519Sha256, &blob));
            poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            sleep(Duration::from_millis(200)).await;

            check_failed_after_forget(&ring, pending).await;
        })
        .await
        .expect("queued load test timed out");
    });
}

#[test]
fn a_load_answer_queued_before_tenant_forget_is_refused() {
    let driver = Rc::new(SimDriver::new(5, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let _server = serve("/a", 1).await;
            create(1, 4).await;
            let ring = Ring::new(hosts(&[1]).0, settings());
            let ed = DkimAlg::Ed25519Sha256;
            let (_, blob) = ring.dkim_new(4, 1, 1, ed).await.expect("new");
            let mut pending = pin!(ring.load(4, 1, 1, ed, &blob));
            poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            sleep(Duration::from_millis(200)).await;
            ring.forget(4, 1);

            assert_eq!(pending.await, Err(Fault::Gone));
            assert_eq!(ring.load(4, 1, 1, ed, &blob).await, Err(Fault::Gone));
        })
        .await
        .expect("queued load test timed out");
    });
}

#[test]
fn calls_made_while_connecting_wait_for_that_connection() {
    let driver = Rc::new(SimDriver::new(6, quiet()));
    run(&driver, async {
        let _server = serve("/a", 1).await;
        for tenant in 4..10 {
            create(1, tenant).await;
        }
        let (connect, tries) = hosts(&[1]);
        let ring = Ring::new(connect, settings());
        let tasks: Vec<_> = (4..10)
            .map(|tenant| {
                let ring = ring.clone();
                spawn(async move { ring.open(tenant, 1).await })
            })
            .collect();
        for task in tasks {
            assert!(task.await.is_ok());
        }
        assert_eq!(tries.get(), 1);
        assert_eq!(ring.stats().connects, 1);
        assert_eq!(ring.stats().unavailable, 0);
    });
}

#[test]
fn calls_made_while_a_connect_fails_are_answered_not_left_waiting() {
    let driver = Rc::new(SimDriver::new(7, quiet()));
    run(&driver, async {
        let (connect, tries) = hosts(&[2]);
        let ring = Ring::new(connect, settings());
        let tasks: Vec<_> = (4..10)
            .map(|tenant| {
                let ring = ring.clone();
                spawn(async move { ring.open(tenant, 1).await })
            })
            .collect();
        for task in tasks {
            assert_eq!(task.await.err(), Some(Fault::Unavailable));
        }
        assert_eq!(tries.get(), 1);
        assert_eq!(ring.stats().connects, 0);
    });
}

#[test]
fn a_forgotten_tenant_is_refused_on_every_call_but_delete() {
    let driver = Rc::new(SimDriver::new(8, quiet()));
    run(&driver, async {
        let _server = serve("/a", 1).await;
        create(1, 4).await;
        create(1, 5).await;
        let (connect, _) = hosts(&[1]);
        let ring = Ring::new(connect, settings());
        let working = ring.open(4, 1).await.expect("open");
        let ed = DkimAlg::Ed25519Sha256;
        let (_, blob) = ring.dkim_new(4, 1, 1, ed).await.expect("new");
        ring.forget(4, 1);
        assert!(ring.get(4, 1).is_none());
        assert_eq!(ring.open(4, 1).await.err(), Some(Fault::Gone));
        assert_eq!(ring.fresh(4, 1).await.err(), Some(Fault::Gone));
        assert_eq!(ring.sealing(4, 1).await.err(), Some(Fault::Gone));
        assert_eq!(ring.create(4, 1, 30).await, Err(Fault::Gone));
        assert_eq!(ring.sign(4, 1, 1, ed, [1; 32]).await, Err(Fault::Gone));
        assert_eq!(ring.load(4, 1, 1, ed, &blob).await, Err(Fault::Gone));
        assert_eq!(ring.dkim_new(4, 1, 2, ed).await, Err(Fault::Gone));
        let mut batches = Batches::new(BatchSettings::default());
        let batch = batches.seal(&working, 0, 1, rt::now()).expect("seal");
        let wrap = Wrap::decode(&batch.wrap).expect("wrap");
        assert_eq!(
            ring.unwrap(4, 1, 0, batch.id, &wrap).await.err(),
            Some(Fault::Gone)
        );
        assert_eq!(ring.delete(4, 1).await, Ok(()));
        assert!(ring.open(5, 1).await.is_ok());
        assert_eq!(ring.delete(5, 0).await, Err(Fault::Conflict));
        assert!(ring.open(5, 1).await.is_ok());
    });
}

#[test]
fn hook_secrets_are_fetched_once_and_dropped_with_their_hook_or_tenant() {
    let driver = Rc::new(SimDriver::new(9, quiet()));
    run(&driver, async {
        let _server = serve("/a", 1).await;
        create(1, 4).await;
        create(1, 5).await;
        let (connect, _) = hosts(&[1]);
        let ring = Ring::new(connect, settings());
        let first = ring.hook_secret(4, 1, 1, 1).await.expect("secret");
        let again = ring.hook_secret(4, 1, 1, 1).await.expect("secret");
        assert!(Arc::ptr_eq(&first, &again));
        assert_eq!(ring.stats().hook_secrets, 1);
        let next = ring.hook_secret(4, 1, 1, 2).await.expect("secret");
        let other = ring.hook_secret(5, 1, 1, 1).await.expect("secret");
        assert!(*first != *next && *first != *other);
        assert_eq!(ring.stats().hook_secrets, 3);
        let kept = ring.hook_secret(4, 1, 2, 1).await.expect("secret");
        assert_eq!(ring.stats().held_hooks, 4);
        ring.forget_hook(4, 1, 1);
        assert_eq!(ring.stats().held_hooks, 2);
        assert_eq!(ring.stats().gone_hooks, 0);
        let again = ring.hook_secret(4, 1, 2, 1).await.expect("secret");
        assert!(Arc::ptr_eq(&kept, &again));
        assert_eq!(ring.stats().hook_secrets, 4);
        assert_eq!(
            ring.hook_secret(9, 1, 1, 1).await.err(),
            Some(Fault::Unknown)
        );
        ring.forget(4, 1);
        assert_eq!(ring.stats().held_hooks, 1);
        assert_eq!(ring.hook_secret(4, 1, 1, 1).await.err(), Some(Fault::Gone));
        assert_eq!(ring.hook_secret(4, 1, 1, 2).await.err(), Some(Fault::Gone));
        ring.hook_secret(5, 1, 1, 1).await.expect("secret");
        assert_eq!(ring.stats().hook_secrets, 5);
    });
}

#[test]
fn hook_secret_fetches_are_shared_and_a_hook_deleted_meanwhile_is_gone() {
    let driver = Rc::new(SimDriver::new(10, quiet()));
    run(&driver, async {
        let _server = serve("/a", 1).await;
        create(1, 4).await;
        let (connect, _) = hosts(&[1]);
        let ring = Ring::new(connect, settings());
        ring.open(4, 1).await.expect("open");
        let tasks: Vec<_> = (0..6)
            .map(|_| {
                let ring = ring.clone();
                spawn(async move { ring.hook_secret(4, 1, 1, 1).await })
            })
            .collect();
        let mut secrets = Vec::new();
        for task in tasks {
            secrets.push(task.await.expect("secret"));
        }
        assert!(secrets.iter().all(|s| Arc::ptr_eq(s, &secrets[0])));
        assert_eq!(ring.stats().hook_secrets, 1);
        let asking = ring.clone();
        let fetch = spawn(async move { asking.hook_secret(4, 1, 2, 1).await });
        sleep(Duration::from_micros(1)).await;
        ring.forget_hook(4, 1, 2);
        assert_eq!(fetch.await.err(), Some(Fault::Gone));
        assert_eq!(ring.stats().hook_secrets, 2);
        assert_eq!(ring.stats().held_hooks, 1);
    });
}

#[test]
fn hook_removals_leave_no_entries_after_in_flight_calls_finish() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(120), async {
            let _server = serve("/a", 1).await;
            let ring = Ring::new(hosts(&[1]).0, settings());
            ring.create(4, 1, 30).await.expect("create");
            for hook in 1..=1000 {
                let mut pending = pin!(ring.hook_secret(4, 1, hook, 1));
                poll_fn(|cx| {
                    assert!(pending.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
                if hook % 2 == 0 {
                    ring.hook_secret(4, 1, hook, 1)
                        .await
                        .expect("other waiter received secret");
                }

                ring.forget_hook(4, 1, hook);
                assert_eq!(ring.stats().gone_hooks, 1);
                assert_eq!(pending.await.err(), Some(Fault::Gone));
                assert_eq!(ring.stats().gone_hooks, 0);
                assert_eq!(ring.stats().held_hooks, 0);
            }
        })
        .await
        .expect("repeated hook removals timed out");
    });
}

#[test]
fn forgetting_a_hook_without_in_flight_calls_leaves_no_entry() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        let ring = Ring::new(hosts(&[1]).0, settings());
        ring.forget_hook(4, 1, 1);
        assert_eq!(ring.stats().gone_hooks, 0);
    });
}

#[test]
fn dropping_the_last_hook_call_clears_the_entry_and_leaves_no_cached_secret() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        rt::timeout(Duration::from_secs(5), async {
            let _server = serve("/a", 1).await;
            let ring = Ring::new(hosts(&[1]).0, settings());
            ring.create(4, 1, 30).await.expect("create");
            let mut first = Box::pin(ring.hook_secret(4, 1, 1, 1));
            let mut second = Box::pin(ring.hook_secret(4, 1, 1, 1));
            poll_fn(|cx| {
                assert!(first.as_mut().poll(cx).is_pending());
                assert!(second.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;

            ring.forget_hook(4, 1, 1);
            drop(first);
            assert_eq!(ring.stats().gone_hooks, 1);
            drop(second);
            assert_eq!(ring.stats().gone_hooks, 0);

            ring.hook_secret(4, 1, 2, 1).await.expect("other secret");
            assert_eq!(ring.stats().hook_secrets, 2);
            assert_eq!(ring.stats().held_hooks, 1);
        })
        .await
        .expect("cancelled hook calls timed out");
    });
}

fn stale_ring_after_catch_up(send_settled: bool) -> Result<Secret<32>, Error> {
    let mut config = quiet();
    config.wall_start_ms = u64::from(DAY + 2) * DAY_MS as u64 + 3_600_000;
    let driver = Rc::new(SimDriver::new(77, config));
    run(&driver, async move {
        let vault_settings = Settings {
            tick: Duration::from_secs(60),
            day_hold: Duration::from_secs(122),
            ..Settings::default()
        };
        let server = serve_with_settings("/a", 1, vault_settings).await;
        let ring = Ring::new(hosts(&[1]).0, settings());
        let client = Client::new(TcpStream::connect(at(1)).await.expect("connect"));
        let create = Request::Create {
            tenant: 4,
            generation: 1,
            retention: 1,
        };
        assert!(matches!(
            client.call(&create).await.expect("create"),
            Answer::Keys { .. }
        ));
        assert_eq!(wall_day(), DAY + 2);

        sleep(Duration::from_secs(60)).await;
        let fetched = ring.sealing(4, 1).await.expect("sealing before the move");
        assert_eq!(fetched.day, DAY);
        assert_eq!(server.stats().days, 0);

        rt::timeout(Duration::from_mins(10), async {
            while server.stats().days < 1 {
                sleep(Duration::from_secs(10)).await;
            }
        })
        .await
        .expect("first catch-up move timed out");
        assert_eq!(server.stats().days, 1, "catch-up move to DAY + 1");
        assert_eq!(wall_day(), DAY + 2);
        let moved_at = rt::now();

        if send_settled {
            let settled = Request::Settled {
                day: wall_day() - 1,
            };
            assert!(matches!(ring.call(&settled).await, Ok(Answer::Done)));
        }

        let working = ring.sealing(4, 1).await.expect("sealing after the move");
        let mut batches = Batches::new(BatchSettings::default());
        let batch = batches.seal(&working, 0, 7, rt::now()).expect("seal");
        assert_eq!(
            batch.day, DAY,
            "new mail sealed with a day the vault already left"
        );
        let wrap = Wrap::decode(&batch.wrap).expect("wrap");

        rt::timeout(Duration::from_hours(21), async {
            while server.stats().days < 2 {
                sleep(Duration::from_mins(1)).await;
            }
        })
        .await
        .expect("second catch-up move timed out");
        let since_first_move = rt::now().saturating_duration_since(moved_at);
        assert!(
            since_first_move < Duration::from_hours(21),
            "second move just happened"
        );
        assert_eq!(server.stats().forced, 0);
        let answer = ring
            .call(&Request::Unwrap {
                tenant: 4,
                batch: 7,
                wrap,
            })
            .await
            .expect("unwrap");
        match answer {
            Answer::Key(key) => Ok(key),
            Answer::Refused(error) => Err(error),
            _ => panic!("unexpected answer"),
        }
    })
}

#[test]
fn without_settled_a_stale_ring_key_lives_until_the_forced_deadline() {
    assert!(stale_ring_after_catch_up(false).is_ok());
}

#[test]
fn a_settled_report_after_a_catch_up_move_keeps_the_day_a_stale_ring_seals_with() {
    assert_eq!(stale_ring_after_catch_up(true).err(), None);
}
