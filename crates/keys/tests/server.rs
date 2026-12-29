use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

use aws_lc_rs::signature::{ED25519, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
use crypto::{Code, DkimAlg, Plain, Secret, seal_batch};
use keys::proto::{Answer, Frames, Request};
use keys::{
    Audit, CatchUp, Client, Error, KeyExport, MAX_CACHE_AGE, MIN_GAP, Rate, Ring, RingSettings,
    Server, Settings, Vault, set_recovery,
};
use rt::sim::{Config, SimDriver};
use rt::{Buf, Instant, JoinHandle, Runtime, TcpListener, TcpStream, UnixListener, sleep, spawn};

const DIR: &str = "/keys";
const DAY: u32 = 20_833;

fn addr() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(10, 0, 0, 1), 7000))
}

fn quiet() -> Config {
    let mut config = Config::default();
    config.faults.crash_keep = 0;
    config
}

fn run<T: 'static>(driver: &Rc<SimDriver>, future: impl Future<Output = T> + 'static) -> T {
    Runtime::new(driver.clone()).block_on(future)
}

async fn start(settings: Settings) -> Rc<Server> {
    let vault = Vault::init(Path::new(DIR), DAY).await.expect("init");
    serve_vault(vault, settings).await
}

async fn serve_vault(vault: Vault, settings: Settings) -> Rc<Server> {
    let audit = Audit::open(Path::new(DIR)).await.expect("audit");
    let server = Rc::new(Server::start(vault, audit, settings));
    let listener = TcpListener::bind(addr(), 16).await.expect("bind");
    let accepting = Rc::clone(&server);
    spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            accepting.serve(stream);
        }
    });
    server
}

async fn client() -> Client {
    Client::new(TcpStream::connect(addr()).await.expect("connect"))
}

fn keys(answer: Answer) -> (u32, [u8; 32], [u8; 32]) {
    match answer {
        Answer::Keys {
            day, data, today, ..
        } => (day, *data.expose(), today),
        _ => panic!("expected keys"),
    }
}

fn refused(answer: &Answer) -> Error {
    match answer {
        Answer::Refused(error) => *error,
        _ => panic!("expected a refusal"),
    }
}

async fn day(client: &Client) -> u32 {
    match client
        .call(&Request::Hello { node: 1 })
        .await
        .expect("hello")
    {
        Answer::Hello { day, .. } => day,
        _ => panic!("expected hello"),
    }
}

#[test]
fn calls_answer_keys_unwraps_and_refusals() {
    let driver = Rc::new(SimDriver::new(1, quiet()));
    run(&driver, async {
        let _server = start(Settings::default()).await;
        let client = client().await;
        assert_eq!(day(&client).await, DAY);
        let create = Request::Create {
            tenant: 1,
            generation: 1,
            retention: 30,
        };
        let created = client.call(&create).await.expect("create");
        assert!(matches!(created, Answer::Keys { oldest: DAY, .. }));
        let (day, data, today) = keys(created);
        assert_eq!(day, DAY);
        let open = Request::Open {
            tenant: 1,
            generation: 1,
        };
        assert_eq!(keys(client.call(&open).await.expect("open")).1, data);
        assert_eq!(keys(client.call(&create).await.expect("again")).1, data);
        let batch = Secret::new([9; 32]);
        let wrap = seal_batch(&today, 1, 1, DAY, 0, 7, &batch).expect("wrap");
        let unwrap = Request::Unwrap {
            tenant: 1,
            batch: 7,
            wrap,
        };
        match client.call(&unwrap).await.expect("unwrap") {
            Answer::Key(key) => assert!(key == batch),
            _ => panic!("expected a key"),
        }
        let other = Request::Create {
            tenant: 1,
            generation: 2,
            retention: 30,
        };
        assert_eq!(
            refused(&client.call(&other).await.expect("other")),
            Error::Generation
        );
        let delete = Request::Delete {
            tenant: 1,
            generation: 1,
        };
        assert!(matches!(
            client.call(&delete).await.expect("delete"),
            Answer::Done
        ));
        assert_eq!(
            refused(&client.call(&open).await.expect("open")),
            Error::Unknown
        );
        assert_eq!(
            refused(&client.call(&unwrap).await.expect("unwrap")),
            Error::Unknown
        );
        sleep(Duration::from_secs(1)).await;
    });
    let audit = driver.disk();
    let text = String::from_utf8(
        audit
            .contents(&Path::new(DIR).join("audit"))
            .expect("audit")
            .to_vec(),
    )
    .expect("text");
    assert!(text.contains(&format!(" unwrap 1 1 {DAY} 1\n")), "{text}");
    assert!(text.contains(" delete 1 1 "), "{text}");
}

#[test]
fn creates_are_paced_into_few_writes_and_answered_after_them() {
    let driver = Rc::new(SimDriver::new(2, quiet()));
    let ops = run(&driver, {
        let driver = Rc::clone(&driver);
        async move {
            let _server = start(Settings::default()).await;
            let client = Rc::new(client().await);
            let before = driver.disk_ops();
            let mut tasks = Vec::new();
            for tenant in 1..=50 {
                let client = Rc::clone(&client);
                tasks.push(spawn(async move {
                    let create = Request::Create {
                        tenant,
                        generation: 1,
                        retention: 30,
                    };
                    keys(client.call(&create).await.expect("create")).1
                }));
            }
            let mut data = Vec::new();
            for task in tasks {
                data.push(task.await);
            }
            data.sort_unstable();
            data.dedup();
            assert_eq!(data.len(), 50);
            driver.disk_ops() - before
        }
    });
    assert!(ops < 40, "{ops} disk operations for 50 creates");
}

#[test]
fn slot_writes_are_at_least_a_pace_apart() {
    let driver = Rc::new(SimDriver::new(8, quiet()));
    run(&driver, async {
        let _server = start(Settings::default()).await;
        let client = client().await;
        let begin = rt::now();
        for tenant in 1..=5 {
            let create = Request::Create {
                tenant,
                generation: 1,
                retention: 30,
            };
            keys(client.call(&create).await.expect("create"));
        }
        let spent = rt::now().saturating_duration_since(begin);
        assert!(spent >= Duration::from_secs(4), "{spent:?}");
    });
}

#[test]
fn unwraps_stop_at_the_tenant_limit() {
    let driver = Rc::new(SimDriver::new(3, quiet()));
    run(&driver, async {
        let settings = Settings {
            tenant: Rate {
                per_second: 1,
                burst: 3,
            },
            ..Settings::default()
        };
        let server = start(settings).await;
        let client = client().await;
        let create = Request::Create {
            tenant: 1,
            generation: 1,
            retention: 30,
        };
        let (_, _, today) = keys(client.call(&create).await.expect("create"));
        let wrap = seal_batch(&today, 1, 1, DAY, 0, 7, &Secret::new([9; 32])).expect("wrap");
        let unwrap = Request::Unwrap {
            tenant: 1,
            batch: 7,
            wrap,
        };
        let mut keys = 0;
        let mut busy = 0;
        for _ in 0..5 {
            match client.call(&unwrap).await.expect("unwrap") {
                Answer::Key(_) => keys += 1,
                Answer::Refused(Error::Busy) => busy += 1,
                _ => panic!("unexpected answer"),
            }
        }
        assert_eq!((keys, busy), (3, 2));
        assert_eq!(server.stats().busy, 2);
    });
}

#[test]
fn the_day_moves_once_per_day_and_never_jumps() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, {
        let driver = Rc::clone(&driver);
        async move {
            let settings = Settings {
                tick: Duration::from_secs(60),
                day_hold: Duration::from_secs(122),
                ..Settings::default()
            };
            let server = start(settings).await;
            let client = client().await;
            sleep(Duration::from_hours(17)).await;
            assert_eq!(day(&client).await, DAY + 1);
            driver.jump_wall_clock(3 * 86_400_000);
            sleep(Duration::from_mins(5)).await;
            assert_eq!(day(&client).await, DAY + 1);
            assert_eq!(server.stats().ahead, 1);
            driver.jump_wall_clock(-6 * 86_400_000);
            sleep(Duration::from_mins(5)).await;
            assert_eq!(day(&client).await, DAY + 1);
            assert_eq!(server.stats().behind, 1);
            assert_eq!(server.stats().days, 1);
        }
    });
}

#[test]
fn a_vault_opened_late_catches_up_and_arms_the_forced_shred() {
    let driver = Rc::new(SimDriver::new(12, quiet()));
    run(&driver, {
        let driver = Rc::clone(&driver);
        async move {
            let settings = Settings {
                tick: Duration::from_secs(60),
                day_hold: Duration::from_secs(122),
                force_after: Duration::from_hours(1),
                ..Settings::default()
            };
            let midnight = i64::from(DAY + 2) * 86_400_000;
            let wall = i64::try_from(rt::wall_ms()).expect("wall clock");
            driver.jump_wall_clock(midnight - 65_000 - wall);
            let server = start(settings).await;
            let client = client().await;
            let create = Request::Create {
                tenant: 1,
                generation: 1,
                retention: 1,
            };
            let (_, _, today) = keys(client.call(&create).await.expect("create"));
            let wrap = seal_batch(&today, 1, 1, DAY, 0, 7, &Secret::new([9; 32])).expect("wrap");
            let unwrap = Request::Unwrap {
                tenant: 1,
                batch: 7,
                wrap,
            };
            assert_eq!(rt::wall_ms() / 86_400_000, u64::from(DAY + 1));
            assert_eq!(day(&client).await, DAY);
            assert_eq!(server.stats().days, 0);

            sleep(Duration::from_secs(125)).await;
            assert_eq!(rt::wall_ms() / 86_400_000, u64::from(DAY + 2));
            assert_eq!(day(&client).await, DAY);
            sleep(settings.tick).await;
            assert_eq!(day(&client).await, DAY + 1);
            assert_eq!(server.stats().days, 1);

            sleep(MIN_GAP.saturating_sub(settings.tick)).await;
            assert_eq!(day(&client).await, DAY + 1);
            sleep(settings.tick).await;
            assert_eq!(day(&client).await, DAY + 2);
            assert_eq!(keys::wall_day(), DAY + 2);
            assert_eq!(server.stats().days, 2);

            sleep(settings.force_after.saturating_sub(settings.tick)).await;
            assert_eq!(server.stats().forced, 0);
            assert!(matches!(
                client.call(&unwrap).await.expect("unwrap"),
                Answer::Key(_)
            ));

            sleep(settings.tick).await;
            assert_eq!(day(&client).await, DAY + 2);
            assert_eq!(server.stats().days, 2);
            assert_eq!(server.stats().forced, 1);
            assert_eq!(
                refused(&client.call(&unwrap).await.expect("unwrap")),
                Error::Gone
            );
        }
    });
}

#[test]
fn a_clock_rollback_during_flush_prevents_a_day_move() {
    let sync = Duration::from_secs(5);
    let config = Config {
        sync_latency: (sync, sync),
        wall_start_ms: u64::from(DAY + 1) * 86_400_000,
        ..quiet()
    };
    let driver = Rc::new(SimDriver::new(13, config));
    run(&driver, {
        let driver = Rc::clone(&driver);
        async move {
            let settings = Settings {
                tick: Duration::from_secs(60),
                day_hold: Duration::from_secs(120),
                ..Settings::default()
            };
            let server = start(settings).await;
            let client = client().await;
            sleep(Duration::from_secs(175)).await;
            assert_eq!(day(&client).await, DAY);
            let before = driver.disk_ops();
            let rollback = spawn(async move {
                sleep(Duration::from_secs(7)).await;
                assert!(driver.disk_ops() > before, "flush has started");
                driver.jump_wall_clock(-86_400_000);
            });
            let create = Request::Create {
                tenant: 1,
                generation: 1,
                retention: 1,
            };
            let answer = client
                .call_within(&create, settings.tick)
                .await
                .expect("create");
            rollback.await;
            assert_eq!(keys(answer).0, DAY);
            assert_eq!(server.stats().days, 0);
        }
    });
}

#[test]
fn a_slow_flush_between_sightings_restarts_the_day_hold() {
    let sync = Duration::from_secs(31);
    let config = Config {
        sync_latency: (sync, sync),
        wall_start_ms: u64::from(DAY + 1) * 86_400_000,
        ..quiet()
    };
    let driver = Rc::new(SimDriver::new(15, config));
    run(&driver, async {
        rt::timeout(Duration::from_mins(30), async {
            let settings = Settings {
                tick: Duration::from_secs(60),
                day_hold: Duration::from_secs(180),
                ..Settings::default()
            };
            let server = start(settings).await;
            let started = rt::now();
            let client = client().await;
            rt::sleep_until(started + Duration::from_secs(185)).await;
            let create = Request::Create {
                tenant: 1,
                generation: 1,
                retention: 1,
            };
            let answer = client
                .call_within(&create, 2 * settings.day_hold)
                .await
                .expect("create");

            rt::sleep_until(started + Duration::from_secs(500)).await;
            assert_eq!(server.stats().days, 0, "the slow flush restarts the hold");
            assert_eq!(keys(answer).0, DAY);

            sleep(Duration::from_mins(4)).await;
            assert_eq!(server.stats().days, 1);
        })
        .await
        .expect("scenario deadline");
    });
}

#[test]
fn a_settled_day_ahead_of_the_vault_cannot_shred_live_keys_on_catch_up() {
    let config = Config {
        wall_start_ms: u64::from(DAY + 2) * 86_400_000,
        ..quiet()
    };
    let driver = Rc::new(SimDriver::new(14, config));
    run(&driver, {
        let driver = Rc::clone(&driver);
        async move {
            let settings = Settings {
                tick: Duration::from_secs(60),
                day_hold: Duration::from_secs(122),
                force_after: Duration::from_hours(24),
                ..Settings::default()
            };
            let server = start(settings).await;
            let client = client().await;
            let settled = Request::Settled { day: DAY + 1 };
            assert!(done(&client.call(&settled).await.expect("settled")));
            let create = Request::Create {
                tenant: 1,
                generation: 1,
                retention: 1,
            };
            let (sealed_day, _, today) = keys(client.call(&create).await.expect("create"));
            assert_eq!(sealed_day, DAY);
            let batch = Secret::new([9; 32]);
            let wrap = seal_batch(&today, 1, 1, sealed_day, 0, 7, &batch).expect("wrap");
            let unwrap = Request::Unwrap {
                tenant: 1,
                batch: 7,
                wrap,
            };

            sleep(MIN_GAP + Duration::from_secs(5)).await;
            assert_eq!(day(&client).await, DAY + 1);
            assert_eq!(server.stats().days, 1);
            let elapsed_ms = i64::try_from(MIN_GAP.as_millis()).expect("gap fits in milliseconds");
            driver.jump_wall_clock(-elapsed_ms);
            sleep(MIN_GAP).await;
            assert_eq!(day(&client).await, DAY + 2);
            assert_eq!(keys::wall_day(), DAY + 2);
            assert_eq!(server.stats().days, 2);
            assert_eq!(server.stats().forced, 0);

            match client.call(&unwrap).await.expect("unwrap") {
                Answer::Key(key) => assert!(key == batch),
                Answer::Refused(error) => panic!("unwrap refused: {error:?}"),
                _ => panic!("expected a key"),
            }
        }
    });
}

#[test]
fn shreds_wait_for_settled_days_or_the_deadline() {
    let driver = Rc::new(SimDriver::new(5, quiet()));
    run(&driver, async {
        let settings = Settings {
            tick: Duration::from_secs(60),
            day_hold: Duration::from_secs(122),
            force_after: Duration::from_hours(10),
            ..Settings::default()
        };
        let server = start(settings).await;
        let client = client().await;
        let mut wraps = Vec::new();
        for tenant in [1, 2] {
            let create = Request::Create {
                tenant,
                generation: 1,
                retention: 1,
            };
            let (_, _, today) = keys(client.call(&create).await.expect("create"));
            let wrap =
                seal_batch(&today, tenant, 1, DAY, 0, 7, &Secret::new([9; 32])).expect("wrap");
            wraps.push(Request::Unwrap {
                tenant,
                batch: 7,
                wrap,
            });
        }
        sleep(Duration::from_hours(17)).await;
        sleep(Duration::from_mins(23 * 60 + 30)).await;
        assert_eq!(day(&client).await, DAY + 2);
        assert!(matches!(
            client.call(&wraps[0]).await.expect("unwrap"),
            Answer::Key(_)
        ));
        let settled = Request::Settled { day: DAY };
        assert!(matches!(
            client.call(&settled).await.expect("settled"),
            Answer::Done
        ));
        assert_eq!(
            refused(&client.call(&wraps[0]).await.expect("unwrap")),
            Error::Gone
        );
        assert_eq!(
            refused(&client.call(&wraps[1]).await.expect("unwrap")),
            Error::Gone
        );
        assert_eq!(server.stats().forced, 0);
    });
    let driver = Rc::new(SimDriver::new(6, quiet()));
    run(&driver, async {
        let settings = Settings {
            tick: Duration::from_secs(60),
            day_hold: Duration::from_secs(122),
            force_after: Duration::from_hours(1),
            ..Settings::default()
        };
        let server = start(settings).await;
        let client = client().await;
        let create = Request::Create {
            tenant: 1,
            generation: 1,
            retention: 1,
        };
        let (_, _, today) = keys(client.call(&create).await.expect("create"));
        let wrap = seal_batch(&today, 1, 1, DAY, 0, 7, &Secret::new([9; 32])).expect("wrap");
        let unwrap = Request::Unwrap {
            tenant: 1,
            batch: 7,
            wrap,
        };
        sleep(Duration::from_hours(17)).await;
        sleep(Duration::from_mins(23 * 60 + 30)).await;
        assert!(matches!(
            client.call(&unwrap).await.expect("unwrap"),
            Answer::Key(_)
        ));
        sleep(Duration::from_hours(1)).await;
        assert_eq!(
            refused(&client.call(&unwrap).await.expect("unwrap")),
            Error::Gone
        );
        assert_eq!(server.stats().forced, 1);
    });
}

#[test]
fn settled_after_restart_preserves_the_catch_up_day_when_the_wall_moves_back() {
    let (disk, unwrap, record) = batch_before_catch_up_restart();
    let config = Config {
        wall_start_ms: record.wall_ms - 1_000,
        ..quiet()
    };
    let driver = Rc::new(SimDriver::with_disk(18, config, disk));
    run(&driver, async move {
        let vault = Vault::open(Path::new(DIR)).await.expect("reopen");
        assert_eq!(vault.catch_up(), Some(record));
        let server = serve_vault(vault, Settings::default()).await;
        let client = client().await;
        assert_eq!(day(&client).await, DAY + 2);
        assert!(rt::wall_ms() < record.wall_ms);
        let settled = Request::Settled { day: DAY };
        assert!(done(&client.call(&settled).await.expect("settled")));
        assert_eq!(server.stats().days, 0);
        assert_eq!(server.stats().forced, 0);
        assert!(matches!(
            client.call(&unwrap).await.expect("unwrap"),
            Answer::Key(_)
        ));
    });
}

#[test]
fn settled_shreds_after_both_catch_up_cache_windows_expire() {
    let (disk, unwrap, record) = batch_before_catch_up_restart();
    let config = Config {
        wall_start_ms: record.wall_ms,
        ..quiet()
    };
    let driver = Rc::new(SimDriver::with_disk(18, config, disk));
    run(&driver, {
        let driver = Rc::clone(&driver);
        async move {
            let vault = Vault::open(Path::new(DIR)).await.expect("reopen");
            let settings = Settings {
                tick: Duration::from_secs(60),
                day_hold: Duration::from_secs(122),
                force_after: Duration::from_hours(24),
                ..Settings::default()
            };
            let server = serve_vault(vault, settings).await;
            let started = rt::now();
            let client = client().await;
            let settled = Request::Settled { day: DAY };

            assert!(done(&client.call(&settled).await.expect("settled")));
            assert!(matches!(
                client.call(&unwrap).await.expect("unwrap"),
                Answer::Key(_)
            ));

            let age_ms =
                i64::try_from(MAX_CACHE_AGE.as_millis()).expect("cache age fits in milliseconds");
            driver.jump_wall_clock(age_ms);
            assert!(done(
                &client
                    .call(&settled)
                    .await
                    .expect("settled after wall jump")
            ));
            assert!(matches!(
                client.call(&unwrap).await.expect("unwrap after wall jump"),
                Answer::Key(_)
            ));

            rt::sleep_until(started + MAX_CACHE_AGE).await;
            assert!(done(
                &client
                    .call(&settled)
                    .await
                    .expect("settled after both windows")
            ));
            assert_eq!(
                refused(&client.call(&unwrap).await.expect("unwrap")),
                Error::Gone
            );
            assert_eq!(day(&client).await, DAY + 2);
            assert_eq!(server.stats().days, 0);
            assert_eq!(server.stats().forced, 0);
        }
    });
}

fn batch_before_catch_up_restart() -> (rt::sim::Disk, Request, CatchUp) {
    let record = CatchUp {
        from_day: DAY,
        wall_ms: u64::from(DAY + 2) * 86_400_000,
    };
    let driver = Rc::new(SimDriver::new(17, quiet()));
    let unwrap = run(&driver, async move {
        let mut vault = Vault::init(Path::new(DIR), DAY).await.expect("init");
        vault.create(1, 1, 1).expect("create");
        vault.flush().await.expect("flush");
        let keys = vault.keys(1, 1).expect("keys");
        let batch = Secret::new([9; 32]);
        let wrap = seal_batch(&keys.today, 1, 1, keys.day, 0, 7, &batch).expect("wrap");
        vault
            .catch_up_day(None, false, record)
            .await
            .expect("catch-up day");
        vault.new_day(None, false).await.expect("new day");
        Request::Unwrap {
            tenant: 1,
            batch: 7,
            wrap,
        }
    });
    (driver.crash(), unwrap, record)
}

fn catch_up_wall_jump_driver() -> Rc<SimDriver> {
    let config = Config {
        wall_start_ms: u64::from(DAY) * 86_400_000,
        ..quiet()
    };
    Rc::new(SimDriver::new(19, config))
}

async fn cache_before_catch_up(
    driver: &SimDriver,
    settings: Settings,
) -> (Rc<Server>, Client, Request, Instant) {
    let server = start(settings).await;
    let client = client().await;
    let ring = Ring::new(
        Rc::new(|| Box::pin(async { Ok(Client::new(TcpStream::connect(addr()).await?)) })),
        RingSettings {
            slow: 2 * settings.tick,
            ..RingSettings::new(1)
        },
    );
    ring.create(1, 1, 1).await.expect("create");
    let cached = ring.sealing(1, 1).await.expect("cached sealing key");
    let cached_at = rt::now();
    assert_eq!(cached.day, DAY);
    let wrap = seal_batch(&cached.today, 1, 1, DAY, 0, 7, &Secret::new([9; 32])).expect("wrap");
    let unwrap = Request::Unwrap {
        tenant: 1,
        batch: 7,
        wrap,
    };

    driver.jump_wall_clock((2 * 24 + 5) * 3_600_000);
    sleep(settings.day_hold + 2 * settings.tick).await;
    assert_eq!(day(&client).await, DAY + 1);
    assert_eq!(server.stats().days, 1);
    driver.jump_wall_clock(20 * 3_600_000);
    assert_eq!(keys::wall_day(), DAY + 3);
    (server, client, unwrap, cached_at)
}

fn catch_up_wall_jump_settings() -> Settings {
    Settings {
        tick: Duration::from_secs(60),
        day_hold: Duration::from_secs(122),
        force_after: Duration::from_hours(24),
        ..Settings::default()
    }
}

#[test]
fn catch_up_wall_jump_cannot_admit_settled_while_the_cache_is_young() {
    let driver = catch_up_wall_jump_driver();
    let clock = Rc::clone(&driver);
    run(&driver, async move {
        let settings = catch_up_wall_jump_settings();
        let (server, client, unwrap, cached_at) = cache_before_catch_up(&clock, settings).await;
        let settled = Request::Settled { day: DAY };
        assert!(rt::now().saturating_duration_since(cached_at) < MAX_CACHE_AGE);
        assert!(done(&client.call(&settled).await.expect("early settled")));

        sleep(MIN_GAP + settings.tick).await;
        assert_eq!(day(&client).await, DAY + 2);
        assert_eq!(server.stats().days, 2);
        match client.call(&unwrap).await.expect("unwrap after catch-up") {
            Answer::Key(_) => {}
            Answer::Refused(error) => panic!("early settled caused unwrap refusal: {error:?}"),
            _ => panic!("expected a key"),
        }

        assert!(done(&client.call(&settled).await.expect("settled again")));
        assert_eq!(
            refused(&client.call(&unwrap).await.expect("unwrap after settled")),
            Error::Gone
        );
    });
}

#[test]
fn catch_up_wall_jump_and_restart_cannot_shred_a_young_cached_day() {
    let driver = catch_up_wall_jump_driver();
    let clock = Rc::clone(&driver);
    let settings = catch_up_wall_jump_settings();
    let (unwrap, cache_age_at_restart, wall_start_ms) = run(&driver, async move {
        let (_, _, unwrap, cached_at) = cache_before_catch_up(&clock, settings).await;
        (
            unwrap,
            rt::now().saturating_duration_since(cached_at),
            rt::wall_ms(),
        )
    });

    let config = Config {
        wall_start_ms,
        ..quiet()
    };
    let driver = Rc::new(SimDriver::with_disk(20, config, driver.crash()));
    run(&driver, async move {
        let vault = Vault::open(Path::new(DIR)).await.expect("reopen");
        assert_eq!(vault.day(), DAY + 1);
        let server = serve_vault(vault, settings).await;
        let client = client().await;
        sleep(settings.day_hold + 2 * settings.tick).await;
        assert_eq!(day(&client).await, DAY + 2);
        assert_eq!(server.stats().days, 1);

        let settled = Request::Settled { day: DAY };
        assert!(
            cache_age_at_restart + rt::now().saturating_duration_since(Instant::default())
                < MAX_CACHE_AGE
        );
        assert!(done(&client.call(&settled).await.expect("early settled")));
        match client
            .call(&unwrap)
            .await
            .expect("unwrap during cache window")
        {
            Answer::Key(_) => {}
            Answer::Refused(error) => panic!("settled caused unwrap refusal: {error:?}"),
            _ => panic!("expected a key"),
        }

        sleep(MAX_CACHE_AGE).await;
        assert!(done(&client.call(&settled).await.expect("settled again")));
        assert_eq!(
            refused(
                &client
                    .call(&unwrap)
                    .await
                    .expect("unwrap after cache window")
            ),
            Error::Gone
        );
        assert_eq!(server.stats().forced, 0);
    });
}

#[test]
fn forced_shred_after_a_restart_wall_jump_keeps_a_young_cached_day() {
    let driver = catch_up_wall_jump_driver();
    let clock = Rc::clone(&driver);
    let settings = Settings {
        tick: Duration::from_secs(60),
        day_hold: Duration::from_secs(122),
        ..Settings::default()
    };
    let (unwrap, cache_age_at_restart, wall_start_ms) = run(&driver, async move {
        let (_, _, unwrap, cached_at) = cache_before_catch_up(&clock, settings).await;
        (
            unwrap,
            rt::now().saturating_duration_since(cached_at),
            rt::wall_ms(),
        )
    });

    let config = Config {
        wall_start_ms,
        ..quiet()
    };
    let driver = Rc::new(SimDriver::with_disk(20, config, driver.crash()));
    run(&driver, async move {
        let vault = Vault::open(Path::new(DIR)).await.expect("reopen");
        assert_eq!(vault.day(), DAY + 1);
        let server = serve_vault(vault, settings).await;
        let client = client().await;
        sleep(settings.day_hold + 2 * settings.tick).await;
        assert_eq!(day(&client).await, DAY + 2);
        assert_eq!(server.stats().days, 1);

        sleep(settings.force_after + settings.tick).await;
        let age = cache_age_at_restart + rt::now().saturating_duration_since(Instant::default());
        assert!(age < MAX_CACHE_AGE, "cache age {age:?}");
        eprintln!(
            "cache age {age:?}, forced {}, days {}",
            server.stats().forced,
            server.stats().days
        );
        match client.call(&unwrap).await.expect("unwrap") {
            Answer::Key(_) => {}
            Answer::Refused(error) => {
                panic!("day DAY shredded while a ring cached it {age:?} ago: {error:?}")
            }
            _ => panic!("expected a key"),
        }
    });
}

#[test]
fn same_host_jump_and_restart_force_shreds_a_day_a_fresh_ring_seals_with() {
    let settings = Settings {
        tick: Duration::from_secs(60),
        day_hold: Duration::from_secs(122),
        ..Settings::default()
    };
    let fetch_wall = u64::from(DAY + 2) * 86_400_000 + 3_600_000;
    let config = Config {
        wall_start_ms: fetch_wall,
        ..quiet()
    };
    let driver = Rc::new(SimDriver::new(31, config));
    let clock = Rc::clone(&driver);
    let (unwrap, cache_age_at_restart, wall_start_ms) = run(&driver, async move {
        let mut vault = Vault::init(Path::new(DIR), DAY - 1).await.expect("init");
        vault.create(2, 1, 1).expect("create older tenant");
        vault.new_day(None, false).await.expect("new day");
        let server = serve_vault(vault, settings).await;
        let client = client().await;
        let ring = Ring::new(
            Rc::new(|| Box::pin(async { Ok(Client::new(TcpStream::connect(addr()).await?)) })),
            RingSettings {
                slow: 2 * settings.tick,
                ..RingSettings::new(1)
            },
        );
        ring.create(1, 1, 1).await.expect("create");
        let cached = ring.sealing(1, 1).await.expect("sealing");
        let cached_at = rt::now();
        assert_eq!(cached.day, DAY);
        let wrap = seal_batch(&cached.today, 1, 1, DAY, 0, 7, &Secret::new([9; 32])).expect("wrap");
        sleep(settings.day_hold + 2 * settings.tick).await;
        assert_eq!(day(&client).await, DAY + 1);
        assert_eq!(server.stats().days, 1);
        assert_eq!(
            ring.sealing(1, 1).await.expect("sealing after move").day,
            DAY
        );
        clock.jump_wall_clock(20 * 3_600_000);
        assert_eq!(keys::wall_day(), DAY + 2);
        (
            Request::Unwrap {
                tenant: 1,
                batch: 7,
                wrap,
            },
            rt::now().saturating_duration_since(cached_at),
            rt::wall_ms(),
        )
    });

    let config = Config {
        wall_start_ms,
        ..quiet()
    };
    let driver = Rc::new(SimDriver::with_disk(32, config, driver.crash()));
    let clock = Rc::clone(&driver);
    run(&driver, async move {
        let vault = Vault::open(Path::new(DIR)).await.expect("reopen");
        assert_eq!(vault.day(), DAY + 1);
        let server = serve_vault(vault, settings).await;
        let client = client().await;
        sleep(settings.day_hold + 2 * settings.tick).await;
        assert_eq!(day(&client).await, DAY + 2);
        clock.jump_wall_clock(-20 * 3_600_000);
        sleep(settings.force_after + settings.tick).await;
        let age = cache_age_at_restart + rt::now().saturating_duration_since(Instant::default());
        let age_ms = u64::try_from(age.as_millis()).expect("age");
        assert!(age < MAX_CACHE_AGE, "ring cache age {age:?}");
        assert_eq!(
            keys::wall_day(),
            DAY + 2,
            "ring wall day is still its read day"
        );
        assert!(
            fetch_wall + age_ms < u64::from(DAY + 3) * 86_400_000,
            "projected day is still the read day"
        );
        assert_eq!(server.stats().forced, 1);
        match client.call(&unwrap).await.expect("unwrap") {
            Answer::Key(_) => {}
            Answer::Refused(error) => {
                panic!(
                    "forced shred took DAY while a same-host ring {age:?} old seals with it: {error:?}"
                )
            }
            _ => panic!("expected a key"),
        }
    });
}

#[test]
fn nightly_restarts_with_an_old_catch_up_record_still_force_shred() {
    let settings = Settings {
        tick: Duration::from_secs(60),
        day_hold: Duration::from_secs(122),
        ..Settings::default()
    };
    let day_ms = 86_400_000u64;
    let hour_ms = 3_600_000u64;
    let config = Config {
        wall_start_ms: u64::from(DAY) * day_ms + 20 * hour_ms,
        ..quiet()
    };
    let driver = Rc::new(SimDriver::new(71, config));
    let unwrap = run(&driver, async move {
        let mut vault = Vault::init(Path::new(DIR), DAY - 3).await.expect("init");
        vault.create(1, 1, 1).expect("create");
        vault.flush().await.expect("flush");
        let record = CatchUp {
            from_day: DAY - 3,
            wall_ms: u64::from(DAY - 1) * day_ms,
        };
        vault
            .catch_up_day(None, false, record)
            .await
            .expect("old catch-up");
        vault.new_day(None, true).await.expect("day");
        let keys = vault.keys(1, 1).expect("keys");
        assert_eq!(keys.day, DAY - 1);
        let wrap =
            seal_batch(&keys.today, 1, 1, DAY - 1, 0, 7, &Secret::new([9; 32])).expect("wrap");
        vault.new_day(None, true).await.expect("day");
        assert_eq!(vault.day(), DAY);
        assert_eq!(vault.keys(1, 1).expect("keys").oldest, DAY - 1);
        Request::Unwrap {
            tenant: 1,
            batch: 7,
            wrap,
        }
    });
    let mut disk = driver.crash();
    let mut forced = 0;
    let mut readable = true;
    for night in 0..3u32 {
        let config = Config {
            wall_start_ms: u64::from(DAY + night) * day_ms + 20 * hour_ms,
            ..quiet()
        };
        let driver = Rc::new(SimDriver::with_disk(72 + u64::from(night), config, disk));
        let unwrap = unwrap.clone();
        let (run_forced, run_readable) = run(&driver, async move {
            let vault = Vault::open(Path::new(DIR)).await.expect("open");
            assert_eq!(vault.day(), DAY + night);
            assert!(vault.catch_up().is_some());
            let server = serve_vault(vault, settings).await;
            let client = client().await;
            sleep(Duration::from_hours(23)).await;
            assert_eq!(day(&client).await, DAY + night + 1);
            let readable = matches!(client.call(&unwrap).await.expect("unwrap"), Answer::Key(_));
            (server.stats().forced, readable)
        });
        eprintln!(
            "night {night}: vault day {}, forced {run_forced}, day DAY-1 readable {run_readable}",
            DAY + night + 1
        );
        forced += run_forced;
        readable = run_readable;
        disk = driver.crash();
    }
    assert!(
        !readable && forced > 0,
        "retention 1: day DAY-1 still readable on day DAY+3 after {forced} forced shreds"
    );
}

#[test]
fn nightly_restarts_with_hourly_settled_still_shred() {
    let settings = Settings {
        tick: Duration::from_secs(60),
        day_hold: Duration::from_secs(122),
        ..Settings::default()
    };
    let day_ms = 86_400_000u64;
    let hour_ms = 3_600_000u64;
    let config = Config {
        wall_start_ms: u64::from(DAY) * day_ms + 20 * hour_ms,
        ..quiet()
    };
    let driver = Rc::new(SimDriver::new(91, config));
    let unwrap = run(&driver, async move {
        let mut vault = Vault::init(Path::new(DIR), DAY - 3).await.expect("init");
        vault.create(1, 1, 1).expect("create");
        vault.flush().await.expect("flush");
        let record = CatchUp {
            from_day: DAY - 3,
            wall_ms: u64::from(DAY - 1) * day_ms,
        };
        vault
            .catch_up_day(None, false, record)
            .await
            .expect("old catch-up");
        vault.new_day(None, true).await.expect("day");
        let keys = vault.keys(1, 1).expect("keys");
        let wrap =
            seal_batch(&keys.today, 1, 1, DAY - 1, 0, 7, &Secret::new([9; 32])).expect("wrap");
        vault.new_day(None, true).await.expect("day");
        Request::Unwrap {
            tenant: 1,
            batch: 7,
            wrap,
        }
    });
    let mut disk = driver.crash();
    let mut readable = true;
    for night in 0..3u32 {
        let config = Config {
            wall_start_ms: u64::from(DAY + night) * day_ms + 20 * hour_ms,
            ..quiet()
        };
        let driver = Rc::new(SimDriver::with_disk(92 + u64::from(night), config, disk));
        let unwrap = unwrap.clone();
        let run_readable = run(&driver, async move {
            let vault = Vault::open(Path::new(DIR)).await.expect("open");
            let server = serve_vault(vault, settings).await;
            let client = client().await;
            for _ in 0..23 {
                sleep(Duration::from_hours(1)).await;
                let today = day(&client).await;
                let settled = Request::Settled { day: today - 1 };
                assert!(done(&client.call(&settled).await.expect("settled")));
            }
            let _ = server.stats();
            matches!(client.call(&unwrap).await.expect("unwrap"), Answer::Key(_))
        });
        eprintln!("night {night}: day DAY-1 readable {run_readable}");
        readable = run_readable;
        disk = driver.crash();
    }
    assert!(!readable, "day DAY-1 readable on DAY+3 with hourly settled");
}

#[test]
fn forced_shred_waits_for_the_restarted_catch_up_window_to_end() {
    let (disk, unwrap, record) = batch_before_catch_up_restart();
    let settings = Settings {
        tick: Duration::from_secs(60),
        day_hold: Duration::from_secs(122),
        ..Settings::default()
    };
    let config = Config {
        wall_start_ms: record.wall_ms + 3_600_000,
        ..quiet()
    };
    let driver = Rc::new(SimDriver::with_disk(101, config.clone(), disk));
    run(&driver, async move {
        let vault = Vault::open(Path::new(DIR)).await.expect("reopen");
        assert_eq!(vault.catch_up(), Some(record));
        let server = serve_vault(vault, settings).await;
        let started = rt::now();
        let client = client().await;

        rt::sleep_until(started + MAX_CACHE_AGE.saturating_sub(settings.tick)).await;
        assert_eq!(server.stats().forced, 0);
        assert!(matches!(
            client.call(&unwrap).await.expect("unwrap before expiry"),
            Answer::Key(_)
        ));

        rt::sleep_until(started + MAX_CACHE_AGE + 2 * settings.tick).await;
        let answer = client.call(&unwrap).await.expect("unwrap after expiry");
        assert!(
            matches!(answer, Answer::Refused(Error::Gone)),
            "forced shred left DAY readable after the cache window expired"
        );
        assert_eq!(server.stats().forced, 1);
        assert_eq!(server.stats().days, 0);
        assert_eq!(day(&client).await, DAY + 2);
    });

    let driver = Rc::new(SimDriver::with_disk(102, config, driver.crash()));
    run(&driver, async move {
        let vault = Vault::open(Path::new(DIR))
            .await
            .expect("reopen after expiry");
        assert_eq!(
            vault.catch_up(),
            Some(CatchUp {
                from_day: vault.day(),
                ..record
            })
        );
    });
}

#[test]
fn a_day_move_restarts_the_forced_shred_deadline_after_a_capped_attempt() {
    let settings = Settings {
        tick: Duration::from_secs(60),
        day_hold: Duration::from_secs(122),
        ..Settings::default()
    };
    let wall_start_ms = u64::from(DAY + 1) * 86_400_000 + 16 * 3_600_000;
    let driver = Rc::new(SimDriver::new(103, quiet()));
    let unwrap = run(&driver, async move {
        let mut vault = Vault::init(Path::new(DIR), DAY - 1).await.expect("init");
        vault.create(1, 1, 1).expect("create");
        vault.flush().await.expect("flush");
        vault
            .catch_up_day(
                None,
                false,
                CatchUp {
                    from_day: DAY - 1,
                    wall_ms: wall_start_ms - 13 * 3_600_000,
                },
            )
            .await
            .expect("catch-up day");
        let keys = vault.keys(1, 1).expect("keys");
        assert_eq!(keys.day, DAY);
        let wrap = seal_batch(&keys.today, 1, 1, DAY, 0, 7, &Secret::new([9; 32])).expect("wrap");
        vault.new_day(None, false).await.expect("new day");
        Request::Unwrap {
            tenant: 1,
            batch: 7,
            wrap,
        }
    });

    let config = Config {
        wall_start_ms,
        ..quiet()
    };
    let driver = Rc::new(SimDriver::with_disk(104, config, driver.crash()));
    run(&driver, async move {
        let vault = Vault::open(Path::new(DIR)).await.expect("reopen");
        assert_eq!(vault.day(), DAY + 1);
        let server = serve_vault(vault, settings).await;
        let started = rt::now();
        let client = client().await;
        rt::sleep_until(started + settings.force_after + settings.tick).await;
        assert_eq!(day(&client).await, DAY + 1);
        assert_eq!(server.stats().forced, 0);

        rt::sleep_until(started + Duration::from_hours(8)).await;
        rt::timeout(settings.day_hold + 4 * settings.tick, async {
            while server.stats().days == 0 {
                sleep(Duration::from_secs(1)).await;
            }
        })
        .await
        .expect("normal day move");
        let moved_at = rt::now();
        assert_eq!(day(&client).await, DAY + 2);

        let before_deadline = settings.force_after.saturating_sub(settings.tick);
        rt::sleep_until(moved_at + before_deadline).await;
        match client.call(&unwrap).await.expect("unwrap before deadline") {
            Answer::Key(_) => {}
            Answer::Refused(error) => {
                panic!("DAY shredded before the normal move's forced deadline: {error:?}")
            }
            _ => panic!("expected a key"),
        }
        assert_eq!(server.stats().forced, 0);

        rt::sleep_until(moved_at + settings.force_after + 2 * settings.tick).await;
        assert_eq!(
            refused(&client.call(&unwrap).await.expect("unwrap after deadline")),
            Error::Gone
        );
        assert_eq!(server.stats().forced, 1);
    });
}

#[test]
fn an_expired_catch_up_window_stays_closed_after_two_normal_moves_and_restart() {
    let (disk, _, record) = batch_before_catch_up_restart();
    let settings = Settings {
        tick: Duration::from_secs(60),
        day_hold: Duration::from_secs(122),
        ..Settings::default()
    };
    let config = Config {
        wall_start_ms: record.wall_ms,
        ..quiet()
    };
    let driver = Rc::new(SimDriver::with_disk(105, config, disk));
    let (unwrap, wall_start_ms) = run(&driver, async move {
        let vault = Vault::open(Path::new(DIR)).await.expect("open");
        let keys = vault.keys(1, 1).expect("keys");
        assert_eq!(keys.day, DAY + 2);
        let wrap =
            seal_batch(&keys.today, 1, 1, keys.day, 0, 7, &Secret::new([9; 32])).expect("wrap");
        let unwrap = Request::Unwrap {
            tenant: 1,
            batch: 7,
            wrap,
        };
        let server = serve_vault(
            vault,
            Settings {
                force_after: Duration::from_hours(72),
                ..settings
            },
        )
        .await;
        let started = rt::now();
        let client = client().await;

        rt::sleep_until(started + MAX_CACHE_AGE + settings.tick).await;
        assert_eq!(day(&client).await, DAY + 2);
        rt::sleep_until(started + Duration::from_hours(48) + settings.day_hold + 2 * settings.tick)
            .await;
        assert_eq!(day(&client).await, DAY + 4);
        assert_eq!(server.stats().days, 2);
        assert_eq!(server.stats().forced, 0);
        assert!(matches!(
            client.call(&unwrap).await.expect("unwrap before restart"),
            Answer::Key(_)
        ));
        (unwrap, rt::wall_ms())
    });

    let config = Config {
        wall_start_ms,
        ..quiet()
    };
    let driver = Rc::new(SimDriver::with_disk(106, config, driver.crash()));
    run(&driver, async move {
        let vault = Vault::open(Path::new(DIR))
            .await
            .expect("reopen after moves");
        assert_eq!(vault.day(), DAY + 4);
        assert_eq!(
            vault.catch_up().expect("catch-up record").wall_ms,
            record.wall_ms
        );
        let server = serve_vault(vault, settings).await;
        let started = rt::now();
        let client = client().await;
        assert!(matches!(
            client.call(&unwrap).await.expect("unwrap after restart"),
            Answer::Key(_)
        ));

        rt::sleep_until(started + settings.force_after + settings.tick).await;
        let answer = client.call(&unwrap).await.expect("unwrap after deadline");
        assert!(
            matches!(answer, Answer::Refused(Error::Gone)),
            "DAY + 2 still readable after the restarted forced deadline"
        );
        assert_eq!(server.stats().days, 0);
        assert_eq!(server.stats().forced, 1);
    });
}

#[test]
fn a_restart_waits_for_the_remainder_of_the_gap_before_catching_up() {
    let record = CatchUp {
        from_day: DAY,
        wall_ms: u64::from(DAY + 3) * 86_400_000 - 3_600_000,
    };
    let driver = Rc::new(SimDriver::new(17, quiet()));
    run(&driver, async move {
        let mut vault = Vault::init(Path::new(DIR), DAY).await.expect("init");
        vault
            .catch_up_day(None, false, record)
            .await
            .expect("catch-up day");
    });
    let elapsed = Duration::from_hours(2);
    let config = Config {
        wall_start_ms: record.wall_ms + u64::try_from(elapsed.as_millis()).expect("elapsed time"),
        ..quiet()
    };
    let driver = Rc::new(SimDriver::with_disk(18, config, driver.crash()));
    run(&driver, async move {
        assert_eq!(rt::now(), Instant::default());
        let vault = Vault::open(Path::new(DIR)).await.expect("reopen");
        let settings = Settings {
            tick: Duration::from_secs(60),
            day_hold: Duration::from_secs(122),
            ..Settings::default()
        };
        let server = serve_vault(vault, settings).await;
        let started = rt::now();
        let client = client().await;
        let remaining = MIN_GAP.saturating_sub(elapsed);
        rt::sleep_until(started + remaining.saturating_sub(settings.tick)).await;
        assert_eq!(keys::wall_day(), DAY + 3);
        assert_eq!(day(&client).await, DAY + 1);
        assert_eq!(server.stats().days, 0);
        rt::sleep_until(started + remaining + settings.tick).await;
        assert_eq!(day(&client).await, DAY + 2, "move after the remaining gap");
        assert_eq!(server.stats().days, 1);
    });
}

#[test]
fn a_restart_without_a_catch_up_record_moves_after_the_hold() {
    let driver = Rc::new(SimDriver::new(17, quiet()));
    run(&driver, async {
        Vault::init(Path::new(DIR), DAY).await.expect("init");
    });
    let config = Config {
        wall_start_ms: u64::from(DAY + 1) * 86_400_000,
        ..quiet()
    };
    let driver = Rc::new(SimDriver::with_disk(18, config, driver.crash()));
    run(&driver, async {
        let vault = Vault::open(Path::new(DIR)).await.expect("reopen");
        assert_eq!(vault.catch_up(), None);
        let settings = Settings {
            tick: Duration::from_secs(60),
            day_hold: Duration::from_secs(122),
            ..Settings::default()
        };
        let server = serve_vault(vault, settings).await;
        let started = rt::now();
        let client = client().await;
        rt::sleep_until(started + settings.day_hold + settings.tick).await;
        assert_eq!(day(&client).await, DAY);
        rt::sleep_until(started + settings.day_hold + 2 * settings.tick).await;
        assert_eq!(day(&client).await, DAY + 1);
        assert_eq!(server.stats().days, 1);
    });
}

#[test]
fn a_restarted_vault_forces_overdue_shredding_at_the_deadline() {
    let driver = Rc::new(SimDriver::new(15, quiet()));
    run(&driver, async {
        let mut vault = Vault::init(Path::new(DIR), DAY - 2).await.expect("init");
        vault.create(1, 1, 1).expect("create");
        vault.flush().await.expect("flush");
        vault.new_day(None, false).await.expect("first day");
        vault.new_day(None, false).await.expect("second day");
    });

    let driver = Rc::new(SimDriver::with_disk(16, quiet(), driver.crash()));
    run(&driver, async {
        let settings = Settings {
            tick: Duration::from_secs(60),
            force_after: Duration::from_mins(10),
            ..Settings::default()
        };
        let vault = Vault::open(Path::new(DIR)).await.expect("open");
        assert_eq!(vault.day(), DAY);
        assert_eq!(vault.keys(1, 1).expect("keys").oldest, DAY - 2);
        let audit = Audit::open(Path::new(DIR)).await.expect("audit");
        let server = Server::start(vault, audit, settings);
        sleep(Duration::from_mins(9) + Duration::from_secs(5)).await;
        assert_eq!(server.stats().forced, 0);
        sleep(settings.tick).await;
        assert_eq!(server.stats().days, 0);
        assert_eq!(server.stats().forced, 1);
    });
}

#[test]
fn two_restarts_cannot_shred_a_day_a_stale_ring_still_needs() {
    let settings = Settings {
        tick: Duration::from_secs(60),
        day_hold: Duration::from_secs(122),
        ..Settings::default()
    };
    let config = Config {
        wall_start_ms: u64::from(DAY + 2) * 86_400_000,
        ..quiet()
    };
    let driver = Rc::new(SimDriver::new(19, config));
    let (unwrap, cached_at, wall_after_move) = run(&driver, async move {
        let server = start(settings).await;
        let client = client().await;
        let create = Request::Create {
            tenant: 1,
            generation: 1,
            retention: 1,
        };
        let (sealed_day, _, today) = keys(client.call(&create).await.expect("create"));
        assert_eq!(sealed_day, DAY);
        let cached_at = rt::wall_ms();

        sleep(settings.day_hold + settings.tick).await;
        assert_eq!(day(&client).await, DAY + 1);
        assert_eq!(keys::wall_day(), DAY + 2);
        assert_eq!(server.stats().days, 1);
        let wrap = seal_batch(&today, 1, 1, sealed_day, 0, 7, &Secret::new([9; 32])).expect("wrap");
        (
            Request::Unwrap {
                tenant: 1,
                batch: 7,
                wrap,
            },
            cached_at,
            rt::wall_ms(),
        )
    });

    let config = Config {
        wall_start_ms: wall_after_move,
        ..quiet()
    };
    let driver = Rc::new(SimDriver::with_disk(20, config, driver.crash()));
    let (day_after_hold, wall_after_hold) = run(&driver, async move {
        let vault = Vault::open(Path::new(DIR))
            .await
            .expect("open first restart");
        assert_eq!(vault.day(), DAY + 1);
        let _server = serve_vault(vault, settings).await;
        let client = client().await;
        sleep(settings.day_hold + 3 * settings.tick).await;
        (day(&client).await, rt::wall_ms())
    });

    assert!(Duration::from_millis(wall_after_hold - cached_at) < MAX_CACHE_AGE);
    let config = Config {
        wall_start_ms: wall_after_hold,
        ..quiet()
    };
    let driver = Rc::new(SimDriver::with_disk(21, config, driver.crash()));
    run(&driver, async move {
        let vault = Vault::open(Path::new(DIR))
            .await
            .expect("open second restart");
        assert_eq!(vault.catch_up().map(|record| record.from_day), Some(DAY));
        let _server = serve_vault(vault, settings).await;
        let started = rt::now();
        let elapsed = Duration::from_millis(rt::wall_ms() - wall_after_move);
        let remaining = MIN_GAP.saturating_sub(elapsed);
        let client = client().await;
        assert_eq!(keys::wall_day(), DAY + 2);
        let settled = Request::Settled { day: DAY };
        assert!(done(&client.call(&settled).await.expect("settled")));
        match client.call(&unwrap).await.expect("unwrap") {
            Answer::Key(_) => {}
            Answer::Refused(error) => panic!("unwrap refused: {error:?}"),
            _ => panic!("expected a key"),
        }
        assert_eq!(day_after_hold, DAY + 1);
        rt::sleep_until(started + remaining.saturating_sub(settings.tick)).await;
        assert_eq!(day(&client).await, DAY + 1);
        rt::sleep_until(started + remaining + settings.tick + settings.day_hold).await;
        assert_eq!(day(&client).await, DAY + 2);
    });
}

#[test]
fn a_waiting_create_does_not_hold_back_answers_behind_it() {
    let driver = Rc::new(SimDriver::new(9, quiet()));
    run(&driver, async {
        let _server = start(Settings::default()).await;
        let client = Rc::new(client().await);
        let first = Request::Create {
            tenant: 1,
            generation: 1,
            retention: 30,
        };
        keys(client.call(&first).await.expect("create"));
        let creating = spawn({
            let client = Rc::clone(&client);
            async move {
                let second = Request::Create {
                    tenant: 2,
                    generation: 1,
                    retention: 30,
                };
                keys(client.call(&second).await.expect("create"));
                rt::now()
            }
        });
        sleep(Duration::from_millis(10)).await;
        let open = Request::Open {
            tenant: 1,
            generation: 1,
        };
        keys(client.call(&open).await.expect("open"));
        let opened = rt::now();
        let created = creating.await;
        assert!(
            created.saturating_duration_since(opened) >= Duration::from_millis(500),
            "{opened:?} {created:?}"
        );
    });
}

#[test]
fn more_requests_than_in_flight_slots_are_all_answered_in_order() {
    let driver = Rc::new(SimDriver::new(10, quiet()));
    run(&driver, async {
        let _server = start(Settings::default()).await;
        let stream = TcpStream::connect(addr()).await.expect("connect");
        let mut out = Plain::with_capacity(64 * 1024);
        for id in 0..3_000 {
            Request::Hello { node: 1 }.encode(id, &mut out);
        }
        let (written, _) = stream.write_all(Buf::from_slice(&out)).await;
        written.expect("write");
        let mut frames = Frames::default();
        let mut ids = Vec::new();
        while ids.len() < 3_000 {
            let (read, buf) = stream.read(Buf::new(4096)).await;
            let n = read.expect("read");
            assert!(n > 0, "closed after {} answers", ids.len());
            frames.push(&buf[..n]);
            while let Some((op, id, body)) = frames.pop().expect("frame") {
                assert!(matches!(
                    Answer::decode(op, &body).expect("answer"),
                    Answer::Hello { day: DAY, .. }
                ));
                ids.push(id);
            }
        }
        assert!(ids.iter().copied().eq(0..3_000));
    });
}

#[test]
fn a_call_past_its_deadline_times_out_and_the_client_stays_open() {
    let driver = Rc::new(SimDriver::new(11, quiet()));
    run(&driver, async {
        let silent = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 7000));
        let listener = TcpListener::bind(silent, 4).await.expect("bind");
        let held = spawn(async move { listener.accept().await.expect("accept") });
        let client = Client::new(TcpStream::connect(silent).await.expect("connect"));
        let _stream = held.await;
        let begin = rt::now();
        let answer = client
            .call_within(&Request::Hello { node: 1 }, Duration::from_secs(2))
            .await;
        assert_eq!(answer.err(), Some(Error::Timeout));
        assert!(rt::now().saturating_duration_since(begin) >= Duration::from_secs(2));
        assert!(!client.is_closed());
    });
}

#[test]
fn a_malformed_request_is_refused_and_the_connection_stays() {
    let driver = Rc::new(SimDriver::new(7, quiet()));
    run(&driver, async {
        let _server = start(Settings::default()).await;
        let stream = TcpStream::connect(addr()).await.expect("connect");
        let mut out = Plain::with_capacity(64);
        out.extend_from_slice(&5u32.to_le_bytes());
        out.push(99);
        out.extend_from_slice(&3u32.to_le_bytes());
        Request::Settled { day: 1 }.encode(4, &mut out);
        let (written, _) = stream.write_all(Buf::from_slice(&out)).await;
        written.expect("write");
        let mut frames = Frames::default();
        let mut answers = Vec::new();
        while answers.len() < 2 {
            let (read, buf) = stream.read(Buf::new(4096)).await;
            let n = read.expect("read");
            assert!(n > 0, "closed");
            frames.push(&buf[..n]);
            while let Some((op, id, body)) = frames.pop().expect("frame") {
                answers.push((id, Answer::decode(op, &body).expect("answer")));
            }
        }
        assert!(matches!(answers[0], (3, Answer::Refused(Error::Bad))));
        assert!(matches!(answers[1], (4, Answer::Done)));
    });
}

#[test]
fn the_recovery_lock_and_export_need_a_code_and_follow_a_new_one() {
    let driver = Rc::new(SimDriver::new(12, quiet()));
    let (sealed, tenant) = run(&driver, async {
        let _server = start(Settings::default()).await;
        let ring = Ring::new(
            Rc::new(|| Box::pin(async { Ok(Client::new(TcpStream::connect(addr()).await?)) })),
            RingSettings::new(1),
        );
        let dir = Path::new(DIR);
        ring.create(3, 1, 30).await.expect("create");
        let [first, second] = [(); 2].map(|()| Code::random().expect("code"));
        let [old, new] = [&first, &second].map(|code| code.lock().expect("lock"));
        assert_eq!(ring.recovery().await.err(), Some(Error::Recovery));
        assert_eq!(ring.export(&old, 0).await.err(), Some(Error::Recovery));

        set_recovery(dir, &old).await.expect("set");
        assert!(ring.export(&old, 0).await.is_ok());
        assert_eq!(ring.export(&new, 0).await.err(), Some(Error::Recovery));
        let held = ring.recovery().await.expect("lock");
        assert_eq!(held.public(), old.public());
        assert_eq!(held.mac_key().expose(), old.mac_key().expose());
        let page = ring.export(&held, 0).await.expect("export");
        assert_eq!((page.next, page.tenants), (0, vec![(3, 1)]));
        let sealed = page.sealed;
        let export = KeyExport::open(&first, &sealed).expect("opens");
        assert!(export.tenants.keys().eq(&[3]));
        assert!(KeyExport::open(&second, &sealed).is_err());

        set_recovery(dir, &new).await.expect("replace");
        assert!(ring.export(&old, 0).await.is_ok());
        let held = ring.recovery().await.expect("lock");
        assert_eq!(held.id(), new.id());
        assert_eq!(ring.export(&old, 0).await.err(), Some(Error::Recovery));
        let after = ring.export(&held, 0).await.expect("export").sealed;
        assert!(KeyExport::open(&second, &after).is_ok());
        assert!(KeyExport::open(&first, &after).is_err());
        sleep(Duration::from_secs(2)).await;
        (sealed, *export.tenants[&3].key.expose())
    });
    assert!(!sealed.windows(32).any(|window| window == tenant));
    let disk = driver.crash();
    let audit = disk.contents(&Path::new(DIR).join("audit")).expect("audit");
    let text = String::from_utf8(audit.to_vec()).expect("text");
    assert!(text.contains(&format!(" export 0 0 {DAY} ")), "{text}");
}

#[test]
fn the_unix_socket_serves_only_the_engine_user() {
    const KEYS: u32 = 70;
    const ENGINE: u32 = 80;
    let driver = Rc::new(SimDriver::new(9, quiet()));
    let control = Rc::clone(&driver);
    run(&driver, async move {
        let socket = Path::new("/run/keys.sock");
        control.set_uid(KEYS);
        let vault = Vault::init(Path::new(DIR), DAY).await.expect("init");
        let audit = Audit::open(Path::new(DIR)).await.expect("audit");
        let server = Server::start(vault, audit, Settings::default());
        server.listen(UnixListener::bind(socket).await.expect("bind"), ENGINE);

        control.set_uid(ENGINE);
        let engine = Client::connect(socket, KEYS).await.expect("connect");
        assert_eq!(day(&engine).await, DAY);
        assert_eq!(
            Client::connect(socket, ENGINE).await.err(),
            Some(Error::Peer)
        );

        control.set_uid(90);
        let stranger = Client::connect(socket, KEYS).await.expect("connect");
        let refused = stranger.call(&Request::Hello { node: 1 }).await;
        assert_eq!(refused.err(), Some(Error::Closed));
        assert_eq!(server.stats().refused, 1);
        assert_eq!(day(&engine).await, DAY);
        sleep(Duration::from_secs(1)).await;
    });
    let text = String::from_utf8(
        driver
            .disk()
            .contents(&Path::new(DIR).join("audit"))
            .expect("audit")
            .to_vec(),
    )
    .expect("text");
    assert!(text.contains(&format!(" refused 90 0 {DAY} 1\n")), "{text}");
}

async fn created(client: &Client, tenant: u32) {
    let create = Request::Create {
        tenant,
        generation: 1,
        retention: 30,
    };
    keys(client.call(&create).await.expect("create"));
}

fn dkim_new(tenant: u32, key: u32, alg: DkimAlg) -> Request {
    Request::DkimNew {
        tenant,
        generation: 1,
        key,
        alg,
    }
}

fn sign(tenant: u32, key: u32, alg: DkimAlg, digest: [u8; 32]) -> Request {
    Request::Sign {
        tenant,
        generation: 1,
        key,
        alg,
        digest,
    }
}

fn load(tenant: u32, key: u32, alg: DkimAlg, blob: &[u8]) -> Request {
    Request::Load {
        tenant,
        generation: 1,
        key,
        alg,
        blob: blob.to_vec(),
    }
}

fn signature(answer: Answer) -> Vec<u8> {
    match answer {
        Answer::Signature(signature) => signature,
        _ => panic!("expected a signature"),
    }
}

fn made(answer: Answer) -> (Vec<u8>, Vec<u8>) {
    match answer {
        Answer::Dkim { public, blob } => (public, blob),
        _ => panic!("expected a dkim key"),
    }
}

fn done(answer: &Answer) -> bool {
    matches!(answer, Answer::Done)
}

async fn restarted() -> Rc<Server> {
    let vault = Vault::open(Path::new(DIR)).await.expect("open");
    let audit = Audit::open(Path::new(DIR)).await.expect("audit");
    let server = Rc::new(Server::start(vault, audit, Settings::default()));
    let listener = TcpListener::bind(addr(), 16).await.expect("bind");
    let accepting = Rc::clone(&server);
    spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            accepting.serve(stream);
        }
    });
    server
}

#[test]
fn dkim_keys_sign_only_for_their_tenant_key_and_alg() {
    let driver = Rc::new(SimDriver::new(21, quiet()));
    let (public, blob, first) = run(&driver, async {
        let server = start(Settings::default()).await;
        let client = client().await;
        created(&client, 3).await;
        created(&client, 5).await;
        let ed = DkimAlg::Ed25519Sha256;
        let (public, blob) = made(client.call(&dkim_new(3, 1, ed)).await.expect("new"));
        assert_eq!(public.len(), 32);
        let digest = [7; 32];
        let first = signature(client.call(&sign(3, 1, ed, digest)).await.expect("sign"));
        UnparsedPublicKey::new(&ED25519, &public)
            .verify(&digest, &first)
            .expect("verify");
        let again = client.call(&dkim_new(3, 1, ed)).await.expect("new");
        assert_eq!(refused(&again), Error::Conflict);
        let wrong_alg = client
            .call(&sign(3, 1, DkimAlg::RsaSha256, digest))
            .await
            .expect("sign");
        assert_eq!(refused(&wrong_alg), Error::Open);
        let missing = client.call(&sign(3, 2, ed, digest)).await.expect("sign");
        assert_eq!(refused(&missing), Error::Unknown);
        let stranger = client.call(&sign(4, 1, ed, digest)).await.expect("sign");
        assert_eq!(refused(&stranger), Error::Unknown);
        let foreign = client.call(&dkim_new(4, 1, ed)).await.expect("new");
        assert_eq!(refused(&foreign), Error::Unknown);
        assert!(done(
            &client.call(&load(3, 1, ed, &blob)).await.expect("load")
        ));
        let mut other = blob.clone();
        other[20] ^= 1;
        let replaced = client.call(&load(3, 1, ed, &other)).await.expect("load");
        assert_eq!(refused(&replaced), Error::Conflict);

        let rsa = DkimAlg::RsaSha256;
        let (rsa_public, _) = made(client.call(&dkim_new(3, 2, rsa)).await.expect("new"));
        let message = b"from:a@example.org\r\n";
        let hash: [u8; 32] = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, message)
            .as_ref()
            .try_into()
            .expect("32 bytes");
        let signed = signature(client.call(&sign(3, 2, rsa, hash)).await.expect("sign"));
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &rsa_public)
            .verify(message, &signed)
            .expect("verify");
        let stats = server.stats();
        assert_eq!((stats.dkim_new, stats.signs, stats.conflicts), (2, 2, 2));
        sleep(Duration::from_secs(2)).await;
        (public, blob, first)
    });

    let driver = Rc::new(SimDriver::with_disk(22, quiet(), driver.crash()));
    run(&driver, async move {
        let server = restarted().await;
        let client = client().await;
        let ed = DkimAlg::Ed25519Sha256;
        let digest = [7; 32];
        let unloaded = client.call(&sign(3, 1, ed, digest)).await.expect("sign");
        assert_eq!(refused(&unloaded), Error::Unknown);
        let moved = client.call(&load(5, 1, ed, &blob)).await.expect("load");
        assert_eq!(refused(&moved), Error::Open);
        let other_id = client.call(&load(3, 9, ed, &blob)).await.expect("load");
        assert_eq!(refused(&other_id), Error::Open);
        let other_alg = client
            .call(&load(3, 1, DkimAlg::RsaSha256, &blob))
            .await
            .expect("load");
        assert_eq!(refused(&other_alg), Error::Open);
        assert!(done(
            &client.call(&load(3, 1, ed, &blob)).await.expect("load")
        ));
        assert!(done(
            &client.call(&load(3, 1, ed, &blob)).await.expect("load")
        ));
        let signed = signature(client.call(&sign(3, 1, ed, digest)).await.expect("sign"));
        assert_eq!(signed, first);
        UnparsedPublicKey::new(&ED25519, &public)
            .verify(&digest, &signed)
            .expect("verify");
        assert_eq!(server.stats().loads, 1);
        let delete = Request::Delete {
            tenant: 3,
            generation: 1,
        };
        assert!(done(&client.call(&delete).await.expect("delete")));
        let gone = client.call(&sign(3, 1, ed, digest)).await.expect("sign");
        assert_eq!(refused(&gone), Error::Unknown);
        let reload = client.call(&load(3, 1, ed, &blob)).await.expect("load");
        assert_eq!(refused(&reload), Error::Unknown);
        sleep(Duration::from_secs(2)).await;
    });
    let disk = driver.disk();
    let audit = disk.contents(&Path::new(DIR).join("audit")).expect("audit");
    let audit = String::from_utf8(audit.to_vec()).expect("text");
    assert_eq!(
        audit.lines().filter(|l| l.contains(" dkim-new ")).count(),
        2
    );
    assert_eq!(audit.lines().filter(|l| l.contains(" load ")).count(), 1);
}

#[test]
fn dkim_requests_on_a_pending_tenant_are_refused_not_parked() {
    let driver = Rc::new(SimDriver::new(23, quiet()));
    run(&driver, async {
        let _server = start(Settings::default()).await;
        let client = Rc::new(client().await);
        created(&client, 1).await;
        let creating = Rc::clone(&client);
        let create = spawn(async move { created(&creating, 2).await });
        sleep(Duration::from_millis(5)).await;
        let ed = DkimAlg::Ed25519Sha256;
        let pending = client.call(&dkim_new(2, 1, ed)).await.expect("new");
        assert_eq!(refused(&pending), Error::Pending);
        let sign_pending = client.call(&sign(2, 1, ed, [1; 32])).await.expect("sign");
        assert_eq!(refused(&sign_pending), Error::Pending);
        create.await;
        made(client.call(&dkim_new(2, 1, ed)).await.expect("new"));
    });
}

#[test]
fn signs_over_the_queue_bound_are_busy() {
    let driver = Rc::new(SimDriver::new(24, quiet()));
    run(&driver, async {
        let server = start(Settings::default()).await;
        let client = Rc::new(client().await);
        created(&client, 1).await;
        let ed = DkimAlg::Ed25519Sha256;
        made(client.call(&dkim_new(1, 1, ed)).await.expect("new"));
        let mut tasks = Vec::new();
        for n in 0..40u8 {
            let client = Rc::clone(&client);
            tasks.push(spawn(async move {
                client.call(&sign(1, 1, ed, [n; 32])).await.expect("sign")
            }));
        }
        let mut signed = 0;
        for task in tasks {
            match task.await {
                Answer::Signature(_) => signed += 1,
                answer => assert_eq!(refused(&answer), Error::Busy),
            }
        }
        let busy = server.stats().dkim_busy;
        assert_eq!(signed + busy, 40);
        assert!(signed >= 4 && busy > 0, "{signed} signed, {busy} busy");
    });
}

fn many_signs(client: &Rc<Client>) -> Vec<JoinHandle<Answer>> {
    (0..20u8)
        .map(|n| {
            let client = Rc::clone(client);
            let digest = [n; 32];
            spawn(async move {
                let request = sign(1, 1, DkimAlg::Ed25519Sha256, digest);
                client.call(&request).await.expect("sign")
            })
        })
        .collect()
}

#[test]
fn keys_are_made_and_loaded_while_signs_fill_their_limit() {
    let ed = DkimAlg::Ed25519Sha256;
    let driver = Rc::new(SimDriver::new(27, quiet()));
    let blobs = run(&driver, async move {
        let server = start(Settings::default()).await;
        let client = Rc::new(client().await);
        created(&client, 1).await;
        let (_, first) = made(client.call(&dkim_new(1, 1, ed)).await.expect("new"));
        let mut blobs = vec![first];
        for key in 2..10u32 {
            let signs = many_signs(&client);
            let making = Rc::clone(&client);
            let new = spawn(async move { making.call(&dkim_new(1, key, ed)).await });
            blobs.push(made(new.await.expect("new")).1);
            for signed in signs {
                drop(signed.await);
            }
        }
        assert!(server.stats().dkim_busy > 0);
        let answer = client.call(&Request::Signing).await.expect("signing");
        assert!(matches!(answer, Answer::Signing { places: 4 }));
        sleep(Duration::from_secs(2)).await;
        blobs
    });
    let driver = Rc::new(SimDriver::with_disk(28, quiet(), driver.crash()));
    run(&driver, async move {
        let server = restarted().await;
        let client = Rc::new(client().await);
        for (key, blob) in (1..).zip(blobs) {
            let busy = server.stats().dkim_busy;
            let signs = many_signs(&client);
            let loading = Rc::clone(&client);
            let loaded = spawn(async move { loading.call(&load(1, key, ed, &blob)).await });
            assert!(done(&loaded.await.expect("load")), "key {key}");
            for signed in signs {
                drop(signed.await);
            }
            assert!(key == 1 || server.stats().dkim_busy > busy);
        }
    });
}

#[test]
fn a_sign_queued_before_a_delete_returns_no_signature() {
    let driver = Rc::new(SimDriver::new(25, quiet()));
    run(&driver, async {
        let _server = start(Settings::default()).await;
        let client = Rc::new(client().await);
        created(&client, 1).await;
        let ed = DkimAlg::Ed25519Sha256;
        made(client.call(&dkim_new(1, 1, ed)).await.expect("new"));
        let signing = Rc::clone(&client);
        let signed = spawn(async move { signing.call(&sign(1, 1, ed, [1; 32])).await });
        let deleting = Rc::clone(&client);
        let deleted = spawn(async move {
            let delete = Request::Delete {
                tenant: 1,
                generation: 1,
            };
            deleting.call(&delete).await
        });
        assert_eq!(refused(&signed.await.expect("sign")), Error::Busy);
        assert!(done(&deleted.await.expect("delete")));
    });
}

#[test]
fn a_delete_of_an_older_generation_is_refused_and_leaves_signs_alone() {
    let driver = Rc::new(SimDriver::new(26, quiet()));
    run(&driver, async {
        let _server = start(Settings::default()).await;
        let client = Rc::new(client().await);
        created(&client, 1).await;
        let ed = DkimAlg::Ed25519Sha256;
        made(client.call(&dkim_new(1, 1, ed)).await.expect("new"));
        let signing = Rc::clone(&client);
        let signed = spawn(async move { signing.call(&sign(1, 1, ed, [1; 32])).await });
        let deleting = Rc::clone(&client);
        let deleted = spawn(async move {
            let delete = Request::Delete {
                tenant: 1,
                generation: 0,
            };
            deleting.call(&delete).await
        });
        assert!(matches!(signed.await.expect("sign"), Answer::Signature(_)));
        assert!(matches!(
            deleted.await.expect("delete"),
            Answer::Refused(Error::Generation)
        ));
    });
}

#[test]
fn a_load_over_the_frame_limit_is_refused_by_the_client() {
    let driver = Rc::new(SimDriver::new(27, quiet()));
    run(&driver, async {
        let _server = start(Settings::default()).await;
        let client = client().await;
        created(&client, 1).await;
        let load = Request::Load {
            tenant: 1,
            generation: 1,
            key: 1,
            alg: DkimAlg::Ed25519Sha256,
            blob: vec![0; 70_000],
        };
        assert_eq!(client.call(&load).await.err(), Some(Error::Bad));
        assert_eq!(day(&client).await, DAY);
    });
}

fn hook(tenant: u32, generation: u32, hook: u32, version: u8) -> Request {
    Request::Hook {
        tenant,
        generation,
        hook,
        version,
    }
}

fn key(answer: Answer) -> [u8; 32] {
    match answer {
        Answer::Key(key) => *key.expose(),
        _ => panic!("expected a key"),
    }
}

#[test]
fn hook_secrets_are_derived_per_tenant_hook_and_version_until_delete() {
    let driver = Rc::new(SimDriver::new(25, quiet()));
    run(&driver, async {
        let _server = start(Settings::default()).await;
        let client = client().await;
        created(&client, 3).await;
        created(&client, 5).await;
        let first = key(client.call(&hook(3, 1, 1, 1)).await.expect("hook"));
        assert_eq!(
            key(client.call(&hook(3, 1, 1, 1)).await.expect("hook")),
            first
        );
        for other in [hook(3, 1, 2, 1), hook(3, 1, 1, 2), hook(5, 1, 1, 1)] {
            assert_ne!(key(client.call(&other).await.expect("hook")), first);
        }
        for unknown in [hook(9, 1, 1, 1), hook(3, 2, 1, 1)] {
            let answer = client.call(&unknown).await.expect("hook");
            assert_eq!(refused(&answer), Error::Unknown);
        }
        let delete = Request::Delete {
            tenant: 3,
            generation: 1,
        };
        assert!(done(&client.call(&delete).await.expect("delete")));
        let gone = client.call(&hook(3, 1, 1, 1)).await.expect("hook");
        assert_eq!(refused(&gone), Error::Unknown);
        key(client.call(&hook(5, 1, 1, 1)).await.expect("hook"));
        sleep(Duration::from_secs(2)).await;
    });
    let disk = driver.disk();
    let audit = disk.contents(&Path::new(DIR).join("audit")).expect("audit");
    let audit = String::from_utf8(audit.to_vec()).expect("text");
    let noted = |prefix: &str| -> u32 {
        audit
            .lines()
            .filter_map(|line| line.split_once(prefix))
            .map(|(_, count)| count.parse::<u32>().expect("count"))
            .sum()
    };
    assert_eq!(noted(&format!(" hook 3 1 {DAY} ")), 4, "{audit}");
    assert_eq!(noted(&format!(" hook 5 1 {DAY} ")), 2, "{audit}");
}
