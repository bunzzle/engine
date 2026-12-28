use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use crypto::{Code, LOCKED, Secret, seal_batch};
use keys::proto::MAX_FRAME;
use keys::{
    CatchUp, Error, KeyExport, MAX_RETENTION, MODE, PAGE, TenantKey, Vault, recovery, set_recovery,
};
use rt::sim::{Config, Disk, SimDriver, check};
use rt::{Runtime, sleep, spawn};

const DIR: &str = "/keys";
const MILLION: u32 = 1_000_000;
const HEAD: usize = 49;
const TENANT: usize = 42;

fn run<T: 'static>(driver: &Rc<SimDriver>, future: impl Future<Output = T> + 'static) -> T {
    Runtime::new(driver.clone()).block_on(future)
}

fn quiet() -> Config {
    let mut config = Config::default();
    config.faults.crash_keep = 0;
    config
}

fn cut_at(halt: u64) -> Config {
    let mut config = quiet();
    config.faults.crash_keep = MILLION / 2;
    config.faults.torn_write = MILLION / 4;
    config.halt_after = Some(halt);
    config
}

fn code() -> Code {
    Code::random().expect("code")
}

fn at(name: &str) -> PathBuf {
    Path::new(DIR).join(name)
}

fn pages(vault: &Vault, code: &Code) -> Vec<KeyExport> {
    let lock = code.lock().expect("lock");
    let mut pages = Vec::new();
    let mut after = 0;
    loop {
        let page = vault.export(&lock, after).expect("export");
        assert!(page.sealed.len() + 8 * page.tenants.len() + 64 <= MAX_FRAME);
        let export = KeyExport::open(code, &page.sealed).expect("page");
        let held = export.tenants.iter().map(|(&id, key)| (id, key.generation));
        assert!(held.eq(page.tenants));
        pages.push(export);
        if page.next == 0 {
            return pages;
        }
        after = page.next;
    }
}

fn whole(vault: &Vault, code: &Code) -> KeyExport {
    let mut pages = pages(vault, code).into_iter();
    let mut whole = pages.next().expect("first page");
    for page in pages {
        whole.tenants.extend(page.tenants);
    }
    whole
}

fn sample(tenants: &[u32]) -> KeyExport {
    let key = |&tenant: &u32| {
        let entry = TenantKey {
            generation: 3,
            retention: 9,
            key: Secret::new([u8::try_from(tenant).expect("small"); 32]),
        };
        (tenant, entry)
    };
    KeyExport {
        naming: Secret::new([1; 16]),
        system: Secret::new([2; 32]),
        tenants: tenants.iter().map(key).collect::<BTreeMap<_, _>>(),
    }
}

#[test]
fn an_export_holds_every_durable_tenant_and_opens_only_with_its_code() {
    let driver = Rc::new(SimDriver::new(1, quiet()));
    run(&driver, async {
        let code = code();
        let lock = code.lock().expect("lock");
        let mut vault = Vault::init(Path::new(DIR), 100).await.expect("init");
        let empty = pages(&vault, &code);
        assert_eq!((empty.len(), empty[0].tenants.len()), (1, 0));
        let count = u32::try_from(PAGE).expect("small");
        for tenant in 1..=count {
            vault.create(tenant, tenant + 5, 30).expect("create");
        }
        vault.flush().await.expect("flush");
        assert_eq!(pages(&vault, &code).len(), 1);
        for tenant in count + 1..=2 * count + 3 {
            vault.create(tenant, tenant + 5, 30).expect("create");
        }
        vault.flush().await.expect("flush");
        vault.delete(7, 12).await.expect("delete");
        vault.set_retention(8, 13, 4).await.expect("lower");
        vault.set_retention(9, 14, 60).await.expect("raise");
        vault.create(5_000, 1, 30).expect("not durable yet");
        let pages = pages(&vault, &code);
        assert_eq!(pages.len(), 3);
        for page in &pages {
            assert_eq!(page.naming.expose(), vault.naming().expose());
        }
        let all = whole(&vault, &code);
        let expected = (1..=2 * count + 3).filter(|&tenant| tenant != 7);
        assert!(all.tenants.keys().copied().eq(expected));
        for (&tenant, entry) in &all.tenants {
            let retention = match tenant {
                8 => 4,
                9 => 60,
                _ => 30,
            };
            assert_eq!((entry.generation, entry.retention), (tenant + 5, retention));
        }
        let sealed = vault.export(&lock, 0).expect("export").sealed;
        let first = all.tenants[&1].key.expose();
        assert!(!sealed.windows(32).any(|window| window == first));
        assert!(
            !sealed
                .windows(16)
                .any(|window| window == vault.naming().expose())
        );
        let other = Code::random().expect("code");
        assert!(KeyExport::open(&other, &sealed).is_err());
        for at in [0, 40, sealed.len() - 1] {
            let mut changed = sealed.clone();
            changed[at] ^= 1;
            assert!(KeyExport::open(&code, &changed).is_err(), "byte {at}");
        }
    });
}

#[test]
fn an_export_with_impossible_content_is_refused() {
    let code = code();
    let lock = code.lock().expect("lock");
    let entry = |tenant: u32, retention: u16| {
        let mut entry = vec![7; TENANT];
        entry[..4].copy_from_slice(&tenant.to_le_bytes());
        entry[8..10].copy_from_slice(&retention.to_le_bytes());
        entry
    };
    let mut head = vec![9; HEAD];
    head[0] = 1;
    let open = |parts: &[&[u8]]| {
        let sealed = lock.seal(b"keys", &parts.concat()).expect("seal");
        KeyExport::open(&code, &sealed).map(|export| export.tenants.len())
    };
    let bad = Err(Error::Corrupt("key export"));
    assert_eq!(open(&[&head]), Ok(0));
    assert_eq!(open(&[&head, &entry(1, 1), &entry(2, 3_660)]), Ok(2));
    assert_eq!(open(&[&head, &entry(1, 0)]), bad);
    assert_eq!(open(&[&head, &entry(1, MAX_RETENTION + 1)]), bad);
    assert_eq!(open(&[&head, &entry(0, 1)]), bad);
    assert_eq!(open(&[&head, &entry(1, 1), &entry(1, 1)]), bad);
    assert_eq!(open(&[&head, &entry(1, 1)[1..]]), bad);
    assert_eq!(open(&[&head[1..]]), bad);
    assert_eq!(open(&[&[2], &head[1..]]), bad);
    let sealed = lock.seal(b"mail", &head).expect("seal");
    assert!(KeyExport::open(&code, &sealed).is_err());
    assert!(KeyExport::open(&code, &[0; LOCKED - 1]).is_err());
}

#[test]
fn a_restored_vault_keeps_tenant_keys_and_starts_with_new_day_keys() {
    let source = Rc::new(SimDriver::new(2, quiet()));
    let (export, before, wrap) = run(&source, async {
        let mut vault = Vault::init(Path::new(DIR), 100).await.expect("init");
        vault.create(1, 2, 30).expect("create");
        vault.create(2, 1, 5).expect("create");
        vault.flush().await.expect("flush");
        let catch_up = CatchUp {
            from_day: 100,
            wall_ms: 101 * 86_400_000,
        };
        vault
            .catch_up_day(None, false, catch_up)
            .await
            .expect("day");
        let keys = vault.keys(1, 2).expect("keys");
        let batch = Secret::new([8; 32]);
        let wrap = seal_batch(&keys.today, 1, 2, 101, 0, 1, &batch).expect("wrap");
        assert!(vault.unwrap(1, 1, &wrap).is_ok());
        let code = code();
        (whole(&vault, &code), Identity::new(&vault), wrap)
    });
    let target = Rc::new(SimDriver::new(3, quiet()));
    run(&target, async move {
        let restored = Vault::restore(Path::new(DIR), 101, export)
            .await
            .expect("restore");
        restored.finish().await.expect("finish");
        let vault = Vault::open(Path::new(DIR)).await.expect("open");
        let after = Identity::new(&vault);
        assert_eq!(after.fixed, before.fixed);
        assert!(after.days.iter().all(|day| !before.days.contains(day)));
        assert!(after.hooks.iter().all(|hook| !before.hooks.contains(hook)));
        assert_eq!(vault.unwrap(1, 1, &wrap).err(), Some(Error::Open));
        assert_eq!((vault.day(), vault.catch_up()), (101, None));
        let listed: Vec<_> = vault
            .listed()
            .iter()
            .map(|l| (l.tenant, l.generation, l.retention, l.oldest))
            .collect();
        assert_eq!(listed, [(1, 2, 30, 101), (2, 1, 5, 101)]);
    });
}

struct Identity {
    fixed: Vec<Vec<u8>>,
    days: Vec<[u8; 32]>,
    hooks: Vec<[u8; 32]>,
}

impl Identity {
    fn new(vault: &Vault) -> Self {
        let (system, hash) = vault.system();
        let mut fixed = vec![
            vault.naming().expose().to_vec(),
            system.expose().to_vec(),
            hash.expose().to_vec(),
        ];
        let (mut days, mut hooks) = (Vec::new(), Vec::new());
        for (tenant, generation) in [(1, 2), (2, 1)] {
            let keys = vault.keys(tenant, generation).expect("keys");
            let hook = vault.hook(tenant, generation, 4, 1).expect("hook");
            fixed.push(keys.data.expose().to_vec());
            fixed.push(keys.hash.expose().to_vec());
            fixed.push(keys.ret.expose().to_vec());
            hooks.push(*hook.expose());
            days.extend([keys.today, keys.tomorrow]);
        }
        Self { fixed, days, hooks }
    }
}

#[test]
fn an_unfinished_restore_does_not_open_and_only_a_restore_can_replace_it() {
    let driver = Rc::new(SimDriver::new(4, quiet()));
    run(&driver, async {
        let dir = Path::new(DIR);
        let open = async || Vault::open(dir).await.err();
        let restored = Vault::restore(dir, 100, sample(&[1])).await.expect("one");
        assert_eq!(
            Vault::restore(dir, 100, sample(&[2])).await.err(),
            Some(Error::Io(std::io::ErrorKind::ResourceBusy))
        );
        drop(restored);
        assert_eq!(open().await, Some(Error::Interrupted));
        assert_eq!(Vault::init(dir, 100).await.err(), Some(Error::Exists));
        assert_eq!(open().await, Some(Error::Interrupted));
        let restored = Vault::restore(dir, 100, sample(&[2])).await.expect("two");
        restored.finish().await.expect("finish");
        let vault = Vault::open(dir).await.expect("open");
        let tenants: Vec<u32> = vault.listed().iter().map(|l| l.tenant).collect();
        assert_eq!(tenants, [2]);
        drop(vault);
        let refused = Vault::restore(dir, 100, sample(&[3])).await.err();
        assert_eq!(refused, Some(Error::Exists));
        assert_eq!(Vault::open(dir).await.expect("open").listed().len(), 1);
    });
}

#[test]
fn a_restore_stopped_at_any_point_never_opens_half_done_and_can_run_again() {
    async fn restore(tenants: &[u32]) -> Result<(), Error> {
        let export = sample(tenants);
        let restored = Vault::restore(Path::new(DIR), 100, export).await?;
        restored.finish().await
    }
    async fn holds(tenants: &[u32]) -> Result<bool, Error> {
        let vault = Vault::open(Path::new(DIR)).await?;
        let listed = vault.listed();
        Ok(vault.naming().expose() == &[1; 16]
            && listed.iter().map(|l| l.tenant).eq(tenants.iter().copied())
            && tenants.iter().all(|&tenant| vault.keys(tenant, 3).is_ok()))
    }
    let stopped = |seed, config, failing_sync: Option<u64>| {
        let driver = Rc::new(SimDriver::new(seed, config));
        if let Some(sync) = failing_sync {
            driver.fail_sync(sync);
        }
        let done = run(&driver, async {
            let task = spawn(async { restore(&[1, 2]).await.is_ok() });
            rt::timeout(Duration::from_secs(10), task)
                .await
                .unwrap_or(false)
        });
        (driver, done)
    };
    check(0..20, |seed| {
        let (full, done) = stopped(seed, quiet(), None);
        assert!(done);
        let kills = (1..=full.disk_ops()).map(|halt| (Some(halt), None));
        let failures = (1..=full.syncs()).map(|sync| (None, Some(sync)));
        for (halt, sync) in kills.chain(failures) {
            let case = format!("seed {seed} halt {halt:?} failed sync {sync:?}");
            let (driver, done) = stopped(seed, halt.map_or_else(quiet, cut_at), sync);
            let disks = [driver.disk(), driver.crash()];
            for disk in disks {
                let restart = Rc::new(SimDriver::with_disk(seed, quiet(), disk));
                let case = case.clone();
                run(&restart, async move {
                    match holds(&[1, 2]).await {
                        Ok(whole) => assert!(whole, "{case}: opened half done"),
                        Err(error) => {
                            assert!(!done, "{case}: finished restore lost: {error}");
                            assert!(
                                matches!(error, Error::Interrupted | Error::Io(_)),
                                "{case}: {error}"
                            );
                            restore(&[4])
                                .await
                                .unwrap_or_else(|e| panic!("{case}: restore again: {e}"));
                            assert_eq!(holds(&[4]).await, Ok(true), "{case}");
                        }
                    }
                });
            }
        }
    });
}

#[test]
fn every_restore_makes_other_day_keys() {
    let days = [7, 8].map(|seed| {
        let driver = Rc::new(SimDriver::new(seed, quiet()));
        run(&driver, async {
            let dir = Path::new(DIR);
            let export = sample(&[1, 2]);
            let restored = Vault::restore(dir, 100, export).await.expect("restore");
            restored.finish().await.expect("finish");
            let vault = Vault::open(dir).await.expect("open");
            let keys = [1, 2].map(|tenant| vault.keys(tenant, 3).expect("keys"));
            keys.map(|k| [k.today, k.tomorrow]).concat()
        })
    });
    assert!(days[0].iter().all(|day| !days[1].contains(day)));
}

#[test]
fn restoring_one_backup_again_and_again_never_repeats_a_webhook_secret() {
    const TIMES: u64 = 20;
    let source = Rc::new(SimDriver::new(60, quiet()));
    let (sealed, code, used) = run(&source, async {
        let mut vault = Vault::init(Path::new(DIR), 100).await.expect("init");
        vault.create(1, 3, 30).expect("create");
        vault.create(2, 3, 30).expect("create");
        vault.flush().await.expect("flush");
        let code = code();
        let page = vault
            .export(&code.lock().expect("lock"), 0)
            .expect("export");
        (page.sealed, code, webhook_secrets(&vault))
    });
    let mut seen: BTreeSet<[u8; 32]> = used.into_iter().collect();
    assert_eq!(seen.len(), 2 * 4 * 255);
    for _ in 0..TIMES {
        let export = KeyExport::open(&code, &sealed).expect("open");
        let driver = Rc::new(SimDriver::new(61, quiet()));
        let (made, again) = run(&driver, async {
            let dir = Path::new(DIR);
            let restored = Vault::restore(dir, 100, export).await.expect("restore");
            restored.finish().await.expect("finish");
            let made = webhook_secrets(&Vault::open(dir).await.expect("open"));
            let vault = Vault::open(dir).await.expect("open again");
            (made, webhook_secrets(&vault))
        });
        assert_eq!(made, again);
        for secret in made {
            assert!(seen.insert(secret), "a webhook secret came back");
        }
    }
}

fn webhook_secrets(vault: &Vault) -> Vec<[u8; 32]> {
    let mut secrets = Vec::new();
    for tenant in [1, 2] {
        for hook in 1..=4 {
            secrets.extend((1..=255).map(|version| {
                let secret = vault.hook(tenant, 3, hook, version).expect("hook");
                *secret.expose()
            }));
        }
    }
    secrets
}

#[test]
fn a_vault_that_was_saved_after_its_first_open_is_never_replaced() {
    for restoring in [false, true] {
        let first = Rc::new(SimDriver::new(62, quiet()));
        run(&first, async move {
            let dir = Path::new(DIR);
            if restoring {
                let restored = Vault::restore(dir, 100, sample(&[1])).await;
                restored.expect("restore").finish().await.expect("finish");
            } else {
                Vault::init(dir, 100).await.expect("init");
            }
            let mut vault = Vault::open(dir).await.expect("open");
            assert!(vault.is_dirty());
            vault.flush().await.expect("save");
            drop(vault);
            assert!(!Vault::open(dir).await.expect("open again").is_dirty());
        });
        for phase in [1, 2] {
            let mut disk = first.crash();
            disk.put(&at("phase"), &[phase]);
            let driver = Rc::new(SimDriver::with_disk(63, quiet(), disk));
            run(&driver, async move {
                let dir = Path::new(DIR);
                let made = Vault::init(dir, 100).await.err();
                assert_eq!(made, Some(Error::Exists), "{restoring} {phase}");
                let restored = Vault::restore(dir, 100, sample(&[2])).await.err();
                assert_eq!(restored, Some(Error::Exists), "{restoring} {phase}");
            });
        }
    }
}

#[test]
fn a_first_save_that_stops_at_any_point_can_be_repeated() {
    let made = Rc::new(SimDriver::new(64, quiet()));
    run(&made, async {
        let restored = Vault::restore(Path::new(DIR), 100, sample(&[1, 2])).await;
        restored.expect("restore").finish().await.expect("finish");
    });
    let made = made.crash();
    let hooks = |disk: Disk| {
        let driver = Rc::new(SimDriver::with_disk(65, quiet(), disk));
        run(&driver, async {
            let vault = Vault::open(Path::new(DIR)).await.expect("open");
            webhook_secrets(&vault)
        })
    };
    let before = hooks(made.clone());
    let mut stopped = 0;
    for halt in 1..60 {
        let driver = Rc::new(SimDriver::with_disk(66, cut_at(halt), made.clone()));
        let opened = run(&driver, async {
            let task = spawn(async { Vault::open(Path::new(DIR)).await?.flush().await });
            rt::timeout(Duration::from_secs(10), task).await
        });
        assert_eq!(hooks(driver.crash()), before, "halt {halt}");
        if matches!(opened, Ok(Ok(()))) {
            break;
        }
        stopped += 1;
    }
    assert!(stopped > 3 && stopped < 58, "{stopped}");
}

#[test]
fn a_used_vault_is_never_replaced_even_with_a_wrong_phase() {
    let source = Rc::new(SimDriver::new(9, quiet()));
    run(&source, async {
        let mut vault = Vault::init(Path::new(DIR), 100).await.expect("init");
        vault.create(1, 1, 30).expect("create");
        vault.flush().await.expect("flush");
    });
    let full = source.crash();
    let files = ["master.0", "master.1", "keys.0", "keys.1"];
    let bytes = |disk: &Disk| files.map(|name| disk.contents(&at(name)).map(<[u8]>::to_vec));
    for phase in [0, 1, 2, 9] {
        let mut disk = full.clone();
        disk.put(&at("phase"), &[phase]);
        let driver = Rc::new(SimDriver::with_disk(9, quiet(), disk));
        run(&driver, async move {
            let dir = Path::new(DIR);
            let restored = Vault::restore(dir, 100, sample(&[2])).await.err();
            assert_eq!(restored, Some(Error::Exists), "phase {phase}");
            let made = Vault::init(dir, 100).await.err();
            assert_eq!(made, Some(Error::Exists), "phase {phase}");
        });
        assert_eq!(bytes(&driver.disk()), bytes(&full), "phase {phase}");
    }
}

#[test]
fn a_restore_can_replace_an_unfinished_init() {
    let stopped = Rc::new(SimDriver::new(10, quiet()));
    run(&stopped, async {
        Vault::init(Path::new(DIR), 100).await.expect("init");
    });
    let mut disk = stopped.crash();
    disk.put(&at("phase"), &[1]);
    let driver = Rc::new(SimDriver::with_disk(10, quiet(), disk));
    run(&driver, async {
        let dir = Path::new(DIR);
        let restored = Vault::restore(dir, 100, sample(&[2])).await;
        restored.expect("restore").finish().await.expect("finish");
        let vault = Vault::open(dir).await.expect("open");
        assert_eq!(vault.naming().expose(), &[1; 16]);
        assert!(vault.keys(2, 3).is_ok());
    });
}

#[test]
fn a_repeated_restore_overwrites_the_first_master_key_in_place() {
    let source = Rc::new(SimDriver::new(11, quiet()));
    run(&source, async {
        let export = sample(&[1]);
        drop(Vault::restore(Path::new(DIR), 100, export).await);
    });
    let before = source.crash();
    let master = |disk: &Disk| disk.contents(&at("master.0")).expect("master").to_vec();
    let first = master(&before);
    let again = |config| {
        let driver = Rc::new(SimDriver::with_disk(11, config, before.clone()));
        run(&driver, async {
            let task = spawn(async {
                drop(Vault::restore(Path::new(DIR), 100, sample(&[1])).await);
            });
            let _ = rt::timeout(Duration::from_secs(5), task).await;
        });
        driver
    };
    let full = again(quiet());
    assert_ne!(master(&full.disk()), first);
    let mut zeroed = false;
    for halt in 1..=full.disk_ops() {
        let config = Config {
            halt_after: Some(halt),
            ..quiet()
        };
        let found = master(&again(config).disk());
        assert_eq!(found.len(), first.len(), "halt {halt}");
        zeroed |= found.iter().all(|&byte| byte == 0);
    }
    assert!(zeroed);
}

#[test]
fn random_setups_and_crashes_never_lose_a_finished_vault() {
    async fn setup(restoring: bool, tenants: &[u32]) -> Result<(), Error> {
        let dir = Path::new(DIR);
        if restoring {
            let restored = Vault::restore(dir, 100, sample(tenants)).await?;
            return restored.finish().await;
        }
        Vault::init(dir, 100).await.map(drop)
    }
    async fn naming() -> Result<[u8; 16], Error> {
        let vault = Vault::open(Path::new(DIR)).await?;
        Ok(*vault.naming().expose())
    }
    check(0..300, |seed| {
        let mut disk = Disk::new(4096);
        let mut finished: Option<[u8; 16]> = None;
        for step in 0..6 {
            let mixed = (seed * 6 + step).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32;
            let restoring = mixed & 1 == 1;
            let count = usize::try_from(mixed >> 1 & 7).expect("small");
            let tenants: Vec<u32> = (1..=200).take(count * 25).collect();
            let halt = mixed >> 4 & 31;
            let config = if halt < 24 { cut_at(halt + 1) } else { quiet() };
            let driver = Rc::new(SimDriver::with_disk(seed * 6 + step, config, disk.clone()));
            if (mixed >> 9).is_multiple_of(4) {
                driver.fail_sync((mixed >> 11 & 7) + 1);
            }
            let result = run(&driver, async move {
                let task = spawn(async move { setup(restoring, &tenants).await });
                rt::timeout(Duration::from_secs(10), task).await
            });
            let done = matches!(result, Ok(Ok(())));
            disk = match mixed >> 14 & 3 {
                0 => driver.disk(),
                1 => driver.crash(),
                _ => {
                    let mut config = cut_at(0);
                    config.halt_after = None;
                    let names = Rc::new(SimDriver::with_disk(seed, config, driver.disk()));
                    run(&names, rt::sync_dir(Path::new(DIR))).expect("names");
                    names.crash()
                }
            };
            let case = format!("seed {seed} step {step} restoring {restoring} {result:?}");
            let restart = Rc::new(SimDriver::with_disk(seed, quiet(), disk.clone()));
            let opened = run(&restart, naming());
            if let Some(kept) = finished {
                assert!(!done, "{case}: replaced a finished vault");
                assert_eq!(opened, Ok(kept), "{case}");
            } else if done {
                assert!(opened.is_ok(), "{case}: {opened:?}");
            }
            finished = finished.or(opened.ok());
        }
        if finished.is_none() {
            let driver = Rc::new(SimDriver::with_disk(seed, quiet(), disk));
            run(&driver, async move {
                assert_eq!(setup(true, &[1]).await, Ok(()), "seed {seed}");
                assert!(naming().await.is_ok());
            });
        }
    });
}

#[test]
fn a_vault_with_a_failed_write_exports_nothing() {
    let driver = Rc::new(SimDriver::new(13, quiet()));
    let control = Rc::clone(&driver);
    run(&driver, async move {
        let lock = code().lock().expect("lock");
        let mut vault = Vault::init(Path::new(DIR), 100).await.expect("init");
        assert!(vault.export(&lock, 0).is_ok());
        vault.create(1, 1, 30).expect("create");
        control.fail_sync(control.syncs() + 1);
        assert!(vault.flush().await.is_err());
        assert_eq!(vault.export(&lock, 0).err(), Some(Error::Failed));
    });
}

#[test]
fn key_files_without_a_phase_file_are_never_overwritten() {
    let source = Rc::new(SimDriver::new(6, quiet()));
    run(&source, async {
        Vault::init(Path::new(DIR), 100).await.expect("init");
    });
    let full = source.crash();
    for name in ["master.0", "keys.0"] {
        let bytes = full.contents(&at(name)).expect("file").to_vec();
        let mut disk = Disk::new(full.sector_size());
        disk.put(&at(name), &bytes);
        let driver = Rc::new(SimDriver::with_disk(6, quiet(), disk));
        run(&driver, async {
            let dir = Path::new(DIR);
            for _ in 0..2 {
                let restored = Vault::restore(dir, 100, sample(&[1])).await.err();
                assert_eq!(restored, Some(Error::Exists));
                assert_eq!(Vault::init(dir, 100).await.err(), Some(Error::Exists));
            }
        });
        assert_eq!(driver.disk().contents(&at(name)), Some(&bytes[..]));
    }
}

fn lock_on(seed: u64, disk: Disk) -> Result<[u8; 8], Error> {
    let driver = Rc::new(SimDriver::with_disk(seed, quiet(), disk));
    run(&driver, async {
        recovery(Path::new(DIR)).await.map(|lock| lock.id())
    })
}

#[test]
fn a_new_code_replaces_the_old_one_whole_or_not_at_all() {
    let (old, new) = (code(), code());
    let ids = [&old, &new].map(|code| code.lock().expect("lock").id());
    let source = Rc::new(SimDriver::new(1, quiet()));
    let first = old.lock().expect("lock");
    run(&source, async move {
        Vault::init(Path::new(DIR), 100).await.expect("init");
        let none = recovery(Path::new(DIR)).await.err();
        assert_eq!(none, Some(Error::Recovery));
        set_recovery(Path::new(DIR), &first).await.expect("set");
    });
    let before = source.crash();
    assert_eq!(lock_on(1, before.clone()), Ok(ids[0]));
    let replace = |seed, config| {
        let driver = Rc::new(SimDriver::with_disk(seed, config, before.clone()));
        let lock = new.lock().expect("lock");
        let done = run(&driver, async move {
            let task = spawn(async move { set_recovery(Path::new(DIR), &lock).await.is_ok() });
            let done = rt::timeout(Duration::from_secs(5), task).await;
            sleep(Duration::from_secs(1)).await;
            done.unwrap_or(false)
        });
        (driver, done)
    };
    let (full, done) = replace(1, quiet());
    assert!(done);
    assert_eq!(full.disk().mode(&at("recovery")), Some(MODE));
    for seed in 0..20 {
        for halt in 1..=full.disk_ops() {
            let (driver, done) = replace(seed, cut_at(halt));
            let found = lock_on(seed, driver.crash()).expect("a whole lock");
            assert!(ids.contains(&found), "seed {seed} halt {halt}");
            assert!(!done || found == ids[1], "seed {seed} halt {halt}");
        }
    }
}

#[test]
fn a_damaged_recovery_file_counts_as_no_code() {
    let source = Rc::new(SimDriver::new(5, quiet()));
    let lock = code().lock().expect("lock");
    let id = lock.id();
    run(&source, async move {
        Vault::init(Path::new(DIR), 100).await.expect("init");
        set_recovery(Path::new(DIR), &lock).await.expect("set");
    });
    let disk = source.crash();
    let bytes = disk.contents(&at("recovery")).expect("file").to_vec();
    assert_eq!(lock_on(5, disk.clone()), Ok(id));
    let with = |bytes: &[u8]| {
        let mut disk = disk.clone();
        disk.put(&at("recovery"), bytes);
        lock_on(5, disk)
    };
    for at in 0..bytes.len() {
        let mut changed = bytes.clone();
        changed[at] ^= 1;
        assert_eq!(with(&changed), Err(Error::Recovery), "byte {at}");
    }
    assert_eq!(with(&bytes[1..]), Err(Error::Recovery));
    assert_eq!(with(&[&bytes[..], &[0]].concat()), Err(Error::Recovery));
    assert_eq!(with(&[]), Err(Error::Recovery));
}
