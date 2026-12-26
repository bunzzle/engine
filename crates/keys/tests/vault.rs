use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

use crypto::{Secret, ratchet, seal_batch, search_key};
use keys::file::{self, Master};
use keys::{CatchUp, Clock, EVENT_DAYS, Error, MIN_GAP, MODE, State, Step, Vault};
use rt::sim::{Config, Disk, SimDriver, check};
use rt::{Runtime, sleep, spawn, timeout};

const DIR: &str = "/keys";
const MILLION: u32 = 1_000_000;

fn run<T: 'static>(driver: &Rc<SimDriver>, future: impl Future<Output = T> + 'static) -> T {
    Runtime::new(driver.clone()).block_on(future)
}

fn quiet() -> Config {
    let mut config = Config::default();
    config.faults.crash_keep = 0;
    config
}

fn fresh(seed: u64) -> Disk {
    let driver = Rc::new(SimDriver::new(seed, quiet()));
    run(&driver, async {
        Vault::init(Path::new(DIR), 100).await.expect("init");
    });
    driver.crash()
}

fn states(disk: &Disk) -> Vec<State> {
    let masters: Vec<Master> = ["master.0", "master.1"]
        .iter()
        .filter_map(|name| disk.contents(&Path::new(DIR).join(name)))
        .filter_map(Master::decode)
        .collect();
    let mut out = Vec::new();
    for name in ["keys.0", "keys.1", "export", "export.tmp"] {
        let Some(bytes) = disk.contents(&Path::new(DIR).join(name)) else {
            continue;
        };
        for master in &masters {
            if let Ok(clear) = file::open(master, bytes) {
                out.push(State::decode(&clear).expect("opened state decodes"));
            }
        }
    }
    out
}

#[test]
fn state_survives_a_restart() {
    let disk = fresh(1);
    let driver = Rc::new(SimDriver::with_disk(1, quiet(), disk));
    let before = run(&driver, async {
        let mut vault = Vault::open(Path::new(DIR)).await.expect("open");
        vault.create(1, 1, 30).expect("create");
        vault.create(2, 1, 30).expect("create");
        vault.flush().await.expect("flush");
        let keys = vault.keys(1, 1).expect("keys");
        (
            *keys.data.expose(),
            *keys.hash.expose(),
            keys.today,
            keys.tomorrow,
            *vault.naming().expose(),
            *vault.system().0.expose(),
            *vault.system().1.expose(),
        )
    });
    let driver = Rc::new(SimDriver::with_disk(2, quiet(), driver.crash()));
    run(&driver, async move {
        let vault = Vault::open(Path::new(DIR)).await.expect("open");
        let keys = vault.keys(1, 1).expect("keys");
        assert_eq!(vault.day(), 100);
        assert_eq!(*keys.data.expose(), before.0);
        assert_eq!(*keys.hash.expose(), before.1);
        assert_eq!((keys.today, keys.tomorrow), (before.2, before.3));
        assert_eq!(*vault.naming().expose(), before.4);
        let (system, system_hash) = vault.system();
        assert_eq!(
            (*system.expose(), *system_hash.expose()),
            (before.5, before.6)
        );
        assert_ne!(*system.expose(), *keys.data.expose());
        assert_ne!(*system_hash.expose(), *keys.hash.expose());
        assert_ne!(keys.today, keys.tomorrow);
        assert!(vault.keys(2, 1).is_ok());
        let listed: Vec<(u32, u32, u16, u32)> = vault
            .listed()
            .iter()
            .map(|l| (l.tenant, l.generation, l.retention, l.oldest))
            .collect();
        assert_eq!(listed, [(1, 1, 30, 100), (2, 1, 30, 100)]);
    });
}

#[test]
fn catch_up_day_survives_a_restart() {
    let catch_up = CatchUp {
        from_day: 100,
        wall_ms: 102 * 86_400_000,
    };
    let driver = Rc::new(SimDriver::new(1, quiet()));
    run(&driver, async move {
        let mut vault = Vault::init(Path::new(DIR), 100).await.expect("init");
        assert_eq!(vault.catch_up(), None);
        let invalid = CatchUp {
            wall_ms: 0,
            ..catch_up
        };
        assert_eq!(
            vault.catch_up_day(None, false, invalid).await,
            Err(Error::Corrupt("catch up"))
        );
        assert_eq!((vault.day(), vault.catch_up()), (100, None));
        vault
            .catch_up_day(None, false, catch_up)
            .await
            .expect("catch-up day");
    });
    let driver = Rc::new(SimDriver::with_disk(2, quiet(), driver.crash()));
    run(&driver, async move {
        let vault = Vault::open(Path::new(DIR)).await.expect("reopen");
        assert_eq!((vault.day(), vault.catch_up()), (101, Some(catch_up)));
    });
}

#[test]
fn keys_wait_until_durable_and_create_is_idempotent() {
    let driver = Rc::new(SimDriver::with_disk(3, quiet(), fresh(3)));
    run(&driver, async {
        let mut vault = Vault::open(Path::new(DIR)).await.expect("open");
        vault.create(1, 4, 30).expect("create");
        assert_eq!(vault.keys(1, 4).err(), Some(Error::Pending));
        vault.flush().await.expect("flush");
        let first = *vault.keys(1, 4).expect("keys").data.expose();
        vault.create(1, 4, 30).expect("same generation again");
        assert!(!vault.is_dirty());
        assert_eq!(*vault.keys(1, 4).expect("keys").data.expose(), first);
        assert_eq!(vault.create(1, 5, 30), Err(Error::Generation));
        assert_eq!(vault.create(2, 1, 0), Err(Error::Retention));
        assert_eq!(vault.keys(1, 5).err(), Some(Error::Unknown));
        assert_eq!(vault.set_retention(1, 4, 0).await, Err(Error::Retention));
        assert_eq!(
            vault.create(3, 1, keys::MAX_RETENTION + 1),
            Err(Error::Retention)
        );
    });
}

#[test]
fn unwrap_opens_only_live_days_of_the_right_tenant() {
    let driver = Rc::new(SimDriver::with_disk(4, quiet(), fresh(4)));
    run(&driver, async {
        let mut vault = Vault::open(Path::new(DIR)).await.expect("open");
        vault.create(1, 2, 3).expect("create");
        vault.flush().await.expect("flush");
        let keys = vault.keys(1, 2).expect("keys");
        let batch = Secret::new([8; 32]);
        let wrap = seal_batch(&keys.today, 1, 2, 100, 0, 5, &batch).expect("wrap");
        assert!(vault.unwrap(1, 5, &wrap).expect("opens") == batch);
        assert_eq!(vault.unwrap(1, 6, &wrap).err(), Some(Error::Open));
        assert_eq!(vault.unwrap(9, 5, &wrap).err(), Some(Error::Unknown));
        let next = seal_batch(&keys.tomorrow, 1, 2, 101, 0, 5, &batch).expect("wrap");
        assert!(vault.unwrap(1, 5, &next).expect("opens") == batch);
        let late = seal_batch(&keys.tomorrow, 1, 2, 102, 0, 5, &batch).expect("wrap");
        assert_eq!(vault.unwrap(1, 5, &late).err(), Some(Error::Gone));
        let early = seal_batch(&keys.today, 1, 2, 99, 0, 5, &batch).expect("wrap");
        assert_eq!(vault.unwrap(1, 5, &early).err(), Some(Error::Gone));
    });
}

#[test]
fn delete_leaves_nothing_readable_on_disk() {
    let driver = Rc::new(SimDriver::with_disk(5, quiet(), fresh(5)));
    run(&driver, async {
        let mut vault = Vault::open(Path::new(DIR)).await.expect("open");
        vault.create(1, 1, 30).expect("create");
        vault.create(2, 1, 30).expect("create");
        vault.flush().await.expect("flush");
        vault.create(3, 1, 30).expect("create");
        vault.flush().await.expect("flush");
        vault.delete(2, 1).await.expect("delete");
        assert_eq!(vault.keys(2, 1).err(), Some(Error::Unknown));
        vault.delete(2, 1).await.expect("delete again");
        assert!(vault.keys(1, 1).is_ok());
    });
    let disk = driver.disk();
    let states = states(&disk);
    assert!(!states.is_empty());
    assert!(states.iter().all(|s| !s.tenants.contains_key(&2)));
    assert!(states.iter().all(|s| s.tenants.contains_key(&3)));
}

#[test]
fn shred_waits_for_settled_days_and_force_wins() {
    let driver = Rc::new(SimDriver::with_disk(6, quiet(), fresh(6)));
    run(&driver, async {
        let mut vault = Vault::open(Path::new(DIR)).await.expect("open");
        vault.create(1, 1, 2).expect("create");
        vault.flush().await.expect("flush");
        let keys = vault.keys(1, 1).expect("keys");
        let batch = Secret::new([8; 32]);
        let old = seal_batch(&keys.today, 1, 1, 100, 0, 1, &batch).expect("wrap");
        for _ in 0..3 {
            vault.new_day(None, false).await.expect("new day");
        }
        assert_eq!(vault.day(), 103);
        assert!(vault.unwrap(1, 1, &old).is_ok());
        assert!(
            !vault
                .shred(Some(99), false, vault.day())
                .await
                .expect("shred")
        );
        assert!(vault.unwrap(1, 1, &old).is_ok());
        assert!(
            vault
                .shred(Some(100), false, vault.day())
                .await
                .expect("shred")
        );
        assert_eq!(vault.unwrap(1, 1, &old).err(), Some(Error::Gone));
        vault.new_day(None, true).await.expect("forced day");
        let later = vault.keys(1, 1).expect("keys");
        assert_eq!(later.day, 104);
    });
    let states = states(&driver.disk());
    assert!(states.iter().all(|s| s.tenants[&1].oldest == 102));
}

fn search_days(vault: &Vault, tenant: u32) -> Vec<(u32, [u8; 16])> {
    let keys = vault.keys(tenant, 1).expect("keys");
    let count = u32::try_from(keys.search.len()).expect("few");
    (keys.day + 2 - count..=keys.day + 1)
        .zip(keys.search.iter().map(|key| *key.expose()))
        .collect()
}

#[test]
fn search_keys_cover_kept_event_days_and_follow_the_ratchet() {
    let driver = Rc::new(SimDriver::with_disk(7, quiet(), fresh(7)));
    let seen = run(&driver, async {
        let mut vault = Vault::open(Path::new(DIR)).await.expect("open");
        vault.create(1, 1, 30).expect("create");
        vault.create(2, 1, 3).expect("create");
        vault.flush().await.expect("flush");
        let first = search_days(&vault, 1);
        assert_eq!(first.iter().map(|d| d.0).collect::<Vec<_>>(), [100, 101]);
        let mut all = first.clone();
        for _ in 0..10 {
            vault.new_day(None, false).await.expect("new day");
            let days = search_days(&vault, 1);
            let expected = (vault.day() + 2 - 100).min(EVENT_DAYS + 1);
            assert_eq!(days.len(), usize::try_from(expected).expect("small"));
            assert_eq!(days.last().expect("some").0, vault.day() + 1);
            all.extend(days);
        }
        let other = search_days(&vault, 2);
        assert_eq!(other.len(), 8);
        assert!(
            other
                .iter()
                .all(|(day, key)| all.iter().any(|d| d.0 == *day && d.1 != *key))
        );
        assert!(vault.shred(None, true, vault.day()).await.expect("shred"));
        let shredded = search_days(&vault, 2);
        assert_eq!(
            shredded.iter().map(|d| d.0).collect::<Vec<_>>(),
            [107, 108, 109, 110, 111]
        );
        assert_eq!(&shredded[..], &other[3..]);
        all
    });
    let state = states(&driver.disk()).pop().expect("state");
    let entry = &state.tenants[&1];
    for (day, key) in seen {
        let at = ratchet(&entry.ratchet, day - entry.oldest);
        assert_eq!(*search_key(&at, 1, 1, day).expose(), key, "day {day}");
    }
}

#[test]
fn restore_from_an_export_rotates_at_once() {
    let driver = Rc::new(SimDriver::with_disk(7, quiet(), fresh(7)));
    run(&driver, async {
        let mut vault = Vault::open(Path::new(DIR)).await.expect("open");
        vault.create(1, 1, 30).expect("create");
        vault.flush().await.expect("flush");
    });
    let disk = driver.disk();
    let master = ["master.0", "master.1"]
        .iter()
        .filter_map(|n| disk.contents(&Path::new(DIR).join(n)))
        .find_map(Master::decode)
        .expect("master");
    let export = disk
        .contents(&Path::new(DIR).join("export"))
        .expect("export")
        .to_vec();
    let id = master.id;
    let target = Rc::new(SimDriver::new(8, quiet()));
    run(&target, async move {
        let vault = Vault::restore(Path::new(DIR), &master, &export)
            .await
            .expect("restore");
        assert!(vault.keys(1, 1).is_ok());
    });
    let restored = target.disk();
    let masters: Vec<u64> = ["master.0", "master.1"]
        .iter()
        .filter_map(|n| restored.contents(&Path::new(DIR).join(n)))
        .filter_map(Master::decode)
        .map(|m| m.id)
        .collect();
    assert_eq!(masters, [id + 1]);
}

#[test]
fn unreadable_slots_are_refused_and_left_alone() {
    let mut disk = fresh(9);
    for name in ["keys.0", "keys.1"] {
        let path = Path::new(DIR).join(name);
        let mut bytes = disk.contents(&path).expect("slot").to_vec();
        if !bytes.is_empty() {
            let last = bytes.len() - 1;
            bytes[last] ^= 1;
            disk.put(&path, &bytes);
        }
    }
    let before = disk
        .contents(&Path::new(DIR).join("keys.0"))
        .map(<[u8]>::to_vec);
    let driver = Rc::new(SimDriver::with_disk(9, quiet(), disk));
    run(&driver, async {
        assert_eq!(
            Vault::open(Path::new(DIR)).await.err(),
            Some(Error::Unreadable)
        );
    });
    assert_eq!(
        driver
            .disk()
            .contents(&Path::new(DIR).join("keys.0"))
            .map(<[u8]>::to_vec),
        before
    );
}

#[test]
fn files_are_private_and_pending_tenants_do_not_unwrap() {
    let driver = Rc::new(SimDriver::with_disk(10, quiet(), fresh(10)));
    run(&driver, async {
        let mut vault = Vault::open(Path::new(DIR)).await.expect("open");
        vault.create(1, 1, 30).expect("create");
        let batch = Secret::new([8; 32]);
        let other = crypto::day_public(&Secret::new([1; 32])).expect("public");
        let wrap = seal_batch(&other, 1, 1, 100, 0, 1, &batch).expect("wrap");
        assert_eq!(vault.unwrap(1, 1, &wrap).err(), Some(Error::Pending));
        vault.flush().await.expect("flush");
        assert_eq!(vault.unwrap(1, 1, &wrap).err(), Some(Error::Open));
    });
    let disk = driver.disk();
    for name in [
        "master.0", "master.1", "keys.0", "keys.1", "export", "phase",
    ] {
        assert_eq!(disk.mode(&Path::new(DIR).join(name)), Some(MODE), "{name}");
    }
}

#[test]
fn a_crashed_init_is_refused_by_open_and_can_run_again() {
    check(0..10, |seed| {
        let total = {
            let driver = Rc::new(SimDriver::new(seed, quiet()));
            run(&driver, async {
                Vault::init(Path::new(DIR), 100).await.expect("init");
            });
            driver.disk_ops()
        };
        for halt in 1..=total {
            let mut config = quiet();
            config.faults.crash_keep = MILLION / 2;
            config.faults.torn_write = MILLION / 4;
            config.halt_after = Some(halt);
            let driver = Rc::new(SimDriver::new(seed, config));
            run(&driver, async {
                spawn(async {
                    let _ = Vault::init(Path::new(DIR), 100).await;
                });
                sleep(Duration::from_secs(10)).await;
            });
            let restart = Rc::new(SimDriver::with_disk(seed, quiet(), driver.crash()));
            run(&restart, async move {
                match Vault::open(Path::new(DIR)).await {
                    Ok(vault) => assert_eq!(vault.day(), 100),
                    Err(error) => {
                        assert!(
                            matches!(error, Error::Interrupted | Error::Io(_)),
                            "seed {seed} halt {halt}: {error}"
                        );
                        let vault = Vault::init(Path::new(DIR), 100)
                            .await
                            .unwrap_or_else(|e| panic!("seed {seed} halt {halt}: init again: {e}"));
                        assert_eq!(vault.day(), 100);
                    }
                }
                assert_eq!(
                    Vault::init(Path::new(DIR), 100).await.err(),
                    Some(Error::Exists)
                );
            });
        }
    });
}

#[test]
fn a_crashed_restore_finishes_or_runs_again_and_always_rotates() {
    let source = Rc::new(SimDriver::with_disk(11, quiet(), fresh(11)));
    run(&source, async {
        let mut vault = Vault::open(Path::new(DIR)).await.expect("open");
        vault.create(1, 1, 30).expect("create");
        vault.flush().await.expect("flush");
    });
    let disk = source.disk();
    let master_bytes = ["master.0", "master.1"]
        .iter()
        .filter_map(|n| disk.contents(&Path::new(DIR).join(n)))
        .find(|bytes| Master::decode(bytes).is_some())
        .expect("master")
        .to_vec();
    let id = Master::decode(&master_bytes).expect("master").id;
    let export = disk
        .contents(&Path::new(DIR).join("export"))
        .expect("export")
        .to_vec();
    let restore = |driver: &Rc<SimDriver>| {
        let (master, export) = (master_bytes.clone(), export.clone());
        run(driver, async move {
            spawn(async move {
                let master = Master::decode(&master).expect("master");
                let _ = Vault::restore(Path::new(DIR), &master, &export).await;
            });
            sleep(Duration::from_secs(10)).await;
        });
    };
    let total = {
        let driver = Rc::new(SimDriver::new(11, quiet()));
        restore(&driver);
        driver.disk_ops()
    };
    for halt in 1..=total {
        let mut config = quiet();
        config.faults.crash_keep = MILLION / 2;
        config.faults.torn_write = MILLION / 4;
        config.halt_after = Some(halt);
        let driver = Rc::new(SimDriver::new(halt, config));
        restore(&driver);
        let restart = Rc::new(SimDriver::with_disk(halt, quiet(), driver.crash()));
        let (master, export) = (master_bytes.clone(), export.clone());
        run(&restart, async move {
            let vault = if let Ok(vault) = Vault::open(Path::new(DIR)).await {
                vault
            } else {
                let master = Master::decode(&master).expect("master");
                Vault::restore(Path::new(DIR), &master, &export)
                    .await
                    .unwrap_or_else(|e| panic!("halt {halt}: restore again: {e}"))
            };
            assert!(vault.keys(1, 1).is_ok(), "halt {halt}");
        });
        let after = restart.disk();
        let ids: Vec<u64> = ["master.0", "master.1"]
            .iter()
            .filter_map(|n| after.contents(&Path::new(DIR).join(n)))
            .filter_map(Master::decode)
            .map(|m| m.id)
            .collect();
        assert_eq!(ids.len(), 1, "halt {halt}");
        assert!(
            ids[0] > id,
            "halt {halt}: restored vault still on the exported master"
        );
    }
}

#[test]
fn restore_checks_its_input_before_writing() {
    let source = Rc::new(SimDriver::with_disk(12, quiet(), fresh(12)));
    let disk = source.disk();
    let master = ["master.0", "master.1"]
        .iter()
        .filter_map(|n| disk.contents(&Path::new(DIR).join(n)))
        .find_map(Master::decode)
        .expect("master");
    let export = disk
        .contents(&Path::new(DIR).join("export"))
        .expect("export")
        .to_vec();
    let target = Rc::new(SimDriver::new(12, quiet()));
    run(&target, async move {
        let wrong = Master::generate(master.id).expect("master");
        assert!(
            Vault::restore(Path::new(DIR), &wrong, &export)
                .await
                .is_err()
        );
        assert!(
            Vault::restore(Path::new(DIR), &master, &export)
                .await
                .is_ok()
        );
    });
    let after = target.disk();
    assert!(after.exists(&Path::new(DIR).join("keys.0")));
}

#[test]
fn retention_is_durable_when_set_returns() {
    let driver = Rc::new(SimDriver::with_disk(13, quiet(), fresh(13)));
    run_retention(&driver, async {
        let mut vault = Vault::open(Path::new(DIR)).await.expect("open");
        vault.create(1, 1, 30).expect("create");
        vault.flush().await.expect("flush");
        vault.set_retention(1, 1, 60).await.expect("retention");
    });
    let states = states(&driver.crash());
    let newest = states
        .iter()
        .filter_map(|s| s.tenants.get(&1))
        .map(|entry| entry.retention)
        .collect::<Vec<_>>();
    assert!(newest.contains(&60), "{newest:?}");
}

fn run_retention(driver: &Rc<SimDriver>, future: impl Future<Output = ()> + 'static) {
    run(driver, async {
        timeout(Duration::from_secs(10), future)
            .await
            .expect("retention test timed out");
    });
}

fn format_two_state() -> Vec<u8> {
    let mut bytes = vec![2];
    bytes.extend_from_slice(&100u32.to_le_bytes());
    bytes.extend_from_slice(&[1; 16]);
    bytes.extend_from_slice(&[2; 32]);
    bytes.extend_from_slice(&2u32.to_le_bytes());
    for (tenant, generation, retention, oldest, key, ratchet) in
        [(1u32, 3u32, 30u16, 95u32, 3, 4), (9, 5, 60, 98, 5, 6)]
    {
        bytes.extend_from_slice(&tenant.to_le_bytes());
        bytes.extend_from_slice(&generation.to_le_bytes());
        bytes.extend_from_slice(&retention.to_le_bytes());
        bytes.extend_from_slice(&oldest.to_le_bytes());
        bytes.extend_from_slice(&[key; 32]);
        bytes.extend_from_slice(&[ratchet; 32]);
    }
    bytes
}

fn format_three_state(schedule: [(u16, u32); 2]) -> Vec<u8> {
    let prior = format_two_state();
    let mut bytes = prior[..57].to_vec();
    bytes[0] = 3;
    let (entries, tail) = prior[57..].as_chunks::<78>();
    assert_eq!(tail, []);
    for (entry, (days, effective_day)) in entries.iter().zip(schedule) {
        bytes.extend_from_slice(entry);
        bytes.extend_from_slice(&days.to_le_bytes());
        bytes.extend_from_slice(&effective_day.to_le_bytes());
    }
    bytes
}

fn format_four_state(schedule: [(u16, u32); 2], from_day: u32, wall_ms: u64) -> Vec<u8> {
    let prior = format_three_state(schedule);
    let mut bytes = prior[..57].to_vec();
    bytes[0] = 4;
    bytes.extend_from_slice(&from_day.to_le_bytes());
    bytes.extend_from_slice(&wall_ms.to_le_bytes());
    bytes.extend_from_slice(&prior[57..]);
    bytes
}

#[test]
fn retention_state_format_two_migrates_without_pending_decreases() {
    let state = State::decode(&format_two_state()).expect("decode format 2");
    assert_eq!(state.catch_up, None);
    let encoded = state.encode();
    assert_eq!(encoded[0], 4, "encoded state version");
    assert_eq!(&encoded[..], format_four_state([(0, 0), (0, 0)], 0, 0));
}

#[test]
fn retention_state_format_three_refuses_corrupt_or_truncated_entries() {
    let schedule = [(5, 102), (0, 0)];
    let bytes = format_three_state(schedule);
    let state = State::decode(&bytes).expect("decode valid format 3");
    assert_eq!(state.catch_up, None);
    assert_eq!(&state.encode()[..], format_four_state(schedule, 0, 0));
    assert_eq!(
        State::decode(&bytes[..bytes.len() - 1]).err(),
        Some(Error::Corrupt("state length"))
    );
    for invalid in [(0, 102), (5, 0), (60, 102), (3661, 102)] {
        let corrupt = format_three_state([(5, 102), invalid]);
        assert!(State::decode(&corrupt).is_err(), "schedule {invalid:?}");
    }
}

#[test]
fn catch_up_state_format_four_refuses_invalid_records() {
    let schedule = [(5, 102), (0, 0)];
    for (from_day, wall_ms) in [(101, 102 * 86_400_000), (100, 0)] {
        let corrupt = format_four_state(schedule, from_day, wall_ms);
        assert_eq!(
            State::decode(&corrupt).err(),
            Some(Error::Corrupt("catch up"))
        );
    }
    for from_day in [0, 100] {
        let wall_ms = 102 * 86_400_000;
        let bytes = format_four_state(schedule, from_day, wall_ms);
        let state = State::decode(&bytes).expect("decode valid format 4");
        assert_eq!(state.catch_up, Some(CatchUp { from_day, wall_ms }));
        assert_eq!(&state.encode()[..], bytes);
    }
}

#[test]
fn retention_state_refuses_effective_days_outside_the_pending_window() {
    let errors = [100, 103].map(|day| State::decode(&format_three_state([(5, day), (0, 0)])).err());
    assert_eq!(errors, [Some(Error::Corrupt("pending retention")); 2]);
    for day in [101, 102] {
        assert!(State::decode(&format_three_state([(5, day), (0, 0)])).is_ok());
    }
}

#[test]
fn retention_decrease_waits_two_days_before_shredding() {
    let driver = Rc::new(SimDriver::new(14, quiet()));
    run_retention(&driver, async {
        let mut vault = Vault::init(Path::new(DIR), 100).await.expect("init");
        vault.create(1, 1, 3).expect("create");
        vault.flush().await.expect("flush");
        let keys = vault.keys(1, 1).expect("keys");
        let batch = Secret::new([8; 32]);
        let wrap = seal_batch(&keys.today, 1, 1, 100, 0, 1, &batch).expect("wrap");
        for _ in 0..2 {
            vault.new_day(None, true).await.expect("new day");
        }
        vault.set_retention(1, 1, 1).await.expect("decrease");
        assert!(
            !vault
                .shred(None, true, vault.day())
                .await
                .expect("shred on day 102")
        );
        assert_eq!(vault.listed()[0].oldest, 100);
        assert!(vault.unwrap(1, 1, &wrap).is_ok());
        vault.new_day(None, true).await.expect("day 103");
        assert_eq!(vault.listed()[0].oldest, 100);
        assert!(vault.unwrap(1, 1, &wrap).is_ok());
        vault.new_day(None, true).await.expect("day 104");
        assert_eq!(vault.listed()[0].oldest, 103);
        assert_eq!(vault.unwrap(1, 1, &wrap).err(), Some(Error::Gone));
    });
}

#[test]
fn retention_raise_or_equal_value_cancels_pending_decrease() {
    let driver = Rc::new(SimDriver::new(15, quiet()));
    run_retention(&driver, async {
        let mut vault = Vault::init(Path::new(DIR), 100).await.expect("init");
        for (tenant, days) in [(1, 4), (2, 3)] {
            vault.create(tenant, 1, 3).expect("create");
            vault.set_retention(tenant, 1, 1).await.expect("decrease");
            assert_eq!(vault.keys(tenant, 1).expect("keys").retention, 3);
            vault.set_retention(tenant, 1, days).await.expect("cancel");
            assert_eq!(vault.keys(tenant, 1).expect("keys").retention, days);
        }
    });
    let driver = Rc::new(SimDriver::with_disk(15, quiet(), driver.crash()));
    run_retention(&driver, async {
        let mut vault = Vault::open(Path::new(DIR)).await.expect("reopen");
        for _ in 0..2 {
            vault.new_day(None, true).await.expect("new day");
        }
        for (tenant, days) in [(1, 4), (2, 3)] {
            let keys = vault.keys(tenant, 1).expect("keys");
            assert_eq!((keys.retention, keys.oldest), (days, 100));
        }
    });
}

#[test]
fn retention_pending_decrease_and_its_replacement_survive_restarts() {
    let driver = Rc::new(SimDriver::new(16, quiet()));
    run_retention(&driver, async {
        let mut vault = Vault::init(Path::new(DIR), 100).await.expect("init");
        for tenant in 1..=2 {
            vault.create(tenant, 1, 4).expect("create");
            vault.set_retention(tenant, 1, 1).await.expect("decrease");
        }
        vault.new_day(None, true).await.expect("day 101");
        vault
            .set_retention(2, 1, 2)
            .await
            .expect("replace decrease");
    });
    let driver = Rc::new(SimDriver::with_disk(16, quiet(), driver.crash()));
    run_retention(&driver, async {
        let mut vault = Vault::open(Path::new(DIR)).await.expect("reopen");
        assert_eq!(vault.keys(1, 1).expect("keys").retention, 4);
        assert_eq!(vault.keys(2, 1).expect("keys").retention, 4);
        vault.new_day(None, false).await.expect("day 102");
        assert_eq!(vault.keys(1, 1).expect("keys").retention, 1);
        assert_eq!(vault.keys(2, 1).expect("keys").retention, 4);
        assert_eq!(vault.listed()[0].oldest, 100);
    });
    let driver = Rc::new(SimDriver::with_disk(16, quiet(), driver.crash()));
    run_retention(&driver, async {
        let mut vault = Vault::open(Path::new(DIR)).await.expect("reopen");
        assert_eq!(vault.keys(1, 1).expect("keys").retention, 1);
        vault.new_day(None, true).await.expect("day 103");
        let keys = vault.keys(2, 1).expect("keys");
        assert_eq!((keys.retention, keys.oldest), (2, 101));
    });
}

#[test]
fn clock_moves_one_day_at_a_time() {
    let start = rt::Instant::default();
    let hold = Duration::from_secs(5);
    let second = Duration::from_secs(1);
    let mut clock = Clock::new(hold);
    assert_eq!(clock.step(100, 100, start), Step::Wait);
    assert_eq!(clock.step(100, 99, start), Step::Behind);
    assert_eq!(clock.step(100, 102, start), Step::Ahead);
    assert_eq!(clock.step(100, 101, start), Step::Wait);
    let before_hold = hold.saturating_sub(second);
    assert_eq!(clock.step(100, 101, start + hold / 2), Step::Wait);
    assert_eq!(clock.step(100, 101, start + before_hold), Step::Wait);
    assert_eq!(clock.step(100, 100, start + before_hold), Step::Wait);
    let restarted = start + hold;
    assert_eq!(clock.step(100, 101, restarted), Step::Wait);
    assert_eq!(clock.step(100, 101, restarted + hold / 2), Step::Wait);
    assert_eq!(clock.step(100, 101, restarted + before_hold), Step::Wait);
    let moved = restarted + hold;
    assert_eq!(clock.step(100, 101, moved), Step::Move);
    clock.moved(moved);

    let first_seen = moved + MIN_GAP.saturating_sub(hold + 2 * second);
    let before_gap = moved + MIN_GAP.saturating_sub(second);
    for offset in [0, 2, 4] {
        assert_eq!(
            clock.step(101, 102, first_seen + offset * second),
            Step::Wait
        );
    }
    assert_eq!(
        clock.step(101, 102, before_gap),
        Step::Wait,
        "hold elapsed before MIN_GAP"
    );
    assert_eq!(clock.step(101, 102, moved + MIN_GAP), Step::Move);
}

#[test]
fn a_clock_seeded_with_a_move_waits_a_minimum_gap_before_catching_up() {
    let start = rt::Instant::default() + MIN_GAP;
    let hold = Duration::from_secs(5);
    let second = Duration::from_secs(1);
    let mut clock = Clock::new(hold);
    clock.moved(start);
    for offset in [0, 2, 4, 5] {
        assert_eq!(clock.step(100, 102, start + offset * second), Step::Ahead);
    }
    for offset in [7, 5, 3, 1] {
        let sample = start + MIN_GAP.saturating_sub(offset * second);
        assert_eq!(clock.step(100, 102, sample), Step::Ahead);
    }
    assert_eq!(clock.step(100, 102, start + MIN_GAP), Step::Move);
}

#[test]
fn clock_catches_up_one_day_at_a_time() {
    let start = rt::Instant::default();
    let hold = Duration::from_secs(5);
    let second = Duration::from_secs(1);
    let mut clock = Clock::new(hold);
    for offset in [0, 2, 4] {
        assert_eq!(clock.step(100, 102, start + offset * second), Step::Ahead);
    }
    let first_move = start + hold;
    assert_eq!(clock.step(100, 102, first_move), Step::Move);
    clock.moved(first_move);

    let second_move = first_move + MIN_GAP;
    for offset in [7, 5, 3, 1] {
        let sample = first_move + MIN_GAP.saturating_sub(offset * second);
        assert_eq!(clock.step(101, 102, sample), Step::Wait);
    }
    assert_eq!(clock.step(101, 102, second_move), Step::Move);
    clock.moved(second_move);
    assert_eq!(clock.step(102, 102, second_move), Step::Wait);
}

#[test]
fn clock_catches_up_without_restarting_the_hold_at_midnight() {
    let start = rt::Instant::default();
    let hold = Duration::from_secs(5);
    let second = Duration::from_secs(1);
    let mut clock = Clock::new(hold);
    for offset in [0, 2, 4] {
        assert_eq!(clock.step(100, 101, start + offset * second), Step::Wait);
    }
    assert_eq!(
        clock.step(100, 102, start + hold.saturating_sub(second / 2)),
        Step::Ahead
    );
    assert_eq!(clock.step(100, 102, start + hold), Step::Move);
}

#[test]
fn clock_restarts_the_hold_after_a_gap_between_samples() {
    let start = rt::Instant::default();
    let hold = Duration::from_secs(5);
    let second = Duration::from_secs(1);
    let mut clock = Clock::new(hold);
    assert_eq!(clock.step(100, 101, start), Step::Wait);
    assert_eq!(clock.step(100, 101, start + hold / 2 + second), Step::Wait);
    assert_eq!(
        clock.step(100, 101, start + hold + second),
        Step::Wait,
        "a long gap restarts the hold"
    );

    let mut clock = Clock::new(hold);
    for sample in 0..50 {
        let now = start + Duration::from_millis(sample * 100);
        assert_eq!(clock.step(100, 101, now), Step::Wait);
    }
    assert_eq!(clock.step(100, 101, start + hold), Step::Move);
}

#[derive(Clone, Debug)]
enum Ack {
    Created(u32, [u8; 32]),
    Deleting(u32),
    Deleted(u32),
    Day(u32),
    Oldest(u32, u32),
}

async fn script(log: Rc<RefCell<Vec<Ack>>>) {
    let push = |ack| log.borrow_mut().push(ack);
    let Ok(mut vault) = Vault::open(Path::new(DIR)).await else {
        return;
    };
    for tenant in 1..=16 {
        if vault.create(tenant, 1, 2).is_err() {
            return;
        }
    }
    if vault.flush().await.is_err() {
        return;
    }
    for tenant in 1..=16 {
        push(Ack::Created(
            tenant,
            *vault.keys(tenant, 1).expect("durable").data.expose(),
        ));
    }
    push(Ack::Deleting(2));
    if vault.delete(2, 1).await.is_err() {
        return;
    }
    push(Ack::Deleted(2));
    for day in 101..=103 {
        if vault.new_day(None, false).await.is_err() {
            return;
        }
        push(Ack::Day(day));
    }
    if vault.create(17, 1, 2).is_err() || vault.flush().await.is_err() {
        return;
    }
    push(Ack::Created(
        17,
        *vault.keys(17, 1).expect("durable").data.expose(),
    ));
    if vault.shred(None, true, vault.day()).await.is_err() {
        return;
    }
    push(Ack::Oldest(1, 101));
    push(Ack::Deleting(3));
    if vault.delete(3, 1).await.is_err() {
        return;
    }
    push(Ack::Deleted(3));
}

fn session(seed: u64, halt_after: Option<u64>) -> (Rc<SimDriver>, Vec<Ack>) {
    faulted_session(seed, halt_after, None)
}

fn faulted_session(
    seed: u64,
    halt_after: Option<u64>,
    failing_sync: Option<u64>,
) -> (Rc<SimDriver>, Vec<Ack>) {
    let mut config = quiet();
    config.faults.crash_keep = MILLION / 2;
    config.faults.torn_write = MILLION / 4;
    config.halt_after = halt_after;
    let driver = Rc::new(SimDriver::with_disk(seed, config, fresh(seed)));
    if let Some(sync) = failing_sync {
        driver.fail_sync(sync);
    }
    let log = Rc::new(RefCell::new(Vec::new()));
    let out = log.clone();
    run(&driver, async move {
        spawn(script(out));
        sleep(Duration::from_secs(60)).await;
    });
    let acks = log.borrow().clone();
    (driver, acks)
}

#[test]
fn acknowledged_changes_survive_crashes_and_shreds_hold_on_disk() {
    check(0..40, |seed| {
        let (full, acks) = session(seed, None);
        assert!(
            matches!(acks.last(), Some(Ack::Deleted(3))),
            "seed {seed}: script finishes without faults"
        );
        let total = full.disk_ops();
        for halt in (1..=total).step_by(usize::try_from(seed % 3 + 1).expect("small")) {
            let (driver, acks) = session(seed, Some(halt));
            let disk = driver.crash();
            if let Some(bytes) = disk.contents(&Path::new(DIR).join("export")) {
                assert!(
                    file::sealed_len(bytes).is_some_and(|len| len <= bytes.len()),
                    "seed {seed} halt {halt}: export is not a whole slot"
                );
            }
            let on_disk = states(&disk);
            let restart = Rc::new(SimDriver::with_disk(seed, quiet(), disk));
            let replay = acks.clone();
            let gone = Rc::new(RefCell::new(Vec::new()));
            let found = gone.clone();
            run(&restart, async move {
                let acks = replay;
                let vault = Vault::open(Path::new(DIR))
                    .await
                    .unwrap_or_else(|e| panic!("seed {seed} halt {halt}: {e}"));
                for ack in &acks {
                    match ack {
                        Ack::Created(tenant, data) => {
                            if let Ok(keys) = vault.keys(*tenant, 1) {
                                assert_eq!(keys.data.expose(), data, "seed {seed} halt {halt}");
                            } else {
                                assert!(
                                    acks.iter()
                                        .any(|a| matches!(a, Ack::Deleting(t) if t == tenant)),
                                    "seed {seed} halt {halt}: tenant {tenant} lost"
                                );
                            }
                        }
                        Ack::Deleted(tenant) => {
                            assert_eq!(vault.keys(*tenant, 1).err(), Some(Error::Unknown));
                        }
                        Ack::Day(day) => assert!(vault.day() >= *day, "seed {seed} halt {halt}"),
                        Ack::Deleting(tenant) => {
                            if vault.keys(*tenant, 1).is_err() {
                                found.borrow_mut().push(*tenant);
                            }
                        }
                        Ack::Oldest(_, _) => {}
                    }
                }
            });
            check_export(&restart.disk(), &acks, &gone.borrow(), seed, halt);
            let after = restart.disk();
            for state in states(&after) {
                for tenant in gone.borrow().iter() {
                    assert!(
                        !state.tenants.contains_key(tenant),
                        "seed {seed} halt {halt}: tenant {tenant} readable after restart"
                    );
                }
            }
            for ack in &acks {
                for state in &on_disk {
                    match ack {
                        Ack::Deleted(tenant) => assert!(
                            !state.tenants.contains_key(tenant),
                            "seed {seed} halt {halt}: deleted tenant {tenant} readable on disk"
                        ),
                        Ack::Oldest(tenant, oldest) => {
                            if let Some(entry) = state.tenants.get(tenant) {
                                assert!(
                                    entry.oldest >= *oldest,
                                    "seed {seed} halt {halt}: shredded day readable on disk"
                                );
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    });
}

fn check_export(after: &Disk, acks: &[Ack], gone: &[u32], seed: u64, halt: u64) {
    assert!(
        !after.exists(&Path::new(DIR).join("export.tmp")),
        "seed {seed} halt {halt}: export.tmp left after open"
    );
    let exported = {
        let master = ["master.0", "master.1"]
            .iter()
            .filter_map(|n| after.contents(&Path::new(DIR).join(n)))
            .find_map(Master::decode)
            .expect("live master");
        let bytes = after
            .contents(&Path::new(DIR).join("export"))
            .expect("export");
        State::decode(&file::open(&master, bytes).expect("export opens")).expect("state")
    };
    for ack in acks {
        match ack {
            Ack::Created(tenant, _) if !gone.contains(tenant) => assert!(
                exported.tenants.contains_key(tenant),
                "seed {seed} halt {halt}: export lacks tenant {tenant}"
            ),
            Ack::Deleted(tenant) => assert!(
                !exported.tenants.contains_key(tenant),
                "seed {seed} halt {halt}: export holds deleted tenant {tenant}"
            ),
            _ => {}
        }
    }
}

#[test]
fn an_open_vault_refuses_a_second_open() {
    let driver = Rc::new(SimDriver::with_disk(40, quiet(), fresh(40)));
    run(&driver, async {
        let first = Vault::open(Path::new(DIR)).await.expect("open");
        let refused = Vault::open(Path::new(DIR)).await.err().expect("refused");
        assert_eq!(refused, Error::Io(std::io::ErrorKind::ResourceBusy));
        drop(first);
        Vault::open(Path::new(DIR)).await.expect("open after close");
    });
}

#[derive(Debug, PartialEq)]
struct Served {
    day: u32,
    naming: [u8; 16],
    system: [u8; 32],
    tenants: Vec<(u32, [u8; 32])>,
}

impl Served {
    fn new(vault: &Vault) -> Self {
        Self {
            day: vault.day(),
            naming: *vault.naming().expose(),
            system: *vault.system().0.expose(),
            tenants: vault
                .listed()
                .iter()
                .map(|listed| {
                    let keys = vault.keys(listed.tenant, 1).expect("keys");
                    (listed.tenant, *keys.data.expose())
                })
                .collect(),
        }
    }

    fn holds(&self, acks: &[Ack]) -> bool {
        let tenant = |tenant: u32| self.tenants.iter().any(|t| t.0 == tenant);
        acks.iter().all(|ack| match ack {
            Ack::Created(id, data) => {
                self.tenants.contains(&(*id, *data))
                    || acks
                        .iter()
                        .any(|a| matches!(a, Ack::Deleting(t) if t == id))
            }
            Ack::Deleted(id) => !tenant(*id),
            Ack::Day(day) => self.day >= *day,
            Ack::Deleting(_) | Ack::Oldest(_, _) => true,
        })
    }
}

fn serve(seed: u64, disk: Disk) -> (Rc<SimDriver>, Served) {
    let driver = Rc::new(SimDriver::with_disk(seed, quiet(), disk));
    let served = run(&driver, async {
        Served::new(&Vault::open(Path::new(DIR)).await.expect("open"))
    });
    (driver, served)
}

#[test]
fn keys_served_after_a_restart_survive_a_power_loss() {
    check(0..10, |seed| {
        let (full, _) = session(seed, None);
        let kills = (1..=full.disk_ops()).map(|halt| (Some(halt), None));
        let failures = (1..=full.syncs()).map(|sync| (None, Some(sync)));
        for (halt, sync) in kills.chain(failures) {
            let case = format!("seed {seed} halt {halt:?} failed sync {sync:?}");
            let (driver, acks) = faulted_session(seed, halt, sync);
            let (restart, served) = serve(seed, driver.disk());
            assert!(served.holds(&acks), "{case}: acknowledged change lost");
            let disk = restart.crash();
            for state in states(&disk) {
                for ack in &acks {
                    if let Ack::Deleting(tenant) = ack
                        && served.tenants.iter().all(|t| t.0 != *tenant)
                    {
                        assert!(
                            !state.tenants.contains_key(tenant),
                            "{case}: deleted tenant {tenant} readable on disk"
                        );
                    }
                }
            }
            assert_eq!(serve(seed, disk).1, served, "{case}");
        }
    });
}

#[test]
fn a_vault_opened_after_a_broken_init_survives_a_power_loss() {
    let init = |seed, halt_after, failing_sync| {
        let mut config = quiet();
        config.halt_after = halt_after;
        let driver = Rc::new(SimDriver::new(seed, config));
        if let Some(sync) = failing_sync {
            driver.fail_sync(sync);
        }
        run(&driver, async {
            spawn(async {
                let _ = Vault::init(Path::new(DIR), 100).await;
            });
            sleep(Duration::from_secs(10)).await;
        });
        driver
    };
    check(0..20, |seed| {
        let full = init(seed, None, None);
        let kills = (1..=full.disk_ops()).map(|halt| (Some(halt), None));
        let failures = (1..=full.syncs()).map(|sync| (None, Some(sync)));
        for (halt, sync) in kills.chain(failures) {
            let case = format!("seed {seed} halt {halt:?} failed sync {sync:?}");
            let disk = init(seed, halt, sync).disk();
            let restart = Rc::new(SimDriver::with_disk(seed, quiet(), disk));
            let served = run(&restart, async {
                let vault = match Vault::open(Path::new(DIR)).await {
                    Ok(vault) => vault,
                    Err(_) => Vault::init(Path::new(DIR), 100).await?,
                };
                Ok::<_, Error>(Served::new(&vault))
            });
            match served {
                Ok(served) => assert_eq!(serve(seed, restart.crash()).1, served, "{case}"),
                Err(error) => {
                    assert_eq!(error, Error::Exists, "{case}");
                    assert!(
                        !restart.disk().exists(&Path::new(DIR).join("master.0")),
                        "{case}: keys exist but do not open"
                    );
                }
            }
        }
    });
}
