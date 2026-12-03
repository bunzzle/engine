use std::rc::Rc;
use std::time::Duration;

use crypto::{BatchKey, Secret, Tenant, TenantKeys, Wrap, aad, day_public, open_batch};
use keys::{BatchSettings, Batches, SearchKeys, Working};
use rt::sim::{Config, SimDriver};
use rt::{Runtime, now};

const DAY: u32 = 20_833;

fn run<T: 'static>(future: impl Future<Output = T> + 'static) -> T {
    Runtime::new(Rc::new(SimDriver::new(1, Config::default()))).block_on(future)
}

fn secret(tenant: u32, day: u32) -> Secret<32> {
    let mut bytes = [0; 32];
    bytes[..4].copy_from_slice(&tenant.to_le_bytes());
    bytes[4..8].copy_from_slice(&day.to_le_bytes());
    Secret::new(bytes)
}

fn working(tenant: u32, generation: u32, day: u32) -> Working {
    let root = Tenant::new(&Secret::new([1; 32]));
    Working {
        keys: TenantKeys::derive(tenant, generation, &root, 1),
        day,
        oldest: DAY,
        retention: 30,
        pending_retention: None,
        force_after: Duration::ZERO,
        today: day_public(&secret(tenant, day)).expect("public"),
        tomorrow: day_public(&secret(tenant, day + 1)).expect("public"),
        search: SearchKeys::default(),
        seen: day,
    }
}

fn same_key(a: &BatchKey, b: &BatchKey) -> bool {
    let message = [7; 16];
    let aad = aad(4, 1, &message, 0, 1);
    let sealed = a.record(&message, 0, 1).seal_one(&aad, b"mail");
    b.record(&message, 0, 1).open_one(&aad, &sealed).is_ok()
}

#[test]
fn a_batch_rotates_after_its_seals_its_day_and_its_age() {
    run(async {
        let mut batches = Batches::new(BatchSettings::default());
        let today = working(4, 1, DAY);
        let start = now();
        let first = batches.seal(&today, 2, 100, start).expect("seal");
        for n in 1..1_024 {
            let again = batches.seal(&today, 2, 100 + n, start).expect("seal");
            assert_eq!(again.id, first.id);
        }
        let full = batches.seal(&today, 2, 2_000, start).expect("seal");
        assert_eq!(full.id, 2_000);
        assert_eq!(batches.stats().full, 1);
        let replaced = batches.cached(4, 1, 2, 100).expect("replaced batch cached");
        assert!(same_key(&replaced, &first.key));
        let next_day = batches
            .seal(&working(4, 1, DAY + 1), 2, 3_000, start)
            .expect("seal");
        assert_eq!((next_day.id, next_day.day), (3_000, DAY + 1));
        assert_eq!(batches.stats().day, 1);
        let other_shard = batches.seal(&today, 3, 4_000, start).expect("seal");
        assert_eq!(other_shard.id, 4_000);
        assert_eq!(batches.open_count(), 2);
        let later = start + Duration::from_secs(60);
        batches.sweep(later);
        assert_eq!(batches.open_count(), 0);
        assert_eq!(batches.stats().aged, 2);
        let found = batches.cached(4, 1, 2, 3_000).expect("closed batch cached");
        assert!(same_key(&found, &next_day.key));
        let fresh = batches
            .seal(&working(4, 1, DAY + 1), 2, 5_000, later)
            .expect("seal");
        assert_eq!(fresh.id, 5_000);
    });
}

#[test]
fn the_wrap_opens_to_the_batch_key_with_the_day_secret() {
    run(async {
        let mut batches = Batches::new(BatchSettings::default());
        let batch = batches
            .seal(&working(4, 1, DAY), 2, 77, now())
            .expect("seal");
        let wrap = Wrap::decode(&batch.wrap).expect("wrap");
        assert_eq!((wrap.day, wrap.shard, wrap.generation), (DAY, 2, 1));
        let opened = open_batch(&secret(4, DAY), 4, 77, &wrap).expect("open");
        assert!(same_key(&BatchKey::new(&opened), &batch.key));
        assert!(open_batch(&secret(4, DAY), 4, 78, &wrap).is_err());
        assert!(open_batch(&secret(5, DAY), 5, 77, &wrap).is_err());
    });
}

#[test]
fn cached_keys_answer_only_their_own_tenant_and_generation() {
    run(async {
        let mut batches = Batches::new(BatchSettings {
            cache: 2,
            ..BatchSettings::default()
        });
        let batch = batches
            .seal(&working(4, 1, DAY), 2, 77, now())
            .expect("seal");
        assert!(batches.cached(4, 1, 2, 77).is_some());
        assert!(batches.cached(5, 1, 2, 77).is_none());
        assert!(batches.cached(4, 2, 2, 77).is_none());
        assert!(batches.cached(4, 1, 3, 77).is_none());
        batches.advance(9, 1, DAY);
        for id in 1..10 {
            batches.remember(9, 1, 2, id, DAY, Rc::clone(&batch.key));
        }
        assert!(batches.cached(4, 1, 2, 77).is_some(), "open batch evicted");
        batches.remember(9, 1, 6, 900, DAY, Rc::clone(&batch.key));
        assert!(batches.cached(4, 1, 6, 900).is_none());
        assert!(batches.stats().mismatched >= 3);
        batches.forget(4, 1);
        assert!(batches.cached(4, 1, 2, 77).is_none());
        assert_eq!(batches.open_count(), 0);
    });
}

#[test]
fn a_batch_rotates_on_its_own_age_between_sweeps_and_keeps_its_cache_owner() {
    run(async {
        let mut batches = Batches::new(BatchSettings::default());
        let today = working(4, 1, DAY);
        let start = now();
        let first = batches.seal(&today, 2, 100, start).expect("seal");
        let almost = start + Duration::from_millis(59_900);
        assert_eq!(batches.seal(&today, 2, 101, almost).expect("seal").id, 100);
        let aged = batches
            .seal(&today, 2, 102, start + Duration::from_secs(60))
            .expect("seal");
        assert_eq!(aged.id, 102);
        assert_eq!(batches.stats().aged, 1);
        batches.remember(5, 1, 2, 100, DAY, Rc::clone(&aged.key));
        let kept = batches.cached(4, 1, 2, 100).expect("owner kept");
        assert!(same_key(&kept, &first.key));
        assert!(batches.cached(5, 1, 2, 100).is_none());
        assert!(batches.stats().mismatched >= 2);
    });
}

#[test]
fn advance_drops_the_keys_of_older_days_for_that_tenant_only() {
    let mut batches = Batches::new(BatchSettings::default());
    let key = Rc::new(BatchKey::new(&secret(4, DAY)));
    batches.advance(4, 1, DAY - 1);
    batches.advance(6, 1, DAY - 1);
    batches.remember(4, 1, 2, 77, DAY - 1, Rc::clone(&key));
    batches.remember(4, 1, 2, 78, DAY, Rc::clone(&key));
    batches.remember(6, 1, 3, 79, DAY - 1, Rc::clone(&key));
    assert_eq!(Rc::strong_count(&key), 4);

    batches.advance(4, 1, DAY);

    assert!(batches.cached(4, 1, 2, 77).is_none());
    assert_eq!(Rc::strong_count(&key), 3);
    assert!(batches.cached(4, 1, 2, 78).is_some());
    assert!(batches.cached(6, 1, 3, 79).is_some());
}

#[test]
fn a_sealed_batch_advances_the_floor_and_a_lower_floor_is_ignored() {
    run(async {
        let mut batches = Batches::new(BatchSettings::default());
        let key = Rc::new(BatchKey::new(&secret(4, DAY)));
        batches.advance(4, 1, DAY - 1);
        batches.remember(4, 1, 2, 77, DAY - 1, Rc::clone(&key));
        let today = working(4, 1, DAY);
        let batch = batches.seal(&today, 2, 78, now()).expect("seal");
        assert!(batches.cached(4, 1, 2, 77).is_none());
        assert!(batches.cached(4, 1, 2, 78).is_some());

        batches.advance(4, 1, DAY - 5);
        batches.remember(4, 1, 2, 80, DAY - 1, Rc::clone(&key));

        assert!(batches.cached(4, 1, 2, 80).is_none());
        assert_eq!(Rc::strong_count(&batch.key), 2);
    });
}

#[test]
fn old_days_are_not_remembered_and_other_tenants_still_count_as_mismatched() {
    let mut batches = Batches::new(BatchSettings::default());
    let key = Rc::new(BatchKey::new(&secret(4, DAY)));
    batches.advance(4, 1, DAY);
    batches.remember(4, 1, 2, 77, DAY - 1, Rc::clone(&key));
    batches.remember(4, 1, 2, 78, DAY, Rc::clone(&key));
    batches.remember(5, 1, 2, 78, DAY - 1, Rc::clone(&key));

    assert_eq!(Rc::strong_count(&key), 2);
    assert!(batches.cached(4, 1, 2, 77).is_none());
    assert_eq!(batches.stats().mismatched, 1);
}

#[test]
fn an_open_batch_below_the_floor_is_not_served() {
    run(async {
        let mut batches = Batches::new(BatchSettings::default());
        let batch = batches
            .seal(&working(4, 1, DAY), 2, 77, now())
            .expect("seal");
        assert!(batches.cached(4, 1, 2, 77).is_some());
        batches.advance(4, 1, DAY);
        assert!(batches.cached(4, 1, 2, 77).is_some());
        batches.advance(4, 1, DAY + 1);
        assert!(batches.cached(4, 1, 2, 77).is_none());
        drop(batch);
    });
}

#[test]
fn floors_stay_at_the_cache_bound_and_count_evictions() {
    let mut batches = Batches::new(BatchSettings {
        cache: 4,
        ..BatchSettings::default()
    });
    for tenant in 1u32..=8 {
        batches.advance(tenant, 1, DAY);
        assert_eq!(batches.floor_count(), tenant.min(4) as usize);
        assert_eq!(
            batches.stats().floors_evicted,
            u64::from(tenant.saturating_sub(4))
        );
    }
}

#[test]
fn a_returning_tenant_caches_live_keys_using_its_own_floor() {
    let mut batches = Batches::new(BatchSettings {
        cache: 2,
        ..BatchSettings::default()
    });
    batches.advance(4, 1, DAY - 1);
    batches.advance(5, 1, DAY - 30);
    batches.advance(6, 1, DAY - 30);
    batches.advance(7, 1, DAY - 30);
    assert_eq!(batches.stats().floors_evicted, 2);

    batches.advance(5, 1, DAY - 30);
    let key = Rc::new(BatchKey::new(&secret(5, DAY - 10)));
    batches.remember(5, 1, 2, 77, DAY - 10, Rc::clone(&key));
    let found = batches.cached(5, 1, 2, 77).expect("live key cached");
    assert!(Rc::ptr_eq(&found, &key));

    let shredded = Rc::new(BatchKey::new(&secret(5, DAY - 31)));
    batches.remember(5, 1, 2, 78, DAY - 31, Rc::clone(&shredded));
    assert_eq!(Rc::strong_count(&shredded), 1);
    assert!(batches.cached(5, 1, 2, 78).is_none());
}

#[test]
fn an_evicted_floor_never_serves_or_caches_an_older_day() {
    run(async {
        let mut batches = Batches::new(BatchSettings {
            cache: 1,
            ..BatchSettings::default()
        });
        batches.advance(4, 1, DAY);
        batches.advance(5, 1, DAY);
        assert_eq!(batches.stats().floors_evicted, 1);
        batches.advance(4, 1, DAY);

        let key = Rc::new(BatchKey::new(&secret(4, DAY - 1)));
        batches.remember(4, 1, 2, 77, DAY - 1, Rc::clone(&key));
        assert_eq!(Rc::strong_count(&key), 1);
        assert!(batches.cached(4, 1, 2, 77).is_none());

        let mut stale = working(4, 1, DAY - 1);
        stale.oldest = DAY - 1;
        let sealed = batches.seal(&stale, 2, 78, now());
        assert!(sealed.is_err(), "sealed a batch below the restored floor");
        assert!(batches.cached(4, 1, 2, 78).is_none());
        assert_eq!(batches.open_count(), 0);
        assert_eq!(batches.cached_count(), 0);
    });
}

#[test]
fn a_returning_tenant_cannot_use_a_key_cached_before_eviction() {
    let mut batches = Batches::new(BatchSettings {
        cache: 1,
        ..BatchSettings::default()
    });
    let key = Rc::new(BatchKey::new(&secret(4, DAY)));
    batches.advance(4, 1, DAY - 1);
    batches.remember(4, 1, 2, 77, DAY, Rc::clone(&key));
    assert!(batches.cached(4, 1, 2, 77).is_some());

    batches.advance(5, 1, DAY - 1);
    batches.advance(4, 1, DAY - 5);
    assert_eq!(batches.stats().floors_evicted, 2);
    assert_eq!(batches.cached_count(), 1);
    assert!(batches.cached(4, 1, 2, 77).is_none());
    assert_eq!(batches.cached_count(), 0);

    batches.remember(4, 1, 2, 78, DAY - 6, key);
    assert!(batches.cached(4, 1, 2, 78).is_none());
    assert_eq!(batches.cached_count(), 0);
}

#[test]
fn a_key_without_a_current_floor_is_neither_served_nor_remembered() {
    let mut batches = Batches::new(BatchSettings {
        cache: 1,
        ..BatchSettings::default()
    });
    let key = Rc::new(BatchKey::new(&secret(4, DAY)));
    batches.advance(4, 1, DAY);
    batches.remember(4, 1, 2, 77, DAY, Rc::clone(&key));
    batches.advance(5, 1, DAY);

    assert!(batches.cached(4, 1, 2, 77).is_none());
    assert_eq!(batches.cached_count(), 0);
    batches.forget(4, 1);
    batches.remember(4, 1, 2, 78, DAY, key);
    assert_eq!(batches.cached_count(), 0);
}

#[test]
fn a_returning_tenant_cannot_read_its_previous_open_batch() {
    run(async {
        let mut batches = Batches::new(BatchSettings {
            cache: 1,
            ..BatchSettings::default()
        });
        batches
            .seal(&working(4, 1, DAY), 2, 77, now())
            .expect("seal");
        assert!(batches.cached(4, 1, 2, 77).is_some());
        batches.advance(5, 1, DAY);
        batches.advance(4, 1, DAY - 5);

        assert!(batches.cached(4, 1, 2, 77).is_none());
        assert_eq!(batches.open_count(), 1);
    });
}

#[test]
fn sweep_does_not_remember_an_open_batch_from_an_evicted_floor() {
    run(async {
        let settings = BatchSettings {
            cache: 1,
            ..BatchSettings::default()
        };
        let mut batches = Batches::new(settings);
        let start = now();
        let opened = batches
            .seal(&working(4, 1, DAY), 2, 77, start)
            .expect("seal");
        batches.advance(5, 1, DAY);
        batches.remember(5, 1, 2, 78, DAY, Rc::clone(&opened.key));
        batches.advance(4, 1, DAY - 5);

        batches.sweep(start + settings.age);

        assert_eq!(batches.open_count(), 0);
        assert!(batches.cached(4, 1, 2, 77).is_none());
    });
}

#[test]
fn sealing_after_eviction_opens_a_new_batch() {
    run(async {
        let mut batches = Batches::new(BatchSettings {
            cache: 1,
            ..BatchSettings::default()
        });
        let today = working(4, 1, DAY);
        let start = now();
        batches.seal(&today, 2, 77, start).expect("seal");
        batches.advance(5, 1, DAY);

        let fresh = batches.seal(&today, 2, 78, start).expect("seal");

        assert_eq!(fresh.id, 78);
        assert!(batches.cached(4, 1, 2, 78).is_some());
    });
}

#[test]
fn a_recent_floor_keeps_its_cached_keys() {
    let mut batches = Batches::new(BatchSettings {
        cache: 4,
        ..BatchSettings::default()
    });
    for owner in [(4, 2), (4, 1), (5, 1), (6, 1)] {
        batches.advance(owner.0, owner.1, DAY);
    }
    let key = Rc::new(BatchKey::new(&secret(4, DAY)));
    batches.remember(4, 2, 2, 77, DAY, Rc::clone(&key));
    batches.advance(7, 1, DAY + 1);

    assert_eq!(batches.stats().floors_evicted, 1);
    assert!(batches.cached(4, 2, 2, 77).is_some());
}

#[test]
fn a_zero_cache_bound_keeps_no_floors_or_keys() {
    run(async {
        let mut batches = Batches::new(BatchSettings {
            cache: 0,
            ..BatchSettings::default()
        });
        let batch = batches
            .seal(&working(4, 1, DAY), 2, 77, now())
            .expect("seal");
        assert_eq!(batches.floor_count(), 0);
        assert_eq!(batches.open_count(), 0);
        assert!(batches.cached(4, 1, 2, 77).is_none());
        batches.remember(4, 1, 2, 77, DAY, Rc::clone(&batch.key));
        assert!(batches.cached(4, 1, 2, 77).is_none());
    });
}

#[test]
fn forgetting_a_generation_clears_every_older_generation() {
    run(async {
        let mut batches = Batches::new(BatchSettings {
            cache: 8,
            ..BatchSettings::default()
        });
        for (tenant, generation, id) in [(4, 1, 1), (4, 3, 3), (5, 1, 5)] {
            batches
                .seal(&working(tenant, generation, DAY), 2, id, now())
                .expect("seal");
            batches.advance(tenant, generation, DAY);
        }
        assert_eq!(batches.open_count(), 3);
        assert_eq!(batches.floor_count(), 3);
        batches.forget(4, 2);
        assert!(batches.cached(4, 1, 2, 1).is_none());
        assert!(batches.cached(4, 3, 2, 3).is_some());
        assert!(batches.cached(5, 1, 2, 5).is_some());
        assert_eq!(batches.open_count(), 2);
        assert_eq!(batches.floor_count(), 2);
    });
}
