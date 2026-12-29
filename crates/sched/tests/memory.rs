use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;

use sched::{Hold, QueueMemory, Refusal, queue_cost, share};

const LIMIT: u64 = 10_000 * 5_000;

fn one() -> u64 {
    queue_cost(1, 1)
}

fn fill(memory: &QueueMemory, tenant: u32) -> Vec<Hold> {
    let mut holds = Vec::new();
    loop {
        let mut hold = memory.hold(tenant);
        match hold.add() {
            Ok(()) => holds.push(hold),
            Err(refusal) => {
                assert!(matches!(refusal, Refusal::Busy | Refusal::Full));
                return holds;
            }
        }
    }
}

fn percent(memory: &QueueMemory, tenant: u32) -> u64 {
    (memory.held(tenant) * 1_000 / LIMIT + 5) / 10
}

#[test]
fn a_share_is_at_most_four_times_what_stays_free() {
    for free in (0..200).chain([1 << 30, u64::MAX]) {
        for held in [0, 1, 7, free / 2, free, free.saturating_mul(3), u64::MAX] {
            let more = share(free, held);
            assert!(more <= free);
            if more > 1 {
                assert!(held + more - 1 <= 4_u64.saturating_mul(free - (more - 1)));
            }
            if held >= free.saturating_mul(4) {
                assert_eq!(more, 0);
            }
        }
    }
    assert_eq!(share(1, 0), 1);
}

#[test]
fn a_late_tenant_gets_less_until_the_first_one_drains() {
    let memory = QueueMemory::new(LIMIT);
    let mut first = fill(&memory, 1);
    assert_eq!(percent(&memory, 1), 80);
    let second = fill(&memory, 2);
    assert_eq!(percent(&memory, 2), 16);
    let third = fill(&memory, 3);
    assert_eq!(percent(&memory, 3), 3);
    let mut again = memory.hold(1);
    assert_eq!(again.add(), Err(Refusal::Busy));

    first.truncate(first.len() / 2);
    let more = fill(&memory, 2);
    assert_eq!((percent(&memory, 1), percent(&memory, 2)), (40, 45));
    again.add().expect("below its share again");
    drop((first, second, third, more, again));
    assert_eq!(memory.stats().used, 0);
    assert_eq!(fill(&memory, 2).len(), 8_000);
}

#[test]
fn tenants_that_fill_at_the_same_time_get_the_same() {
    for count in [2, 3, 8, 20] {
        let memory = QueueMemory::new(LIMIT);
        let mut holds = Vec::new();
        let mut active = true;
        while active {
            active = false;
            for tenant in 1..=count {
                let mut hold = memory.hold(tenant);
                if hold.add().is_ok() {
                    holds.push(hold);
                    active = true;
                }
            }
        }
        let expected = LIMIT * 4 / (4 * u64::from(count) + 1);
        for tenant in 1..=count {
            let held = memory.held(tenant);
            assert!(held.abs_diff(expected) <= one(), "{count}: {held}");
        }
    }
}

#[test]
fn each_heavy_tenant_leaves_a_fifth_and_six_leave_nothing_for_a_small_one() {
    let memory = QueueMemory::new(LIMIT);
    let mut heavy = Vec::new();
    let mut places = Vec::new();
    for tenant in 1..=6 {
        heavy.push(fill(&memory, tenant));
        places.push(fill(&memory, 99).len());
    }
    assert_eq!(places, [1_600, 320, 64, 12, 3, 0]);
}

#[test]
fn uneven_tenants_get_what_they_need_or_the_same_share() {
    let memory = QueueMemory::new(LIMIT);
    let mut queues: Vec<VecDeque<Hold>> = (0..4).map(|_| VecDeque::new()).collect();
    let mut refused = [0; 4];
    for _ in 0..3_000 {
        for (tenant, offered) in [50, 20, 5, 1].into_iter().enumerate() {
            let queue = &mut queues[tenant];
            for _ in 0..offered {
                let mut hold = memory.hold(1 + u32::try_from(tenant).expect("small"));
                match hold.add() {
                    Ok(()) => queue.push_back(hold),
                    Err(_) => refused[tenant] += 1,
                }
            }
            queue.drain(..queue.len().min(15));
        }
        assert!(memory.stats().used <= LIMIT);
    }
    let held = [1, 2].map(|tenant| memory.held(tenant));
    assert!(held[0].abs_diff(held[1]) <= 20 * one(), "{held:?}");
    assert!(held.iter().all(|n| *n > LIMIT * 43 / 100), "{held:?}");
    assert!(refused[0] > 0 && refused[1] > 0, "{refused:?}");
    assert_eq!(refused[2..], [0, 0]);
}

#[test]
fn a_message_is_counted_once_and_a_refused_one_leaves_nothing() {
    let memory = QueueMemory::new(queue_cost(1, 10));
    let mut hold = memory.hold(1);
    assert_eq!(memory.stats().used, 0);
    for recipients in 1..=5 {
        hold.add().expect("room");
        assert_eq!(memory.held(1), queue_cost(1, recipients));
    }
    let mut full = memory.hold(2);
    let mut taken = 0;
    while full.add().is_ok() {
        taken += 1;
    }
    assert_eq!(memory.held(2), queue_cost(u64::from(taken > 0), taken));
    drop(full);
    hold.keep_only(3);
    assert_eq!(memory.stats().used, queue_cost(1, 3));
    hold.settle(2);
    drop(hold);
    assert_eq!(memory.stats().used, queue_cost(1, 2));
    memory.release(1, queue_cost(1, 2));
    assert_eq!(memory.stats().used, 0);
    memory.release(1, 5);
    assert_eq!(memory.stats().used, 0);
}

#[test]
fn a_queue_over_a_lower_limit_is_kept_and_only_new_mail_waits() {
    let memory = QueueMemory::new(LIMIT);
    memory.restore(1, LIMIT * 2);
    memory.restore(2, one());
    assert_eq!(memory.stats().used, LIMIT * 2 + one());
    for tenant in [1, 2, 3] {
        assert_eq!(memory.hold(tenant).add(), Err(Refusal::Full));
    }
    memory.release(1, LIMIT * 2);
    memory.hold(1).add().expect("room again");
    let stats = memory.stats();
    assert_eq!((stats.full, stats.over_share), (3, 0));
}

#[test]
fn threads_never_take_more_than_the_limit() {
    let memory = QueueMemory::new(LIMIT);
    let (most, granted) = (AtomicU64::new(0), AtomicU64::new(0));
    let running = AtomicBool::new(true);
    thread::scope(|scope| {
        let watch = scope.spawn(|| {
            while running.load(Ordering::Relaxed) {
                most.fetch_max(memory.stats().used, Ordering::Relaxed);
            }
        });
        let workers: Vec<_> = (0..8_u32)
            .map(|worker| {
                let (memory, granted) = (&memory, &granted);
                scope.spawn(move || {
                    let mut holds: Vec<Hold> = Vec::new();
                    for step in 0..60_000_u32 {
                        let mut hold = memory.hold(1 + (worker + step) % 5);
                        let wanted = 1 + step % 3;
                        let got = (0..wanted).filter(|_| hold.add().is_ok()).count();
                        if got > 0 {
                            holds.push(hold);
                            granted.fetch_add(1, Ordering::Relaxed);
                        }
                        if step % 7 == worker % 7 {
                            holds.truncate(holds.len() / 2);
                        }
                    }
                    let left = holds.len();
                    drop(holds);
                    left
                })
            })
            .collect();
        for worker in workers {
            worker.join().expect("worker");
        }
        running.store(false, Ordering::Relaxed);
        watch.join().expect("watch");
    });
    let stats = memory.stats();
    assert_eq!(stats.used, 0);
    assert!(most.into_inner() <= LIMIT);
    assert!(granted.into_inner() > 0);
}
