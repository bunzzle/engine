use std::cell::RefCell;
use std::collections::BTreeSet;
use std::pin::pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::Duration;

use crypto::DkimAlg;
use rt::sim::{Config, SimDriver};
use rt::{Instant, Native, Runtime, now, sleep, spawn, timeout, yield_now};
use sched::{KEYS_WAIT, Node, SIGNING_WAIT, SigningPlace, SigningPlaces};
use spool::MessageId;

use crate::index::{
    Idle, Signer, accept_signed, created, keys_listening, ready, signing_keys, started,
    started_with_keys,
};

fn run<T: 'static>(future: impl Future<Output = T> + 'static) -> T {
    Runtime::new(Rc::new(SimDriver::new(7, Config::default()))).block_on(async {
        timeout(Duration::from_mins(10), future)
            .await
            .expect("in time")
    })
}

type Served = Rc<RefCell<Vec<(u32, u32)>>>;

fn wait_in_line(places: &SigningPlaces, served: &Served, tenant: u32, n: u32) {
    let (places, served) = (places.clone(), Rc::clone(served));
    drop(spawn(async move {
        let place = places.enter(tenant).await;
        served.borrow_mut().push((tenant, n));
        sleep(Duration::from_millis(1)).await;
        drop(place);
    }));
}

async fn waiting(places: &SigningPlaces, count: usize) {
    for _ in 0..100_000 {
        if places.stats().waiting == count {
            return;
        }
        yield_now().await;
    }
    panic!("{:?} instead of {count} waiting", places.stats());
}

async fn all_left(places: &SigningPlaces) {
    while places.stats().held > 0 {
        sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(places.stats().waiting, 0);
}

#[test]
fn tenants_take_turns_and_each_keeps_its_order() {
    run(async {
        let places = SigningPlaces::new(1);
        let served = Served::default();
        let first = places.enter(1).await;
        for (tenant, count) in [(1, 6), (2, 2), (9, 3)] {
            for n in 0..count {
                wait_in_line(&places, &served, tenant, n);
            }
        }
        waiting(&places, 11).await;
        drop(first);
        all_left(&places).await;
        assert_eq!(
            *served.borrow(),
            [
                (2, 0),
                (9, 0),
                (1, 0),
                (2, 1),
                (9, 1),
                (1, 1),
                (9, 2),
                (1, 2),
                (1, 3),
                (1, 4),
                (1, 5)
            ]
        );
    });
}

#[test]
fn a_late_tenant_is_served_next_although_another_has_a_long_line() {
    run(async {
        let places = SigningPlaces::new(4);
        let served = Served::default();
        for n in 0..5_004 {
            wait_in_line(&places, &served, 5, n);
        }
        waiting(&places, 5_000).await;
        let before = served.borrow().len();
        wait_in_line(&places, &served, 3, 0);
        waiting(&places, 5_001).await;
        while !served.borrow().contains(&(3, 0)) {
            sleep(Duration::from_millis(1)).await;
        }
        let at = served.borrow().iter().position(|s| *s == (3, 0));
        assert!(at.expect("served") <= before + 1);
        all_left(&places).await;
        assert_eq!(served.borrow().len(), 5_005);
        assert_eq!(places.stats().waited, 5_001);
    });
}

fn poll_once(entering: std::pin::Pin<&mut impl Future<Output = SigningPlace>>) -> bool {
    matches!(
        entering.poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(_)
    )
}

#[test]
fn a_cancelled_wait_gives_its_turn_to_the_next() {
    run(async {
        let places = SigningPlaces::new(1);
        let held = places.enter(1).await;
        let mut second = pin!(places.enter(1));
        assert!(!poll_once(second.as_mut()));
        {
            let mut left = pin!(places.enter(2));
            assert!(!poll_once(left.as_mut()));
            assert_eq!(places.stats().waiting, 2);
        }
        assert_eq!((places.stats().waiting, places.stats().held), (1, 1));
        {
            let mut chosen = pin!(places.enter(3));
            assert!(!poll_once(chosen.as_mut()));
            drop(held);
            assert_eq!((places.stats().waiting, places.stats().held), (1, 1));
        }
        assert_eq!((places.stats().waiting, places.stats().held), (0, 1));
        let gone = timeout(Duration::from_secs(1), second).await;
        drop(gone.expect("the turn moved on"));
        assert_eq!(places.stats().held, 0);
    });
}

#[test]
fn more_places_admit_the_waiting_and_fewer_admit_nobody() {
    run(async {
        let places = SigningPlaces::new(0);
        assert_eq!(places.stats().places, 1);
        let first = places.enter(1).await;
        let mut second = pin!(places.enter(1));
        let mut third = pin!(places.enter(1));
        let mut fourth = pin!(places.enter(1));
        for entering in [second.as_mut(), third.as_mut(), fourth.as_mut()] {
            assert!(!poll_once(entering));
        }
        places.resize(3);
        assert_eq!((places.stats().held, places.stats().waiting), (3, 1));
        let (second, third) = (second.await, third.await);
        places.resize(1);
        drop(first);
        drop(second);
        assert_eq!((places.stats().held, places.stats().waiting), (1, 1));
        assert!(!poll_once(fourth.as_mut()));
        drop(third);
        drop(fourth.await);
        assert_eq!(places.stats().held, 0);
    });
}

#[test]
fn cores_share_one_limit_while_waits_are_cancelled() {
    const CORES: u32 = 8;
    const TASKS: u32 = 64;
    const ROUNDS: u32 = 100;
    let places = SigningPlaces::new(5);
    let inside = Arc::new(AtomicUsize::new(0));
    let served = Arc::new(AtomicUsize::new(0));
    let together = Arc::new(Barrier::new(CORES as usize));
    let cores: Vec<_> = (0..CORES)
        .map(|core| {
            let (places, inside, served, together) = (
                places.clone(),
                Arc::clone(&inside),
                Arc::clone(&served),
                Arc::clone(&together),
            );
            thread::spawn(move || {
                let driver = Rc::new(Native::new().expect("driver"));
                Runtime::new(driver).block_on(async move {
                    together.wait();
                    let tasks: Vec<_> = (0..TASKS)
                        .map(|task| {
                            let (places, inside, served) =
                                (places.clone(), Arc::clone(&inside), Arc::clone(&served));
                            spawn(async move {
                                for round in 0..ROUNDS {
                                    let entering = places.enter(task % 7);
                                    let place = if (core + task + round) % 3 == 0 {
                                        let short = Duration::from_micros(u64::from(round) * 5);
                                        timeout(short, entering).await.ok()
                                    } else {
                                        Some(entering.await)
                                    };
                                    let Some(place) = place else {
                                        continue;
                                    };
                                    let others = inside.fetch_add(1, Ordering::SeqCst);
                                    assert!(others < 5, "{others} others held a place");
                                    yield_now().await;
                                    inside.fetch_sub(1, Ordering::SeqCst);
                                    served.fetch_add(1, Ordering::SeqCst);
                                    drop(place);
                                }
                            })
                        })
                        .collect();
                    let all = async {
                        for task in tasks {
                            task.await;
                        }
                    };
                    let all = timeout(Duration::from_mins(1), all).await;
                    all.expect("every task got its turn");
                });
            })
        })
        .collect();
    for core in cores {
        core.join().expect("core");
    }
    let stats = places.stats();
    assert_eq!((stats.held, stats.waiting), (0, 0));
    let sure = CORES * TASKS * ROUNDS * 2 / 3 - CORES * TASKS;
    assert!(served.load(Ordering::SeqCst) > sure as usize);
}

const JOB: Duration = Duration::from_millis(10);

fn signing_test(
    cores: u16,
    (places, limit): (usize, usize),
    job: Duration,
    test: impl AsyncFnOnce(Rc<Signer>, &[Node<Idle>]) + 'static,
) {
    let signer = Signer::install(places, limit, job);
    let driver = Rc::new(SimDriver::with_disk(61, Config::default(), created(61)));
    let cluster = started(&driver, cores);
    let nodes = cluster.nodes.clone();
    cluster.run(async move {
        timeout(Duration::from_mins(30), async {
            ready(&nodes).await;
            signing_keys(&nodes, &[1, 2, 3]).await;
            test(signer, &nodes).await;
        })
        .await
        .expect("signing test in time");
    });
    cluster.stop();
    Signer::remove();
}

async fn accept_many(node: &Node<Idle>, tenant: u32, count: usize) -> Vec<MessageId> {
    let mut ids = Vec::new();
    for _ in 0..count {
        ids.push(accept_signed(node, tenant, &["one@example.net"]).await);
    }
    ids
}

async fn sent(signer: &Signer, count: usize) {
    while signer.sent.borrow().len() < count {
        sleep(Duration::from_millis(1)).await;
    }
}

fn each_once(signer: &Signer, ids: &[MessageId]) {
    let sent = signer.sent.borrow();
    let once: BTreeSet<MessageId> = sent.iter().map(|s| s.0).collect();
    assert_eq!((sent.len(), once.len()), (ids.len(), ids.len()));
    assert!(ids.iter().all(|id| once.contains(id)));
}

#[test]
fn a_burst_on_all_cores_is_signed_at_full_speed_within_the_limit() {
    signing_test(2, (4, 4), JOB, async |signer, nodes| {
        signer.job.set(Duration::from_secs(1));
        let mut ids = Vec::new();
        for node in nodes {
            ids.extend(accept_many(node, 1, 100).await);
        }
        signer.job.set(JOB);
        let start = now();
        sent(&signer, 200).await;
        let took = now().saturating_duration_since(start);
        each_once(&signer, &ids);
        assert_eq!((signer.most.get(), signer.refused.get()), (4, 0));
        assert!(signer.waits.borrow().is_empty());
        assert!(took < Duration::from_secs(10), "took {took:?}");
        let stats = nodes[0].sched().signing_stats();
        assert_eq!((stats.places, stats.held, stats.waiting), (4, 0, 0));
        assert_eq!(nodes[1].sched().signing_stats(), stats);
    });
}

#[test]
fn a_small_tenant_on_another_core_does_not_wait_for_a_large_one() {
    signing_test(2, (4, 4), JOB, async |signer, nodes| {
        signer.job.set(Duration::from_secs(1));
        accept_many(&nodes[0], 1, 200).await;
        accept_many(&nodes[0], 3, 100).await;
        signer.job.set(JOB);
        sleep(Duration::from_secs(5)).await;
        assert!(nodes[0].sched().signing_stats().waiting > 50);
        for _ in 0..10 {
            let start = now();
            let id = accept_signed(&nodes[1], 2, &["one@example.net"]).await;
            let sent_at = || signer.sent.borrow().iter().find(|s| s.0 == id).map(|s| s.3);
            while sent_at().is_none() {
                sleep(Duration::from_millis(1)).await;
            }
            let took = sent_at().map(|at: Instant| at.saturating_duration_since(start));
            assert!(took < Some(JOB * 12), "took {took:?}");
        }
        sent(&signer, 310).await;
        assert!(signer.waits.borrow().is_empty());
    });
}

#[test]
fn a_message_to_many_domains_is_signed_once() {
    signing_test(1, (4, 4), JOB, async |signer, nodes| {
        let addresses: Vec<String> = (0..20).map(|n| format!("a@d{n}.example.net")).collect();
        let addresses: Vec<&str> = addresses.iter().map(String::as_str).collect();
        accept_signed(&nodes[0], 1, &addresses).await;
        sent(&signer, 20).await;
        assert_eq!(signer.calls.borrow().len(), 1);
    });
}

#[test]
fn connected_mail_and_other_mail_of_a_tenant_take_turns() {
    run(async {
        let places = SigningPlaces::new(1);
        let served = Rc::new(RefCell::new(Vec::new()));
        let held = places.enter(9).await;
        let lines = [(1, false, 4), (1, true, 3), (2, false, 3)];
        for (tenant, connected, count) in lines {
            for n in 0..count {
                let (places, served) = (places.clone(), Rc::clone(&served));
                drop(spawn(async move {
                    let place = if connected {
                        places.enter_connected(tenant).await
                    } else {
                        places.enter(tenant).await
                    };
                    served.borrow_mut().push((tenant, connected, n));
                    drop(place);
                }));
            }
        }
        waiting(&places, 10).await;
        drop(held);
        all_left(&places).await;
        while served.borrow().len() < 10 {
            sleep(Duration::from_millis(1)).await;
        }
        let expected = [
            (1, true, 0),
            (2, false, 0),
            (1, false, 0),
            (2, false, 1),
            (1, true, 1),
            (2, false, 2),
            (1, false, 1),
            (1, true, 2),
            (1, false, 2),
            (1, false, 3),
        ];
        assert_eq!(*served.borrow(), expected);
        assert_eq!((places.stats().held, places.stats().waiting), (0, 0));
    });
}

#[test]
fn a_message_that_waits_in_both_lines_is_signed_once() {
    signing_test(1, (1, 1), JOB, async |signer, nodes| {
        signer.connected.set(|domain| domain.starts_with("near"));
        signer.job.set(Duration::from_secs(2));
        accept_many(&nodes[0], 2, 1).await;
        let addresses = ["far1", "near1", "far2", "near2"].map(|d| format!("a@{d}.example.net"));
        let addresses: Vec<&str> = addresses.iter().map(String::as_str).collect();
        for _ in 0..3 {
            accept_signed(&nodes[0], 1, &addresses).await;
        }
        while nodes[0].sched().signing_stats().waiting < 6 {
            sleep(Duration::from_millis(1)).await;
        }
        sent(&signer, 13).await;
        assert_eq!(signer.calls.borrow().len(), 4);
        let stats = nodes[0].sched().signing_stats();
        assert_eq!((stats.held, stats.waiting), (0, 0));
    });
}

#[test]
fn mail_that_leaves_the_line_is_signed_only_when_it_is_connected() {
    signing_test(1, (1, 1), JOB, async |signer, nodes| {
        signer.job.set(Duration::from_secs(5));
        let ids = accept_many(&nodes[0], 1, 20).await;
        while nodes[0].sched().signing_stats().waiting < 19 {
            sleep(Duration::from_millis(1)).await;
        }
        assert_eq!((signer.calls.borrow().len(), signer.left.get()), (1, 0));
        signer.leave.set(true);
        signer.job.set(JOB);
        sent(&signer, 20).await;
        each_once(&signer, &ids);
        assert_eq!((signer.calls.borrow().len(), signer.left.get()), (20, 19));
        let later = accept_many(&nodes[0], 1, 3).await;
        sent(&signer, 23).await;
        assert_eq!((signer.calls.borrow().len(), signer.left.get()), (23, 22));
        assert_eq!(later.len(), 3);
        assert!(signer.waits.borrow().is_empty());
    });
}

#[test]
fn a_failed_signature_puts_back_every_delivery_of_the_message_at_once() {
    signing_test(1, (4, 4), JOB, async |signer, nodes| {
        signer.down.set(true);
        let addresses: Vec<String> = (0..20).map(|n| format!("a@d{n}.example.net")).collect();
        let addresses: Vec<&str> = addresses.iter().map(String::as_str).collect();
        accept_signed(&nodes[0], 1, &addresses).await;
        sleep(Duration::from_secs(10)).await;
        assert_eq!(signer.waits.borrow().len(), 20);
        let calls = signer.calls.borrow().len();
        assert!(calls <= 4, "{calls} calls");
        signer.down.set(false);
        sent(&signer, 20).await;
        assert!(signer.calls.borrow().len() <= calls + 1);
    });
}

#[test]
fn a_busy_key_server_is_asked_again_soon() {
    signing_test(1, (8, 2), JOB, async |signer, nodes| {
        signer.job.set(Duration::from_millis(200));
        let ids = accept_many(&nodes[0], 1, 60).await;
        sent(&signer, 60).await;
        each_once(&signer, &ids);
        assert!(signer.refused.get() > 0);
        assert!(signer.waits.borrow().is_empty());
        assert_eq!(nodes[0].sched().signing_stats().given_up, 0);
        let calls = signer.calls.borrow().len();
        assert!(calls < 60 * 25, "{calls} calls for 60 messages");
    });
}

#[test]
fn a_key_server_that_stays_busy_does_not_hold_mail_past_the_limit() {
    signing_test(2, (4, 0), JOB, async |signer, nodes| {
        let mut ids = accept_many(&nodes[0], 1, 6).await;
        ids.extend(accept_many(&nodes[1], 2, 6).await);
        let accepted = now();
        sleep(SIGNING_WAIT.saturating_sub(Duration::from_secs(1))).await;
        assert!(signer.waits.borrow().is_empty());
        while signer.waits.borrow().len() < ids.len() {
            sleep(Duration::from_millis(10)).await;
            let waited = now().saturating_duration_since(accepted);
            assert!(
                waited < SIGNING_WAIT + Duration::from_secs(1),
                "waited {waited:?}"
            );
        }
        for &wait in &*signer.waits.borrow() {
            assert!((5_000..7_500).contains(&wait), "again after {wait}");
        }
        let stats = nodes[0].sched().signing_stats();
        assert_eq!((stats.held, stats.waiting, stats.given_up), (0, 0, 12));
        assert!(signer.sent.borrow().is_empty());
        assert_eq!(nodes[0].spool().messages_of(1).len(), 6);
        assert_eq!(nodes[1].spool().messages_of(2).len(), 6);
    });
}

#[test]
fn a_wait_for_a_signature_ends_after_its_limit() {
    signing_test(1, (1, 1), JOB, async |signer, nodes| {
        signer.job.set(Duration::from_secs(25));
        let ids = accept_many(&nodes[0], 1, 6).await;
        let accepted = now();
        while signer.waits.borrow().len() < 3 {
            sleep(Duration::from_millis(10)).await;
        }
        let waited = now().saturating_duration_since(accepted);
        assert!(
            waited < SIGNING_WAIT + Duration::from_millis(100),
            "waited {waited:?}"
        );
        assert_eq!(nodes[0].sched().signing_stats().given_up, 3);
        for &wait in &*signer.waits.borrow() {
            assert!((5_000..7_500).contains(&wait), "again after {wait}");
        }
        assert_eq!(nodes[0].spool().messages_of(1).len(), 4);
        signer.job.set(JOB);
        sent(&signer, 6).await;
        each_once(&signer, &ids);
    });
}

#[test]
fn mail_waits_apart_while_the_key_server_is_away_and_is_sent_once_after() {
    signing_test(2, (4, 4), JOB, async |signer, nodes| {
        signer.down.set(true);
        let ids = accept_many(&nodes[0], 1, 40).await;
        sleep(Duration::from_secs(100)).await;
        let calls = signer.calls.borrow().len();
        assert!((80..=40 * 4).contains(&calls), "{calls} calls");
        let waits: BTreeSet<u64> = signer.waits.borrow().iter().copied().collect();
        assert!(waits.len() > 30, "{waits:?}");
        assert!(waits.first() >= Some(&KEYS_WAIT) && waits.last() < Some(&(KEYS_WAIT * 3 / 2)));
        assert_eq!(nodes[0].spool().messages_of(1).len(), 40);
        signer.down.set(false);
        sent(&signer, 40).await;
        each_once(&signer, &ids);
    });
}

#[test]
fn stopping_does_not_wait_for_signatures_and_keeps_the_mail() {
    signing_test(1, (2, 2), JOB, async |signer, nodes| {
        signer.job.set(Duration::from_secs(3600));
        accept_many(&nodes[0], 1, 30).await;
        while nodes[0].sched().signing_stats().waiting < 28 {
            sleep(Duration::from_millis(1)).await;
        }
        let start = now();
        nodes[0].sched().drain().await;
        assert!(now().saturating_duration_since(start) < Duration::from_secs(1));
        let stats = nodes[0].sched().signing_stats();
        assert_eq!((stats.held, stats.waiting), (0, 0));
        assert_eq!(nodes[0].spool().messages_of(1).len(), 30);
        assert!(signer.sent.borrow().is_empty());
    });
}

#[test]
fn a_deleted_tenant_leaves_the_line_and_others_go_on() {
    signing_test(1, (2, 2), JOB, async |signer, nodes| {
        signer.job.set(Duration::from_millis(500));
        accept_many(&nodes[0], 1, 30).await;
        accept_many(&nodes[0], 2, 10).await;
        nodes[0].delete_tenant(1).await.expect("delete");
        let calls = |tenant| {
            signer
                .calls
                .borrow()
                .iter()
                .filter(|c| c.0 == tenant)
                .count()
        };
        let before = calls(1);
        assert!(before < 25, "{before} signed before the deletion");
        sent(&signer, 10).await;
        while signer.sent.borrow().iter().filter(|s| s.1 == 2).count() < 10 {
            sleep(Duration::from_millis(10)).await;
        }
        sleep(Duration::from_mins(2)).await;
        assert_eq!(calls(1), before);
        let stats = nodes[0].sched().signing_stats();
        assert_eq!((stats.held, stats.waiting), (0, 0));
    });
}

#[test]
fn a_full_signing_load_leaves_room_for_a_new_domain_key() {
    let signer = Signer::install(0, 0, JOB);
    let driver = Rc::new(SimDriver::with_disk(62, Config::default(), created(62)));
    let cluster = started_with_keys(&driver, 2);
    let nodes = cluster.nodes.clone();
    cluster.run(async move {
        timeout(Duration::from_mins(5), async {
            keys_listening().await;
            ready(&nodes).await;
            signing_keys(&nodes, &[1, 2, 3]).await;
            assert_eq!(nodes[0].sched().signing_stats().places, 3);
            let mut feeds = Vec::new();
            for (node, tenant) in nodes.iter().zip([1, 2]) {
                let node = node.clone();
                feeds.push(spawn(async move { accept_many(&node, tenant, 100).await }));
            }
            let control = nodes.iter().find(|n| n.controls()).expect("control core");
            let mut made = 0;
            while signer.sent.borrow().len() < 150 {
                let selector = format!("n{made}");
                control
                    .dkim_new(3, DkimAlg::Ed25519Sha256, "example.org", &selector)
                    .await
                    .expect("a key under load");
                made += 1;
            }
            assert!(made > 3, "{made} keys made under load");
            let mut ids = Vec::new();
            for feed in feeds {
                ids.extend(feed.await);
            }
            sent(&signer, 200).await;
            each_once(&signer, &ids);
            assert!(signer.waits.borrow().is_empty());
            assert_eq!(nodes[0].sched().signing_stats().places, 4);
            assert!(nodes[0].sched().signing_stats().waited > 0);
        })
        .await
        .expect("signing test in time");
    });
    cluster.stop();
    Signer::remove();
}
