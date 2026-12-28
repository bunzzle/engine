use std::pin::pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Wake, Waker};
use std::time::Duration;

use rt::sim::{Config, SimDriver};
use rt::{sleep, spawn, timeout};
use sched::{
    EventKind, Inbound, KIND_EVENT, KIND_SEARCH, KIND_SUPPRESS, Keys, Node, Reason, Refusal,
    ReportBlock, ReportKind, ReportOutcome,
};
use spool::MessageId;

use super::index::{
    Cluster, ForgetfulToy, Idle, accept_listed, answering, created, every_event, owned_shard,
    ready, started, started_with_core_keys, started_with_forgetful_keys,
};

fn setup(seed: u64) -> (Rc<SimDriver>, Cluster) {
    let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
    let cluster = started(&driver, 2);
    (driver, cluster)
}

async fn source(node: &Node<Idle>, addresses: &[&str]) -> MessageId {
    let shard = owned_shard(node).await;
    let id = accept_listed(node, shard, addresses, u64::MAX / 2).await.0;
    for _ in 0..2_000 {
        if node.spool().tenant(id).is_none() {
            return id;
        }
        sleep(Duration::from_millis(50)).await;
    }
    panic!("message {id:?} never became final");
}

fn block(address: &str, status: (u8, u16, u16), diagnostic: &str) -> ReportBlock {
    ReportBlock {
        address: Some(address.to_owned()),
        status,
        diagnostic: diagnostic.to_owned(),
    }
}

fn inbound(message: MessageId, kind: ReportKind, blocks: Vec<ReportBlock>) -> Inbound {
    Inbound {
        tenant: 1,
        generation: 1,
        message,
        recipient: 0,
        kind,
        blocks,
    }
}

async fn reports(node: &Node<Idle>, message: MessageId, kind: EventKind) -> Vec<sched::EventRead> {
    every_event(node)
        .await
        .into_iter()
        .filter(|read| read.event.message == message && read.event.kind == kind)
        .collect()
}

#[test]
fn single_match_writes_an_event_and_suppression() {
    let (_, cluster) = setup(100);
    let nodes = cluster.nodes.clone();
    cluster.run(async move {
        ready(&nodes).await;
        answering(&nodes);
        let id = source(&nodes[0], &["User@Example.ORG"]).await;
        let report = inbound(
            id,
            ReportKind::Bounce,
            vec![
                block("member@example.net", (5, 4, 4), "wrong block"),
                block("user@example.org", (5, 1, 1), "550 mailbox gone"),
            ],
        );
        assert_eq!(nodes[1].report(report).await, Ok(ReportOutcome::Written(1)));
        let events = reports(&nodes[0], id, EventKind::Bounced).await;
        assert_eq!(events.len(), 1);
        let body = events[0].body.as_ref().expect("body");
        assert_eq!(body.address, b"User@Example.ORG");
        assert_eq!(body.reply, b"550 mailbox gone");
        assert_eq!((body.attempts, body.class), (0, 0));
        let suppression = nodes[0]
            .suppressions()
            .get(1, "user@example.org")
            .await
            .expect("get")
            .expect("suppression");
        assert_eq!(suppression.reason, Reason::Bounce);
    });
    cluster.stop();
}

#[test]
fn a_report_before_the_delivery_is_recorded_is_asked_for_again() {
    let (_, cluster) = setup(119);
    let nodes = cluster.nodes.clone();
    cluster.run(async move {
        ready(&nodes).await;
        let shard = owned_shard(&nodes[0]).await;
        let addresses = ["one@example.org", "two@example.org"];
        let id = accept_listed(&nodes[0], shard, &addresses, u64::MAX / 2)
            .await
            .0;
        let gone = |recipient: u32, address| Inbound {
            recipient,
            ..inbound(
                id,
                ReportKind::Bounce,
                vec![block(address, (5, 1, 1), "gone")],
            )
        };
        for recipient in [0, crypto::ANY] {
            let early = nodes[1].report(gone(recipient, addresses[0])).await;
            assert_eq!(early, Err(Refusal::Busy), "{recipient}");
        }
        assert!(Refusal::Busy.temporary());
        answering(&nodes);
        while nodes[0].spool().tenant(id).is_some() {
            sleep(Duration::from_millis(50)).await;
        }
        for recipient in [0, 1] {
            let address = addresses[recipient as usize];
            let again = nodes[1].report(gone(recipient, address)).await;
            assert_eq!(again, Ok(ReportOutcome::Written(1)));
            let found = nodes[0].suppressions().get(1, address).await;
            assert!(found.expect("get").is_some(), "{address}");
        }
        let unknown = nodes[1].report(gone(7, addresses[0])).await;
        assert_eq!(unknown, Ok(ReportOutcome::Unmatched));
    });
    cluster.stop();
}

async fn record_count(node: &Node<Idle>, kind: u8) -> usize {
    let changes = node.spool().changes();
    let mut count = 0;
    for (owner, partition) in changes.partitions(kind).await.expect("partitions") {
        count += changes
            .scan(owner, (kind, partition), [0; 20]..[0xff; 20], usize::MAX)
            .await
            .expect("scan")
            .len();
    }
    count
}

#[test]
fn a_bounce_writes_no_records_when_the_tenant_is_forgotten_during_the_first_search() {
    bounce_forgotten_during_search(1, None);
}

#[test]
fn a_bounce_writes_no_records_when_the_tenant_is_forgotten_during_search() {
    bounce_forgotten_during_search(2, Some(Reason::Bounce));
}

fn bounce_forgotten_during_search(search: u32, expected_suppression: Option<Reason>) {
    let seed = 101;
    let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
    let keys = Rc::new(ForgetfulToy::default());
    let cluster = started_with_forgetful_keys(&driver, keys.clone());
    let nodes = cluster.nodes.clone();
    cluster.run(async move {
        timeout(Duration::from_secs(120), async {
            ready(&nodes).await;
            answering(&nodes);
            let node = &nodes[0];
            let address = "user@example.org";
            let id = source(node, &[address]).await;
            let events = record_count(node, KIND_EVENT).await;
            let searches = record_count(node, KIND_SEARCH).await;
            assert!(events > 0 && searches > 0);
            assert_eq!(record_count(node, KIND_SUPPRESS).await, 0);

            let report = inbound(
                id,
                ReportKind::Bounce,
                vec![block(address, (5, 1, 1), "550 mailbox gone")],
            );
            keys.forget_on_search(search);
            assert_eq!(node.report(report).await, Err(Refusal::Tenant));
            assert!(keys.forgotten(1, 1));
            assert_eq!(record_count(node, KIND_EVENT).await, events);
            assert_eq!(record_count(node, KIND_SEARCH).await, searches);
            let suppression = node.suppressions().get(1, address).await.expect("get");
            assert_eq!(suppression.map(|entry| entry.reason), expected_suppression);
            assert_eq!(
                record_count(node, KIND_SUPPRESS).await,
                usize::from(expected_suppression.is_some())
            );
        })
        .await
        .expect("forgotten tenant report test in time");
    });
    cluster.stop();
}

#[test]
fn an_any_report_refuses_a_tenant_forgotten_during_lookup() {
    bounce_forgotten_during_lookup(crypto::ANY);
}

#[test]
fn a_single_recipient_report_refuses_a_tenant_forgotten_during_lookup() {
    bounce_forgotten_during_lookup(0);
}

fn bounce_forgotten_during_lookup(recipient: u32) {
    let seed = 101;
    let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
    let keys = Rc::new(ForgetfulToy::default());
    let cluster = started_with_forgetful_keys(&driver, keys.clone());
    let nodes = cluster.nodes.clone();
    cluster.run(async move {
        timeout(Duration::from_secs(120), async {
            ready(&nodes).await;
            answering(&nodes);
            let node = &nodes[0];
            let address = "user@example.org";
            let id = source(node, &[address]).await;
            let mut report = inbound(
                id,
                ReportKind::Bounce,
                vec![block(address, (5, 1, 1), "550 mailbox gone")],
            );
            report.recipient = recipient;
            assert!(!keys.forgotten(1, 1));
            keys.forget_on_unwrap();
            let result = node.report(report).await;
            assert!(keys.forgotten(1, 1));
            assert_eq!(result, Err(Refusal::Tenant));
        })
        .await
        .expect("forgotten tenant report lookup test in time");
    });
    cluster.stop();
}

#[test]
fn bounce_suppression_is_refused_when_the_tenant_is_forgotten_during_hashing() {
    suppression_forgotten_during_key_read(ReportKind::Bounce, 1);
}

#[test]
fn complaint_suppression_is_refused_when_the_tenant_is_forgotten_before_sealing() {
    suppression_forgotten_during_key_read(ReportKind::Complaint, 2);
}

fn suppression_forgotten_during_key_read(kind: ReportKind, read: u32) {
    let seed = 102;
    let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
    let keys = Rc::new(ForgetfulToy::default());
    let cluster = started_with_forgetful_keys(&driver, keys.clone());
    let nodes = cluster.nodes.clone();
    cluster.run(async move {
        timeout(Duration::from_secs(30), async {
            ready(&nodes).await;
            let node = &nodes[0];
            let suppressions = node.suppressions();
            let address = "user@example.org";
            assert_eq!(record_count(node, KIND_SUPPRESS).await, 0);

            keys.forget_on_ready(read);
            let result = match kind {
                ReportKind::Bounce => suppressions.bounce(1, 1, address).await,
                ReportKind::Complaint => suppressions.complain(1, 1, address).await,
            };
            assert!(keys.forgotten(1, 1));
            assert_eq!(record_count(node, KIND_SUPPRESS).await, 0);
            assert_eq!(result, Err(Refusal::Tenant));
        })
        .await
        .expect("forgotten tenant suppression test in time");
    });
    cluster.stop();
}

#[test]
fn suppression_list_refuses_a_tenant_forgotten_during_key_read() {
    suppression_list(Some(ForgetWhileListing::ReadingKeys));
}

#[test]
fn suppression_list_refuses_a_tenant_forgotten_during_scan() {
    suppression_list(Some(ForgetWhileListing::Scanning));
}

#[test]
fn suppression_list_refuses_a_tenant_forgotten_during_a_worker_scan() {
    let seed = 103;
    let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
    let caller_keys = Rc::new(ForgetfulToy::default());
    let worker_keys = Rc::new(ForgetfulToy::default());
    let cluster = started_with_core_keys(&driver, vec![caller_keys.clone(), worker_keys.clone()]);
    let nodes = cluster.nodes.clone();
    cluster.run(async move {
        timeout(Duration::from_secs(30), async {
            ready(&nodes).await;
            let suppressions = nodes[0].suppressions();
            let address = "user@example.org";
            let hash = suppressions.hash(1, 1, address).await.expect("hash");
            let shard = suppressions.owner(1, &hash);
            assert!(nodes[1].spool().shards().contains(&shard));
            suppressions
                .add(1, address, Reason::Manual, None)
                .await
                .expect("add suppression");

            let mut read = worker_keys.notify_on_key_read();
            let forget = spawn({
                let worker_keys = worker_keys.clone();
                async move {
                    let (tenant, generation) = read.recv().await.expect("worker key read");
                    worker_keys.forget(tenant, generation);
                }
            });
            let result = suppressions.list(1, None, 10).await;
            forget.await;
            assert!(worker_keys.forgotten(1, 1));
            assert!(!caller_keys.forgotten(1, 1));
            assert_eq!(result, Err(Refusal::Tenant));
        })
        .await
        .expect("suppression list worker scan test in time");
    });
    cluster.stop();
}

#[test]
fn suppression_list_refuses_a_tenant_forgotten_after_the_reply_is_queued() {
    struct ReplyQueued(rt::Sender<()>);

    impl Wake for ReplyQueued {
        fn wake(self: Arc<Self>) {
            let _ = self.0.send(());
        }
    }

    let seed = 104;
    let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
    let keys = Rc::new(ForgetfulToy::default());
    let cluster = started_with_forgetful_keys(&driver, keys.clone());
    let nodes = cluster.nodes.clone();
    cluster.run(async move {
        timeout(Duration::from_secs(30), async {
            ready(&nodes).await;
            let suppressions = nodes[0].suppressions();
            suppressions
                .add(1, "user@example.org", Reason::Manual, None)
                .await
                .expect("add suppression");

            let (notify, mut reply_queued) = rt::channel();
            let waker = Waker::from(Arc::new(ReplyQueued(notify)));
            let mut list = pin!(suppressions.list(1, None, 10));
            assert!(
                list.as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            reply_queued.recv().await.expect("list reply queued");

            keys.forget(1, 1);
            assert_eq!(list.await, Err(Refusal::Tenant));
        })
        .await
        .expect("suppression list reply test in time");
    });
    cluster.stop();
}

#[test]
fn suppression_list_returns_addresses_for_a_live_tenant() {
    suppression_list(None);
}

enum ForgetWhileListing {
    ReadingKeys,
    Scanning,
}

fn suppression_list(forget: Option<ForgetWhileListing>) {
    let seed = 103;
    let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), created(seed)));
    let keys = Rc::new(ForgetfulToy::default());
    let cluster = started_with_forgetful_keys(&driver, keys.clone());
    let nodes = cluster.nodes.clone();
    cluster.run(async move {
        timeout(Duration::from_secs(30), async {
            ready(&nodes).await;
            let suppressions = nodes[0].suppressions();
            let address = "user@example.org";
            suppressions
                .add(1, address, Reason::Manual, None)
                .await
                .expect("add suppression");

            match forget {
                Some(ForgetWhileListing::ReadingKeys) => keys.forget_on_ready(1),
                Some(ForgetWhileListing::Scanning) => {
                    let mut read = keys.notify_on_key_read();
                    let keys = keys.clone();
                    drop(spawn(async move {
                        let (tenant, generation) = timeout(Duration::from_secs(30), read.recv())
                            .await
                            .expect("key read in time")
                            .expect("key read");
                        keys.forget(tenant, generation);
                    }));
                }
                None => {}
            }

            let result = suppressions.list(1, None, 10).await;
            assert_eq!(keys.forgotten(1, 1), forget.is_some());
            if forget.is_some() {
                assert_eq!(result, Err(Refusal::Tenant));
            } else {
                let page = result.expect("list suppressions");
                assert_eq!(page.listed.len(), 1);
                assert_eq!(page.listed[0].address, address);
            }
        })
        .await
        .expect("suppression list test in time");
    });
    cluster.stop();
}

#[test]
fn an_identical_report_is_duplicate_after_a_restart() {
    let (driver, cluster) = setup(110);
    let nodes = cluster.nodes.clone();
    let report = cluster.run(async move {
        ready(&nodes).await;
        answering(&nodes);
        let id = source(&nodes[0], &["duplicate@example.org"]).await;
        let report = inbound(
            id,
            ReportKind::Bounce,
            vec![block("duplicate@example.org", (5, 1, 1), "gone")],
        );
        assert_eq!(
            nodes[0].report(report.clone()).await,
            Ok(ReportOutcome::Written(1))
        );
        assert_eq!(reports(&nodes[0], id, EventKind::Bounced).await.len(), 1);
        report
    });
    drop(cluster);
    let restarted_driver = Rc::new(SimDriver::with_disk(111, Config::default(), driver.crash()));
    let restarted = started(&restarted_driver, 2);
    let nodes = restarted.nodes.clone();
    restarted.run(async move {
        ready(&nodes).await;
        answering(&nodes);
        assert_eq!(
            nodes[1].report(report.clone()).await,
            Ok(ReportOutcome::Duplicate)
        );
        assert_eq!(
            reports(&nodes[0], report.message, EventKind::Bounced)
                .await
                .len(),
            1
        );
    });
    restarted.stop();
}

#[test]
fn concurrent_identical_reports_write_one_event() {
    let (_, cluster) = setup(120);
    let nodes = cluster.nodes.clone();
    cluster.run(async move {
        ready(&nodes).await;
        answering(&nodes);
        let id = source(&nodes[0], &["concurrent@example.org"]).await;
        let report = inbound(
            id,
            ReportKind::Bounce,
            vec![block("concurrent@example.org", (5, 1, 1), "gone")],
        );
        let first = spawn({
            let node = nodes[0].clone();
            let report = report.clone();
            async move { node.report(report).await }
        });
        let second = spawn({
            let node = nodes[0].clone();
            async move { node.report(report).await }
        });
        let outcomes = [first.await.expect("first"), second.await.expect("second")];
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| **outcome == ReportOutcome::Written(1))
                .count(),
            1
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|outcome| **outcome == ReportOutcome::Duplicate)
                .count(),
            1
        );
        assert_eq!(reports(&nodes[0], id, EventKind::Bounced).await.len(), 1);
    });
    cluster.stop();
}

#[test]
fn a_non_listed_bounce_status_writes_only_an_event() {
    let (_, cluster) = setup(130);
    let nodes = cluster.nodes.clone();
    cluster.run(async move {
        ready(&nodes).await;
        answering(&nodes);
        let id = source(&nodes[0], &["status@example.org"]).await;
        let report = inbound(
            id,
            ReportKind::Bounce,
            vec![block("status@example.org", (5, 4, 4), "550 other")],
        );
        assert_eq!(nodes[0].report(report).await, Ok(ReportOutcome::Written(1)));
        assert_eq!(reports(&nodes[0], id, EventKind::Bounced).await.len(), 1);
        assert_eq!(
            nodes[0]
                .suppressions()
                .get(1, "status@example.org")
                .await
                .expect("get"),
            None
        );
    });
    cluster.stop();
}

#[test]
fn a_list_member_report_does_not_suppress() {
    let (_, cluster) = setup(140);
    let nodes = cluster.nodes.clone();
    cluster.run(async move {
        ready(&nodes).await;
        answering(&nodes);
        let id = source(&nodes[0], &["list@example.org"]).await;
        let report = inbound(
            id,
            ReportKind::Bounce,
            vec![block("member@example.net", (5, 1, 1), "member gone")],
        );
        assert_eq!(nodes[0].report(report).await, Ok(ReportOutcome::Written(1)));
        assert_eq!(reports(&nodes[0], id, EventKind::Bounced).await.len(), 1);
        for address in ["list@example.org", "member@example.net"] {
            assert_eq!(
                nodes[0].suppressions().get(1, address).await.expect("get"),
                None
            );
        }
    });
    cluster.stop();
}

#[test]
fn any_reports_write_events_without_suppressions() {
    let (_, cluster) = setup(150);
    let nodes = cluster.nodes.clone();
    cluster.run(async move {
        ready(&nodes).await;
        answering(&nodes);
        let addresses = ["first@example.org", "second@example.org"];
        let id = source(&nodes[0], &addresses).await;
        let mut report = inbound(
            id,
            ReportKind::Bounce,
            addresses
                .iter()
                .map(|address| block(address, (5, 1, 1), "gone"))
                .collect(),
        );
        report.recipient = crypto::ANY;
        assert_eq!(nodes[1].report(report).await, Ok(ReportOutcome::Written(2)));
        assert_eq!(reports(&nodes[0], id, EventKind::Bounced).await.len(), 2);
        for address in addresses {
            assert_eq!(
                nodes[0].suppressions().get(1, address).await.expect("get"),
                None
            );
        }
    });
    cluster.stop();
}

#[test]
fn separate_any_reports_write_an_event_for_each_recipient() {
    let (_, cluster) = setup(180);
    let nodes = cluster.nodes.clone();
    cluster
        .run(async move {
            timeout(Duration::from_secs(180), async {
                ready(&nodes).await;
                answering(&nodes);
                let addresses = ["first@example.org", "second@example.org"];
                let id = source(&nodes[0], &addresses).await;
                for address in addresses {
                    let mut report = inbound(
                        id,
                        ReportKind::Bounce,
                        vec![block(address, (5, 1, 1), "gone")],
                    );
                    report.recipient = crypto::ANY;
                    assert_eq!(nodes[1].report(report).await, Ok(ReportOutcome::Written(1)));
                }
                let events = reports(&nodes[0], id, EventKind::Bounced).await;
                let mut written: Vec<_> = events
                    .iter()
                    .map(|event| event.body.as_ref().expect("body").address.as_slice())
                    .collect();
                written.sort_unstable();
                assert_eq!(written, addresses.map(str::as_bytes));
            })
            .await
        })
        .expect("report test timed out");
    cluster.stop();
}

#[test]
fn reports_find_a_duplicate_on_a_later_page() {
    let (_, cluster) = setup(190);
    let nodes = cluster.nodes.clone();
    cluster
        .run(async move {
            timeout(Duration::from_mins(20), async {
                ready(&nodes).await;
                answering(&nodes);
                let address = "shared@example.org";
                let node = &nodes[0];
                let shard = owned_shard(node).await;
                let mut ids = Vec::new();
                for _ in 0..101 {
                    let (id, _) = accept_listed(node, shard, &[address], u64::MAX / 2).await;
                    ids.push(id);
                }
                for _ in 0..20_000 {
                    if ids.iter().all(|&id| node.spool().tenant(id).is_none()) {
                        break;
                    }
                    sleep(Duration::from_millis(50)).await;
                }
                let pending = ids
                    .iter()
                    .filter(|&&id| node.spool().tenant(id).is_some())
                    .count();
                assert_eq!(pending, 0, "messages still pending");
                let first = ids[0];
                let last = *ids.last().expect("last message");
                let report = |id| {
                    let mut report = inbound(
                        id,
                        ReportKind::Bounce,
                        vec![block(address, (5, 1, 1), "gone")],
                    );
                    report.recipient = crypto::ANY;
                    report
                };
                for id in [first, last] {
                    assert_eq!(
                        nodes[1].report(report(id)).await,
                        Ok(ReportOutcome::Written(1))
                    );
                }
                assert_eq!(
                    nodes[1].report(report(last)).await,
                    Ok(ReportOutcome::Duplicate)
                );
                for id in [first, last] {
                    assert_eq!(reports(&nodes[0], id, EventKind::Bounced).await.len(), 1);
                }
            })
            .await
        })
        .expect("report test timed out");
    cluster.stop();
}

#[test]
fn an_any_report_for_another_messages_recipient_is_unmatched() {
    let (_, cluster) = setup(200);
    let nodes = cluster.nodes.clone();
    cluster
        .run(async move {
            timeout(Duration::from_secs(180), async {
                ready(&nodes).await;
                answering(&nodes);
                let id = source(&nodes[0], &["original@example.org"]).await;
                let address = "other@example.org";
                let other = source(&nodes[0], &[address]).await;
                let mut report = inbound(
                    id,
                    ReportKind::Bounce,
                    vec![block(address, (5, 1, 1), "gone")],
                );
                report.recipient = crypto::ANY;
                assert_eq!(nodes[1].report(report).await, Ok(ReportOutcome::Unmatched));
                assert_eq!(
                    reports(&nodes[0], id, EventKind::Bounced).await,
                    [] as [sched::EventRead; 0]
                );
                assert_eq!(
                    reports(&nodes[0], other, EventKind::Bounced).await,
                    [] as [sched::EventRead; 0]
                );
                assert_eq!(
                    nodes[0].suppressions().get(1, address).await.expect("get"),
                    None
                );
            })
            .await
        })
        .expect("report test timed out");
    cluster.stop();
}

#[test]
fn complaints_replace_only_bounce_entries() {
    let (_, cluster) = setup(160);
    let nodes = cluster.nodes.clone();
    cluster.run(async move {
        ready(&nodes).await;
        answering(&nodes);
        let address = "complaint@example.org";
        let first = source(&nodes[0], &[address]).await;
        let second = source(&nodes[0], &[address]).await;
        let lists = nodes[0].suppressions();
        lists
            .add(1, address, Reason::Bounce, None)
            .await
            .expect("bounce");
        let report = |message| {
            inbound(
                message,
                ReportKind::Complaint,
                vec![block(address, (0, 0, 0), "")],
            )
        };
        assert_eq!(
            nodes[0].report(report(first)).await,
            Ok(ReportOutcome::Written(1))
        );
        assert_eq!(
            lists.get(1, address).await.expect("get").map(|s| s.reason),
            Some(Reason::Complaint)
        );
        lists
            .add(1, address, Reason::Unsubscribe, None)
            .await
            .expect("unsubscribe");
        assert_eq!(
            nodes[0].report(report(second)).await,
            Ok(ReportOutcome::Written(1))
        );
        assert_eq!(
            lists.get(1, address).await.expect("get").map(|s| s.reason),
            Some(Reason::Unsubscribe)
        );
        assert_eq!(
            reports(&nodes[0], first, EventKind::Complained).await.len(),
            1
        );
        assert_eq!(
            reports(&nodes[0], second, EventKind::Complained)
                .await
                .len(),
            1
        );
    });
    cluster.stop();
}

#[test]
fn another_tenant_with_the_same_message_id_is_unmatched() {
    let (_, cluster) = setup(170);
    let nodes = cluster.nodes.clone();
    cluster.run(async move {
        ready(&nodes).await;
        answering(&nodes);
        let id = source(&nodes[0], &["tenant@example.org"]).await;
        let mut report = inbound(
            id,
            ReportKind::Bounce,
            vec![block("tenant@example.org", (5, 1, 1), "gone")],
        );
        report.tenant = 2;
        assert_eq!(nodes[1].report(report).await, Ok(ReportOutcome::Unmatched));
        assert_eq!(reports(&nodes[0], id, EventKind::Bounced).await.len(), 0);
    });
    cluster.stop();
}
