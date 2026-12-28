use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

use admin::Request::{KeyRevoke, PoolSet, Status, TenantSuspend};
use admin::{Code as Reply, PoolSpec, Request};
use control::{HookState, Object, State};
use crypto::{Code, Lock, Secret};
use keys::{KeyExport, Vault, set_recovery};
use node::backup::{
    HEAD, Head, Kind, Numbers, Part, Parts, Records, Sealer, Unusable, decode_objects,
    decode_suppressions, encode_objects,
};
use rt::sim::{Disk, SimDriver};
use rt::{Runtime, sleep, spawn};
use sched::Raw;

use crate::boot::{
    ADMIN, API, CORES, KEYS, Keeping, UID, WAIT, ask, booted_with, config_with, created, delete,
    dns_up, exchange, post, recipient, sender, serving, settled, stopped, tenant, tenant_is,
};

pub(crate) const DIR: &str = "/backup";

pub(crate) fn extra(dir: &str) -> String {
    format!("[admin]\nsocket = \"{ADMIN}\"\n[backup]\ndir = \"{dir}\"\n")
}

pub(crate) fn code() -> (Code, Lock) {
    let code = Code::random().expect("code");
    let lock = code.lock().expect("lock");
    (code, lock)
}

pub(crate) fn pool() -> Request {
    PoolSet(PoolSpec {
        id: 1,
        addresses: vec![("192.0.2.1".parse().expect("ip"), 1)],
    })
}

pub(crate) fn bytes(disk: &Disk, kind: Kind) -> Vec<u8> {
    let path = Path::new(DIR).join(kind.name());
    disk.contents(&path).expect("file").to_vec()
}

type Opened = (Head, Vec<(Part, Vec<u8>)>);

fn parts(bytes: &[u8], kind: Kind, code: &Code) -> Result<Opened, Unusable> {
    let lock = code.lock().expect("lock");
    let (head, mut parts) = Parts::open(bytes, bytes.len() as u64, kind, &lock)?;
    let mut found = Vec::new();
    while let Some((part, sealed)) = parts.part()? {
        found.push((part, part.open(code, &sealed)?.to_vec()));
    }
    Ok((head, found))
}

pub(crate) struct Backup {
    pub(crate) head: Head,
    pub(crate) numbers: Numbers,
    pub(crate) objects: Vec<Object>,
    pub(crate) suppressions: Vec<Raw>,
    pub(crate) keys: KeyExport,
}

pub(crate) fn backup(bytes: &[u8], code: &Code) -> Backup {
    let lock = code.lock().expect("lock");
    let kind = Kind::Backup;
    let (head, mut parts) = Parts::open(bytes, bytes.len() as u64, kind, &lock).expect("open");
    let (mut numbers, mut objects, mut suppressions) = (None, Vec::new(), Vec::new());
    let mut keys: Option<KeyExport> = None;
    while let Some((part, sealed)) = parts.part().expect("part") {
        if part == Part::Keys {
            let page = KeyExport::open(code, &sealed).expect("keys");
            match &mut keys {
                Some(keys) => keys.tenants.extend(page.tenants),
                None => keys = Some(page),
            }
            continue;
        }
        let clear = part.open(code, &sealed).expect("clear");
        match part {
            Part::Numbers => numbers = Numbers::decode(&clear),
            Part::Objects => objects.extend(decode_objects(&clear).expect("objects")),
            Part::Suppressions => {
                suppressions.extend(decode_suppressions(&clear).expect("suppressions"));
            }
            _ => panic!("{part:?} in a backup"),
        }
    }
    Backup {
        head,
        numbers: numbers.expect("numbers"),
        objects,
        suppressions,
        keys: keys.expect("keys"),
    }
}

fn records(bytes: &[u8], code: &Code) -> (Head, Records) {
    let (head, parts) = parts(bytes, Kind::Records, code).expect("records");
    let mut records = Records::default();
    for (part, clear) in parts {
        records.add(part, &clear).expect("a records part");
    }
    (head, records)
}

async fn status() -> Vec<String> {
    let (code, text) = ask(Status).await;
    assert_eq!(code, Reply::Ok);
    text.lines().skip(3).map(str::to_owned).collect()
}

fn time_of(text: &str, line: &str) -> u64 {
    let time = text
        .lines()
        .find_map(|l| l.strip_prefix(line))
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("no {line} in {text}"));
    http::parse_rfc3339(time.as_bytes()).expect("time")
}

async fn hook(secret: &str) {
    let body = r#"{"url":"https://hooks.example.org/in"}"#;
    let request = format!(
        "POST /v1/webhooks HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\
         Authorization: Bearer {secret}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let reply = exchange(API, &request).await;
    assert!(reply.starts_with("HTTP/1.1 201 "), "{reply}");
}

pub(crate) async fn key(tenant: u32, hooks: bool) -> (u32, String) {
    let request = Request::KeyCreate {
        tenant,
        smtp: false,
        api: !hooks,
        hooks,
        pool: 0,
    };
    let (code, text) = ask(request).await;
    assert_eq!(code, Reply::Ok, "{text}");
    let words: Vec<&str> = text.split_whitespace().collect();
    (words[1].parse().expect("id"), words[3].to_owned())
}

#[test]
fn a_node_without_a_backup_section_makes_no_backup() {
    let driver = created(101);
    let plain = format!("[admin]\nsocket = \"{ADMIN}\"\n");
    let node = booted_with(&driver, config_with(7, &plain), CORES, || Keeping);
    node.machine.block_on(0, async move {
        drop(serving().await);
        assert_eq!(status().await, ["backup off"]);
        let refused = "the config has no [backup] section".to_owned();
        assert_eq!(ask(Request::Backup).await, (Reply::Refused, refused));
        assert_eq!(ask(pool()).await.0, Reply::Ok);
        assert_eq!(ask(tenant(5, &[1])).await.0, Reply::Ok);
        let (id, _) = key(5, false).await;
        let (code, text) = ask(KeyRevoke { tenant: 5, id }).await;
        assert_eq!((code, text.lines().count()), (Reply::Ok, 1), "{text}");
    });
    stopped(&driver, node);
}

#[test]
fn a_backup_needs_a_recovery_code_and_a_private_directory() {
    let driver = created(102);
    let node = booted_with(&driver, config_with(7, &extra(DIR)), CORES, || Keeping);
    node.machine.block_on(0, async move {
        drop(serving().await);
        assert_eq!(status().await, ["backup never", "records never"]);
        let (code, text) = ask(Request::Backup).await;
        assert_eq!(code, Reply::Refused);
        assert!(text.contains("bunzzle keys recovery"), "{text}");
        assert_eq!(ask(pool()).await.0, Reply::Ok);
        assert_eq!(ask(tenant(5, &[1])).await.0, Reply::Ok);
        let (id, _) = key(5, false).await;
        let (code, text) = ask(KeyRevoke { tenant: 5, id }).await;
        assert_eq!(code, Reply::Ok);
        assert!(text.contains("\nwarning: the recovery records"), "{text}");
        assert_eq!(ask(TenantSuspend(5)).await.0, Reply::Ok);
        for _ in 0..2 {
            let (code, text) = ask(delete(5, None)).await;
            assert_eq!(code, Reply::Ok);
            assert!(text.contains("\nwarning: the recovery records"), "{text}");
        }
        assert_eq!(status().await, ["backup never", "records never"]);
        let (_, lock) = self::code();
        set_recovery(Path::new(KEYS), &lock).await.expect("set");
        assert_eq!(ask(Request::Backup).await.0, Reply::Ok);
        assert!(!status().await.contains(&"backup never".to_owned()));
    });
    stopped(&driver, node);

    let node = booted_with(&driver, config_with(7, &extra("/open")), CORES, || Keeping);
    node.machine.block_on(0, async move {
        drop(serving().await);
        assert_eq!(status().await, ["backup unreadable", "records unreadable"]);
        let refused = "/open must have mode 0700".to_owned();
        assert_eq!(ask(Request::Backup).await, (Reply::Refused, refused));
    });
    assert!(!driver.disk().exists(Path::new("/open/backup")));
    assert!(!driver.disk().exists(Path::new("/open/backup.next")));
    stopped(&driver, node);
}

fn check_backup(made: &Backup, hooks: u32) {
    assert_eq!((made.head.node, made.head.shards), (7, 8));
    let tenants: Vec<(u32, State)> = made
        .objects
        .iter()
        .filter_map(|object| match object {
            Object::Tenant(t) => Some((t.id, t.state)),
            _ => None,
        })
        .collect();
    let expected = [(5, State::Active), (6, State::Active), (7, State::Deleted)];
    assert_eq!(tenants, expected);
    let count = |kind| made.objects.iter().filter(|o| o.kind() == kind).count();
    assert_eq!(count(control::KIND_POOL), 1);
    assert_eq!(count(control::KIND_DKIM), 4);
    assert_eq!(count(control::KIND_DOMAIN), 2);
    assert_eq!(count(control::KIND_ACCESS), 3);
    let kept: Vec<_> = made
        .objects
        .iter()
        .filter_map(|object| match object {
            Object::Hook(h) => Some((h.tenant, &*h.url, h.state)),
            _ => None,
        })
        .collect();
    let url = "https://hooks.example.org/in";
    assert_eq!(kept, [(5, url, HookState::Active)]);
    assert_eq!(made.numbers.access_next, hooks + 2);
    assert!(made.numbers.sequence > 0 && made.numbers.boot > 0);
    assert!(made.keys.tenants.keys().eq(&[5, 6]));
    let of = |tenant: u32| {
        let prefix = tenant.to_be_bytes();
        let mine = made.suppressions.iter().filter(|r| r.key[..4] == prefix);
        mine.map(|r| r.key).collect::<BTreeSet<_>>().len()
    };
    assert_eq!((of(5), of(6)), (60, 2));
}

pub(crate) async fn filled() -> u32 {
    let zone = dns_up().await;
    assert_eq!(ask(pool()).await.0, Reply::Ok);
    let first = sender(&zone, 5, "example.org").await;
    let second = sender(&zone, 6, "example.net").await;
    for (id, secret, from, count) in [
        (5, &first, "ann@example.org", 60),
        (6, &second, "ann@example.net", 2),
    ] {
        let to: Vec<String> = (0..count).map(|n| recipient(id, n)).collect();
        let sent = post(secret, from, &to).await;
        assert!(sent.starts_with("HTTP/1.1 200 "), "{sent}");
        settled(id, count as usize).await;
    }
    let (hooks, token) = key(5, true).await;
    hook(&token).await;
    let (id, _) = key(5, false).await;
    assert_eq!(id, hooks + 1);
    let (_, text) = ask(KeyRevoke { tenant: 5, id }).await;
    assert_eq!(text.lines().count(), 1, "{text}");
    assert_eq!(ask(tenant(7, &[1])).await.0, Reply::Ok);
    assert_eq!(ask(TenantSuspend(7)).await.0, Reply::Ok);
    assert_eq!(ask(delete(7, None)).await.0, Reply::Ok);
    tenant_is(7, "deleted").await;
    hooks
}

#[test]
fn a_backup_holds_every_setting_and_the_records_follow_each_change() {
    let driver = created(103);
    let control = Rc::clone(&driver);
    let config = config_with(7, &extra(DIR));
    let node = booted_with(&driver, config, CORES, || Keeping);
    node.machine.block_on(0, async move {
        drop(serving().await);
        let (code, lock) = code();
        set_recovery(Path::new(KEYS), &lock).await.expect("set");
        let hooks = filled().await;

        let (reply, text) = ask(Request::Backup).await;
        assert_eq!(reply, Reply::Ok, "{text}");
        assert!(text.contains(" suppressions 62\n"), "{text}");
        let written = bytes(&control.crash(), Kind::Backup);
        assert!(text.contains(&format!(" bytes {} ", written.len())));
        let made = backup(&written, &code);
        assert_eq!(made.head.time, time_of(&text, "backup "));
        check_backup(&made, hooks);
        for clear in ["example.org", "example.net", "example.com", "hooks."] {
            let clear = clear.as_bytes();
            assert!(!written.windows(clear.len()).any(|w| w == clear));
        }

        let live = || {
            let (head, records) = records(&bytes(&control.crash(), Kind::Records), &code);
            let deleted: Vec<_> = records.deleted.into_iter().collect();
            (head.time, deleted, records.access)
        };
        let ids = |access: &BTreeMap<u32, [u8; 32]>| access.keys().copied().collect::<Vec<_>>();
        let (time, deleted, access) = live();
        assert!(time >= made.head.time);
        assert_eq!(time, time_of(&text, "records "));
        assert_eq!(deleted, [(7, 1)]);
        assert_eq!(ids(&access), [1, 2, hooks]);
        for object in &made.objects {
            if let Object::Access(a) = object {
                assert_eq!(access[&a.id], a.hash);
            }
        }

        sleep(Duration::from_secs(1)).await;
        let revoke = |tenant| KeyRevoke { tenant, id: hooks };
        assert_eq!(ask(revoke(6)).await.0, Reply::NotFound);
        assert_eq!(live().0, time);
        assert_eq!(ask(revoke(5)).await.0, Reply::Ok);
        let (later, _, access) = live();
        assert!(later > time);
        assert_eq!(ids(&access), [1, 2]);

        assert_eq!(ask(TenantSuspend(6)).await.0, Reply::Ok);
        let (reply, text) = ask(delete(6, Some("example.net"))).await;
        assert_eq!((reply, text.lines().count()), (Reply::Ok, 1), "{text}");
        let (_, deleted, access) = live();
        assert_eq!(deleted, [(6, 1), (7, 1)]);
        assert_eq!(ids(&access), [1]);
        assert_eq!(bytes(&control.crash(), Kind::Backup), written);

        let lines = status().await.join("\n");
        assert_eq!(time_of(&lines, "backup "), made.head.time);
        assert!(time_of(&lines, "records ") > later);
        tenant_is(6, "deleted").await;
        assert_eq!(ask(Request::Backup).await.0, Reply::Ok);
        let made = backup(&bytes(&control.crash(), Kind::Backup), &code);
        assert!(made.keys.tenants.keys().eq(&[5]));
        assert_eq!(made.suppressions.len(), 60);
        assert!(!made.objects.iter().any(|o| match o {
            Object::Access(a) => a.tenant == 6,
            Object::Dkim(d) => d.tenant == 6,
            _ => false,
        }));
    });
    stopped(&driver, node);
}

#[test]
fn a_backup_replaces_the_one_before_in_one_step_and_runs_alone() {
    let driver = created(104);
    let control: Rc<SimDriver> = Rc::clone(&driver);
    let node = booted_with(&driver, config_with(7, &extra(DIR)), CORES, || Keeping);
    node.machine.block_on(0, async move {
        drop(serving().await);
        let (old, lock) = code();
        set_recovery(Path::new(KEYS), &lock).await.expect("set");
        assert_eq!(ask(pool()).await.0, Reply::Ok);
        for id in 1..=20 {
            assert_eq!(ask(tenant(id, &[1])).await.0, Reply::Ok);
        }
        assert_eq!(ask(Request::Backup).await.0, Reply::Ok);
        let before = bytes(&control.crash(), Kind::Backup);
        let (new, lock) = code();
        set_recovery(Path::new(KEYS), &lock).await.expect("set");

        let second = spawn(async {
            let both = [spawn(ask(Request::Backup)), spawn(ask(Request::Backup))];
            let mut codes = Vec::new();
            for reply in both {
                codes.push(reply.await.0);
            }
            codes
        });
        let (mut kept, mut replaced) = (0, 0);
        for _ in 0..2_000 {
            if replaced == 10 {
                break;
            }
            let disk = control.crash();
            let found = bytes(&disk, Kind::Backup);
            if found == before {
                kept += 1;
            } else {
                assert_eq!(backup(&found, &new).keys.tenants.len(), 20);
                replaced += 1;
            }
            let found = bytes(&disk, Kind::Records);
            assert!(
                [&old, &new]
                    .iter()
                    .any(|c| parts(&found, Kind::Records, c).is_ok())
            );
            sleep(Duration::from_micros(500)).await;
        }
        assert!(kept > 5 && replaced == 10, "{kept} {replaced}");
        let codes = second.await;
        assert!(codes.contains(&Reply::Ok), "{codes:?}");
        assert!(codes.contains(&Reply::Busy), "{codes:?}");
        let after = bytes(&control.crash(), Kind::Backup);
        let refused = parts(&after, Kind::Backup, &old);
        assert!(matches!(refused, Err(Unusable::Code)));
    });
    stopped(&driver, node);
}

async fn tenants(count: u32) {
    assert_eq!(ask(pool()).await.0, Reply::Ok);
    for id in 1..=count {
        assert_eq!(ask(tenant(id, &[1])).await.0, Reply::Ok);
    }
}

async fn begun(control: &SimDriver, least: usize) {
    let next = Path::new(DIR).join("backup.next");
    for _ in 0..10_000 {
        let disk = control.disk();
        if disk
            .contents(&next)
            .is_some_and(|bytes| bytes.len() >= least)
        {
            return;
        }
        sleep(Duration::from_micros(500)).await;
    }
    panic!("no backup began");
}

#[test]
fn a_backup_without_the_keys_of_a_live_tenant_is_refused() {
    let driver = created(105);
    let (code, lock) = code();
    let node = booted_with(&driver, config_with(7, &extra(DIR)), CORES, || Keeping);
    node.machine.block_on(0, async move {
        drop(serving().await);
        let zone = dns_up().await;
        set_recovery(Path::new(KEYS), &lock).await.expect("set");
        assert_eq!(ask(pool()).await.0, Reply::Ok);
        sender(&zone, 5, "example.org").await;
        assert_eq!(ask(tenant(6, &[1])).await.0, Reply::Ok);
        assert_eq!(ask(Request::Backup).await.0, Reply::Ok);
    });
    stopped(&driver, node);
    let before = bytes(&driver.crash(), Kind::Backup);
    assert_eq!(backup(&before, &code).keys.tenants.len(), 2);
    Runtime::new(driver.clone()).block_on(async {
        let mut vault = Vault::open(Path::new(KEYS)).await.expect("vault");
        vault.delete(5, 1).await.expect("lost keys");
    });
    let node = booted_with(&driver, config_with(7, &extra(DIR)), CORES, || Keeping);
    node.machine.block_on(0, async move {
        drop(serving().await);
        let (code, text) = ask(Request::Backup).await;
        assert_eq!(code, Reply::Failed, "{text}");
        assert!(text.contains("no keys for tenant 5"), "{text}");
        assert_eq!(ask(TenantSuspend(5)).await.0, Reply::Ok);
        let (code, text) = ask(delete(5, None)).await;
        assert_eq!(code, Reply::Ok, "{text}");
        assert_eq!(ask(Request::Backup).await.0, Reply::Ok);
    });
    let after = backup(&bytes(&driver.crash(), Kind::Backup), &code);
    assert!(after.keys.tenants.keys().eq(&[6]));
    stopped(&driver, node);
}

#[test]
fn a_new_code_during_a_backup_keeps_the_file_before() {
    let driver = created(106);
    let control = Rc::clone(&driver);
    let node = booted_with(&driver, config_with(7, &extra(DIR)), CORES, || Keeping);
    node.machine.block_on(0, async move {
        drop(serving().await);
        let (old, lock) = code();
        set_recovery(Path::new(KEYS), &lock).await.expect("set");
        tenants(80).await;
        assert_eq!(ask(Request::Backup).await.0, Reply::Ok);
        let before = bytes(&control.crash(), Kind::Backup);
        let running = spawn(ask(Request::Backup));
        begun(&control, 0).await;
        let (new, lock) = code();
        set_recovery(Path::new(KEYS), &lock).await.expect("set");
        let (reply, text) = running.await;
        assert_eq!(reply, Reply::Refused, "{text}");
        assert!(text.contains("recovery code changed"), "{text}");
        assert_eq!(bytes(&control.crash(), Kind::Backup), before);
        assert_eq!(backup(&before, &old).keys.tenants.len(), 80);
        assert_eq!(ask(Request::Backup).await.0, Reply::Ok);
        let after = backup(&bytes(&control.crash(), Kind::Backup), &new);
        assert_eq!(after.keys.tenants.len(), 80);
    });
    stopped(&driver, node);
}

#[test]
fn a_failed_backup_frees_its_space_and_keeps_the_file_before() {
    let driver = created(107);
    let control = Rc::clone(&driver);
    let node = booted_with(&driver, config_with(7, &extra(DIR)), CORES, || Keeping);
    node.machine.block_on(0, async move {
        drop(serving().await);
        let (_, lock) = code();
        set_recovery(Path::new(KEYS), &lock).await.expect("set");
        tenants(80).await;
        assert_eq!(ask(Request::Backup).await.0, Reply::Ok);
        let before = bytes(&control.crash(), Kind::Backup);
        sleep(Duration::from_secs(5)).await;
        let running = spawn(ask(Request::Backup));
        begun(&control, 1).await;
        control.fail_sync(control.syncs() + 1);
        let (reply, text) = running.await;
        assert_eq!(reply, Reply::Failed, "{text}");
        let next = Path::new(DIR).join("backup.next");
        let left = control.disk().contents(&next).map(<[u8]>::len);
        assert_eq!(left.unwrap_or(0), 0);
        assert_eq!(bytes(&control.crash(), Kind::Backup), before);
        assert_eq!(ask(Request::Backup).await.0, Reply::Ok);
        assert_ne!(bytes(&control.crash(), Kind::Backup), before);
    });
    stopped(&driver, node);
}

#[test]
fn deletions_and_a_stop_during_a_backup_are_safe() {
    let driver = created(108);
    let control = Rc::clone(&driver);
    let (code, lock) = code();
    let node = booted_with(&driver, config_with(7, &extra(DIR)), CORES, || Keeping);
    node.machine.block_on(0, async move {
        drop(serving().await);
        set_recovery(Path::new(KEYS), &lock).await.expect("set");
        tenants(80).await;
        assert_eq!(ask(TenantSuspend(79)).await.0, Reply::Ok);
        let running = spawn(ask(Request::Backup));
        begun(&control, 0).await;
        assert_eq!(ask(delete(79, None)).await.0, Reply::Ok);
        let (reply, text) = running.await;
        assert_eq!(reply, Reply::Ok, "{text}");
        let made = backup(&bytes(&control.crash(), Kind::Backup), &code);
        assert_eq!(made.objects.len(), 81);
        let (_, records) = records(&bytes(&control.crash(), Kind::Records), &code);
        assert!(records.deleted.keys().eq(&[79]));
        drop(spawn(async {
            let _ = admin::call(Path::new(ADMIN), UID, &Request::Backup, WAIT).await;
        }));
        begun(&control, 0).await;
    });
    stopped(&driver, node);
}

fn sample(lock: Lock) -> Vec<u8> {
    let head = Head {
        kind: Kind::Backup,
        installation: 5,
        lock: lock.id(),
        time: 6,
        node: 7,
        shards: 8,
    };
    let mut sealer = Sealer::new(&head, lock);
    sealer.part(Part::Numbers, &[1; 28]).expect("part");
    sealer.part(Part::Deleted, &[2; 16]).expect("part");
    sealer.finish()
}

#[test]
fn a_changed_or_cut_file_is_refused() {
    let (code, lock) = code();
    let whole = sample(lock);
    let (head, found) = parts(&whole, Kind::Backup, &code).expect("whole");
    assert_eq!((head.installation, head.time), (5, 6));
    let clear = [(Part::Numbers, vec![1; 28]), (Part::Deleted, vec![2; 16])];
    assert_eq!(found, clear);
    assert!(matches!(
        parts(&whole, Kind::Records, &code),
        Err(Unusable::Format)
    ));
    let lock = code.lock().expect("lock");
    let sealed = |bytes: &[u8]| {
        let (_, mut parts) = Parts::open(bytes, bytes.len() as u64, Kind::Backup, &lock)?;
        while parts.part()?.is_some() {}
        Ok::<_, Unusable>(())
    };
    assert!(sealed(&whole).is_ok());
    for at in 0..whole.len() {
        let mut changed = whole.clone();
        changed[at] ^= 1;
        assert!(sealed(&changed).is_err(), "byte {at}");
        assert!(sealed(&whole[..at]).is_err(), "cut at {at}");
    }
    assert!(sealed(&[&whole[..], &[0]].concat()).is_err());
    let other = sample(self::code().1);
    assert!(matches!(sealed(&other), Err(Unusable::Code)));
    let spliced = [&whole[..HEAD], &other[HEAD..]].concat();
    assert!(matches!(sealed(&spliced), Err(Unusable::Changed)));
}

#[test]
fn a_part_opens_only_as_the_part_it_was_written_as() {
    let (code, lock) = code();
    let sealed = lock.seal(b"deleted", &[0; 8]).expect("seal");
    assert!(Part::Deleted.open(&code, &sealed).is_ok());
    for part in [Part::Numbers, Part::Objects, Part::Keys, Part::Access] {
        assert!(part.open(&code, &sealed).is_err());
    }
}

#[test]
fn file_contents_survive_their_encoding_and_odd_bytes_are_refused() {
    let numbers = Numbers {
        sequence: 1 << 40,
        boot: 2,
        dkim_next: 3,
        access_next: 4,
        domain_next: 5,
        hook_next: 6,
    };
    let encoded = numbers.encode();
    assert_eq!(Numbers::decode(&encoded), Some(numbers));
    assert_eq!(Numbers::decode(&encoded[1..]), None);

    let pools: Vec<Object> = (0..9_000)
        .map(|id| {
            Object::Pool(control::Pool {
                id,
                addresses: Vec::new(),
            })
        })
        .collect();
    let chunks = encode_objects(pools.clone());
    assert!(chunks.len() > 1);
    let decoded: Vec<Object> = chunks
        .iter()
        .flat_map(|chunk| decode_objects(chunk).expect("objects"))
        .collect();
    assert_eq!(decoded, pools);
    assert_eq!(decode_objects(&chunks[0][1..]), None);
    assert_eq!(decode_objects(&chunks[0][..chunks[0].len() - 1]), None);
    assert_eq!(encode_objects(Vec::new()).len(), 0);

    let hash = *Secret::<32>::random().expect("random").expose();
    let records = Records {
        deleted: (1..40_000).map(|id| (id, id + 1)).collect(),
        access: (1..9_000).map(|id| (id, hash)).collect(),
    };
    let mut read = Records::default();
    let parts = records.encode();
    assert!(parts.len() > 4);
    for (part, bytes) in &parts {
        read.add(*part, bytes).expect("part");
        assert_eq!(read.add(*part, &bytes[1..]), None);
        assert_eq!(read.add(Part::Objects, bytes), None);
    }
    assert_eq!(read, records);
}
