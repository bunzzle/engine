use std::cell::RefCell;
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::path::Path;
use std::rc::Rc;
use std::time::Duration;

use admin::Request::{DomainList, KeyList, KeyRevoke, TenantResume, TenantSuspend};
use admin::{Code as Reply, Request};
use control::{
    ALL_EVENTS, Access, Domain, Hook, HookState, Limits, Object, Scopes, State, Tenant,
    Verification,
};
use crypto::Code;
use keys::{Vault, set_recovery};
use node::backup::{
    Head, Kind, Numbers, Part, Records, Sealer, Unusable, encode_objects, encode_suppressions,
};
use node::restore::{Contents, build, living_keys, next_ids, origin, read_records, settle};
use rt::sim::{Config, Disk, SimDriver};
use rt::{Runtime, sleep};
use sched::{Answer, Answered, Attempt, EventBody, EventKind, Raw, Transport};
use store::{LAST_BOOT, Options, Setup};

use crate::backup::{DIR, backup, bytes, code, extra, filled, key, pool};
use crate::boot::{
    API, CORES, KEYS, Keeping, OPTIONS, PATH, UID, ask, booted_with, config_with, created, delete,
    dns_up, exchange, post, recipient, scrape, serving, settled, stopped, tenant, tenant_is,
};

const SETUP: Setup = Setup {
    cores: CORES,
    credits: 4,
    reserve: 4,
    flush: 1,
};

struct Telling;

impl Transport for Telling {
    async fn send(&self, attempt: Attempt) -> Vec<Answered> {
        let prepared = match attempt.outgoing.prepare().await {
            Ok(prepared) => prepared,
            Err(fault) => return fault.answers(&attempt.recipients),
        };
        let answered = attempt.recipients.iter().map(|claimed| {
            let body = EventBody {
                kind: EventKind::Delivered,
                time: rt::wall_ms(),
                address: b"bob@example.com".to_vec(),
                reply: b"250 ok".to_vec(),
                attempts: 1,
                class: 0,
            };
            let event = prepared
                .opener
                .event(claimed.recipient, claimed.stamp, &body);
            Answered {
                recipient: claimed.recipient,
                answer: Answer::Delivered,
                reply: Vec::new(),
                event: Some(event.expect("event")),
                bounced: None,
            }
        });
        answered.collect()
    }
}

type Bytes = Cursor<Vec<u8>>;

fn contents(bytes: &[u8], code: &Code) -> Result<Contents<Bytes>, Unusable> {
    Contents::read(Cursor::new(bytes.to_vec()), bytes.len() as u64, code)
}

fn found(bytes: &[u8], code: &Code, backup: &Head) -> Result<(u64, Records), String> {
    read_records(bytes, bytes.len() as u64, code, backup)
}

fn empty(seed: u64) -> Rc<SimDriver> {
    let driver = Rc::new(SimDriver::new(seed, Config::default()));
    driver.set_uid(UID);
    driver
}

async fn restored(
    backup: Vec<u8>,
    records: Option<Vec<u8>>,
    code: &Code,
) -> Result<String, String> {
    let mut contents = contents(&backup, code).map_err(|e| e.to_string())?;
    let records = match records {
        Some(records) => Some(found(&records, code, contents.head())?),
        None => None,
    };
    let settled = settle(&contents, records.as_ref(), rt::wall_ms());
    let keys = living_keys(&contents, &settled);
    let day = u32::try_from(rt::wall_ms() / 86_400_000).expect("day");
    let vault = Vault::restore(Path::new(KEYS), day, keys)
        .await
        .map_err(|e| e.to_string())?;
    let from = (&mut contents, code);
    build(Path::new(PATH), &OPTIONS, SETUP, from, &settled).await?;
    let lock = code.lock().expect("lock");
    let set = set_recovery(Path::new(KEYS), &lock).await;
    set.map_err(|e| e.to_string())?;
    vault.finish().await.map_err(|e| e.to_string())?;
    Ok(settled.report)
}

struct Lost {
    code: Rc<Code>,
    backup: Vec<u8>,
    records: Vec<u8>,
    suppressed: Vec<String>,
    hooks: u32,
}

fn lost(seed: u64) -> Lost {
    let driver = created(seed);
    let (code, lock) = code();
    let kept = Rc::new(RefCell::new(None));
    let (control, out) = (Rc::clone(&driver), Rc::clone(&kept));
    let node = booted_with(&driver, config_with(7, &extra(DIR)), CORES, || Keeping);
    node.machine.block_on(0, async move {
        drop(serving().await);
        set_recovery(Path::new(KEYS), &lock).await.expect("set");
        let hooks = filled().await;
        assert_eq!(ask(Request::Backup).await.0, Reply::Ok);
        let backup = bytes(&control.crash(), Kind::Backup);
        sleep(Duration::from_secs(1)).await;
        assert_eq!(ask(KeyRevoke { tenant: 5, id: 1 }).await.0, Reply::Ok);
        assert_eq!(ask(TenantSuspend(6)).await.0, Reply::Ok);
        let deleted = ask(delete(6, Some("example.net"))).await;
        assert_eq!(deleted.0, Reply::Ok, "{}", deleted.1);
        assert_eq!(ask(tenant(8, &[1])).await.0, Reply::Ok);
        assert_eq!(ask(TenantSuspend(8)).await.0, Reply::Ok);
        assert_eq!(ask(delete(8, None)).await.0, Reply::Ok);
        let records = bytes(&control.crash(), Kind::Records);
        let suppressed = settled(5, 60).await;
        *out.borrow_mut() = Some((backup, records, suppressed, hooks));
    });
    stopped(&driver, node);
    let (backup, records, suppressed, hooks) = kept.take().expect("filled");
    Lost {
        code: Rc::new(code),
        backup,
        records,
        suppressed,
        hooks,
    }
}

fn running(disk: Disk, seed: u64) -> Rc<SimDriver> {
    let driver = Rc::new(SimDriver::with_disk(seed, Config::default(), disk));
    driver.set_uid(UID);
    driver
}

async fn hook(secret: &str, method: &str, path: &str, body: &str) -> String {
    let request = format!(
        "{method} /v1/webhooks{path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\
         Authorization: Bearer {secret}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    exchange(API, &request).await
}

fn field(reply: &str, name: &str) -> String {
    let start = format!("\"{name}\":\"");
    let rest = reply.split(&start).nth(1);
    let rest = rest.unwrap_or_else(|| panic!("no {name} in {reply}"));
    rest.split('"').next().expect("value").to_owned()
}

async fn retried() -> u64 {
    let request = "GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    let metrics = scrape(request).await;
    metrics
        .lines()
        .filter(|line| line.starts_with("bunzzle_webhook_retried_total"))
        .filter_map(|line| line.rsplit(' ').next()?.parse::<u64>().ok())
        .sum()
}

#[test]
fn a_restored_node_is_quiet_and_goes_on_with_new_numbers() {
    let lost = lost(201);
    let old = backup(&lost.backup, &lost.code);
    let driver = empty(202);
    let (from, records) = (lost.backup.clone(), lost.records.clone());
    let code = Rc::clone(&lost.code);
    let report = Runtime::new(driver.clone())
        .block_on(async move { restored(from, Some(records), &code).await })
        .expect("restored");
    for line in [
        "tenant 5 active -> suspended, domains 1, webhooks 1, suppressed addresses 60",
        "tenant 6 active -> deleted (deleted in the recovery records)",
        "webhook 1 of tenant 5 -> paused, with a new id and without a secret",
    ] {
        assert!(report.lines().any(|l| l == line), "{line} in {report}");
    }

    let driver = running(driver.crash(), 203);
    let control = Rc::clone(&driver);
    let node = booted_with(&driver, config_with(7, &extra(DIR)), CORES, || Telling);
    let code = Rc::clone(&lost.code);
    let (hooks, suppressed) = (lost.hooks, lost.suppressed);
    node.machine.block_on(0, async move {
        drop(serving().await);
        drop(dns_up().await);
        for (id, state) in [
            (5, "suspended"),
            (6, "deleted"),
            (7, "deleted"),
            (8, "deleted"),
        ] {
            tenant_is(id, state).await;
        }
        for id in [6, 8] {
            assert_eq!(ask(TenantResume(id)).await.0, Reply::Refused);
            assert_ne!(ask(tenant(id, &[1])).await.0, Reply::Ok);
        }
        assert_eq!(ask(TenantResume(5)).await.0, Reply::Ok);
        assert_eq!(settled(5, 60).await, suppressed);
        let keys = KeyList { tenant: 5, from: 0 };
        assert_eq!(ask(keys).await, (Reply::Ok, String::new()));

        let (sender, token) = key(5, false).await;
        let (_, owner) = key(5, true).await;
        assert!(sender >= hooks + (1 << 20));
        let shown = hook(&owner, "GET", "", "").await;
        assert!(shown.contains("\"state\":\"paused\""), "{shown}");
        let sent = post(&token, "ann@example.org", &[recipient(5, 3)]).await;
        assert!(sent.contains("suppressed"), "{sent}");
        let sent = post(&token, "ann@example.org", &[recipient(5, 99)]).await;
        assert!(sent.starts_with("HTTP/1.1 200 "), "{sent}");
        sleep(Duration::from_secs(5)).await;
        assert_eq!(retried().await, 0);
        let path = format!("/{}", field(&shown, "id"));
        let rotated = hook(&owner, "POST", &format!("{path}/rotate"), "").await;
        assert!(rotated.starts_with("HTTP/1.1 200 "), "{rotated}");
        let active = hook(&owner, "PATCH", &path, r#"{"enabled":true}"#).await;
        assert!(active.starts_with("HTTP/1.1 200 "), "{active}");
        let mut waited = 0;
        while retried().await == 0 {
            waited += 1;
            assert!(waited < 600, "the webhook missed the events before it");
            sleep(Duration::from_millis(100)).await;
        }

        assert_eq!(ask(Request::Backup).await.0, Reply::Ok);
        let new = backup(&bytes(&control.crash(), Kind::Backup), &code);
        assert_eq!(new.head.installation, old.head.installation);
        assert!(new.numbers.boot > old.numbers.boot + (1 << 16));
        assert!(new.numbers.sequence > old.numbers.sequence + (1 << 40));
        for (new, old) in [
            (new.numbers.dkim_next, old.numbers.dkim_next),
            (new.numbers.domain_next, old.numbers.domain_next),
            (new.numbers.hook_next, old.numbers.hook_next),
        ] {
            assert!(new > old + (1 << 20));
        }
        assert!(new.keys.tenants.keys().eq(&[5]));
        assert!(
            new.suppressions
                .iter()
                .all(|raw| raw.key[..4] == [0, 0, 0, 5])
        );
        assert_eq!(new.keys.naming.expose(), old.keys.naming.expose());
        assert_eq!(new.keys.system.expose(), old.keys.system.expose());
    });
    stopped(&driver, node);
}

async fn webhook_after_a_restore(old: &str, owner: &str) -> (String, Vec<String>) {
    let status = |reply: &str| reply[9..12].to_owned();
    for (method, path, body) in [
        ("GET", format!("/{old}"), ""),
        ("GET", format!("/{old}/secret"), ""),
        ("POST", format!("/{old}/rotate"), ""),
        ("PATCH", format!("/{old}"), r#"{"enabled":true}"#),
    ] {
        let reply = hook(owner, method, &path, body).await;
        assert_eq!(status(&reply), "404", "{method} {path}: {reply}");
    }
    let shown = hook(owner, "GET", "", "").await;
    let id = field(&shown, "id");
    assert_eq!(shown.matches("\"id\":").count(), 1, "{shown}");
    for part in [
        r#""url":"https://hooks.example.org/in""#,
        r#""state":"paused","version":0,"#,
    ] {
        assert!(shown.contains(part), "{shown}");
    }
    let (one, secret) = (format!("/{id}"), format!("/{id}/secret"));
    let rotate = format!("/{id}/rotate");
    let moved = r#"{"url":"https://new.example.org/in"}"#;
    let changed = hook(owner, "PATCH", &one, moved).await;
    assert_eq!(status(&changed), "200", "{changed}");
    assert!(changed.contains(r#""state":"paused","version":0,"#));
    for (method, path, body) in [
        ("GET", &secret, ""),
        ("PATCH", &one, r#"{"enabled":true}"#),
        (
            "PATCH",
            &one,
            r#"{"url":"https://new.example.org/","enabled":true}"#,
        ),
    ] {
        let reply = hook(owner, method, path, body).await;
        assert_eq!(status(&reply), "422", "{method} {path}: {reply}");
        assert!(reply.contains("webhook_secret"), "{reply}");
    }
    let first = hook(owner, "POST", &rotate, "").await;
    assert_eq!(status(&first), "200", "{first}");
    assert!(
        first.contains(r#""state":"paused","version":1,"#),
        "{first}"
    );
    let first = field(&first, "secret");
    assert_eq!(
        field(&hook(owner, "GET", &secret, "").await, "secret"),
        first
    );
    let active = hook(owner, "PATCH", &one, r#"{"enabled":true}"#).await;
    assert!(
        active.contains(r#""state":"active","version":1,"#),
        "{active}"
    );
    let mut secrets = vec![first];
    for _ in 0..3 {
        secrets.push(field(&hook(owner, "POST", &rotate, "").await, "secret"));
    }
    (id, secrets)
}

#[test]
fn a_webhook_comes_back_paused_and_only_with_a_secret_never_used_before() {
    const HOOK: &str = r#"{"url":"https://hooks.example.org/in"}"#;
    let driver = created(211);
    let (code, lock) = code();
    let kept = Rc::new(RefCell::new(None));
    let (control, out) = (Rc::clone(&driver), Rc::clone(&kept));
    let node = booted_with(&driver, config_with(7, &extra(DIR)), CORES, || Keeping);
    node.machine.block_on(0, async move {
        drop(serving().await);
        set_recovery(Path::new(KEYS), &lock).await.expect("set");
        assert_eq!(ask(pool()).await.0, Reply::Ok);
        assert_eq!(ask(tenant(5, &[1])).await.0, Reply::Ok);
        let (_, owner) = key(5, true).await;
        let made = hook(&owner, "POST", "", HOOK).await;
        let (id, mut used) = (field(&made, "id"), vec![field(&made, "secret")]);
        let rotate = format!("/{id}/rotate");
        used.push(field(&hook(&owner, "POST", &rotate, "").await, "secret"));
        assert_eq!(ask(Request::Backup).await.0, Reply::Ok);
        let backup = bytes(&control.crash(), Kind::Backup);
        for _ in 0..3 {
            used.push(field(&hook(&owner, "POST", &rotate, "").await, "secret"));
        }
        *out.borrow_mut() = Some((backup, id, used));
    });
    stopped(&driver, node);
    let (mut backup, old, mut used) = kept.take().expect("filled");
    let code = Rc::new(code);
    let mut ids = Vec::new();
    for turn in 0..4 {
        let driver = empty(212);
        let (from, with) = (backup.clone(), Rc::clone(&code));
        let report = Runtime::new(driver.clone())
            .block_on(async move { restored(from, None, &with).await })
            .expect("restored");
        assert!(report.contains(" of tenant 5 -> paused, with a new id"));
        let driver = running(driver.crash(), 213);
        let control = Rc::clone(&driver);
        let node = booted_with(&driver, config_with(7, &extra(DIR)), CORES, || Keeping);
        let (kept, old) = (Rc::new(RefCell::new(None)), old.clone());
        let out = Rc::clone(&kept);
        node.machine.block_on(0, async move {
            drop(serving().await);
            assert_eq!(ask(Request::Backup).await.0, Reply::Ok);
            let untouched = bytes(&control.crash(), Kind::Backup);
            assert_eq!(ask(TenantResume(5)).await.0, Reply::Ok);
            let (_, owner) = key(5, true).await;
            let (id, secrets) = webhook_after_a_restore(&old, &owner).await;
            *out.borrow_mut() = Some((untouched, id, secrets));
        });
        stopped(&driver, node);
        let (untouched, id, secrets) = kept.take().expect("restored");
        ids.push(id);
        for secret in secrets {
            assert!(!used.contains(&secret), "turn {turn}: an old secret");
            used.push(secret);
        }
        if turn == 2 {
            backup = untouched;
        }
    }
    assert_eq!(ids[0], ids[1]);
    assert_ne!(ids[2], ids[3]);
}

#[test]
fn a_restore_with_a_failed_sync_is_never_reported_as_done() {
    let lost = lost(204);
    let (mut refused, mut whole) = (0, 0);
    for fail in 1..400 {
        let driver = empty(300 + fail);
        driver.fail_sync(fail);
        let (from, records) = (lost.backup.clone(), lost.records.clone());
        let code = Rc::clone(&lost.code);
        let result = Runtime::new(driver.clone())
            .block_on(async move { restored(from, Some(records), &code).await });
        if result.is_err() {
            refused += 1;
            let opened = Runtime::new(running(driver.crash(), 1))
                .block_on(async { Vault::open(Path::new(KEYS)).await.map(drop) });
            assert!(opened.is_err(), "sync {fail}: {result:?}");
            continue;
        }
        whole += 1;
        if driver.syncs() < fail {
            break;
        }
    }
    println!("{refused} refused, {whole} whole");
    assert!(refused > 10 && whole == 1, "{refused} {whole}");
}

fn account(id: u32, generation: u32, state: State) -> Object {
    Object::Tenant(Tenant {
        id,
        generation,
        state,
        default_pool: 1,
        pools: vec![1],
        limits: Limits::default(),
    })
}

fn access(id: u32, tenant: u32) -> Object {
    Object::Access(Access {
        id,
        tenant,
        generation: 1,
        hash: [u8::try_from(id).expect("small"); 32],
        scopes: Scopes {
            api: true,
            ..Scopes::default()
        },
        pool: 0,
    })
}

fn sealed(code: &Code, kind: Kind, installation: u64, time: u64) -> Sealer {
    let lock = code.lock().expect("lock");
    let head = Head {
        kind,
        installation,
        lock: lock.id(),
        time,
        node: 7,
        shards: 256,
    };
    Sealer::new(&head, lock)
}

fn records(code: &Code, installation: u64, time: u64, records: &Records) -> Vec<u8> {
    let mut sealer = sealed(code, Kind::Records, installation, time);
    for (part, clear) in records.encode() {
        sealer.part(part, &clear).expect("part");
    }
    sealer.finish()
}

const NUMBERS: Numbers = Numbers {
    sequence: 1 << 40,
    boot: 9,
    dkim_next: 1,
    access_next: 1,
    domain_next: 1,
    hook_next: 1,
};

fn made(code: &Code, objects: Vec<Object>, suppressed: &[Raw]) -> (Vec<u8>, u64) {
    let driver = empty(9);
    let lock = code.lock().expect("lock");
    let (naming, page) = Runtime::new(driver).block_on(async move {
        let mut vault = Vault::init(Path::new(KEYS), 20_000).await.expect("init");
        for tenant in 1..=4 {
            vault.create(tenant, 1, 30).expect("create");
        }
        vault.flush().await.expect("save");
        let page = vault.export(&lock, 0).expect("export");
        (control::naming_check(vault.naming().expose()), page)
    });
    let mut sealer = sealed(code, Kind::Backup, naming, 1_000);
    sealer.sealed(Part::Keys, &page.sealed).expect("keys");
    for chunk in encode_objects(objects) {
        sealer.part(Part::Objects, &chunk).expect("objects");
    }
    if !suppressed.is_empty() {
        let clear = encode_suppressions(suppressed);
        sealer.part(Part::Suppressions, &clear).expect("part");
    }
    let numbers = NUMBERS.encode();
    sealer.part(Part::Numbers, &numbers).expect("numbers");
    (sealer.finish(), naming)
}

fn fates(report: &str) -> Vec<(&str, &str)> {
    let lines = report.lines().filter_map(|line| line.split_once(" -> "));
    lines
        .map(|(what, fate)| {
            let short = what.split(',').next().expect("name");
            (short, fate.split(',').next().expect("fate"))
        })
        .collect()
}

#[test]
fn the_records_decide_what_comes_back() {
    let (code, _) = code();
    let objects = vec![
        account(1, 1, State::Active),
        account(2, 1, State::Suspended),
        account(3, 1, State::Active),
        account(4, 2, State::Active),
        account(5, 1, State::Active),
        access(11, 1),
        access(12, 1),
        access(13, 1),
        access(14, 2),
        access(15, 5),
    ];
    let (bytes, naming) = made(&code, objects, &[]);
    let contents = contents(&bytes, &code).expect("contents");
    let mut later = Records::default();
    later.deleted.extend([(2, 1), (3, 0), (9, 4)]);
    later.access.extend([
        (11, [11; 32]),
        (12, [99; 32]),
        (14, [14; 32]),
        (20, [1; 32]),
    ]);
    let later = records(&code, naming, 1_000, &later);
    let later = found(&later, &code, contents.head()).expect("records");

    let tenants = [
        ("tenant 1 active", "suspended"),
        (
            "tenant 2 suspended",
            "deleted (deleted in the recovery records)",
        ),
        ("tenant 3 active", "suspended"),
        ("tenant 4 active", "deleted (without keys in the backup)"),
        ("tenant 5 active", "deleted (without keys in the backup)"),
        (
            "tenant 9 not in the backup",
            "deleted (deleted in the recovery records)",
        ),
    ];
    let gone = "revoked in the recovery records";
    let settled = settle(&contents, Some(&later), 2_000);
    let keys = [
        ("access key 11 of tenant 1", "disabled"),
        ("access key 12 of tenant 1", gone),
        ("access key 13 of tenant 1", gone),
    ];
    assert_eq!(fates(&settled.report), [&tenants[..], &keys].concat());
    let made = "access keys made after the backup: 1, not restored";
    assert!(settled.report.contains(made), "{}", settled.report);
    assert!(living_keys(&contents, &settled).tenants.keys().eq(&[1, 3]));

    let settled = settle(&contents, None, 2_000);
    let fates = fates(&settled.report);
    assert_eq!(fates[1], ("tenant 2 suspended", "suspended"));
    let keys: Vec<_> = fates
        .iter()
        .filter(|(what, _)| what.contains("key"))
        .collect();
    assert_eq!(keys.len(), 4);
    assert!(keys.iter().all(|(_, fate)| *fate == "disabled"), "{keys:?}");
    assert!(settled.report.contains("records not used"));
}

#[test]
fn a_restore_turns_bounces_off_and_says_so() {
    let domain = |id, tenant, name: &str, return_path| {
        Object::Domain(Domain {
            id,
            tenant,
            generation: 1,
            state: Verification::Verified,
            return_path,
            rsa: 0,
            ed25519: 0,
            name: name.into(),
        })
    };
    let (code, _) = code();
    let (bytes, _) = made(
        &code,
        vec![
            account(1, 1, State::Active),
            account(2, 1, State::Active),
            account(3, 1, State::Deleted),
            domain(21, 1, "example.com", true),
            domain(22, 1, "example.net", false),
            domain(23, 2, "example.com", true),
            domain(24, 3, "example.com", true),
        ],
        &[],
    );
    let driver = empty(403);
    let report = Runtime::new(driver.clone())
        .block_on(async move { restored(bytes, None, &code).await })
        .expect("restored");
    let domains: Vec<&str> = (report.lines())
        .filter(|line| line.starts_with("domain "))
        .collect();
    let said = [
        "domain example.com of tenant 1 -> bounces off",
        "domain example.com of tenant 2 -> bounces off",
    ];
    assert_eq!(domains, said);

    let driver = running(driver.crash(), 404);
    let mx = "[[listen]]\naddress = \"127.0.0.1:25\"\nmx = true\n";
    let config = config_with(7, &format!("{mx}{}", extra(DIR)));
    let node = booted_with(&driver, config, CORES, || Keeping);
    node.machine.block_on(0, async move {
        drop(serving().await);
        for (tenant, verified) in [
            (
                1,
                "domain 21 example.com verified\ndomain 22 example.net verified\n",
            ),
            (2, "domain 23 example.com verified\n"),
        ] {
            let listed = ask(DomainList { tenant, from: 0 }).await;
            assert_eq!(listed, (Reply::Ok, verified.to_owned()));
        }
    });
    stopped(&driver, node);
}

#[test]
fn records_that_do_not_belong_to_the_backup_are_refused() {
    let (code, _) = code();
    let (bytes, naming) = made(&code, Vec::new(), &[]);
    let contents = contents(&bytes, &code).expect("contents");
    let head = contents.head();
    let list = Records::default();
    let refused = |bytes: &[u8]| found(bytes, &code, head).expect_err("refused");
    assert!(found(&records(&code, naming, 1_000, &list), &code, head).is_ok());
    assert!(refused(&records(&code, naming, 999, &list)).contains("older than the backup"));
    assert!(refused(&records(&code, naming + 1, 1_000, &list)).contains("another installation"));
    let (other, _) = self::code();
    let foreign = records(&other, naming, 1_000, &list);
    refused(&foreign);
    assert!(found(&foreign, &other, head).is_ok());
    refused(&bytes);
    let mut changed = records(&code, naming, 1_000, &list);
    changed[40] ^= 1;
    refused(&changed);
    assert!(contents_of(&foreign, &other).is_err());
}

fn contents_of(bytes: &[u8], code: &Code) -> Result<(), Unusable> {
    contents(bytes, code).map(drop)
}

#[test]
fn a_backup_with_the_keys_of_another_installation_is_refused() {
    let (code, _) = code();
    let (bytes, naming) = made(&code, Vec::new(), &[]);
    assert!(contents_of(&bytes, &code).is_ok());
    let mut head = Head::decode(&bytes).expect("head");
    head.installation = naming + 1;
    let lock = || code.lock().expect("lock");
    let mut sealer = Sealer::new(&head, lock());
    let opened = node::backup::Parts::open(&bytes[..], bytes.len() as u64, Kind::Backup, &lock());
    let (_, mut parts) = opened.expect("open");
    while let Some((part, sealed)) = parts.part().expect("part") {
        sealer.sealed(part, &sealed).expect("copy");
    }
    let refused = contents_of(&sealer.finish(), &code);
    assert!(matches!(refused, Err(Unusable::Changed)));
}

#[test]
fn numbers_never_go_back_when_the_clock_does() {
    let numbers = Numbers {
        sequence: 1 << 61,
        boot: 1_900_000_000,
        ..NUMBERS
    };
    let slow = origin(1_700_000_000_000, &numbers).expect("origin");
    assert_eq!(slow.boot, 1_900_000_000 + (1 << 16));
    assert_eq!(slow.sequence, (1 << 61) + (1 << 40));
    let now = 1_800_000_000_000;
    let normal = origin(now, &NUMBERS).expect("origin");
    assert_eq!(normal.boot, 1_800_000_000);
    assert_eq!(normal.sequence, now << 20);
    let last = Numbers {
        boot: LAST_BOOT - (1 << 16),
        ..NUMBERS
    };
    assert_eq!(origin(now, &last).expect("last").boot, LAST_BOOT);
    let over = Numbers {
        boot: LAST_BOOT - (1 << 16) + 1,
        ..NUMBERS
    };
    assert_eq!(origin(now, &over), None);
}

#[test]
fn ids_go_on_from_the_clock() {
    let first = next_ids(1_800_000_000_000, &NUMBERS).expect("first");
    let second = next_ids(1_800_000_060_000, &NUMBERS).expect("second");
    assert_eq!((first.hook, second.hook), (1_800_000_000, 1_800_000_060));
    assert_eq!((first.access, first.domain), (first.hook, first.dkim));
    let numbers = Numbers {
        hook_next: 1_900_000_000,
        ..NUMBERS
    };
    let next = next_ids(1_800_000_000_000, &numbers).expect("next");
    assert_eq!(next.hook, 1_900_000_000 + (1 << 20));
    let last = Numbers {
        hook_next: u32::MAX,
        ..NUMBERS
    };
    assert_eq!(next_ids(1_800_000_000_000, &last), None);
}

struct Swapped {
    now: Bytes,
    later: Option<Vec<u8>>,
}

impl Read for Swapped {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.now.read(out)
    }
}

impl Seek for Swapped {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        if let Some(later) = self.later.take() {
            self.now = Cursor::new(later);
        }
        self.now.seek(to)
    }
}

#[test]
fn a_backup_that_changes_between_the_two_readings_is_refused() {
    let (code, _) = code();
    let (first, naming) = made(&code, vec![account(1, 1, State::Active)], &[]);
    let mut newer = sealed(&code, Kind::Backup, naming, 2_000);
    let lock = code.lock().expect("lock");
    let opened = node::backup::Parts::open(&first[..], first.len() as u64, Kind::Backup, &lock);
    let (_, mut parts) = opened.expect("open");
    while let Some((part, sealed)) = parts.part().expect("part") {
        newer.sealed(part, &sealed).expect("copy");
    }
    let newer = newer.finish();
    let mut flipped = first.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    let code = Rc::new(code);
    for (later, fits) in [(first.clone(), true), (newer, false), (flipped, false)] {
        let (first, code) = (first.clone(), Rc::clone(&code));
        let result = Runtime::new(empty(401)).block_on(async move {
            let len = first.len() as u64;
            let read = Swapped {
                now: Cursor::new(first),
                later: Some(later),
            };
            let mut contents = Contents::read(read, len, &code).expect("contents");
            let settled = settle(&contents, None, 2_000);
            let from = (&mut contents, &*code);
            build(Path::new(PATH), &OPTIONS, SETUP, from, &settled).await
        });
        assert_eq!(result.is_ok(), fits, "{result:?}");
        assert!(
            fits || result
                .expect_err("changed")
                .contains("changed while it was read")
        );
    }
}

#[test]
fn many_webhooks_share_their_disk_syncs() {
    let (code, _) = code();
    let mut objects = vec![account(1, 1, State::Active)];
    objects.extend((1..=40).map(|id| {
        Object::Hook(Hook {
            id,
            tenant: 1,
            generation: 1,
            url: "https://hooks.example.org/in".into(),
            events: ALL_EVENTS,
            state: HookState::Active,
            version: 1,
            previous_until: 0,
        })
    }));
    let (bytes, _) = made(&code, objects, &[]);
    let driver = empty(402);
    Runtime::new(driver.clone()).block_on(async move {
        let options = Options {
            shards: 256,
            region_count: 600,
            ..OPTIONS
        };
        let mut contents = contents(&bytes, &code).expect("contents");
        let settled = settle(&contents, None, 2_000);
        let from = (&mut contents, &code);
        let built = build(Path::new(PATH), &options, SETUP, from, &settled).await;
        built.expect("built");
    });
    assert!(driver.syncs() < 400, "{} syncs", driver.syncs());
}
