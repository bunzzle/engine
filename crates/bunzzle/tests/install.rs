use std::cell::RefCell;
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread::{sleep, spawn};
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{Digest, SHA256};
use aws_lc_rs::signature::{ED25519, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
use crypto::DkimAlg;
use dkim::{BodyHash, base64};

const ENGINE: u32 = 2001;
const KEYS: u32 = 2002;
const LOW_PORTS: &str = "-all,+net_bind_service";
const NEAR: &str = "11.0.1.1";
const FAR: &str = "11.0.1.2";
const WAIT: Duration = Duration::from_secs(60);
const SLOW: Duration = Duration::from_secs(3);
const LARGE: usize = 32_450_000;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [mode, dir] if mode == "remote" => remote(Path::new(dir)),
        _ => install(),
    }
}

fn install() {
    let place = Place::new();
    place.network();
    place.files();
    let bunzzle = |user, args: &[&str]| place.run(user, args);
    bunzzle(KEYS, &["keys", "init", &place.path("keys")]);
    bunzzle(ENGINE, &["check", &place.path("engine.toml")]);
    let created = bunzzle(
        ENGINE,
        &["store", "create", &place.path("engine.toml"), "2049MiB"],
    );
    assert!(created.contains("created"), "{created}");

    let mut running = Running(Vec::new());
    running.0.push(place.remote());
    running.keys(&place);
    running.serve(&place);
    place
        .admin(&["pool", "set", "1", &format!("{NEAR}=1")])
        .expect("pool");
    let mut records = Vec::new();
    let token = place.sender("5", "example.org", &mut records);
    place.send(&token);
    delivered(&place, &["by json", "by raw", "by smtp"], &records);
    let mut subjects = suppressions(&place, &token, &mut records);
    uploading(&place, &token, &records, &mut subjects);
    let returns = bouncing(&place, &token, &records, &mut running, &mut subjects);
    stopping(&place, &token, &records, &mut running, &mut subjects);
    let code = backing_up(&place);
    deleting(&place, &token, &mut records, &mut running, &mut subjects);
    let gone = place.report(&returns[1], &bounce("bob@example.com", "5.1.1"));
    refused(gone, "< 550 ");
    losing(&place, &token, &code, &records, &mut running, &mut subjects);
    returning(&place, &returns[0]);
    running.finish();
    let vault = bunzzle(KEYS, &["keys", "list", &place.path("keys")]);
    let left: Vec<&str> = vault.lines().skip(2).collect();
    assert!(left.len() == 1 && left[0].starts_with("5 1 "), "{vault}");
}

fn delivered(place: &Place, subjects: &[&str], records: &[(String, String)]) {
    until("the messages", || place.mail().len() >= subjects.len());
    let mail = place.mail();
    assert_eq!(mail.len(), subjects.len());
    for subject in subjects {
        let line = format!("\r\nSubject: {subject}\r\n");
        let found = mail
            .iter()
            .find(|message| String::from_utf8_lossy(message).contains(&line))
            .unwrap_or_else(|| panic!("no message sent {subject}"));
        assert_eq!(signatures(found, records), 2, "{subject}");
    }
    println!(
        "{} messages delivered, each with 2 valid DKIM signatures",
        subjects.len()
    );
}

fn suppressions(
    place: &Place,
    token: &str,
    records: &mut Vec<(String, String)>,
) -> Vec<&'static str> {
    let to = "gone@example.com";
    let list = |tenant| place.admin(&["suppression", "list", tenant]).expect("list");
    let send = |subject| place.json(token, "ann@example.org", to, subject);
    let gone = place.dir.join("mail/gone");
    fs::write(&gone, to).expect("gone");
    send("to nobody").expect("accepted");
    until("the suppression", || !list("5").is_empty());
    let line = list("5");
    let end = format!("Z address {to}\n");
    assert!(
        line.starts_with("suppression reason bounce created ") && line.ends_with(&end),
        "{line}"
    );
    assert_eq!(line.lines().count(), 1, "{line}");
    assert_eq!(
        place.admin(&["suppression", "show", "5", to]),
        Ok(line.clone())
    );
    fs::remove_file(&gone).expect("gone");
    let refused = send("suppressed").expect_err("suppressed");
    assert!(refused.contains("\"suppressed\""), "{refused}");

    let other = place.sender("6", "example.net", records);
    assert_eq!(list("6"), "");
    for verb in ["show", "remove"] {
        let denied = place.admin(&["suppression", verb, "6", to]);
        let denied = denied.expect_err("suppressed for another tenant only");
        assert!(denied.contains("of tenant 6 is not suppressed"), "{denied}");
    }
    place
        .json(&other, "ann@example.net", to, "by another tenant")
        .expect("accepted");
    let mut subjects = vec!["by json", "by raw", "by smtp", "by another tenant"];
    delivered(place, &subjects, records);
    assert_eq!(list("5"), line);

    let removed = place.admin(&["suppression", "remove", "5", to]);
    assert_eq!(removed, Ok(format!("suppression {to} removed\n")));
    assert_eq!(list("5"), "");
    send("after removal").expect("accepted");
    subjects.push("after removal");
    delivered(place, &subjects, records);
    subjects
}

fn uploading(
    place: &Place,
    token: &str,
    records: &[(String, String)],
    subjects: &mut Vec<&'static str>,
) {
    let other = place.key("6");
    let line = format!("{}\\n", "x".repeat(70));
    let text = line.repeat(LARGE / line.len());
    let body = |to: &str| {
        format!(r#"{{"from":"ann@example.net","to":"{to}@example.com","text":"{text}"}}"#)
    };
    let gone = place.dir.join("mail/gone");
    fs::write(&gone, "large").expect("gone");
    for (name, beside) in [
        ("large-start", ["json at the start", "smtp at the start"]),
        ("large-end", ["json at the end", "smtp at the end"]),
    ] {
        let body = body(name);
        let sent = if name == "large-start" {
            27
        } else {
            body.len() - 1
        };
        let slow = place.upload(name, &other, &body, sent);
        let accepted = place.json(token, "ann@example.org", "bob@example.com", beside[0]);
        accepted.expect("accepted beside a slow upload");
        place.smtp(token, beside[1]);
        subjects.extend(beside);
        delivered(place, subjects, records);
        slow.finish(place, &body[sent..]);
    }
    let start = place.upload("slow", &other, &body("slow"), 27);
    let whole = body("large-whole");
    let large = place.upload("large-whole", &other, &whole, whole.len());
    large.finish(place, "");
    drop(start);
    for name in ["large-start", "large-end", "large-whole"] {
        let to = format!("{name}@example.com");
        let show = || place.admin(&["suppression", "show", "6", &to]);
        until("the refusal of a large message", || show().is_ok());
        let removed = place.admin(&["suppression", "remove", "6", &to]);
        removed.expect("removed");
    }
    fs::remove_file(&gone).expect("gone");
    println!("messages of two tenants are accepted beside slow uploads");
}

struct Upload {
    child: Child,
    name: &'static str,
}

impl Upload {
    fn finish(mut self, place: &Place, rest: &str) {
        let next = place.dir.join("upload.next");
        fs::write(&next, rest).expect("rest");
        fs::rename(next, place.dir.join(self.name).with_extension("rest")).expect("rest");
        assert!(self.child.wait().expect("upload").success());
        let log = place.log(self.name);
        assert!(log.contains("HTTP/1.1 200 "), "{}: {log}", self.name);
    }
}

impl Drop for Upload {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn refused(reply: Result<String, String>, text: &str) {
    let error = reply.expect_err("refused");
    assert!(error.contains(text), "{error}");
}

fn report(kind: &str, part: &str, fields: &str) -> String {
    format!(
        "From: reports@example.com\r\nSubject: report\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/report; report-type={kind}; boundary=\"line\"\r\n\r\n\
         --line\r\nContent-Type: text/plain\r\n\r\nThis is a report.\r\n\
         --line\r\nContent-Type: message/{part}\r\n\r\n{fields}\r\n--line--\r\n"
    )
}

fn bounce(address: &str, status: &str) -> String {
    let fields = format!(
        "Reporting-MTA: dns; mail.example.com\r\n\r\n\
         Final-Recipient: rfc822; {address}\r\nAction: failed\r\nStatus: {status}\r\n\
         Diagnostic-Code: smtp; 550 {status} no\r\n"
    );
    report("delivery-status", "delivery-status", &fields)
}

fn complaint(address: &str) -> String {
    let fields = format!(
        "Feedback-Type: abuse\r\nUser-Agent: reports/1\r\nVersion: 1\r\n\
         Original-Rcpt-To: <{address}>\r\n"
    );
    report("feedback-report", "feedback-report", &fields)
}

fn swapped(address: &str, at: usize) -> String {
    let mut bytes = address.as_bytes().to_vec();
    bytes[at] = if bytes[at] == b'a' { b'b' } else { b'a' };
    String::from_utf8(bytes).expect("address")
}

struct Senders<'a> {
    place: &'a Place,
    records: &'a [(String, String)],
    subjects: &'a mut Vec<&'static str>,
    first: &'a str,
    second: String,
}

impl Senders<'_> {
    fn send(&mut self, tenant: &str, to: &str, subject: &'static str) -> String {
        let (key, from) = match tenant {
            "5" => (self.first, "ann@example.org"),
            _ => (&*self.second, "ann@example.net"),
        };
        let accepted = self.place.json(key, from, to, subject);
        accepted.expect("accepted");
        self.arrived(subject)
    }

    fn arrived(&mut self, subject: &'static str) -> String {
        self.subjects.push(subject);
        delivered(self.place, self.subjects, self.records);
        self.place.return_path(subject)
    }

    fn turn(&self, tenant: &str, domain: &str, state: &str) -> Result<String, String> {
        self.place
            .admin(&["domain", "bounces", tenant, domain, state])
    }

    fn report(&self, to: &str, body: &str) {
        until("the report", || match self.place.report(to, body) {
            Ok(_) => true,
            Err(error) => {
                assert!(error.starts_with("< 451 "), "{error}");
                false
            }
        });
    }

    fn blocked(&self, tenant: &str) -> Vec<(String, String)> {
        let list = self.place.admin(&["suppression", "list", tenant]);
        let list = list.expect("suppressions");
        let row = |line: &str| {
            let words: Vec<&str> = line.split(' ').collect();
            (words[2].to_owned(), words[words.len() - 1].to_owned())
        };
        let mut rows: Vec<_> = list.lines().map(row).collect();
        rows.sort();
        rows
    }

    fn seen(&self, tenant: &str, address: &str) -> [usize; 2] {
        let key = if tenant == "5" {
            self.first
        } else {
            &self.second
        };
        let events = self.place.events(key, address);
        ["bounced", "complained"].map(|kind| {
            let kind = format!("\"type\":\"{kind}\"");
            events.matches(&kind).count()
        })
    }
}

fn row(reason: &str, address: &str) -> (String, String) {
    (reason.to_owned(), address.to_owned())
}

fn bouncing(
    place: &Place,
    token: &str,
    records: &[(String, String)],
    running: &mut Running,
    subjects: &mut Vec<&'static str>,
) -> [String; 2] {
    let mut senders = Senders {
        place,
        records,
        subjects,
        first: token,
        second: place.key("6"),
    };
    turning_on(&mut senders);
    doubting(&mut senders);
    blocking(&mut senders);
    turning_off(&mut senders, running)
}

fn turning_on(senders: &mut Senders) {
    let error = senders.turn("5", "example.org", "on").expect_err("records");
    for part in [
        "bounce.example.org is not a CNAME of mx1.example.net",
        "\nbounce.example.org. IN CNAME mx1.example.net.\n",
        "\nmx1.example.net. IN MX 10 mx1.example.net.\n",
    ] {
        assert!(error.contains(part), "{error}");
    }
    let denied = senders.turn("6", "example.org", "on");
    refused(denied, "of tenant 6 not found");
    let from = senders.send("5", "bob@example.com", "bounces are off");
    assert_eq!(from, "ann@example.org");
    let place = senders.place;
    for domain in ["example.org", "example.net"] {
        let line = format!("bounce.{domain} CNAME mx1.example.net\n");
        place.zone.borrow_mut().push_str(&line);
    }
    place.publish(senders.records);
    for (tenant, domain) in [("5", "example.org"), ("6", "example.net")] {
        let on = senders.turn(tenant, domain, "on").expect("on");
        let end = format!(" {domain} verified bounces on\n");
        assert!(on.ends_with(&end), "{on}");
        assert_eq!(place.admin(&["domain", "list", tenant]), Ok(on));
    }
}

fn doubting(senders: &mut Senders) {
    let (kept, another) = ("kept@example.com", "bob@example.com");
    let good = senders.send("5", kept, "never bounced");
    let size = good.strip_suffix("@bounce.example.org").map(str::len);
    assert_eq!(size, Some(56), "{good}");
    for address in [
        swapped(&good, 1),
        swapped(&good, 6),
        swapped(&good, 30),
        swapped(&good, 50),
        good.replace("example.org", "example.net"),
        good.replace("bounce.", ""),
        "ann@example.org".to_owned(),
        "postmaster@bounce.example.org".to_owned(),
    ] {
        refused(
            senders.place.report(&address, &bounce(kept, "5.1.1")),
            "< 550 ",
        );
    }
    let text = format!("Subject: 5.1.1\r\n\r\nFinal-Recipient: rfc822; {kept}\r\n");
    for (subject, body) in [
        ("bounce of another address", bounce(another, "5.1.1")),
        ("bounce with another reason", bounce(kept, "5.7.1")),
        ("only a delay", bounce(kept, "4.4.7")),
        ("complaint of another address", complaint(another)),
        ("complaint without address", complaint("")),
        ("not a report", text),
    ] {
        let to = senders.send("5", kept, subject);
        senders.report(&to, &body);
    }
    for tenant in ["5", "6"] {
        assert_eq!(senders.blocked(tenant), [], "tenant {tenant}");
    }
    assert_eq!(senders.seen("5", kept), [2, 2]);
    assert_eq!(senders.seen("5", another), [0, 0]);
    println!("no address is blocked by 8 forged and 6 doubtful reports");
}

fn blocking(senders: &mut Senders) {
    let (late, angry) = ("late@example.com", "angry@example.com");
    let slow = senders.place.dir.join("mail/slow");
    fs::write(&slow, "").expect("slow");
    let bounced = senders.send("5", late, "bounced at once");
    let early = senders.place.report(&bounced, &bounce(late, "5.1.1"));
    refused(early, "< 451 ");
    fs::remove_file(&slow).expect("slow");
    let spam = senders.send("5", angry, "marked as spam");
    let other = senders.send("6", late, "of another tenant");
    assert!(other.ends_with("@bounce.example.net"), "{other}");
    for _ in 0..2 {
        senders.report(&bounced, &bounce(late, "5.1.1"));
        senders.report(&spam, &complaint(angry));
    }
    let expected = [row("bounce", late), row("complaint", angry)];
    assert_eq!(senders.blocked("5"), expected);
    assert_eq!(senders.blocked("6"), []);
    assert_eq!(senders.seen("5", late), [1, 0]);
    assert_eq!(senders.seen("5", angry), [0, 1]);
    assert_eq!(senders.seen("6", late), [0, 0]);
    for to in [late, angry] {
        let again = (senders.place).json(senders.first, "ann@example.org", to, "never sent");
        refused(again, "\"suppressed\"");
    }
    senders.send("6", late, "still allowed");
    senders.report(&other, &bounce(late, "5.2.1"));
    assert_eq!(senders.blocked("6"), [row("bounce", late)]);
    assert_eq!(senders.blocked("5"), expected);
    assert_eq!(senders.seen("5", late), [1, 0]);
    println!("a bounce and a complaint block the address for their own tenant only");
}

fn turning_off(senders: &mut Senders, running: &mut Running) -> [String; 2] {
    let bob = "bob@example.com";
    let before = senders.send("5", bob, "sent before off");
    let other = senders.send("6", bob, "of a tenant deleted later");
    let off = senders.turn("5", "example.org", "off").expect("off");
    assert!(off.ends_with(" example.org verified\n"), "{off}");
    let (status, _) = running.stop();
    assert!(status.success(), "{status}");
    running.serve(senders.place);
    let from = senders.send("5", bob, "sent after off");
    assert_eq!(from, "ann@example.org");
    senders.report(&before, &bounce(bob, "5.1.1"));
    let blocked = senders.blocked("5");
    assert!(blocked.contains(&row("bounce", bob)), "{blocked:?}");
    assert_eq!(blocked.len(), 3);
    for (_, address) in blocked {
        let removed = (senders.place).admin(&["suppression", "remove", "5", &address]);
        removed.expect("removed");
    }
    senders.turn("5", "example.org", "on").expect("on again");
    let subject = "smtp keeps its sender";
    senders.place.smtp(senders.first, subject);
    assert_eq!(senders.arrived(subject), "ann@example.org");
    println!("a late bounce still counts after off and a restart");
    [before, other]
}

fn returning(place: &Place, old: &str) {
    let list = |what: &str| place.admin(&[what, "list", "5"]).expect("list");
    let blocked = list("suppression");
    assert!(!list("domain").contains("bounces"), "{}", list("domain"));
    assert_eq!(place.return_path("after the loss"), "ann@example.org");
    let late = bounce("bob@example.com", "5.1.1");
    place.report(old, &late).expect("accepted and dropped");
    assert_eq!(list("suppression"), blocked);
    let on = place.admin(&["domain", "bounces", "5", "example.org", "on"]);
    assert!(on.expect("on").ends_with(" verified bounces on\n"));
    println!("restored with bounces off, and a report from before the loss is dropped");
}

fn stopping(
    place: &Place,
    token: &str,
    records: &[(String, String)],
    running: &mut Running,
    subjects: &mut Vec<&'static str>,
) {
    let before = place.mail().len();
    let mark = |name: &str| place.dir.join("mail").join(name);
    let send = |subject| {
        place
            .json(token, "ann@example.org", "bob@example.com", subject)
            .expect("accepted");
    };
    fs::write(mark("slow"), "").expect("slow");
    send("while stopping");
    until("the open delivery", || place.mail().len() > before);
    fs::write(mark("hold"), "").expect("hold");
    send("not yet sent");
    until("the held delivery", || mark("held").exists());
    let smtp = place.idle("idle-smtp", "587", "");
    let http = place.idle(
        "idle-http",
        "8080",
        "GET /healthz HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n",
    );
    let log = |name: &str| place.log(name);
    until("the idle SMTP connection", || {
        log("idle-smtp").contains("220 ")
    });
    until("the idle HTTP connection", || {
        log("idle-http").contains("200 OK")
    });

    let slow = mark("slow");
    let answering = spawn(move || {
        sleep(SLOW);
        fs::remove_file(slow).expect("slow");
    });
    let (status, waited) = running.stop();
    answering.join().expect("answer");
    assert!(status.success(), "{status}");
    assert!(
        waited > SLOW / 2 && waited < SLOW + Duration::from_secs(2),
        "{waited:?}"
    );
    println!("stopped in {waited:?} with a delivery and idle connections open");
    for mut idle in [smtp, http] {
        assert!(idle.wait().expect("idle").success());
    }
    let last = log("idle-smtp");
    assert!(
        last.ends_with("421 4.3.2 Service shutting down\r\n"),
        "{last}"
    );
    assert_eq!(place.mail().len(), before + 1);

    fs::remove_file(mark("hold")).expect("hold");
    running.serve(place);
    send("after the stop");
    until("the waiting mail", || place.mail().len() >= before + 3);
    subjects.extend(["while stopping", "not yet sent", "after the stop"]);
    delivered(place, subjects, records);
}

fn backing_up(place: &Place) -> String {
    let file = |name: &str| fs::read(place.dir.join("backup").join(name)).ok();
    let status = |name: &str| {
        let status = place.admin(&["status"]).expect("status");
        let line = status.lines().find_map(|l| l.strip_prefix(name));
        line.expect("line").trim().to_owned()
    };
    let refused = place.admin(&["backup"]).expect_err("no code");
    assert!(refused.contains("bunzzle keys recovery"), "{refused}");
    assert_eq!(status("backup"), "never");
    assert_eq!(status("records"), "never");
    assert!(file("backup").is_none() && file("records").is_none());

    let code = place.recovery();
    let made = place.admin(&["backup"]).expect("backup");
    let time = status("backup");
    let start = format!("backup {time} bytes ");
    assert!(made.starts_with(&start), "{made}");
    assert!(made.ends_with(&format!("\nrecords {}\n", status("records"))));
    let (backup, records) = (file("backup").expect("backup"), file("records"));
    for name in ["backup", "records"] {
        let meta = fs::metadata(place.dir.join("backup").join(name)).expect("file");
        assert_eq!((meta.uid(), meta.mode() & 0o777), (ENGINE, 0o600));
    }
    for clear in ["example.org", "example.net"] {
        let clear = clear.as_bytes();
        assert!(!backup.windows(clear.len()).any(|w| w == clear));
    }

    let token = place.key("5");
    let id = |list: &str| {
        let last = list.lines().last().expect("key").to_owned();
        last.split(' ').nth(1).expect("id").to_owned()
    };
    let id = id(&place.admin(&["key", "list", "5"]).expect("keys"));
    let denied = place.admin(&["key", "revoke", "6", &id]);
    assert!(denied.expect_err("other tenant").contains("not found"));
    assert_eq!(file("records"), records);
    let revoked = place.admin(&["key", "revoke", "5", &id]).expect("revoke");
    assert_eq!(revoked.lines().count(), 1, "{revoked}");
    assert_ne!(file("records"), records);
    assert_eq!(file("backup"), Some(backup));
    let sent = place.json(&token, "ann@example.org", "bob@example.com", "never sent");
    assert!(sent.expect_err("revoked").contains("401"));
    println!("backup made, and the records follow a revoked key");
    code
}

fn hold(place: &Place, tenant: &str, domain: &str, token: &str) {
    let mark = |name: &str| place.dir.join("mail").join(name);
    let _ = fs::remove_file(mark("held"));
    fs::write(mark("hold"), "").expect("hold");
    let from = format!("ann@{domain}");
    place
        .json(token, &from, "bob@example.com", "never sent")
        .expect("accepted");
    until("the held delivery", || mark("held").exists());
    place
        .admin(&["tenant", "suspend", tenant])
        .expect("suspend");
}

fn release(place: &Place) {
    fs::remove_file(place.dir.join("mail/hold")).expect("hold");
}

fn deleting(
    place: &Place,
    token: &str,
    records: &mut Vec<(String, String)>,
    running: &mut Running,
    subjects: &mut Vec<&'static str>,
) {
    let delete = |args: &[&str]| place.admin(&[&["tenant", "delete"], args].concat());
    let is = |id: &str, state: &str| {
        let tenants = place.admin(&["tenant", "list", "from", id]).expect("list");
        tenants.starts_with(&format!("tenant {id} {state} "))
    };
    let owned =
        |tenant| ["key", "domain"].map(|what| place.admin(&[what, "list", tenant]).expect("list"));
    let use_key = |token: &str, domain: &str| {
        let from = format!("ann@{domain}");
        place.json(token, &from, "bob@example.com", "never sent")
    };
    let kept = owned("5");

    refused(delete(&["6", "domain", "example.net"]), "suspend it first");
    let token6 = place.key("6");
    hold(place, "6", "example.net", &token6);
    refused(delete(&["6", "without-domains"]), "has domains");
    refused(delete(&["6", "domain", "example.org"]), "not found");
    assert!(is("6", "suspended"));
    let records_file = place.dir.join("backup/records");
    let before = fs::read(&records_file).expect("records");
    let reply = delete(&["6", "domain", "example.net"]).expect("delete");
    assert!(!reply.contains("warning"), "{reply}");
    assert!(reply.starts_with("tenant 6 deleting, version "), "{reply}");
    until("the key deletion", || {
        let audit = fs::read_to_string(place.dir.join("keys/audit")).expect("audit");
        audit.contains(" delete 6 1 ")
    });
    assert!(is("6", "deleting"));
    let again = delete(&["6", "domain", "example.net"]);
    assert_eq!(
        again.as_deref().map(str::trim),
        Ok("tenant 6 already deleting")
    );
    refused(
        place.admin(&["tenant", "resume", "6"]),
        "tenant 6 is deleting",
    );
    release(place);
    until("the deleted tenant", || is("6", "deleted"));
    assert_ne!(fs::read(&records_file).expect("records"), before);
    refused(use_key(&token6, "example.net"), "401");
    assert_eq!(place.mail().len(), subjects.len());
    println!("tenant 6: deleted while a delivery was open");

    for (id, domain, signal) in [
        ("7", "example.edu", "-TERM"),
        ("8", "example.info", "-KILL"),
    ] {
        let token = place.sender(id, domain, records);
        hold(place, id, domain, &token);
        delete(&[id, "domain", domain]).expect("delete");
        assert!(is(id, "deleting"));
        let (status, waited) = running.end(signal);
        assert_eq!(status.success(), signal == "-TERM", "{status}");
        assert!(waited < Duration::from_secs(5), "{waited:?}");
        running.serve(place);
        until("the resumed deletion", || is(id, "deleted"));
        release(place);
        refused(use_key(&token, domain), "401");
        println!("tenant {id}: deleted after {signal} during the deletion");
    }

    place
        .admin(&["tenant", "create", "9", "1"])
        .expect("create");
    place.admin(&["tenant", "suspend", "9"]).expect("suspend");
    refused(delete(&["9", "domain", "example.org"]), "not found");
    delete(&["9", "without-domains"]).expect("delete");
    until("the tenant without domains", || is("9", "deleted"));
    refused(
        place.admin(&["tenant", "create", "9", "1"]),
        "cannot be used again",
    );

    assert_eq!(owned("5"), kept);
    place
        .json(
            token,
            "ann@example.org",
            "bob@example.com",
            "after the deletions",
        )
        .expect("accepted");
    subjects.push("after the deletions");
    delivered(place, subjects, records);
    sleep(SLOW);
    delivered(place, subjects, records);
}

fn losing(
    place: &Place,
    token: &str,
    code: &str,
    records: &[(String, String)],
    running: &mut Running,
    subjects: &mut Vec<&'static str>,
) {
    let mark = |name: &str| place.dir.join("mail").join(name);
    let send = |token: &str, to: &str, subject| place.json(token, "ann@example.org", to, subject);
    let gone = "gone@example.com";
    let suppressed = || {
        place
            .admin(&["suppression", "list", "5"])
            .expect("suppressions")
    };
    fs::write(mark("gone"), gone).expect("gone");
    send(token, gone, "to nobody").expect("accepted");
    until("the suppression", || !suppressed().is_empty());
    let line = suppressed();
    place.admin(&["backup"]).expect("backup");
    let _ = fs::remove_file(mark("held"));
    fs::write(mark("hold"), "").expect("hold");
    send(token, "bob@example.com", "never sent").expect("accepted");
    until("the held delivery", || mark("held").exists());
    running.end("-KILL");
    running.end("-KILL");
    fs::remove_file(mark("hold")).expect("hold");

    fs::remove_file(place.dir.join("data/store")).expect("lost disk");
    for file in fs::read_dir(place.dir.join("keys")).expect("keys") {
        fs::remove_file(file.expect("file").path()).expect("lost keys");
    }
    let (config, keys) = (place.path("engine.toml"), place.path("keys"));
    let (size, backup) = ("2049MiB", place.path("backup"));
    let mut command = Command::new(place.path("bunzzle"));
    command.args(["restore", "run", &config, size, &keys, &backup]);
    command.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut child = command.spawn().expect("start");
    write!(child.stdin.take().expect("input"), "{code}\nrestore\n").expect("answers");
    let output = child.wait_with_output().expect("exit");
    let report = String::from_utf8(output.stdout).expect("text");
    assert!(output.status.success(), "{report}");
    for expected in [
        "suspended, domains 1, webhooks 0, suppressed addresses 1\n",
        "domain example.org of tenant 5 -> bounces off\n",
    ] {
        assert!(report.contains(expected), "{report}");
    }

    running.keys(place);
    running.serve(place);
    let tenants = place.admin(&["tenant", "list"]).expect("tenants");
    let states: Vec<&str> = tenants
        .lines()
        .filter_map(|l| l.split(' ').nth(2))
        .collect();
    let gone_for_good = ["deleted"; 4];
    assert_eq!(states, [&["suspended"], &gone_for_good[..]].concat());
    place.admin(&["tenant", "resume", "5"]).expect("resume");
    let refused = send(token, "bob@example.com", "never sent");
    assert!(refused.expect_err("an old key").contains("401"));
    assert_eq!(suppressed(), line);
    let token = place.key("5");
    let refused = send(&token, gone, "suppressed").expect_err("suppressed");
    assert!(refused.contains("\"suppressed\""), "{refused}");
    send(&token, "bob@example.com", "after the loss").expect("accepted");
    subjects.push("after the loss");
    delivered(place, subjects, records);
    sleep(SLOW);
    delivered(place, subjects, records);
    println!("restored on empty disks: old mail and old keys stay gone");
}

fn record(line: &str) -> (String, String) {
    let (name, text) = line.split_once(". IN TXT ").expect("record");
    let text = text.split('"').skip(1).step_by(2).collect();
    (name.to_owned(), text)
}

fn signatures(message: &[u8], records: &[(String, String)]) -> usize {
    let split = message
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("header end");
    let (header, body) = (&message[..split + 2], &message[split + 4..]);
    let mut hash = BodyHash::new();
    hash.update(body);
    let hash = hash.finish();
    let fields = dkim::parse(header).expect("header");
    let mut valid = 0;
    for at in 0..fields.len() {
        if !fields[at].is("dkim-signature") {
            continue;
        }
        let check = dkim::check(&fields, at, &hash).expect("signature");
        let name = format!("{}._domainkey.{}", check.selector, check.domain);
        let (_, text) = records
            .iter()
            .find(|(owner, _)| *owner == name)
            .unwrap_or_else(|| panic!("no record at {name}"));
        let (_, key) = text.split_once("p=").expect("public key");
        let key = base64::decode(key.as_bytes()).expect("base64");
        let signed = match check.alg {
            DkimAlg::Ed25519Sha256 => {
                UnparsedPublicKey::new(&ED25519, key).verify(&check.digest, &check.signature)
            }
            DkimAlg::RsaSha256 => {
                let digest = Digest::import_less_safe(&check.digest, &SHA256).expect("digest");
                UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, key)
                    .verify_digest(&digest, &check.signature)
            }
        };
        signed.unwrap_or_else(|_| panic!("the signature by {name} does not match"));
        valid += 1;
    }
    valid
}

fn until(what: &str, done: impl Fn() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < WAIT, "timed out waiting for {what}");
        sleep(Duration::from_millis(100));
    }
}

fn tool(name: &str, args: &[&str]) -> String {
    let output = Command::new(name).args(args).output().expect(name);
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{name} {args:?}: {text}");
    String::from_utf8(output.stdout).expect("text")
}

fn inside(name: &str, user: u32, program: &str) -> Command {
    let user = user.to_string();
    let mut command = Command::new("ip");
    command.args(["netns", "exec", name, "setpriv", "--clear-groups"]);
    command.args(["--reuid", &user, "--regid", &user]);
    if user == ENGINE.to_string() {
        command.args(["--inh-caps", LOW_PORTS, "--ambient-caps", LOW_PORTS]);
    }
    command.arg(program);
    command
}

struct Running(Vec<Child>);

impl Running {
    fn up(&mut self, what: &str, done: impl Fn() -> bool) {
        let child = self.0.last_mut().expect("child");
        let start = Instant::now();
        while !done() {
            let status = child.try_wait().expect("status");
            assert!(status.is_none(), "{what} stopped: {status:?}");
            assert!(start.elapsed() < WAIT, "timed out waiting for {what}");
            sleep(Duration::from_millis(100));
        }
    }

    fn keys(&mut self, place: &Place) {
        let engine = ENGINE.to_string();
        let socket = place.path("run/keys.sock");
        let _ = fs::remove_file(&socket);
        let args = ["keys", "run", &place.path("keys"), &socket, &engine];
        self.0.push(place.start(KEYS, &args));
        self.up("the key server", || Path::new(&socket).exists());
    }

    fn serve(&mut self, place: &Place) {
        let config = place.path("engine.toml");
        self.0.push(place.start(ENGINE, &["serve", &config]));
        self.up("the engine", || place.admin(&["status"]).is_ok());
    }

    fn stop(&mut self) -> (ExitStatus, Duration) {
        self.end("-TERM")
    }

    fn end(&mut self, signal: &str) -> (ExitStatus, Duration) {
        let mut child = self.0.pop().expect("child");
        let start = Instant::now();
        tool("kill", &[signal, &child.id().to_string()]);
        (child.wait().expect("exit"), start.elapsed())
    }

    fn finish(mut self) {
        while !self.0.is_empty() {
            let (status, _) = self.stop();
            if !self.0.is_empty() {
                println!("stopped: {status}");
            }
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct Place {
    dir: PathBuf,
    near: String,
    far: String,
    zone: RefCell<String>,
}

impl Drop for Place {
    fn drop(&mut self) {
        if std::thread::panicking() {
            for log in ["keys", "serve", "remote"] {
                let text = fs::read_to_string(self.dir.join(log).with_extension("log"));
                eprintln!("--- {log}\n{}", text.unwrap_or_default());
            }
        }
        for name in [&self.near, &self.far] {
            let _ = Command::new("ip").args(["netns", "del", name]).status();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Place {
    fn new() -> Self {
        assert_eq!(tool("id", &["-u"]).trim(), "0", "run this test as root");
        let id = std::process::id();
        let dir = PathBuf::from(format!("/var/tmp/bunzzle-install-{id}"));
        fs::create_dir(&dir).expect("directory");
        Self {
            dir,
            near: format!("bz-near-{id}"),
            far: format!("bz-far-{id}"),
            zone: RefCell::default(),
        }
    }

    fn path(&self, name: &str) -> String {
        self.dir.join(name).to_str().expect("path").to_owned()
    }

    fn network(&self) {
        for name in [&self.near, &self.far] {
            tool("ip", &["netns", "add", name]);
            tool("ip", &["-n", name, "link", "set", "lo", "up"]);
        }
        tool(
            "ip",
            &[
                "-n", &self.near, "link", "add", "link0", "type", "veth", "peer", "name", "link0",
                "netns", &self.far,
            ],
        );
        for (name, address) in [(&self.near, NEAR), (&self.far, FAR)] {
            let address = format!("{address}/24");
            tool(
                "ip",
                &["-n", name, "address", "add", &address, "dev", "link0"],
            );
            tool("ip", &["-n", name, "link", "set", "link0", "up"]);
        }
    }

    fn files(&self) {
        let own = |name: &str, user, mode| {
            let path = self.dir.join(name);
            chown(&path, Some(user), Some(user)).expect("owner");
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("mode");
        };
        own("", 0, 0o755);
        fs::copy(env!("CARGO_BIN_EXE_bunzzle"), self.dir.join("bunzzle")).expect("binary");
        own("bunzzle", 0, 0o755);
        for (name, user, mode) in [
            ("keys", KEYS, 0o700),
            ("run", KEYS, 0o755),
            ("data", ENGINE, 0o700),
            ("backup", ENGINE, 0o700),
            ("mail", 0, 0o700),
        ] {
            fs::create_dir(self.dir.join(name)).expect("directory");
            own(name, user, mode);
        }
        fs::write(
            self.dir.join("tls.pem"),
            include_bytes!("../../node/tests/data/a.pem"),
        )
        .expect("chain");
        fs::write(
            self.dir.join("tls.key"),
            include_bytes!("../../node/tests/data/a.key"),
        )
        .expect("key");
        own("tls.key", ENGINE, 0o600);
        self.publish(&[]);
        let dir = self.dir.display();
        let config = format!(
            "[node]\nid = 1\nname = \"mx1.example.net\"\ncores = 1\n\
             [store]\npath = \"{dir}/data/store\"\n\
             [keys]\nsocket = \"{dir}/run/keys.sock\"\nserver = {KEYS}\n\
             [tls]\nchain = \"{dir}/tls.pem\"\nkey = \"{dir}/tls.key\"\n\
             [dns]\nservers = [\"{FAR}\"]\n\
             [[listen]]\naddress = \"127.0.0.1:587\"\n\
             [[listen]]\naddress = \"{NEAR}:25\"\nmx = true\n\
             [admin]\nsocket = \"{dir}/data/admin.sock\"\n\
             [backup]\ndir = \"{dir}/backup\"\n\
             [api]\nplain = [\"127.0.0.1:8080\"]\n"
        );
        fs::write(self.dir.join("engine.toml"), config).expect("config");
    }

    fn publish(&self, records: &[(String, String)]) {
        let mut zone = format!(
            "example.com MX mail.example.com\nmail.example.com A {FAR}\n\
             mx1.example.net MX mx1.example.net\nmx1.example.net A {NEAR}\n\
             mx1.example.net TXT v=spf1 ip4:{NEAR} -all\n{}",
            self.zone.borrow()
        );
        for (name, text) in records {
            writeln!(zone, "{name} TXT {text}").expect("zone");
        }
        let next = self.dir.join("zone.next");
        fs::write(&next, zone).expect("zone");
        fs::rename(next, self.dir.join("zone")).expect("zone");
    }

    fn bunzzle(&self, user: u32, args: &[&str]) -> Command {
        let mut command = inside(&self.near, user, &self.path("bunzzle"));
        command.args(args);
        command
    }

    fn run(&self, user: u32, args: &[&str]) -> String {
        let output = self.bunzzle(user, args).output().expect("bunzzle");
        let text = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{args:?}: {text}");
        String::from_utf8(output.stdout).expect("text")
    }

    fn admin(&self, args: &[&str]) -> Result<String, String> {
        let config = self.path("engine.toml");
        let all = [&["admin", config.as_str()], args].concat();
        let output = self.bunzzle(ENGINE, &all).output().expect("bunzzle");
        if output.status.success() {
            Ok(String::from_utf8(output.stdout).expect("text"))
        } else {
            Err(String::from_utf8_lossy(&output.stderr).into_owned())
        }
    }

    fn sender(&self, tenant: &str, domain: &str, records: &mut Vec<(String, String)>) -> String {
        let admin = |args: &[&str]| self.admin(args).expect("admin command");
        admin(&["tenant", "create", tenant, "1"]);
        let token = self.key(tenant);
        let added = admin(&["domain", "add", tenant, domain]);
        let new: Vec<(String, String)> = added.lines().skip(1).map(record).collect();
        assert_eq!(new.len(), 2, "{added}");
        assert!(self.admin(&["domain", "verify", tenant, domain]).is_err());
        records.extend(new);
        self.publish(records);
        let verified = admin(&["domain", "verify", tenant, domain]);
        assert!(
            verified.ends_with(&format!(" {domain} verified\n")),
            "{verified}"
        );
        token
    }

    fn key(&self, tenant: &str) -> String {
        let made = self.admin(&["key", "create", tenant, "smtp,api"]);
        made.expect("key")
            .split_whitespace()
            .max_by_key(|word| word.len())
            .expect("token")
            .to_owned()
    }

    fn recovery(&self) -> String {
        let mut command = self.bunzzle(KEYS, &["keys", "recovery", &self.path("keys")]);
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        let mut child = command.spawn().expect("start");
        let mut output = BufReader::new(child.stdout.take().expect("output"));
        let mut shown = String::new();
        while !shown.contains("cannot be restored") {
            assert!(output.read_line(&mut shown).expect("code") > 0, "{shown}");
        }
        let code = shown.lines().nth(2).expect("code").trim().to_owned();
        let mut input = child.stdin.take().expect("input");
        writeln!(input, "{code}").expect("answer");
        output.read_line(&mut shown).expect("rest");
        assert!(child.wait().expect("exit").success(), "no recovery code");
        code
    }

    fn return_path(&self, subject: &str) -> String {
        let line = format!("\r\nSubject: {subject}\r\n");
        let files = fs::read_dir(self.dir.join("mail")).expect("mail");
        let mut paths = files.map(|file| file.expect("file").path());
        let found = paths.find(|path| {
            path.extension().is_some_and(|e| e == "eml")
                && String::from_utf8_lossy(&fs::read(path).expect("message")).contains(&line)
        });
        let from = found.expect("message").with_extension("from");
        fs::read_to_string(from).expect("sender")
    }

    fn report(&self, to: &str, body: &str) -> Result<String, String> {
        let file = self.path("report.txt");
        fs::write(&file, body).expect("report");
        let server = format!("smtp://{NEAR}:25");
        let args = [
            "--verbose",
            "--mail-rcpt",
            to,
            "--upload-file",
            &file,
            &server,
        ];
        curl(&self.far, &args).map_err(|error| {
            let mut replies = error.lines().filter(|line| line.starts_with("< "));
            replies.next_back().unwrap_or(&error).to_owned()
        })
    }

    fn events(&self, token: &str, recipient: &str) -> String {
        let header = format!("Authorization: Bearer {token}");
        let url = format!("http://127.0.0.1:8080/v1/search?recipient={recipient}&limit=100");
        curl(&self.near, &["--header", &header, &url]).expect("events")
    }

    fn mail(&self) -> Vec<Vec<u8>> {
        let files = fs::read_dir(self.dir.join("mail")).expect("mail");
        files
            .map(|file| file.expect("file").path())
            .filter(|path| path.extension().is_some_and(|e| e == "eml"))
            .map(|path| fs::read(path).expect("message"))
            .collect()
    }

    fn logged(&self, mut command: Command, name: &str) -> Child {
        let log = fs::File::create(self.dir.join(name).with_extension("log")).expect("log");
        command
            .stdin(Stdio::null())
            .stdout(log.try_clone().expect("log"))
            .stderr(log)
            .spawn()
            .expect("start")
    }

    fn start(&self, user: u32, args: &[&str]) -> Child {
        self.logged(self.bunzzle(user, args), args[0])
    }

    fn remote(&self) -> Child {
        let test = std::env::current_exe().expect("test program");
        let mut command = inside(&self.far, 0, test.to_str().expect("path"));
        command.args(["remote", &self.path("")]);
        self.logged(command, "remote")
    }

    fn idle(&self, name: &str, port: &str, first: &str) -> Child {
        let script = format!(
            "exec 3<>/dev/tcp/127.0.0.1/{port}; printf '{first}' >&3; exec timeout 60 cat <&3"
        );
        let mut command = inside(&self.near, ENGINE, "bash");
        command.args(["-c", &script]);
        self.logged(command, name)
    }

    fn log(&self, name: &str) -> String {
        let log = self.dir.join(name).with_extension("log");
        fs::read_to_string(log).unwrap_or_default()
    }

    fn upload(&self, name: &'static str, token: &str, body: &str, sent: usize) -> Upload {
        let head = format!(
            "POST /v1/messages HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\
             Authorization: Bearer {token}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n",
            body.len()
        );
        let first = self.path(&format!("{name}.first"));
        fs::write(&first, head + &body[..sent]).expect("first");
        let rest = self.path(&format!("{name}.rest"));
        let script = format!(
            "exec 3<>/dev/tcp/127.0.0.1/8080; cat {first} >&3; echo sent; \
             until [ -e {rest} ]; do sleep 0.1; done; cat {rest} >&3; exec timeout 60 cat <&3"
        );
        let mut command = inside(&self.near, ENGINE, "bash");
        command.args(["-c", &script]);
        let child = self.logged(command, name);
        until("the upload", || self.log(name).contains("sent"));
        Upload { child, name }
    }

    fn json(&self, token: &str, from: &str, to: &str, subject: &str) -> Result<String, String> {
        let body =
            format!(r#"{{"from":"{from}","to":"{to}","subject":"{subject}","text":"Hello"}}"#);
        let args = [
            "--header",
            &format!("Authorization: Bearer {token}"),
            "--header",
            "Content-Type: application/json",
            "--data-binary",
            &body,
            "http://127.0.0.1:8080/v1/messages",
        ];
        curl(&self.near, &args)
    }

    fn text(subject: &str) -> String {
        format!(
            "From: ann@example.org\r\nTo: bob@example.com\r\nSubject: {subject}\r\n\r\nHello\r\n"
        )
    }

    fn send(&self, token: &str) {
        self.json(token, "ann@example.org", "bob@example.com", "by json")
            .expect("by json");
        let args = [
            "--header",
            &format!("Authorization: Bearer {token}"),
            "--header",
            "Content-Type: message/rfc822",
            "--header",
            "Envelope-From: ann@example.org",
            "--header",
            "Envelope-To: bob@example.com",
            "--data-binary",
            &Self::text("by raw"),
            "http://127.0.0.1:8080/v1/messages/raw",
        ];
        curl(&self.near, &args).expect("by raw");
        self.smtp(token, "by smtp");
    }

    fn smtp(&self, token: &str, subject: &str) {
        let file = self.path("mail.txt");
        fs::write(&file, Self::text(subject)).expect("mail");
        let args = [
            "--ssl-reqd",
            "--insecure",
            "--user",
            &format!("5:{token}"),
            "--mail-from",
            "ann@example.org",
            "--mail-rcpt",
            "bob@example.com",
            "--upload-file",
            &file,
            "smtp://127.0.0.1:587",
        ];
        curl(&self.near, &args).expect(subject);
    }
}

fn curl(network: &str, args: &[&str]) -> Result<String, String> {
    let mut command = inside(network, ENGINE, "curl");
    command.args([
        "--silent",
        "--show-error",
        "--fail-with-body",
        "--max-time",
        "30",
    ]);
    let output = command.args(args).output().expect("curl");
    let text = String::from_utf8_lossy(&output.stdout);
    let error = String::from_utf8_lossy(&output.stderr);
    if output.status.success() {
        Ok(text.into_owned())
    } else {
        Err(format!("curl: {text} {error}"))
    }
}

fn remote(dir: &Path) {
    let zone = dir.join("zone");
    let dns = UdpSocket::bind((FAR, 53)).expect("bind DNS");
    drop(spawn(move || {
        let mut query = [0; 4096];
        while let Ok((size, from)) = dns.recv_from(&mut query) {
            let zone = fs::read_to_string(&zone).expect("zone");
            if let Some(reply) = answer(&query[..size], &zone) {
                let _ = dns.send_to(&reply, from);
            }
        }
    }));
    let listener = TcpListener::bind((FAR, 25)).expect("bind SMTP");
    for (n, stream) in listener.incoming().enumerate() {
        let mail = dir.join("mail");
        let stream = stream.expect("stream");
        drop(spawn(move || receive(stream, &mail, n)));
    }
}

fn answer(query: &[u8], zone: &str) -> Option<Vec<u8>> {
    let mut at = 12;
    let mut labels = Vec::new();
    while *query.get(at)? != 0 {
        let size = usize::from(query[at]);
        labels.push(String::from_utf8_lossy(query.get(at + 1..at + 1 + size)?).to_lowercase());
        at += 1 + size;
    }
    let name = labels.join(".");
    let kind = match query.get(at + 1..at + 3)? {
        [0, 1] => "A",
        [0, 15] => "MX",
        [0, 16] => "TXT",
        _ => "",
    };
    let values = |name: &str, kind: &str| -> Vec<&str> {
        let start = format!("{name} {kind} ");
        zone.lines()
            .filter_map(|l| l.strip_prefix(&start))
            .collect()
    };
    let alias = values(&name, "CNAME").pop();
    let owner = alias.unwrap_or(&name);
    let mut found: Vec<(&str, [u8; 2], Vec<u8>)> = Vec::new();
    found.extend(alias.map(|target| (&*name, [0, 5], wire(target))));
    for value in values(owner, kind) {
        let data = match kind {
            "A" => value.split('.').filter_map(|n| n.parse().ok()).collect(),
            "MX" => [&[0, 10][..], &wire(value)].concat(),
            _ => pieces(value.as_bytes().chunks(255)),
        };
        found.push((owner, [query[at + 1], query[at + 2]], data));
    }
    let known = zone.lines().any(|l| l.split(' ').next() == Some(owner));
    let rcode = if known { 0 } else { 3 };
    let count = u8::try_from(found.len()).ok()?;
    let mut reply = query[..2].to_vec();
    reply.extend([0x85, 0x80 | rcode, 0, 1, 0, count, 0, 0, 0, 0]);
    reply.extend(query.get(12..at + 5)?);
    for (owner, kind, data) in found {
        reply.extend(wire(owner));
        reply.extend(kind);
        reply.extend([0, 1, 0, 0, 0, 60]);
        reply.extend(u16::try_from(data.len()).ok()?.to_be_bytes());
        reply.extend(data);
    }
    Some(reply)
}

fn wire(name: &str) -> Vec<u8> {
    let mut out = pieces(name.split('.').map(str::as_bytes));
    out.push(0);
    out
}

fn pieces<'a>(parts: impl Iterator<Item = &'a [u8]>) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out.push(u8::try_from(part.len()).expect("short"));
        out.extend(part);
    }
    out
}

fn receive(stream: TcpStream, dir: &Path, connection: usize) {
    let mut output = stream.try_clone().expect("stream");
    let mut input = BufReader::new(stream);
    let mut say = |line: &str| output.write_all(format!("{line}\r\n").as_bytes()).is_ok();
    let hold = || {
        while dir.join("hold").exists() {
            fs::write(dir.join("held"), "").expect("held");
            sleep(Duration::from_millis(100));
        }
    };
    hold();
    say("220 mail.example.com ESMTP");
    let gone = |line: &str| {
        fs::read_to_string(dir.join("gone")).is_ok_and(|address| line.contains(&address))
    };
    let mut count = 0;
    let mut from = String::new();
    let mut line = String::new();
    while input.read_line(&mut line).is_ok_and(|size| size > 0) {
        let word = line
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_uppercase();
        let reply = match word.as_str() {
            "EHLO" => "250-mail.example.com\r\n250 8BITMIME",
            "MAIL" => {
                let path = line.split(['<', '>']).nth(1);
                path.unwrap_or_default().clone_into(&mut from);
                hold();
                "250 2.0.0 ok"
            }
            "DATA" => {
                say("354 go on");
                let Some(message) = data(&mut input) else {
                    return;
                };
                let file = dir.join(format!("{connection}-{count}"));
                count += 1;
                fs::write(&file, message).expect("message");
                fs::write(file.with_extension("from"), &from).expect("sender");
                fs::rename(&file, file.with_extension("eml")).expect("message");
                while dir.join("slow").exists() {
                    sleep(Duration::from_millis(100));
                }
                "250 2.0.0 stored"
            }
            "RCPT" if gone(&line) => "550 5.1.1 no such user",
            "QUIT" => "221 2.0.0 bye",
            _ => "250 2.0.0 ok",
        };
        if !say(reply) || word == "QUIT" {
            return;
        }
        line.clear();
    }
}

fn data(input: &mut impl BufRead) -> Option<Vec<u8>> {
    let mut message = Vec::new();
    loop {
        let mut line = Vec::new();
        let size = input.read_until(b'\n', &mut line).expect("message line");
        if size == 0 {
            return None;
        }
        if line == b".\r\n" {
            return Some(message);
        }
        message.extend(line.strip_prefix(b".").unwrap_or(&line));
    }
}
