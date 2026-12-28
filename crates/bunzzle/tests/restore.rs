use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

const ENGINE: u32 = 2001;
const KEYS: u32 = 2002;
const WAIT: Duration = Duration::from_secs(60);
const SIZE: &str = "2049MiB";
const HOOK: &str = "https://hooks.example.org/in";

fn piped(mut command: Command) -> Command {
    command.stdin(Stdio::piped());
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    command
}

fn bunzzle(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_bunzzle"));
    command.args(args);
    piped(command)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn result(output: &Output) -> Result<String, String> {
    if output.status.success() {
        Ok(text(&output.stdout))
    } else {
        Err(text(&output.stderr))
    }
}

fn typed(args: &[&str], input: &str) -> Output {
    let mut child = bunzzle(args).spawn().expect("start");
    let mut stdin = child.stdin.take().expect("stdin");
    let _ = stdin.write_all(input.as_bytes());
    drop(stdin);
    child.wait_with_output().expect("exit")
}

fn free_port() -> u16 {
    let socket = TcpListener::bind("127.0.0.1:0").expect("bind");
    socket.local_addr().expect("address").port()
}

fn listing(dir: &Path) -> Vec<(PathBuf, u64, u64)> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).expect("directory") {
        let path = entry.expect("entry").path();
        let meta = fs::symlink_metadata(&path).expect("file");
        if meta.is_dir() {
            found.extend(listing(&path));
        } else {
            let changed = u64::try_from(meta.mtime_nsec()).expect("time");
            found.push((path, meta.len(), changed));
        }
    }
    found.sort();
    found
}

fn own(path: &Path, user: u32, mode: u32) {
    chown(path, Some(user), Some(user)).expect("owner");
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("mode");
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(format!("/var/tmp/bunzzle-{name}-{}", std::process::id()));
        fs::create_dir(&dir).expect("directory");
        own(&dir, 0, 0o755);
        fs::copy(env!("CARGO_BIN_EXE_bunzzle"), dir.join("bunzzle")).expect("binary");
        own(&dir.join("bunzzle"), 0, 0o755);
        Self(dir)
    }

    fn copies(&self, name: &str, from: &[(&Path, &str)]) -> PathBuf {
        let dir = self.0.join(name);
        fs::create_dir(&dir).expect("directory");
        for (from, file) in from {
            fs::copy(from.join(file), dir.join(file)).expect("copy");
        }
        dir
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Node {
    program: PathBuf,
    dir: PathBuf,
    api: u16,
    running: Vec<Child>,
}

impl Drop for Node {
    fn drop(&mut self) {
        for child in &mut self.running {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Node {
    fn new(scratch: &Scratch, name: &str) -> Self {
        let dir = scratch.0.join(name);
        fs::create_dir(&dir).expect("directory");
        own(&dir, 0, 0o755);
        for (part, user, mode) in [
            ("data", ENGINE, 0o700),
            ("backup", ENGINE, 0o700),
            ("keys", KEYS, 0o700),
            ("run", KEYS, 0o755),
        ] {
            let part = dir.join(part);
            fs::create_dir(&part).expect("directory");
            own(&part, user, mode);
        }
        let node = Self {
            program: scratch.0.join("bunzzle"),
            dir,
            api: free_port(),
            running: Vec::new(),
        };
        let chain = &include_bytes!("../../node/tests/data/a.pem")[..];
        fs::write(node.dir.join("tls.pem"), chain).expect("chain");
        let key = node.dir.join("tls.key");
        fs::write(&key, include_bytes!("../../node/tests/data/a.key")).expect("key");
        own(&key, ENGINE, 0o600);
        node.configure(1);
        node
    }

    fn configure(&self, id: u32) {
        let (dir, api, smtp) = (self.dir.display(), self.api, free_port());
        let config = format!(
            "[node]\nid = {id}\nname = \"mx1.example.net\"\ncores = 1\n\
             [store]\npath = \"{dir}/data/store\"\n\
             [keys]\nsocket = \"{dir}/run/keys\"\nserver = {KEYS}\n\
             [tls]\nchain = \"{dir}/tls.pem\"\nkey = \"{dir}/tls.key\"\n\
             [dns]\nservers = [\"127.0.0.1\"]\n\
             [[listen]]\naddress = \"127.0.0.1:{smtp}\"\n\
             [admin]\nsocket = \"{dir}/data/admin\"\n\
             [backup]\ndir = \"{dir}/backup\"\n\
             [api]\nplain = [\"127.0.0.1:{api}\"]\n"
        );
        fs::write(self.dir.join("engine.toml"), config).expect("config");
    }

    fn path(&self, name: &str) -> String {
        self.dir.join(name).to_str().expect("path").to_owned()
    }

    fn by(&self, user: u32, args: &[&str]) -> Command {
        let mut command = Command::new("setpriv");
        let user = user.to_string();
        command.args(["--clear-groups", "--reuid", &user, "--regid", &user]);
        command.arg(&self.program).args(args);
        piped(command)
    }

    fn start(
        &mut self,
        user: u32,
        args: &[&str],
        up: impl Fn(&Self) -> bool,
    ) -> Result<(), String> {
        let log = self.dir.join(args[0]).with_extension("log");
        let mut command = self.by(user, args);
        command.stdin(Stdio::null()).stdout(Stdio::null());
        command.stderr(fs::File::create(&log).expect("log"));
        let mut child = command.spawn().expect("start");
        let start = Instant::now();
        while !up(self) {
            if let Some(status) = child.try_wait().expect("status") {
                let log = fs::read_to_string(&log).expect("log");
                return Err(format!("{status}: {log}"));
            }
            if start.elapsed() > WAIT {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{args:?} is not up");
            }
            sleep(Duration::from_millis(20));
        }
        self.running.push(child);
        Ok(())
    }

    fn keys_up(&mut self) -> Result<(), String> {
        let (keys, socket) = (self.path("keys"), self.path("run/keys"));
        let _ = fs::remove_file(&socket);
        let args = ["keys", "run", &keys, &socket, &ENGINE.to_string()];
        self.start(KEYS, &args, |node| node.dir.join("run/keys").exists())
    }

    fn up(&mut self) {
        self.keys_up().expect("key server");
        let config = self.path("engine.toml");
        let served = self.start(ENGINE, &["serve", &config], |node| {
            node.admin(&["status"]).is_ok()
        });
        served.expect("engine");
    }

    fn down(&mut self) {
        while let Some(mut child) = self.running.pop() {
            let id = child.id().to_string();
            let sent = Command::new("kill").args(["-TERM", &id]).status();
            assert!(sent.expect("kill").success());
            let status = child.wait().expect("exit");
            assert!(status.success() || self.running.is_empty(), "{status}");
        }
    }

    fn admin(&self, args: &[&str]) -> Result<String, String> {
        let config = self.path("engine.toml");
        let args = [&["admin", &config], args].concat();
        result(&bunzzle(&args).output().expect("run"))
    }

    fn told(&self, args: &[&str]) -> String {
        self.admin(args).unwrap_or_else(|e| panic!("{args:?}: {e}"))
    }

    fn key(&self, tenant: &str) -> (u32, String) {
        let made = self.told(&["key", "create", tenant, "hooks"]);
        let words: Vec<&str> = made.split_whitespace().collect();
        (words[1].parse().expect("id"), words[3].to_owned())
    }

    fn call(&self, token: &str, method: &str, path: &str, body: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(("127.0.0.1", self.api)).expect("connect");
        stream.set_read_timeout(Some(WAIT)).expect("timeout");
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\
             Authorization: Bearer {token}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .expect("request");
        let mut reply = String::new();
        stream.read_to_string(&mut reply).expect("reply");
        let code = reply.split(' ').nth(1).expect("status");
        (code.parse().expect("status"), reply)
    }

    fn hooks(&self, token: &str) -> (u16, String) {
        self.call(token, "GET", "/v1/webhooks", "")
    }

    fn rotated(&self, token: &str, id: &str) -> String {
        let path = format!("/v1/webhooks/{id}/rotate");
        let (code, reply) = self.call(token, "POST", &path, "");
        assert_eq!(code, 200, "{reply}");
        field(&reply, "secret")
    }

    fn recovery(&self) -> String {
        let mut child = self
            .by(KEYS, &["keys", "recovery", &self.path("keys")])
            .spawn()
            .expect("start");
        let mut output = BufReader::new(child.stdout.take().expect("output"));
        let mut shown = String::new();
        while !shown.contains("cannot be restored") {
            assert!(output.read_line(&mut shown).expect("code") > 0, "{shown}");
        }
        let code = shown.lines().nth(2).expect("code").trim().to_owned();
        writeln!(child.stdin.take().expect("input"), "{code}").expect("answer");
        output.read_to_string(&mut shown).expect("rest");
        assert!(child.wait().expect("exit").success(), "no recovery code");
        code
    }

    fn restore(&self, from: &Path, choice: &[&str], input: &str) -> Result<String, String> {
        let (config, keys) = (self.path("engine.toml"), self.path("keys"));
        let from = from.to_str().expect("path");
        let args = [&["restore", "run", &config, SIZE, &keys, from], choice].concat();
        result(&typed(&args, input))
    }

    fn empty(&self) -> bool {
        let count = |name: &str| listing(&self.dir.join(name)).len();
        let keys = listing(&self.dir.join("keys"));
        count("data") == 0
            && keys
                .iter()
                .all(|(path, len, _)| path.ends_with("lock") && *len == 0)
    }
}

fn field(reply: &str, name: &str) -> String {
    let start = format!("\"{name}\":\"");
    let rest = reply.split(&start).nth(1);
    let rest = rest.unwrap_or_else(|| panic!("no {name} in {reply}"));
    rest.split('"').next().expect("value").to_owned()
}

struct Made {
    took: Duration,
    code: String,
    stale: PathBuf,
    fresh: PathBuf,
    kept: (u32, String),
    revoked: (u32, String),
    other: (u32, String),
    webhook: String,
    secrets: Vec<String>,
}

fn filled(scratch: &Scratch) -> Made {
    let mut node = Node::new(scratch, "first");
    let run = |user, args: &[&str]| {
        let output = node.by(user, args).output().expect("run");
        result(&output).expect("done");
    };
    run(KEYS, &["keys", "init", &node.path("keys")]);
    run(
        ENGINE,
        &["store", "create", &node.path("engine.toml"), SIZE],
    );
    node.up();
    let code = node.recovery();
    node.told(&["pool", "set", "1", "192.0.2.1=1"]);
    for tenant in ["5", "6", "7"] {
        node.told(&["tenant", "create", tenant, "1"]);
    }
    let (kept, revoked, other) = (node.key("5"), node.key("5"), node.key("6"));
    let body = format!(r#"{{"url":"{HOOK}"}}"#);
    let [webhook, _] = [&kept, &other].map(|key| {
        let (code, reply) = node.call(&key.1, "POST", "/v1/webhooks", &body);
        assert_eq!(code, 201, "{reply}");
        reply
    });
    let mut secrets = vec![field(&webhook, "secret")];
    let webhook = field(&webhook, "id");
    let delete = |tenant: &str| {
        node.told(&["tenant", "suspend", tenant]);
        let reply = node.told(&["tenant", "delete", tenant, "without-domains"]);
        assert!(!reply.contains("warning"), "{reply}");
        let start = Instant::now();
        while state(&node, tenant) != "deleted" {
            assert!(start.elapsed() < WAIT, "{tenant} is not deleted");
            sleep(Duration::from_millis(5));
        }
    };
    delete("7");
    node.told(&["backup"]);
    let live = node.dir.join("backup");
    let both = [(&*live, "backup"), (&*live, "records")];
    let stale = scratch.copies("stale", &both);
    sleep(Duration::from_millis(5));
    secrets.extend((0..2).map(|_| node.rotated(&kept.1, &webhook)));
    let id = revoked.0.to_string();
    assert!(node.admin(&["key", "revoke", "6", &id]).is_err());
    node.told(&["key", "revoke", "5", &id]);
    delete("6");
    node.told(&["tenant", "create", "8", "1"]);
    node.key("8");
    node.told(&["key", "revoke", "5", &node.key("5").0.to_string()]);
    let fresh = scratch.copies("fresh", &both);
    assert_eq!(
        fs::read(stale.join("backup")).expect("backup"),
        fs::read(fresh.join("backup")).expect("backup")
    );
    node.down();
    Made {
        took: Duration::ZERO,
        code,
        stale,
        fresh,
        kept,
        revoked,
        other,
        webhook,
        secrets,
    }
}

fn time(report: &str, name: &str) -> String {
    let line = report.lines().find_map(|l| l.strip_prefix(name));
    let time = line.and_then(|rest| rest.split_whitespace().next());
    time.unwrap_or_else(|| panic!("{report}")).to_owned()
}

fn preview(from: &Path, choice: &[&str], code: &str) -> Result<String, String> {
    let from = from.to_str().expect("path");
    let args = [&["restore", "preview", from], choice].concat();
    result(&typed(&args, &format!("{code}\n")))
}

fn has(report: &str, lines: &[&str]) {
    for line in lines {
        assert!(
            report.lines().any(|l| l == *line),
            "no `{line}` in\n{report}"
        );
    }
}

fn key_line((id, _): &(u32, String), tenant: u32, fate: &str) -> String {
    format!("access key {id} of tenant {tenant}, scopes hooks, pool 0 -> {fate}")
}

fn previews(scratch: &Scratch, made: &Made) {
    let before = listing(&scratch.0);
    let report = preview(&made.fresh, &[], &made.code).expect("preview");
    let suspended = |tenant| {
        format!(
            "tenant {tenant} active -> suspended, domains 0, webhooks 1, suppressed addresses 0"
        )
    };
    has(
        &report,
        &[
            &suspended(5),
            "tenant 6 active -> deleted (deleted in the recovery records)",
            &key_line(&made.kept, 5, "disabled"),
            &key_line(&made.revoked, 5, "revoked in the recovery records"),
            "webhook 1 of tenant 5 -> paused, with a new id and without a secret",
            "access keys made after the backup: 1, not restored",
        ],
    );
    assert!(report.contains("tenant 7 delet"), "{report}");
    assert!(!report.contains("tenant 8 "), "{report}");
    assert!(!report.contains("of tenant 6"), "{report}");
    for secret in [&made.code, &made.kept.1, &made.revoked.1] {
        assert!(!report.contains(secret.as_str()));
    }
    let kept = preview(&made.fresh, &["keep-access-keys"], &made.code);
    assert!(kept.expect_err("no such option").contains("usage: "));

    let old = preview(&made.stale, &[], &made.code).expect("preview");
    has(&old, &[&suspended(5), &suspended(6)]);
    for (key, tenant) in [(&made.kept, 5), (&made.revoked, 5), (&made.other, 6)] {
        has(&old, &[&key_line(key, tenant, "disabled")]);
    }
    assert_eq!(time(&old, "backup "), time(&report, "backup "));
    assert!(time(&old, "records ") < time(&report, "records "));
    assert_eq!(listing(&scratch.0), before);
}

fn refusals(scratch: &Scratch, made: &Made) {
    let node = Node::new(scratch, "refused");
    let code = &made.code;
    let answer = format!("{code}\nrestore\n");
    let refused = |from: &Path, choice: &[&str], input: &str, why: &str| {
        let error = node.restore(from, choice, input).expect_err(why);
        assert!(error.contains(why), "{error}");
        assert!(node.empty(), "{why}: {:?}", listing(&node.dir));
    };
    let missing = scratch.copies("missing", &[(&made.fresh, "backup")]);
    refused(&missing, &[], &answer, "recovery records cannot be used");
    refused(&made.fresh, &["keep-access-keys"], &answer, "usage: ");
    refused(&made.fresh, &["without-records"], &answer, "leave out");
    let half = scratch.copies("half", &[(&made.fresh, "records")]);
    refused(&half, &[], &answer, "backup: No such file");

    for name in ["backup", "records"] {
        let both = [(&*made.fresh, "backup"), (&*made.fresh, "records")];
        let changed = scratch.copies(&format!("changed-{name}"), &both);
        let mut bytes = fs::read(changed.join(name)).expect("file");
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        fs::write(changed.join(name), bytes).expect("change");
        refused(&changed, &[], &answer, "changed");
    }
    let wrong = "0000-0000\n".repeat(3);
    refused(&made.fresh, &[], &wrong, "no recovery code");
    for input in ["", "\n", "yes\n"] {
        let input = format!("{code}\n{input}");
        refused(&made.fresh, &[], &input, "not confirmed");
    }
    node.configure(2);
    refused(&made.fresh, &[], &answer, "node 1");
    node.configure(1);

    let (data, keys) = (node.dir.join("data"), node.dir.join("keys"));
    own(&keys, KEYS, 0o750);
    refused(&made.fresh, &[], &answer, "must have mode 0700");
    own(&keys, ENGINE, 0o700);
    refused(&made.fresh, &[], &answer, "user of the key server");
    own(&keys, KEYS, 0o700);
    for user in [0, KEYS] {
        own(&data, user, 0o700);
        refused(&made.fresh, &[], &answer, "user of the engine");
    }
    own(&data, ENGINE, 0o700);
    symlink(node.dir.join("engine.toml"), keys.join("master.0")).expect("link");
    let error = node.restore(&made.fresh, &[], &answer).expect_err("link");
    assert!(error.contains("not a plain file"), "{error}");
    fs::remove_file(keys.join("master.0")).expect("remove");
    let store = node.dir.join("data/store");
    for link in [false, true] {
        if link {
            symlink(node.dir.join("away"), &store).expect("link");
        } else {
            fs::write(&store, "mail").expect("store");
        }
        let before = listing(&node.dir.join("data"));
        assert!(node.restore(&made.fresh, &[], &answer).is_err());
        assert_eq!(listing(&node.dir.join("data")), before);
        assert!(!node.dir.join("keys/master.0").exists());
        fs::remove_file(&store).expect("remove");
    }
    let init = node
        .by(KEYS, &["keys", "init", &node.path("keys")])
        .output();
    assert!(init.expect("run").status.success());
    let before = listing(&node.dir.join("keys"));
    let error = node.restore(&made.fresh, &[], &answer).expect_err("used");
    assert!(error.contains("already has keys"), "{error}");
    let after = listing(&node.dir.join("keys"));
    let vault = |list: Vec<(PathBuf, u64, u64)>| {
        let kept = list
            .into_iter()
            .filter(|(path, ..)| !path.ends_with("lock"));
        kept.collect::<Vec<_>>()
    };
    assert_eq!(vault(after), vault(before));
    assert_eq!(listing(&node.dir.join("data")), []);
}

fn owned(node: &Node) {
    for (name, user) in [("data", ENGINE), ("keys", KEYS)] {
        let files = listing(&node.dir.join(name));
        assert!(files.len() == 1 || name == "keys", "{files:?}");
        for (path, ..) in files {
            let meta = fs::metadata(path).expect("file");
            assert_eq!((meta.uid(), meta.mode() & 0o777), (user, 0o600), "{name}");
        }
    }
}

fn state(node: &Node, tenant: &str) -> String {
    let list = node.told(&["tenant", "list", "from", tenant]);
    let mut words = list.split(' ').skip(1);
    assert_eq!(words.next(), Some(tenant), "{list}");
    words.next().expect("state").to_owned()
}

fn webhook(node: &Node, token: &str, made: &mut Made) {
    let enable = r#"{"enabled":true}"#;
    let old = format!("/v1/webhooks/{}", made.webhook);
    assert_eq!(node.call(token, "PATCH", &old, enable).0, 404);
    let (code, shown) = node.hooks(token);
    assert_eq!(code, 200, "{shown}");
    assert!(shown.contains(HOOK), "{shown}");
    assert!(
        shown.contains(r#""state":"paused","version":0,"#),
        "{shown}"
    );
    let id = field(&shown, "id");
    let new = format!("/v1/webhooks/{id}");
    for (method, path) in [("PATCH", new.clone()), ("GET", format!("{new}/secret"))] {
        let (code, reply) = node.call(token, method, &path, enable);
        assert!(code == 422 && reply.contains("webhook_secret"), "{reply}");
    }
    for _ in 0..3 {
        let secret = node.rotated(token, &id);
        assert!(!made.secrets.contains(&secret), "an old webhook secret");
        made.secrets.push(secret);
    }
    let (code, reply) = node.call(token, "PATCH", &new, enable);
    assert!(
        code == 200 && reply.contains(r#""state":"active""#),
        "{reply}"
    );
}

fn quiet(scratch: &Scratch, made: &mut Made) -> Duration {
    let mut node = Node::new(scratch, "quiet");
    let answer = format!("{}\nrestore\n", made.code);
    let start = Instant::now();
    let report = node.restore(&made.fresh, &[], &answer).expect("restored");
    let took = start.elapsed();
    let before = preview(&made.fresh, &[], &made.code).expect("preview");
    let steady = |line: &&str| !line.starts_with("clock ");
    assert!(
        before.lines().filter(steady).eq(report
            .lines()
            .filter(steady)
            .take(before.lines().count() - 1))
    );
    assert!(report.ends_with(" MiB\n"), "{report}");
    owned(&node);
    only_with_its_own_keys_and_id(&mut node);
    node.up();
    for (tenant, is) in [("5", "suspended"), ("6", "deleted"), ("7", "deleted")] {
        assert_eq!(state(&node, tenant), is, "{tenant}");
    }
    assert!(node.admin(&["tenant", "resume", "6"]).is_err());
    for key in [&made.kept, &made.revoked, &made.other] {
        assert_eq!(node.hooks(&key.1).0, 401);
    }
    node.told(&["tenant", "resume", "5"]);
    for key in [&made.kept, &made.revoked, &made.other] {
        assert_eq!(node.hooks(&key.1).0, 401);
    }
    assert_eq!(node.told(&["key", "list", "5"]), "");
    let new = node.key("5");
    assert!(new.0 > made.other.0 + 1000);
    webhook(&node, &new.1, made);
    assert!(node.told(&["status"]).contains("backup never"));
    node.told(&["backup"]);
    let live = node.dir.join("backup");
    let again = preview(&live, &[], &made.code).expect("the same recovery code");
    assert!(again.contains("tenant 5 active -> suspended"), "{again}");
    node.down();
    let error = node.restore(&made.fresh, &[], &answer).expect_err("used");
    assert!(error.contains("is complete"), "{error}");
    node.up();
    assert_eq!(state(&node, "5"), "active");
    node.down();
    let mut copy = Node::new(scratch, "copy");
    let store = |node: &Node| node.dir.join("data/store");
    fs::rename(store(&node), store(&copy)).expect("move");
    let mut command = Command::new("cp");
    command.arg("-a").arg(node.dir.join("keys")).arg(&copy.dir);
    assert!(command.status().expect("cp").success());
    copy.up();
    assert_eq!(state(&copy, "5"), "active");
    assert_eq!(copy.hooks(&new.1).0, 200);
    copy.down();
    took
}

fn only_with_its_own_keys_and_id(node: &mut Node) {
    let config = node.path("engine.toml");
    let (keys, away) = (node.dir.join("keys"), node.dir.join("keys.away"));
    let refused = |node: &mut Node, why: &str| {
        node.keys_up().expect("key server");
        let served = node.start(ENGINE, &["serve", &config], |node| {
            node.admin(&["status"]).is_ok()
        });
        let error = served.expect_err(why);
        assert!(error.contains(why), "{error}");
        node.down();
    };
    node.configure(2);
    refused(node, "node");
    node.configure(1);
    fs::rename(&keys, &away).expect("move");
    fs::create_dir(&keys).expect("directory");
    own(&keys, KEYS, 0o700);
    let init = node
        .by(KEYS, &["keys", "init", &node.path("keys")])
        .output();
    assert!(init.expect("run").status.success());
    refused(node, "naming key");
    fs::remove_dir_all(&keys).expect("remove");
    fs::rename(&away, &keys).expect("move back");
}

fn old_copies(scratch: &Scratch, made: &mut Made) {
    let answer = format!("{}\nrestore\n", made.code);
    let missing = scratch.0.join("missing");
    for (name, from, choice) in [
        ("stale-run", &made.stale.clone(), &[][..]),
        ("missing-run", &missing, &["without-records"][..]),
    ] {
        let mut node = Node::new(scratch, name);
        let report = node.restore(from, choice, &answer).expect("restored");
        assert_eq!(report.contains("not known"), name == "missing-run");
        node.up();
        for (tenant, is) in [("5", "suspended"), ("6", "suspended"), ("7", "deleted")] {
            assert_eq!(state(&node, tenant), is, "{name} {tenant}");
        }
        for tenant in ["5", "6"] {
            node.told(&["tenant", "resume", tenant]);
            assert_eq!(node.told(&["key", "list", tenant]), "", "{name}");
        }
        for key in [&made.kept, &made.revoked, &made.other] {
            assert_eq!(node.hooks(&key.1).0, 401, "{name}");
        }
        let (_, token) = node.key("6");
        let (code, reply) = node.hooks(&token);
        assert!(code == 200 && reply.contains("paused"), "{reply}");
        let (_, token) = node.key("5");
        webhook(&node, &token, made);
        node.down();
    }
}

fn unlocked(path: &Path) {
    let start = Instant::now();
    let file = fs::File::open(path).expect("file");
    while file.try_lock().is_err() {
        assert!(start.elapsed() < WAIT, "{} stays locked", path.display());
        sleep(Duration::from_millis(1));
    }
}

fn interrupted(scratch: &Scratch, made: &Made) {
    let mut node = Node::new(scratch, "killed");
    let (config, keys) = (node.path("engine.toml"), node.path("keys"));
    let from = made.fresh.to_str().expect("path").to_owned();
    let args = ["restore", "run", &config, SIZE, &keys, &from];
    let answer = format!("{}\nrestore\n", made.code);
    let phase = node.dir.join("keys/phase");
    let mut stopped = 0;
    let mut wait = Duration::ZERO;
    let step = made.took / 12;
    let (store, next) = ("data/store", "data/store.restore");
    let (store, next) = (node.dir.join(store), node.dir.join(next));
    loop {
        assert!(wait < WAIT, "never restored");
        let mut child = bunzzle(&args).spawn().expect("start");
        let mut stdin = child.stdin.take().expect("stdin");
        stdin.write_all(answer.as_bytes()).expect("answer");
        drop(stdin);
        let start = Instant::now();
        while start.elapsed() < wait && child.try_wait().expect("status").is_none() {
            sleep(Duration::from_millis(1));
        }
        let _ = child.kill();
        let output = child.wait_with_output().expect("exit");
        if output.status.success() {
            assert!(text(&output.stdout).contains("\nrestored, "));
            break;
        }
        assert_eq!(output.status.code(), None, "{}", text(&output.stderr));
        wait += step;
        if !phase.exists() {
            continue;
        }
        unlocked(&phase);
        if fs::read(&phase).expect("phase") == [0] {
            break;
        }
        stopped += 1;
        for (path, ..) in listing(&node.dir.join("keys")) {
            own(&path, KEYS, 0o600);
        }
        let error = node.keys_up().expect_err("an unfinished restore");
        assert!(error.contains("interrupted"), "{error}");
        unlocked(&phase);
        if store.exists() && !next.exists() {
            let error = node.restore(&made.fresh, &[], &answer);
            assert!(error.expect_err("last step").contains("last step"));
            fs::remove_file(&store).expect("move away");
        }
    }
    println!("killed {stopped} times during the restore");
    assert!(stopped >= 3);
    owned(&node);
    last_step(&node, made);
    node.up();
    assert_eq!(state(&node, "5"), "suspended");
    assert_eq!(state(&node, "6"), "deleted");
    node.down();
}

fn last_step(node: &Node, made: &Made) {
    let answer = format!("{}\nrestore\n", made.code);
    let restore = || node.restore(&made.fresh, &[], &answer);
    let (store, next) = ("data/store", "data/store.restore");
    let (store, next) = (node.dir.join(store), node.dir.join(next));
    let unfinished = || fs::write(node.dir.join("keys/phase"), [2]).expect("phase");
    let inode = || fs::metadata(&store).expect("store").ino();

    unfinished();
    fs::hard_link(&store, &next).expect("link");
    restore().expect("restored over its own linked file");
    owned(node);

    unfinished();
    let before = inode();
    let error = restore().expect_err("a data file of its own");
    assert!(error.contains("last step"), "{error}");
    assert_eq!(inode(), before);
    fs::remove_file(&store).expect("move away");
    fs::write(&next, "half").expect("half");
    restore().expect("restored over a half file");
    owned(node);

    fs::hard_link(&store, &next).expect("link");
    let before = inode();
    let error = restore().expect_err("a finished restore");
    assert!(error.contains("not from an unfinished restore"), "{error}");
    assert_eq!(inode(), before);
    fs::remove_file(&next).expect("remove");
}

fn main() {
    let user = Command::new("id").arg("-u").output().expect("id");
    assert_eq!(text(&user.stdout).trim(), "0", "run this test as root");
    let scratch = Scratch::new("restore");
    let mut made = filled(&scratch);
    previews(&scratch, &made);
    println!("previews: ok");
    refusals(&scratch, &made);
    println!("refusals: ok");
    made.took = quiet(&scratch, &mut made);
    println!("quiet: ok");
    old_copies(&scratch, &mut made);
    println!("old copies: ok");
    interrupted(&scratch, &made);
    println!("interrupted: ok");
}
