use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

fn keys(action: &str, dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_bunzzle"));
    command.args(["keys", action]).arg(dir);
    command.stdin(Stdio::piped()).stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    command
}

fn recovery(dir: &Path, answer: impl Fn(&str) -> String) -> (String, Output) {
    let mut child = keys("recovery", dir).spawn().expect("start");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
    let mut shown = String::new();
    while !shown.contains("cannot be restored") {
        assert!(stdout.read_line(&mut shown).expect("read") > 0, "{shown}");
    }
    let code = shown.lines().nth(2).expect("code").trim().to_owned();
    assert_eq!(shown.matches(&code).count(), 1);
    let mut stdin = child.stdin.take().expect("stdin");
    stdin.write_all(answer(&code).as_bytes()).expect("answer");
    drop(stdin);
    stdout.read_to_string(&mut shown).expect("rest");
    (shown, child.wait_with_output().expect("exit"))
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bunzzle-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn made(name: &str) -> PathBuf {
    let dir = scratch(name);
    assert!(keys("init", &dir).output().expect("run").status.success());
    dir
}

#[test]
fn only_one_recovery_command_runs_at_a_time() {
    let dir = made("recovery-twice");
    let (shown, set) = recovery(&dir, |code| {
        let second = keys("recovery", &dir).output().expect("run");
        assert!(!second.status.success());
        assert_eq!(second.stdout.len(), 0);
        let text = String::from_utf8_lossy(&second.stderr);
        assert!(text.contains("another"), "{text}");
        format!("{code}\n")
    });
    assert!(set.status.success() && !shown.contains("old code"));
    let (shown, _) = recovery(&dir, |_| String::new());
    assert!(shown.contains("old code"), "{shown}");
    fs::write(dir.join("recovery"), "damaged").expect("damage");
    let (shown, _) = recovery(&dir, |_| String::new());
    assert!(shown.contains("old code"), "{shown}");
    fs::remove_dir_all(&dir).expect("clean");
}

#[test]
fn a_recovery_code_needs_a_private_directory() {
    let dir = made("recovery-open");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).expect("mode");
    let refused = keys("recovery", &dir).output().expect("run");
    assert!(!refused.status.success());
    assert_eq!(refused.stdout.len(), 0);
    let text = String::from_utf8_lossy(&refused.stderr);
    assert!(text.contains("must have mode 0700"), "{text}");
    fs::remove_dir_all(&dir).expect("clean");
}

#[test]
fn key_files_on_a_missing_disk_are_not_replaced() {
    let dir = made("keys-links");
    let disk = scratch("keys-disk");
    fs::create_dir(&disk).expect("disk");
    let files = ["master.0", "master.1", "keys.0", "keys.1"];
    for name in files {
        fs::rename(dir.join(name), disk.join(name)).expect("move");
        symlink(disk.join(name), dir.join(name)).expect("link");
    }
    let list = || keys("list", &dir).output().expect("run");
    let before = files.map(|name| fs::read(disk.join(name)).expect("file"));
    assert!(list().status.success());
    let away = scratch("keys-away");
    fs::rename(&disk, &away).expect("unmount");
    assert!(!keys("init", &dir).output().expect("run").status.success());
    fs::rename(&away, &disk).expect("mount");
    assert!(!keys("init", &dir).output().expect("run").status.success());
    assert!(list().status.success());
    let after = files.map(|name| fs::read(disk.join(name)).expect("file"));
    assert_eq!(after, before);
    fs::remove_dir_all(&dir).expect("clean");
    fs::remove_dir_all(&disk).expect("clean");
}

#[test]
fn a_recovery_code_is_set_only_after_it_is_typed_back() {
    let dir = scratch("recovery");
    let file = dir.join("recovery");
    let refused = keys("recovery", &dir).output().expect("run");
    assert!(!refused.status.success());
    fs::create_dir(&dir).expect("directory");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("mode");
    let refused = keys("recovery", &dir).output().expect("run");
    let text = String::from_utf8_lossy(&refused.stderr);
    assert!(text.contains("no key vault"), "{text}");
    assert_eq!(refused.stdout.len(), 0);

    assert!(keys("init", &dir).output().expect("run").status.success());
    let (_, wrong) = recovery(&dir, |_| "0000-0000\n".into());
    let text = String::from_utf8_lossy(&wrong.stderr);
    assert!(text.contains("nothing changed"), "{text}");
    assert!(!wrong.status.success() && !file.exists());

    let (shown, set) = recovery(&dir, |code| format!("{}\n", code.to_lowercase()));
    assert!(set.status.success());
    assert!(shown.ends_with("The recovery code is set.\n"), "{shown}");
    assert!(!shown.contains("old code"));
    let first = fs::read(&file).expect("file");
    let mode = fs::metadata(&file).expect("file").permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    let (shown, stopped) = recovery(&dir, |_| String::new());
    assert!(!stopped.status.success());
    assert!(shown.contains("old code"), "{shown}");
    assert_eq!(fs::read(&file).expect("file"), first);

    let (_, set) = recovery(&dir, |code| format!("{code}\n"));
    assert!(set.status.success());
    assert_ne!(fs::read(&file).expect("file"), first);
    fs::remove_dir_all(&dir).expect("clean");
}

#[test]
fn keys_that_were_served_once_are_not_replaced_after_a_damaged_phase() {
    let dir = made("keys-served");
    let socket = dir.join("socket");
    let mut server = keys("run", &dir)
        .arg(&socket)
        .arg("1")
        .stderr(Stdio::null())
        .spawn()
        .expect("start");
    let start = Instant::now();
    while !socket.exists() {
        assert!(server.try_wait().expect("status").is_none());
        assert!(start.elapsed() < Duration::from_secs(60));
        sleep(Duration::from_millis(1));
    }
    server.kill().expect("kill");
    server.wait().expect("exit");
    let files = ["master.0", "master.1", "keys.0", "keys.1"];
    let read = || files.map(|name| fs::read(dir.join(name)).expect("file"));
    let before = read();
    for phase in [1, 2] {
        fs::write(dir.join("phase"), [phase]).expect("damage");
        assert!(!keys("init", &dir).output().expect("run").status.success());
        assert_eq!(read(), before);
    }
    fs::write(dir.join("phase"), [0]).expect("repair");
    assert!(keys("list", &dir).output().expect("run").status.success());
    fs::remove_dir_all(&dir).expect("clean");
}
