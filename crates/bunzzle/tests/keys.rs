use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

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

fn scratch() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bunzzle-recovery-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn a_recovery_code_is_set_only_after_it_is_typed_back() {
    let dir = scratch();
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
