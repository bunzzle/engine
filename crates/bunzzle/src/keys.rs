use std::fmt::Write;
use std::fs;
use std::io::{self, BufRead};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use crypto::Code;
use keys::{Audit, Listed, Server, Settings, Vault};
use node::{clear_socket, notify_ready, socket_path, user_id};
use rt::{Native, Runtime, UnixListener};

const DAY_MS: u64 = 86_400_000;
const SOCKET_MODE: u32 = 0o666;
const TRIES: usize = 3;

pub enum Command {
    Init {
        dir: PathBuf,
    },
    List {
        dir: PathBuf,
    },
    Recovery {
        dir: PathBuf,
    },
    Run {
        dir: PathBuf,
        socket: PathBuf,
        engine: String,
    },
}

pub const USAGE: &str = "usage: bunzzle keys init <dir>\n       bunzzle keys list <dir>\n       bunzzle keys recovery <dir>\n       bunzzle keys run <dir> <socket> <engine user>";

impl Command {
    pub fn parse(args: &[String]) -> Option<Self> {
        match args {
            [init, dir] if init == "init" => Some(Self::Init { dir: dir.into() }),
            [list, dir] if list == "list" => Some(Self::List { dir: dir.into() }),
            [recovery, dir] if recovery == "recovery" => Some(Self::Recovery { dir: dir.into() }),
            [run, dir, socket, engine] if run == "run" => Some(Self::Run {
                dir: dir.into(),
                socket: socket.into(),
                engine: engine.into(),
            }),
            _ => None,
        }
    }
}

pub fn private_dir(dir: &Path, uid: u32) -> Result<(), String> {
    let meta = fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !meta.is_dir() {
        return Err(format!("{} is not a directory", dir.display()));
    }
    if meta.uid() != uid {
        return Err(format!("{} belongs to another user", dir.display()));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(format!("{} must have mode 0700", dir.display()));
    }
    Ok(())
}

pub fn lock(dir: &Path) -> Result<fs::File, String> {
    let path = dir.join("lock");
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(keys::MODE)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(fs::TryLockError::WouldBlock) => {
            Err(format!("another keys process uses {}", dir.display()))
        }
        Err(fs::TryLockError::Error(e)) => Err(format!("{}: {e}", path.display())),
    }
}

pub async fn bind(socket: &Path) -> Result<UnixListener, String> {
    let listener = UnixListener::bind(socket)
        .await
        .map_err(|e| format!("{}: {e}", socket.display()))?;
    fs::set_permissions(socket, fs::Permissions::from_mode(SOCKET_MODE))
        .map_err(|e| format!("{}: {e}", socket.display()))?;
    Ok(listener)
}

fn harden() -> Result<(), String> {
    sys::process::private_umask();
    sys::process::no_core_dumps().map_err(|e| format!("cannot turn off core dumps: {e}"))?;
    if let Err(e) = sys::process::lock_memory() {
        eprintln!("warning: memory not locked, secrets may reach swap: {e}");
    }
    Ok(())
}

fn runtime() -> Result<Runtime, String> {
    let driver = Native::new().map_err(|e| format!("cannot start the runtime: {e}"))?;
    Ok(Runtime::new(Rc::new(driver)))
}

pub fn run(command: Command) -> Result<(), String> {
    harden()?;
    let uid = sys::process::euid();
    match command {
        Command::Init { dir } => {
            match fs::DirBuilder::new().mode(0o700).create(&dir) {
                Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
                    return Err(format!("{}: {e}", dir.display()));
                }
                _ => {}
            }
            private_dir(&dir, uid)?;
            let _lock = lock(&dir)?;
            let day = u32::try_from(wall_ms() / DAY_MS).unwrap_or(u32::MAX);
            runtime()?.block_on(async move {
                Vault::init(&dir, day)
                    .await
                    .map(drop)
                    .map_err(|e| e.to_string())
            })
        }
        Command::List { dir } => {
            private_dir(&dir, uid)?;
            let _lock = lock(&dir)?;
            let listed = runtime()?.block_on(async move {
                Vault::open(&dir)
                    .await
                    .map(|vault| (vault.day(), vault.listed()))
                    .map_err(|e| e.to_string())
            })?;
            print!("{}", listing(listed.0, &listed.1));
            Ok(())
        }
        Command::Recovery { dir } => {
            private_dir(&dir, uid)?;
            if !dir.join("phase").exists() {
                return Err(format!(
                    "no key vault in {}; run `bunzzle keys init` first",
                    dir.display()
                ));
            }
            new_code(dir)
        }
        Command::Run {
            dir,
            socket,
            engine,
        } => {
            let engine = user_id(&engine)?;
            if engine == uid {
                return Err("keys must run as another user than the engine".into());
            }
            private_dir(&dir, uid)?;
            let _lock = lock(&dir)?;
            let socket = socket_path(&socket, uid)?;
            clear_socket(&socket)?;
            runtime()?.block_on(serve(dir, socket, engine))
        }
    }
}

fn alone(dir: &Path) -> Result<fs::File, String> {
    let file = fs::File::open(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(fs::TryLockError::WouldBlock) => Err(format!(
            "another `bunzzle keys recovery` uses {}",
            dir.display()
        )),
        Err(fs::TryLockError::Error(e)) => Err(format!("{}: {e}", dir.display())),
    }
}

fn new_code(dir: PathBuf) -> Result<(), String> {
    let _alone = alone(&dir)?;
    let runtime = runtime()?;
    let replaces = dir.join("recovery").exists();
    let code = Code::random().map_err(|e| e.to_string())?;
    show(&code, replaces, &mut io::stdout()).map_err(|e| format!("stdout: {e}"))?;
    confirm(&code, &mut io::stdin().lock(), &mut io::stderr())?;
    let lock = code.lock().map_err(|e| e.to_string())?;
    runtime
        .block_on(async move { keys::set_recovery(&dir, &lock).await })
        .map_err(|e| {
            format!("{e}; this code may be in use already, so keep it and run the command again")
        })?;
    let _ = io::Write::write_all(&mut io::stdout(), b"The recovery code is set.\n");
    Ok(())
}

fn show(code: &Code, replaces: bool, out: &mut impl io::Write) -> io::Result<()> {
    out.write_all(b"Recovery code:\n\n    ")?;
    out.write_all(&code.text())?;
    out.write_all(
        b"\n\nWrite it down and keep it in two safe places, not on this server.\n\
        It is shown only now. Without it, a backup cannot be restored.\n",
    )?;
    if replaces {
        out.write_all(
            b"It replaces the code from before. Older backups open only with the old code:\n\
            keep that code as long as you keep them, and make a new backup now.\n",
        )?;
    }
    out.flush()
}

fn confirm(
    code: &Code,
    input: &mut impl BufRead,
    prompt: &mut impl io::Write,
) -> Result<(), String> {
    for _ in 0..TRIES {
        let _ = write!(prompt, "Type the code to confirm: ");
        let _ = prompt.flush();
        let mut line = String::new();
        let read = input
            .read_line(&mut line)
            .map_err(|e| format!("stdin: {e}"))?;
        let same = Code::parse(&line).is_some_and(|typed| typed.text()[..] == code.text()[..]);
        let mut line = line.into_bytes();
        sys::mem::wipe(&mut line);
        if same {
            return Ok(());
        }
        if read == 0 {
            break;
        }
        let _ = writeln!(prompt, "That is not the code.");
    }
    Err("the code was not confirmed; nothing changed".into())
}

pub fn listing(day: u32, listed: &[Listed]) -> String {
    let mut out = format!("day {day}\ntenant generation retention oldest\n");
    for entry in listed {
        let _ = writeln!(
            out,
            "{} {} {} {}",
            entry.tenant, entry.generation, entry.retention, entry.oldest
        );
    }
    out
}

fn wall_ms() -> u64 {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
}

async fn serve(dir: PathBuf, socket: PathBuf, engine: u32) -> Result<(), String> {
    let vault = Vault::open(&dir).await.map_err(|e| e.to_string())?;
    let audit = Audit::open(&dir).await.map_err(|e| e.to_string())?;
    let listener = bind(&socket).await?;
    let signers = std::thread::available_parallelism().map_or(1, usize::from);
    let settings = Settings {
        signers,
        ..Settings::default()
    };
    let server = Server::start(vault, audit, settings);
    let listening = server.listen(listener, engine);
    notify_ready();
    let error = listening.await;
    Err(format!("{}: {error}", socket.display()))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;

    use keys::Listed;

    use crypto::Code;

    use super::{
        Command, bind, clear_socket, confirm, listing, lock, private_dir, show, socket_path,
    };

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("bunzzle-keys-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch");
        dir
    }

    fn mode(dir: &PathBuf, mode: u32) {
        fs::set_permissions(dir, fs::Permissions::from_mode(mode)).expect("chmod");
    }

    #[test]
    fn parses_init_and_run() {
        let args = |list: &[&str]| list.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert!(matches!(
            Command::parse(&args(&["init", "/k"])),
            Some(Command::Init { .. })
        ));
        assert!(matches!(
            Command::parse(&args(&["run", "/k", "/s", "80"])),
            Some(Command::Run { engine, .. }) if engine == "80"
        ));
        assert!(matches!(
            Command::parse(&args(&["list", "/k"])),
            Some(Command::List { .. })
        ));
        assert!(matches!(
            Command::parse(&args(&["recovery", "/k"])),
            Some(Command::Recovery { .. })
        ));
        assert!(Command::parse(&args(&["recovery"])).is_none());
        assert!(Command::parse(&args(&["run", "/k"])).is_none());
        assert!(Command::parse(&args(&[])).is_none());
    }

    #[test]
    fn a_recovery_code_counts_only_when_typed_back() {
        let code = Code::random().expect("code");
        let other = Code::random().expect("code");
        let text = |code: &Code| String::from_utf8(code.text().to_vec()).expect("text");
        let typed = |input: String| confirm(&code, &mut input.as_bytes(), &mut Vec::new());
        assert!(typed(text(&code)).is_ok());
        assert!(
            typed(format!(
                "{}\n",
                text(&code).to_lowercase().replace('-', " ")
            ))
            .is_ok()
        );
        assert!(typed(format!("\n{}\n{}\n", text(&other), text(&code))).is_ok());
        for wrong in [
            String::new(),
            "\n".into(),
            format!("{}\n", text(&other)),
            format!("{}\n", &text(&code)[1..]),
            format!("\n\n\n{}\n", text(&code)),
        ] {
            assert!(typed(wrong).is_err());
        }
    }

    #[test]
    fn a_replaced_recovery_code_keeps_older_backups_in_mind() {
        let code = Code::random().expect("code");
        let shown = |replaces| {
            let mut out = Vec::new();
            show(&code, replaces, &mut out).expect("show");
            String::from_utf8(out).expect("text")
        };
        let text = String::from_utf8(code.text().to_vec()).expect("text");
        assert_eq!(shown(false).matches(&text).count(), 1);
        assert!(!shown(false).contains("old code"));
        assert_eq!(shown(true).matches(&text).count(), 1);
        assert!(shown(true).contains("Older backups open only with the old code"));
    }

    #[test]
    fn the_listing_shows_tenants_without_key_material() {
        let listed = [
            Listed {
                tenant: 4,
                generation: 2,
                retention: 30,
                oldest: 20_100,
            },
            Listed {
                tenant: 9,
                generation: 1,
                retention: 7,
                oldest: 20_110,
            },
        ];
        assert_eq!(
            listing(20_120, &listed),
            "day 20120\ntenant generation retention oldest\n4 2 30 20100\n9 1 7 20110\n"
        );
    }

    #[test]
    fn the_key_directory_must_be_private_and_ours() {
        let dir = scratch("private");
        let uid = sys::process::euid();
        mode(&dir, 0o700);
        assert!(private_dir(&dir, uid).is_ok());
        mode(&dir, 0o750);
        assert!(private_dir(&dir, uid).is_err());
        mode(&dir, 0o700);
        assert!(private_dir(&dir, uid.wrapping_add(1)).is_err());
        let file = dir.join("file");
        fs::write(&file, b"").expect("file");
        assert!(private_dir(&file, uid).is_err());
        let link = dir.join("link");
        std::os::unix::fs::symlink(&dir, &link).expect("symlink");
        assert!(private_dir(&link, uid).is_err());
        fs::remove_dir_all(&dir).expect("clean");
    }

    #[test]
    fn the_socket_directory_must_not_be_shared() {
        let dir = fs::canonicalize(scratch("socket-dir")).expect("real");
        let uid = sys::process::euid();
        let socket = dir.join("keys.sock");
        mode(&dir, 0o755);
        assert_eq!(socket_path(&socket, uid), Ok(socket.clone()));
        mode(&dir, 0o775);
        assert!(socket_path(&socket, uid).is_err());
        mode(&dir, 0o1757);
        assert!(socket_path(&socket, uid).is_err());
        mode(&dir, 0o755);
        assert!(socket_path(&socket, uid.wrapping_add(1)).is_err());
        assert!(socket_path(std::path::Path::new("keys.sock"), uid).is_err());
        fs::remove_dir_all(&dir).expect("clean");
    }

    #[test]
    fn every_directory_above_the_socket_is_checked() {
        let dir = fs::canonicalize(scratch("ancestors")).expect("real");
        let uid = sys::process::euid();
        let inner = dir.join("inner");
        fs::create_dir(&inner).expect("inner");
        mode(&inner, 0o755);
        mode(&dir, 0o777);
        assert!(socket_path(&inner.join("keys.sock"), uid).is_err());
        mode(&dir, 0o1777);
        assert!(socket_path(&inner.join("keys.sock"), uid).is_ok());
        mode(&dir, 0o755);
        let link = dir.join("link");
        std::os::unix::fs::symlink(&inner, &link).expect("symlink");
        assert_eq!(
            socket_path(&link.join("keys.sock"), uid),
            Ok(inner.join("keys.sock"))
        );
        fs::remove_dir_all(&dir).expect("clean");
    }

    #[test]
    fn one_process_holds_the_key_directory() {
        let dir = scratch("lock");
        let held = lock(&dir).expect("lock");
        assert!(lock(&dir).is_err());
        drop(held);
        assert!(lock(&dir).is_ok());
        fs::remove_dir_all(&dir).expect("clean");
    }

    #[test]
    fn the_socket_is_open_to_every_user() {
        let dir = scratch("bind");
        let socket = dir.join("keys.sock");
        let path = socket.clone();
        let driver = rt::Native::new().expect("driver");
        rt::Runtime::new(std::rc::Rc::new(driver)).block_on(async move {
            let _listener = bind(&path).await.expect("bind");
            let mode = fs::metadata(&path).expect("socket").permissions().mode();
            assert_eq!(mode & 0o777, 0o666);
        });
        fs::remove_dir_all(&dir).expect("clean");
    }

    #[test]
    fn stale_sockets_go_and_live_ones_stay() {
        let dir = scratch("stale");
        let socket = dir.join("keys.sock");
        assert!(clear_socket(&socket).is_ok());
        let live = UnixListener::bind(&socket).expect("bind");
        assert!(clear_socket(&socket).is_err());
        assert!(socket.exists());
        drop(live);
        assert!(clear_socket(&socket).is_ok());
        assert!(!socket.exists());
        fs::write(&socket, b"").expect("file");
        assert!(clear_socket(&socket).is_err());
        fs::remove_dir_all(&dir).expect("clean");
    }
}
