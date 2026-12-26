#![cfg(any(target_os = "macos", target_os = "linux"))]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Duration;
use std::{fs, io, process, thread};

use rt::{
    Buf, File, Native, OpenOptions, Runtime, TcpListener, TcpStream, UdpSocket, UnixListener,
    UnixStream, channel, now, rename, sleep, spawn, sync_dir, timeout,
};

fn run<T: 'static>(future: impl Future<Output = T> + 'static) -> T {
    let driver = Rc::new(Native::new().expect("native driver"));
    Runtime::new(driver).block_on(future)
}

fn drivers() -> Vec<(&'static str, Native)> {
    vec![
        ("auto", Native::new().expect("native driver")),
        ("plain", Native::plain().expect("plain driver")),
    ]
}

fn options() -> OpenOptions {
    OpenOptions {
        read: true,
        write: true,
        create: true,
        ..OpenOptions::default()
    }
}

fn direct() -> OpenOptions {
    OpenOptions {
        read: true,
        direct: true,
        ..OpenOptions::default()
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rt-native-{}-{name}", process::id()));
    fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

fn local() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

#[test]
fn files_are_created_with_the_given_mode() {
    use std::os::unix::fs::PermissionsExt;
    for (name, driver) in drivers() {
        let dir = scratch(&format!("mode-{name}"));
        let path = dir.join("secret");
        let target = path.clone();
        Runtime::new(Rc::new(driver)).block_on(async move {
            let options = OpenOptions {
                mode: Some(0o600),
                ..options()
            };
            File::open(&target, &options).await.expect("open");
        });
        let mode = fs::metadata(&path).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn rename_replaces_a_file() {
    for (name, driver) in drivers() {
        let dir = scratch(&format!("rename-{name}"));
        let (temp, target) = (dir.join("temp"), dir.join("target"));
        fs::write(&target, b"old").expect("std write");
        let (from, to) = (temp.clone(), target.clone());
        Runtime::new(Rc::new(driver)).block_on(async move {
            let file = File::open(&from, &options()).await.expect("open");
            let (written, _) = file.write_all_at(Buf::from_slice(b"new"), 0).await;
            written.expect("write");
            file.sync_data().await.expect("sync");
            rename(&from, &to).await.expect("rename");
            sync_dir(to.parent().expect("parent"))
                .await
                .expect("sync dir");
        });
        assert_eq!(fs::read(&target).expect("std read"), b"new");
        assert!(!temp.exists());
    }
}

#[test]
fn files_write_sync_and_read_back() {
    for (name, driver) in drivers() {
        let dir = scratch(&format!("files-{name}"));
        let path = dir.join("data");
        let target = path.clone();
        Runtime::new(Rc::new(driver)).block_on(async move {
            let file = File::open(&target, &options()).await.expect("open");
            file.allocate(1 << 20).await.expect("allocate");
            let (written, _) = file
                .write_all_at(Buf::from_slice(b"durable bytes"), 4096)
                .await;
            written.expect("write");
            file.sync_data().await.expect("sync");
            sync_dir(target.parent().expect("parent"))
                .await
                .expect("sync dir");
            let stat = file.stat().await.expect("stat");
            assert_eq!(stat.len, 1 << 20);
            assert!(stat.sector_size.is_power_of_two());
            let (read, buf) = file.read_at(Buf::new(13), 4096).await;
            assert_eq!(read.expect("read"), 13);
            assert_eq!(&buf[..], b"durable bytes");
        });
        assert_eq!(
            &fs::read(&path).expect("std read")[4096..4109],
            b"durable bytes"
        );
        fs::remove_dir_all(dir).expect("clean up");
    }
}

#[test]
fn a_direct_read_returns_synced_data_up_to_the_end_of_the_file() {
    for (name, driver) in drivers() {
        let dir = scratch(&format!("direct-{name}"));
        let target = dir.join("data");
        Runtime::new(Rc::new(driver)).block_on(async move {
            let data: Vec<u8> = (0..=250).cycle().take(10_001).collect();
            let file = File::open(&target, &options()).await.expect("open");
            let (written, _) = file.write_all_at(Buf::from_slice(&data), 0).await;
            written.expect("write");
            file.sync_data().await.expect("sync");
            let stored = File::open(&target, &direct()).await.expect("open direct");
            let sector = stored.stat().await.expect("stat").sector_size as usize;
            let buf = Buf::aligned(data.len().next_multiple_of(sector), sector);
            let (read, buf) = stored.read_at(buf, 0).await;
            assert_eq!(read.expect("read"), data.len());
            assert_eq!(buf[..], data[..]);
        });
        fs::remove_dir_all(dir).expect("clean up");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn only_a_direct_file_skips_the_page_cache() {
    let flags = |path: &Path| -> Vec<bool> {
        fs::read_dir("/proc/self/fd")
            .expect("open files")
            .filter_map(Result::ok)
            .filter(|fd| fs::read_link(fd.path()).is_ok_and(|target| target == path))
            .map(|fd| {
                let info = Path::new("/proc/self/fdinfo").join(fd.file_name());
                let info = fs::read_to_string(info).expect("file info");
                let flags = info.lines().find_map(|line| line.strip_prefix("flags:"));
                let flags = i32::from_str_radix(flags.expect("flags").trim(), 8);
                flags.expect("octal") & sys::fs::DIRECT != 0
            })
            .collect()
    };
    for (name, driver) in drivers() {
        let dir = scratch(&format!("flags-{name}"));
        let target = fs::canonicalize(&dir).expect("path").join("data");
        Runtime::new(Rc::new(driver)).block_on(async move {
            let file = File::open(&target, &options()).await.expect("open");
            assert_eq!(flags(&target), [false]);
            drop(file);
            let stored = File::open(&target, &direct()).await.expect("open direct");
            assert_eq!(flags(&target), [true]);
            drop(stored);
        });
        fs::remove_dir_all(dir).expect("clean up");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_filesystem_without_direct_reads_is_refused() {
    for (_, driver) in drivers() {
        Runtime::new(Rc::new(driver)).block_on(async {
            let opened = File::open("/proc/self/status", &direct()).await;
            let error = opened.err().expect("refused");
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        });
    }
}

#[test]
fn more_writes_than_the_ring_holds_all_complete() {
    for (name, driver) in drivers() {
        let dir = scratch(&format!("many-{name}"));
        let path = dir.join("data");
        let target = path.clone();
        Runtime::new(Rc::new(driver)).block_on(async move {
            let file = Rc::new(File::open(&target, &options()).await.expect("open"));
            let tasks: Vec<_> = (0..1000u16)
                .map(|i| {
                    let file = Rc::clone(&file);
                    spawn(async move {
                        let (written, _) = file
                            .write_all_at(Buf::from_slice(&i.to_le_bytes()), u64::from(i) * 2)
                            .await;
                        written.expect("write");
                    })
                })
                .collect();
            for task in tasks {
                task.await;
            }
            file.sync_data().await.expect("sync");
        });
        let data = fs::read(&path).expect("std read");
        for i in 0..1000u16 {
            let at = usize::from(i) * 2;
            assert_eq!(&data[at..at + 2], &i.to_le_bytes());
        }
        fs::remove_dir_all(dir).expect("clean up");
    }
}

#[test]
fn a_dropped_file_operation_leaves_the_driver_usable() {
    for (name, driver) in drivers() {
        let dir = scratch(&format!("dropped-{name}"));
        let target = dir.join("data");
        Runtime::new(Rc::new(driver)).block_on(async move {
            let file = File::open(&target, &options()).await.expect("open");
            let write = file.write_all_at(Buf::from_slice(&vec![7u8; 1 << 16]), 0);
            let _ = timeout(Duration::ZERO, write).await;
            let (written, _) = file.write_all_at(Buf::from_slice(b"after"), 1 << 17).await;
            written.expect("write");
            let (read, buf) = file.read_at(Buf::new(5), 1 << 17).await;
            assert_eq!(read.expect("read"), 5);
            assert_eq!(&buf[..], b"after");
        });
        fs::remove_dir_all(dir).expect("clean up");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn ci_runs_files_on_the_ring() {
    let native = Native::new().expect("native driver");
    if std::env::var_os("CI").is_some() {
        assert!(native.uses_ring());
    }
    assert!(!Native::plain().expect("plain driver").uses_ring());
}

#[test]
fn tcp_echo() {
    run(async {
        let listener = TcpListener::bind(local(), 16).await.expect("bind");
        let addr = listener.local_addr().await.expect("addr");
        let server = spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let mut total = Vec::new();
            loop {
                let (read, buf) = stream.read(Buf::new(7)).await;
                if read.expect("read") == 0 {
                    break;
                }
                total.extend_from_slice(&buf);
            }
            let (written, _) = stream.write_all(Buf::from_slice(&total)).await;
            written.expect("echo");
            stream.shutdown().await.expect("shutdown");
        });
        let client = TcpStream::connect(addr).await.expect("connect");
        let message = vec![42u8; 300_000];
        let (written, _) = client.write_all(Buf::from_slice(&message)).await;
        written.expect("write");
        client.shutdown().await.expect("shutdown");
        let mut echoed = Vec::new();
        loop {
            let (read, buf) = client.read(Buf::new(65536)).await;
            if read.expect("read") == 0 {
                break;
            }
            echoed.extend_from_slice(&buf);
        }
        server.await;
        assert_eq!(echoed, message);
    });
}

#[test]
fn a_connect_from_a_local_address_uses_it_as_source() {
    let source = if cfg!(target_os = "linux") {
        IpAddr::from([127, 0, 0, 2])
    } else {
        IpAddr::from(Ipv4Addr::LOCALHOST)
    };
    let (seen, local) = run(async move {
        let listener = TcpListener::bind(local(), 16).await.expect("bind");
        let addr = listener.local_addr().await.expect("addr");
        let server = spawn(async move { listener.accept().await.expect("accept").1 });
        let client = TcpStream::connect_from(source, addr)
            .await
            .expect("connect");
        let local = client.local_addr().await.expect("local");
        (server.await, local)
    });
    assert_eq!(seen.ip(), source);
    assert_eq!(local.ip(), source);
    assert_ne!(local.port(), 0);
}

#[test]
fn a_connect_from_a_foreign_or_mismatched_address_fails() {
    let (foreign, mismatched) = run(async {
        let listener = TcpListener::bind(local(), 16).await.expect("bind");
        let addr = listener.local_addr().await.expect("addr");
        let foreign = TcpStream::connect_from(IpAddr::from([192, 0, 2, 1]), addr).await;
        let mismatched = TcpStream::connect_from(IpAddr::from(Ipv6Addr::LOCALHOST), addr).await;
        (foreign.map(drop), mismatched.map(drop))
    });
    assert_eq!(
        foreign.expect_err("foreign").kind(),
        io::ErrorKind::AddrNotAvailable
    );
    assert_eq!(
        mismatched.expect_err("mismatched").kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn a_refused_connect_reports_an_error() {
    run(async {
        for _ in 0..10 {
            let listener = TcpListener::bind(local(), 1).await.expect("bind");
            let addr = listener.local_addr().await.expect("addr");
            drop(listener);
            if let Err(e) = TcpStream::connect(addr).await {
                assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused);
                return;
            }
        }
        panic!("every freed port was taken again");
    });
}

#[test]
fn unix_echo_reports_the_peer_uid() {
    for (name, driver) in drivers() {
        let dir = scratch(&format!("unix-{name}"));
        let path = dir.join("s");
        let uid = sys::process::euid();
        Runtime::new(Rc::new(driver)).block_on(async move {
            let listener = UnixListener::bind(&path).await.expect("bind");
            let server = spawn(async move {
                let (stream, peer) = listener.accept().await.expect("accept");
                let mut total = Vec::new();
                loop {
                    let (read, buf) = stream.read(Buf::new(7)).await;
                    if read.expect("read") == 0 {
                        break;
                    }
                    total.extend_from_slice(&buf);
                }
                let (written, _) = stream.write_all(Buf::from_slice(&total)).await;
                written.expect("echo");
                stream.shutdown().await.expect("shutdown");
                peer
            });
            let (client, server_uid) = UnixStream::connect(&path).await.expect("connect");
            let message = vec![7u8; 300_000];
            let (written, _) = client.write_all(Buf::from_slice(&message)).await;
            written.expect("write");
            client.shutdown().await.expect("shutdown");
            let mut echoed = Vec::new();
            loop {
                let (read, buf) = client.read(Buf::new(65536)).await;
                if read.expect("read") == 0 {
                    break;
                }
                echoed.extend_from_slice(&buf);
            }
            assert_eq!(server.await, uid);
            assert_eq!(server_uid, uid);
            assert_eq!(echoed, message);
        });
        fs::remove_dir_all(&dir).expect("clean");
    }
}

#[test]
fn a_unix_connect_without_a_socket_fails() {
    let dir = scratch("unix-missing");
    let path = dir.join("none");
    let result = run(async move { UnixStream::connect(&path).await.map(drop) });
    assert_eq!(
        result.err().map(|e| e.kind()),
        Some(io::ErrorKind::NotFound)
    );
    fs::remove_dir_all(&dir).expect("clean");
}

#[test]
fn udp_round_trip() {
    run(async {
        let a = UdpSocket::bind(local()).await.expect("bind a");
        let b = UdpSocket::bind(local()).await.expect("bind b");
        let to = b.local_addr().await.expect("addr b");
        let from = a.local_addr().await.expect("addr a");
        let task = spawn(async move { b.recv_from(Buf::new(64)).await });
        let (sent, _) = a.send_to(Buf::from_slice(b"ping"), to).await;
        assert_eq!(sent.expect("send"), 4);
        let (received, buf) = task.await;
        assert_eq!(received.expect("recv"), (4, from));
        assert_eq!(&buf[..], b"ping");
    });
}

#[test]
fn timers_wait_at_least_their_duration() {
    run(async {
        let start = now();
        sleep(Duration::from_millis(30)).await;
        assert!(now().saturating_duration_since(start) >= Duration::from_millis(30));
    });
}

#[test]
fn another_thread_wakes_the_runtime() {
    let (sender, mut receiver) = channel();
    let worker = thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        sender.send(7u32).expect("send");
    });
    let value = run(async move { receiver.recv().await });
    worker.join().expect("join");
    assert_eq!(value, Some(7));
}

#[test]
fn signals_from_the_process_reach_the_listener() {
    run(async {
        let signals = rt::Signals::listen(&[rt::Signal::Hangup, rt::Signal::Terminate])
            .await
            .expect("listen");
        let other = thread::spawn(|| {
            run(async {
                rt::Signals::listen(&[rt::Signal::Interrupt])
                    .await
                    .err()
                    .map(|e| e.kind())
            })
        })
        .join()
        .expect("thread");
        assert_eq!(other, Some(io::ErrorKind::AlreadyExists));
        sys::signal::raise(rt::Signal::Hangup).expect("raise");
        sys::signal::raise(rt::Signal::Terminate).expect("raise");
        let mut got = Vec::new();
        for _ in 0..2 {
            let signal = timeout(Duration::from_secs(5), signals.recv())
                .await
                .expect("in time");
            got.push(signal.expect("recv"));
        }
        got.sort();
        assert_eq!(got, [rt::Signal::Hangup, rt::Signal::Terminate]);
        assert!(
            timeout(Duration::from_millis(50), signals.recv())
                .await
                .is_err()
        );
        drop(signals);
        let signals = rt::Signals::listen(&[rt::Signal::Hangup])
            .await
            .expect("listen again");
        sys::signal::raise(rt::Signal::Hangup).expect("raise");
        let signal = timeout(Duration::from_secs(5), signals.recv())
            .await
            .expect("in time");
        assert_eq!(signal.expect("recv"), rt::Signal::Hangup);
    });
}

#[test]
fn shared_listeners_bind_one_port() {
    run(async {
        let first = TcpListener::bind_shared(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), 64)
            .await
            .expect("first");
        let at = first.local_addr().await.expect("addr");
        let second = TcpListener::bind_shared(at, 64).await.expect("second");
        let plain = TcpListener::bind(at, 64).await;
        assert_eq!(
            plain.err().map(|e| e.kind()),
            Some(io::ErrorKind::AddrInUse)
        );
        let (done, mut accepted) = channel::<()>();
        for listener in [first, second] {
            let done = done.clone();
            drop(spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    drop(stream);
                    let _ = done.send(());
                }
            }));
        }
        let mut clients = Vec::new();
        for _ in 0..8 {
            clients.push(TcpStream::connect(at).await.expect("connect"));
        }
        for _ in 0..8 {
            timeout(Duration::from_secs(5), accepted.recv())
                .await
                .expect("in time")
                .expect("accepted");
        }
    });
}

#[test]
fn a_locked_file_refuses_a_second_lock_until_closed() {
    for (name, driver) in drivers() {
        let path = scratch(&format!("lock-{name}")).join("data");
        Runtime::new(Rc::new(driver)).block_on(async move {
            let locked = OpenOptions {
                lock: true,
                ..options()
            };
            let first = File::open(&path, &locked).await.expect("first lock");
            let refused = File::open(&path, &locked).await.err().expect("refused");
            assert_eq!(refused.kind(), io::ErrorKind::ResourceBusy);
            File::open(&path, &options())
                .await
                .expect("open without lock");
            drop(first);
            File::open(&path, &locked).await.expect("lock after close");
        });
    }
}

#[test]
fn a_lock_is_seen_by_a_plain_std_lock() {
    let path = scratch("lock-std").join("data");
    let target = path.clone();
    let held = run(async move {
        let locked = OpenOptions {
            lock: true,
            ..options()
        };
        File::open(&target, &locked).await.expect("lock")
    });
    let other = fs::File::open(&path).expect("std open");
    assert!(matches!(
        other.try_lock(),
        Err(fs::TryLockError::WouldBlock)
    ));
    drop(held);
    other.try_lock().expect("std lock after close");
}
