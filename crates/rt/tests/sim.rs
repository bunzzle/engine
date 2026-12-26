use std::cell::RefCell;
use std::future::poll_fn;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::rc::Rc;
use std::task::Poll;
use std::time::Duration;

use rt::sim::{Config, Disk, Faults, SimDriver, check};
use rt::{
    Buf, File, OpenOptions, Runtime, Signal, Signals, TcpListener, TcpStream, UdpSocket,
    UnixListener, UnixStream, now, rename, sleep, spawn, sync_dir, timeout, wall_ms,
};

const MILLION: u32 = 1_000_000;

fn create() -> OpenOptions {
    OpenOptions {
        read: true,
        write: true,
        create: true,
        ..OpenOptions::default()
    }
}

fn existing() -> OpenOptions {
    OpenOptions {
        read: true,
        write: true,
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

fn faults(edit: impl FnOnce(&mut Faults)) -> Config {
    let mut config = Config::default();
    edit(&mut config.faults);
    config
}

fn run<T: 'static>(driver: &Rc<SimDriver>, future: impl Future<Output = T> + 'static) -> T {
    Runtime::new(driver.clone()).block_on(future)
}

async fn write_file(path: &'static str, data: &'static [u8], sync: bool) {
    let file = File::open(path, &create()).await.expect("open");
    let (written, _) = file.write_all_at(Buf::from_slice(data), 0).await;
    written.expect("write");
    if sync {
        file.sync_data().await.expect("sync");
    }
    sync_dir("/").await.expect("sync dir");
}

fn trace(seed: u64) -> Vec<(u64, u32)> {
    let driver = Rc::new(SimDriver::new(seed, Config::default()));
    let log = Rc::new(RefCell::new(Vec::new()));
    let out = log.clone();
    run(&driver, async move {
        let mut tasks = Vec::new();
        for task in 0..4u32 {
            let log = out.clone();
            tasks.push(spawn(async move {
                let path = format!("/f{task}");
                let file = File::open(&path, &create()).await.expect("open");
                for step in 0..3u64 {
                    let (written, _) = file.write_at(Buf::from_slice(b"x"), step).await;
                    written.expect("write");
                    file.sync_data().await.expect("sync");
                    log.borrow_mut().push((now().as_nanos(), task));
                }
            }));
        }
        for task in tasks {
            task.await;
        }
    });
    log.take()
}

#[test]
fn same_seed_gives_the_same_run() {
    check(0..20, |seed| assert_eq!(trace(seed), trace(seed)));
}

#[test]
fn different_seeds_give_different_runs() {
    assert_ne!(trace(1), trace(2));
}

#[test]
fn synced_data_survives_a_crash() {
    check(0..20, |seed| {
        let driver = Rc::new(SimDriver::new(seed, faults(|f| f.crash_keep = 0)));
        run(&driver, write_file("/data", b"durable", true));
        let disk = driver.crash();
        assert_eq!(disk.contents(Path::new("/data")), Some(&b"durable"[..]));
    });
}

#[test]
fn unsynced_data_is_lost_when_the_crash_keeps_nothing() {
    let driver = Rc::new(SimDriver::new(3, faults(|f| f.crash_keep = 0)));
    run(&driver, write_file("/data", b"volatile", false));
    let disk = driver.crash();
    assert_eq!(disk.contents(Path::new("/data")), Some(&b""[..]));
}

#[test]
fn a_direct_read_shows_what_a_failed_sync_left_on_the_disk() {
    const SIZE: usize = 16 * 4096;
    check(0..20, |seed| {
        let driver = Rc::new(SimDriver::new(seed, Config::default()));
        let faults = Rc::clone(&driver);
        run(&driver, async move {
            let file = File::open("/data", &create()).await.expect("open");
            let (written, _) = file.write_all_at(Buf::from_slice(&vec![1; SIZE]), 0).await;
            written.expect("write");
            file.sync_data().await.expect("sync");
            let (written, _) = file.write_all_at(Buf::from_slice(&vec![2; SIZE]), 0).await;
            written.expect("write");
            faults.fail_sync(faults.syncs() + 1);
            file.sync_data().await.expect_err("this sync fails");
            file.sync_data().await.expect("the next one does not");
            let (read, cached) = file.read_at(Buf::new(SIZE), 0).await;
            assert_eq!(read.expect("read"), SIZE);
            assert!(cached.contains(&2), "the cache shows the lost write");
            let stored = File::open("/data", &direct()).await.expect("open direct");
            let (read, buf) = stored.read_at(Buf::aligned(SIZE, 4096), 0).await;
            assert_eq!(read.expect("read"), SIZE);
            assert!(buf.iter().all(|&byte| byte == 1), "the disk does not");
        });
    });
}

#[test]
fn a_direct_read_of_unsynced_data_does_not_save_it() {
    let driver = Rc::new(SimDriver::new(3, faults(|f| f.crash_keep = 0)));
    run(&driver, async {
        write_file("/data", b"volatile", false).await;
        let stored = File::open("/data", &direct()).await.expect("open direct");
        let (read, buf) = stored.read_at(Buf::aligned(4096, 4096), 0).await;
        assert_eq!(read.expect("read"), 8);
        assert_eq!(&buf[..], b"volatile");
    });
    let disk = driver.crash();
    assert_eq!(disk.contents(Path::new("/data")), Some(&b""[..]));
}

#[test]
fn a_direct_read_must_be_aligned_and_a_direct_write_is_refused() {
    let driver = Rc::new(SimDriver::new(4, Config::default()));
    run(&driver, async {
        write_file("/data", &[7; 8192], true).await;
        let stored = File::open("/data", &direct()).await.expect("open direct");
        for (buf, offset) in [
            (Buf::aligned(4096, 4096), 512),
            (Buf::aligned(100, 4096), 0),
            (Buf::new(4096), 0),
        ] {
            let (read, _) = stored.read_at(buf, offset).await;
            let error = read.expect_err("misaligned");
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        }
        let (read, _) = stored.read_at(Buf::aligned(4096, 4096), 4096).await;
        assert_eq!(read.expect("aligned"), 4096);
        let writable = OpenOptions {
            write: true,
            ..direct()
        };
        assert!(File::open("/data", &writable).await.is_err());
    });
}

#[test]
fn unsynced_data_survives_when_the_crash_keeps_everything() {
    let driver = Rc::new(SimDriver::new(3, faults(|f| f.crash_keep = MILLION)));
    run(&driver, write_file("/data", b"kept", false));
    let disk = driver.crash();
    assert_eq!(disk.contents(Path::new("/data")), Some(&b"kept"[..]));
}

#[test]
fn disk_operations_stop_after_the_halt_point() {
    let writes = |halt_after| {
        let config = Config {
            halt_after,
            ..faults(|f| f.crash_keep = MILLION)
        };
        let driver = Rc::new(SimDriver::new(5, config));
        let done = Rc::new(RefCell::new(0u64));
        let out = done.clone();
        run(&driver, async move {
            spawn(async move {
                let file = File::open("/data", &create()).await.expect("open");
                for step in 0..5u64 {
                    let (written, _) = file.write_at(Buf::from_slice(b"y"), step).await;
                    written.expect("write");
                    *out.borrow_mut() += 1;
                }
            });
            sleep(Duration::from_secs(1)).await;
        });
        (
            driver.disk_ops(),
            driver.is_halted(),
            done.take(),
            driver.crash(),
        )
    };
    let (ops, halted, done, _) = writes(None);
    assert_eq!((ops, halted, done), (5, false, 5));
    let (ops, halted, done, disk) = writes(Some(3));
    assert_eq!((ops, halted), (3, true));
    assert!(done <= 3);
    assert_eq!(disk.contents(Path::new("/data")), None);
}

#[test]
fn new_files_need_a_directory_sync_to_survive() {
    let driver = Rc::new(SimDriver::new(4, Config::default()));
    run(&driver, async {
        let file = File::open("/dir/new", &create()).await.expect("open");
        file.sync_data().await.expect("sync");
    });
    assert!(!driver.crash().exists(Path::new("/dir/new")));
    run(&driver, async { sync_dir("/dir").await.expect("sync dir") });
    assert!(driver.crash().exists(Path::new("/dir/new")));
}

async fn replace(sync: bool) {
    write_file("/dir/old", b"old", true).await;
    sync_dir("/dir").await.expect("sync dir");
    let file = File::open("/dir/temp", &create()).await.expect("open");
    let (written, _) = file.write_all_at(Buf::from_slice(b"new"), 0).await;
    written.expect("write");
    file.sync_data().await.expect("sync");
    rename("/dir/temp", "/dir/old").await.expect("rename");
    if sync {
        sync_dir("/dir").await.expect("sync dir");
    }
}

#[test]
fn a_rename_is_old_or_new_after_a_crash() {
    let mut seen = Vec::new();
    for seed in 0..40 {
        let driver = Rc::new(SimDriver::new(seed, faults(|f| f.crash_keep = 0)));
        run(&driver, replace(false));
        let disk = driver.crash();
        let contents = disk.contents(Path::new("/dir/old")).map(<[u8]>::to_vec);
        assert!(!disk.exists(Path::new("/dir/temp")));
        assert!(contents == Some(b"old".to_vec()) || contents == Some(b"new".to_vec()));
        seen.push(contents);
    }
    assert!(seen.contains(&Some(b"old".to_vec())));
    assert!(seen.contains(&Some(b"new".to_vec())));
}

#[test]
fn a_rename_survives_once_the_directory_is_synced() {
    check(0..20, |seed| {
        let driver = Rc::new(SimDriver::new(seed, faults(|f| f.crash_keep = 0)));
        run(&driver, replace(true));
        let disk = driver.crash();
        assert_eq!(disk.contents(Path::new("/dir/old")), Some(&b"new"[..]));
        assert!(!disk.exists(Path::new("/dir/temp")));
    });
}

#[test]
fn torn_writes_keep_a_prefix_of_whole_units() {
    check(0..20, |seed| {
        let config = faults(|f| f.torn_write = MILLION);
        let driver = Rc::new(SimDriver::new(seed, config.clone()));
        run(&driver, async {
            let file = File::open("/data", &create()).await.expect("open");
            let (written, _) = file.write_all_at(Buf::from_slice(&[1; 4096]), 0).await;
            written.expect("write");
            file.sync_data().await.expect("sync");
            sync_dir("/").await.expect("sync dir");
            let (written, _) = file.write_all_at(Buf::from_slice(&[2; 4096]), 0).await;
            written.expect("write");
        });
        let disk = driver.crash();
        let data = disk.contents(Path::new("/data")).expect("file");
        let cut = data.iter().position(|b| *b == 1).expect("old data remains");
        assert!(cut > 0 && cut < 4096 && cut % 512 == 0, "cut at {cut}");
        assert!(data[..cut].iter().all(|b| *b == 2));
        assert!(data[cut..].iter().all(|b| *b == 1));
    });
}

#[test]
fn failed_sync_reports_an_error() {
    let driver = Rc::new(SimDriver::new(5, faults(|f| f.sync_error = MILLION)));
    let result = run(&driver, async {
        let file = File::open("/data", &create()).await.expect("open");
        let (written, _) = file.write_at(Buf::from_slice(b"x"), 0).await;
        written.expect("write");
        file.sync_data().await
    });
    assert!(result.is_err());
}

#[test]
fn lost_writes_report_success_but_never_land() {
    let driver = Rc::new(SimDriver::new(
        6,
        faults(|f| {
            f.lost_write = MILLION;
            f.crash_keep = 0;
        }),
    ));
    run(&driver, write_file("/data", b"gone", true));
    let disk = driver.crash();
    assert_eq!(disk.contents(Path::new("/data")), Some(&[0u8; 4][..]));
}

#[test]
fn misdirected_writes_land_in_another_sector() {
    let driver = Rc::new(SimDriver::new(
        7,
        faults(|f| {
            f.misdirected_write = MILLION;
            f.crash_keep = 0;
        }),
    ));
    run(&driver, async {
        let file = File::open("/data", &create()).await.expect("open");
        let (written, _) = file.write_all_at(Buf::from_slice(&[0; 8192]), 0).await;
        written.expect("write");
        file.sync_data().await.expect("sync");
        sync_dir("/").await.expect("sync dir");
        let (written, _) = file.write_all_at(Buf::from_slice(&[9; 4096]), 0).await;
        written.expect("write");
        file.sync_data().await.expect("sync");
    });
    let disk = driver.crash();
    let data = disk.contents(Path::new("/data")).expect("file");
    assert!(data[..4096].iter().all(|b| *b == 0));
    assert!(data[4096..].iter().all(|b| *b == 9));
}

#[test]
fn read_corruption_flips_a_bit() {
    let driver = Rc::new(SimDriver::new(8, faults(|f| f.read_corruption = MILLION)));
    let read = run(&driver, async {
        let file = File::open("/data", &create()).await.expect("open");
        let (written, _) = file.write_all_at(Buf::from_slice(&[0; 64]), 0).await;
        written.expect("write");
        let (read, buf) = file.read_at(Buf::new(64), 0).await;
        read.expect("read");
        buf.to_vec()
    });
    let flipped: u32 = read.iter().map(|b| b.count_ones()).sum();
    assert_eq!(flipped, 1);
}

#[test]
fn a_restarted_driver_reads_the_crashed_disk() {
    let first = Rc::new(SimDriver::new(9, faults(|f| f.crash_keep = 0)));
    run(&first, write_file("/data", b"before", true));
    let disk: Disk = first.crash();
    let second = Rc::new(SimDriver::with_disk(10, Config::default(), disk));
    let data = run(&second, async {
        let file = File::open("/data", &existing()).await.expect("open");
        let (read, buf) = file.read_at(Buf::new(16), 0).await;
        read.expect("read");
        buf.to_vec()
    });
    assert_eq!(data, b"before");
}

#[test]
fn sector_size_is_reported_by_stat() {
    let config = Config {
        sector_size: 512,
        ..Config::default()
    };
    let driver = Rc::new(SimDriver::new(11, config));
    let stat = run(&driver, async {
        let file = File::open("/data", &create()).await.expect("open");
        file.allocate(1 << 20).await.expect("allocate");
        file.stat().await.expect("stat")
    });
    assert_eq!(stat.sector_size, 512);
    assert_eq!(stat.len, 1 << 20);
}

fn addr(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(10, 0, 0, 1), port))
}

#[test]
fn tcp_echo_between_tasks() {
    check(0..20, |seed| {
        let driver = Rc::new(SimDriver::new(seed, Config::default()));
        let reply = run(&driver, async {
            let listener = TcpListener::bind(addr(25), 16).await.expect("bind");
            let server = spawn(async move {
                let (stream, _) = listener.accept().await.expect("accept");
                let (read, buf) = stream.read(Buf::new(64)).await;
                read.expect("read");
                let (written, _) = stream.write_all(buf).await;
                written.expect("write");
            });
            let client = TcpStream::connect(addr(25)).await.expect("connect");
            let (written, _) = client.write_all(Buf::from_slice(b"EHLO")).await;
            written.expect("write");
            let (read, buf) = client.read(Buf::new(64)).await;
            read.expect("read");
            server.await;
            buf.to_vec()
        });
        assert_eq!(reply, b"EHLO");
    });
}

#[test]
fn a_connect_from_a_local_address_uses_it_as_source() {
    let source = IpAddr::from([10, 0, 0, 9]);
    let driver = Rc::new(SimDriver::new(3, Config::default()));
    let (seen, local, mismatched) = run(&driver, async move {
        let listener = TcpListener::bind(addr(25), 16).await.expect("bind");
        let server = spawn(async move { listener.accept().await.expect("accept").1 });
        let client = TcpStream::connect_from(source, addr(25))
            .await
            .expect("connect");
        let local = client.local_addr().await.expect("local");
        let v6 = IpAddr::from([0xfd00, 0, 0, 0, 0, 0, 0, 9]);
        let mismatched = TcpStream::connect_from(v6, addr(25)).await.map(drop);
        (server.await, local, mismatched)
    });
    assert_eq!(seen.ip(), source);
    assert_eq!(local, seen);
    assert_eq!(
        mismatched.expect_err("mismatched").kind(),
        std::io::ErrorKind::InvalidInput
    );
}

#[test]
fn closed_streams_read_end_of_file() {
    let driver = Rc::new(SimDriver::new(12, Config::default()));
    let n = run(&driver, async {
        let listener = TcpListener::bind(addr(25), 16).await.expect("bind");
        let server = spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            drop(stream);
        });
        let client = TcpStream::connect(addr(25)).await.expect("connect");
        server.await;
        let (read, _) = client.read(Buf::new(8)).await;
        read.expect("read")
    });
    assert_eq!(n, 0);
}

#[test]
fn unix_streams_report_both_peer_uids() {
    check(0..20, |seed| {
        let driver = Rc::new(SimDriver::new(seed, Config::default()));
        let control = Rc::clone(&driver);
        let (reply, client_uid, server_uid) = run(&driver, async move {
            control.set_uid(70);
            let listener = UnixListener::bind(Path::new("/run/keys.sock"))
                .await
                .expect("bind");
            let server = spawn(async move {
                let (stream, uid) = listener.accept().await.expect("accept");
                let (read, buf) = stream.read(Buf::new(64)).await;
                read.expect("read");
                let (written, _) = stream.write_all(buf).await;
                written.expect("write");
                uid
            });
            control.set_uid(80);
            let (client, server_uid) = UnixStream::connect(Path::new("/run/keys.sock"))
                .await
                .expect("connect");
            let (written, _) = client.write_all(Buf::from_slice(b"ping")).await;
            written.expect("write");
            let (read, buf) = client.read(Buf::new(64)).await;
            read.expect("read");
            (buf.to_vec(), server.await, server_uid)
        });
        assert_eq!(reply, b"ping");
        assert_eq!(client_uid, 80);
        assert_eq!(server_uid, 70);
    });
}

#[test]
fn unix_paths_are_exclusive_and_must_exist() {
    let driver = Rc::new(SimDriver::new(14, Config::default()));
    let (again, missing) = run(&driver, async {
        let _listener = UnixListener::bind(Path::new("/run/a.sock"))
            .await
            .expect("bind");
        let again = UnixListener::bind(Path::new("/run/a.sock")).await;
        let missing = UnixStream::connect(Path::new("/run/b.sock")).await;
        (
            again.err().map(|e| e.kind()),
            missing.err().map(|e| e.kind()),
        )
    });
    assert_eq!(again, Some(std::io::ErrorKind::AddrInUse));
    assert_eq!(missing, Some(std::io::ErrorKind::NotFound));
}

#[test]
fn connecting_without_a_listener_is_refused() {
    let driver = Rc::new(SimDriver::new(13, Config::default()));
    let result = run(&driver, async {
        TcpStream::connect(addr(25)).await.map(|_| ())
    });
    assert_eq!(
        result.err().map(|e| e.kind()),
        Some(std::io::ErrorKind::ConnectionRefused)
    );
}

#[test]
fn unreachable_hosts_time_out() {
    let driver = Rc::new(SimDriver::new(14, Config::default()));
    driver.set_reachable(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), false);
    let result = run(&driver, async {
        let _listener = TcpListener::bind(addr(25), 16).await.expect("bind");
        timeout(Duration::from_secs(30), TcpStream::connect(addr(25))).await
    });
    assert!(result.is_err());
}

#[test]
fn connection_resets_fail_sends() {
    let driver = Rc::new(SimDriver::new(15, faults(|f| f.connection_reset = MILLION)));
    let result = run(&driver, async {
        let listener = TcpListener::bind(addr(25), 16).await.expect("bind");
        let _server = spawn(async move { listener.accept().await.map(|_| ()) });
        let client = TcpStream::connect(addr(25)).await.expect("connect");
        let (written, _) = client.write(Buf::from_slice(b"x")).await;
        written
    });
    assert_eq!(
        result.err().map(|e| e.kind()),
        Some(std::io::ErrorKind::ConnectionReset)
    );
}

#[test]
fn udp_datagrams_arrive_or_are_dropped() {
    let driver = Rc::new(SimDriver::new(16, Config::default()));
    let (n, from) = run(&driver, async {
        let a = UdpSocket::bind(addr(53)).await.expect("bind");
        let b = UdpSocket::bind(addr(5353)).await.expect("bind");
        let (sent, _) = b.send_to(Buf::from_slice(b"query"), addr(53)).await;
        sent.expect("send");
        let (received, _) = a.recv_from(Buf::new(512)).await;
        received.expect("recv")
    });
    assert_eq!((n, from), (5, addr(5353)));

    let lossy = Rc::new(SimDriver::new(17, faults(|f| f.packet_loss = MILLION)));
    let lost = run(&lossy, async {
        let a = UdpSocket::bind(addr(53)).await.expect("bind");
        let b = UdpSocket::bind(addr(5353)).await.expect("bind");
        let (sent, _) = b.send_to(Buf::from_slice(b"query"), addr(53)).await;
        sent.expect("send");
        timeout(Duration::from_secs(5), a.recv_from(Buf::new(512))).await
    });
    assert!(lost.is_err());
}

#[test]
fn time_only_moves_when_the_loop_waits() {
    let driver = Rc::new(SimDriver::new(18, Config::default()));
    let (start, busy, slept) = run(&driver, async {
        let start = now();
        let mut x = 0u64;
        for i in 0..100_000 {
            x = x.wrapping_add(i);
        }
        assert!(x > 0);
        let busy = now();
        sleep(Duration::from_secs(60)).await;
        (start, busy, now())
    });
    assert_eq!(start, busy);
    assert_eq!(
        slept.saturating_duration_since(start),
        Duration::from_secs(60)
    );
}

#[test]
fn the_wall_clock_can_jump() {
    let driver = Rc::new(SimDriver::new(19, Config::default()));
    let before = run(&driver, async { wall_ms() });
    driver.jump_wall_clock(-3_600_000);
    let back = run(&driver, async { wall_ms() });
    driver.jump_wall_clock(7_200_000);
    let ahead = run(&driver, async { wall_ms() });
    assert_eq!(before - back, 3_600_000);
    assert_eq!(ahead - before, 3_600_000);
}

#[test]
#[should_panic(expected = "simulation stalled")]
fn a_stalled_simulation_panics() {
    let driver = Rc::new(SimDriver::new(20, Config::default()));
    run(&driver, async {
        let listener = TcpListener::bind(addr(25), 16).await.expect("bind");
        listener.accept().await.map(|_| ())
    })
    .ok();
}

#[test]
#[should_panic(expected = "bad seed")]
fn failing_seeds_are_reported() {
    check(0..5, |seed| assert!(seed % 5 != 2, "bad seed"));
}

#[test]
fn raised_signals_reach_the_listener() {
    check(0..20, |seed| {
        let driver = Rc::new(SimDriver::new(seed, Config::default()));
        let control = Rc::clone(&driver);
        let got = run(&driver, async move {
            let signals = Signals::listen(&[Signal::Hangup, Signal::Terminate])
                .await
                .expect("listen");
            let raiser = spawn(async move {
                sleep(Duration::from_secs(1)).await;
                control.raise(Signal::Interrupt);
                control.raise(Signal::Terminate);
                control.raise(Signal::Hangup);
                control.raise(Signal::Hangup);
                sleep(Duration::from_secs(1)).await;
                control.raise(Signal::Hangup);
            });
            let mut got = Vec::new();
            for _ in 0..3 {
                got.push(signals.recv().await.expect("recv"));
            }
            raiser.await;
            got
        });
        let mut first = [got[0], got[1]];
        first.sort();
        assert_eq!(first, [Signal::Hangup, Signal::Terminate]);
        assert_eq!(got[2], Signal::Hangup);
    });
}

#[test]
fn signals_have_one_listener_and_cancelled_receives_keep_them() {
    check(0..20, |seed| {
        let driver = Rc::new(SimDriver::new(seed, Config::default()));
        let control = Rc::clone(&driver);
        run(&driver, async move {
            let first = Signals::listen(&[Signal::Hangup]).await.expect("listen");
            let second = Signals::listen(&[Signal::Terminate]).await;
            assert_eq!(
                second.err().map(|e| e.kind()),
                Some(std::io::ErrorKind::AlreadyExists)
            );
            control.raise(Signal::Hangup);
            drop(first);
            let signals = Signals::listen(&[Signal::Hangup]).await.expect("listen");
            assert!(
                timeout(Duration::from_secs(1), signals.recv())
                    .await
                    .is_err()
            );
            let mut received = Box::pin(signals.recv());
            poll_fn(|cx| {
                assert!(received.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            sleep(Duration::from_secs(1)).await;
            control.raise(Signal::Hangup);
            drop(received);
            let got = timeout(Duration::from_secs(1), signals.recv())
                .await
                .expect("kept")
                .expect("recv");
            assert_eq!(got, Signal::Hangup);
            assert!(
                timeout(Duration::from_secs(1), signals.recv())
                    .await
                    .is_err()
            );
        });
    });
}

#[test]
fn shared_listeners_split_connections() {
    check(0..20, |seed| {
        let driver = Rc::new(SimDriver::new(seed, Config::default()));
        let counts = run(&driver, async {
            let first = Rc::new(TcpListener::bind_shared(addr(25), 64).await.expect("first"));
            let second = Rc::new(
                TcpListener::bind_shared(addr(25), 64)
                    .await
                    .expect("second"),
            );
            let plain = TcpListener::bind(addr(25), 64).await;
            assert_eq!(
                plain.err().map(|e| e.kind()),
                Some(std::io::ErrorKind::AddrInUse)
            );
            let alone = TcpListener::bind(addr(26), 64).await.expect("alone");
            let joined = TcpListener::bind_shared(addr(26), 64).await;
            assert_eq!(
                joined.err().map(|e| e.kind()),
                Some(std::io::ErrorKind::AddrInUse)
            );
            drop(alone);
            let counts = Rc::new(RefCell::new([0u32; 2]));
            for (index, listener) in [first, second].into_iter().enumerate() {
                let counts = Rc::clone(&counts);
                drop(spawn(async move {
                    while let Ok((stream, _)) = listener.accept().await {
                        counts.borrow_mut()[index] += 1;
                        drop(stream);
                    }
                }));
            }
            for _ in 0..40 {
                drop(TcpStream::connect(addr(25)).await.expect("connect"));
            }
            sleep(Duration::from_secs(1)).await;
            *counts.borrow()
        });
        assert_eq!(counts[0] + counts[1], 40);
        assert!(counts[0] > 0 && counts[1] > 0, "{counts:?}");
    });
}

fn locked() -> OpenOptions {
    OpenOptions {
        lock: true,
        ..create()
    }
}

#[test]
fn a_locked_file_refuses_a_second_lock_until_closed() {
    let driver = Rc::new(SimDriver::new(12, Config::default()));
    run(&driver, async {
        let first = File::open("/data", &locked()).await.expect("first lock");
        let refused = File::open("/data", &locked()).await.err().expect("refused");
        assert_eq!(refused.kind(), std::io::ErrorKind::ResourceBusy);
        File::open("/data", &existing())
            .await
            .expect("open without lock");
        drop(first);
        File::open("/data", &locked())
            .await
            .expect("lock after close");
    });
}

#[test]
fn a_lock_follows_its_file_through_a_rename() {
    let driver = Rc::new(SimDriver::new(13, Config::default()));
    run(&driver, async {
        let held = File::open("/a", &locked()).await.expect("lock");
        rename("/a", "/b").await.expect("rename");
        File::open("/a", &locked())
            .await
            .expect("new file at old name");
        let refused = File::open("/b", &locked()).await.err().expect("refused");
        assert_eq!(refused.kind(), std::io::ErrorKind::ResourceBusy);
        drop(held);
    });
}

#[test]
fn a_crash_releases_locks() {
    let first = Rc::new(SimDriver::new(14, faults(|f| f.crash_keep = MILLION)));
    let file = run(&first, async {
        let file = File::open("/data", &locked()).await.expect("lock");
        file.sync_data().await.expect("sync");
        sync_dir("/").await.expect("sync dir");
        file
    });
    let disk = first.crash();
    let second = Rc::new(SimDriver::with_disk(15, Config::default(), disk));
    run(&second, async {
        File::open("/data", &locked())
            .await
            .expect("lock after crash");
    });
    drop(file);
}

#[test]
fn a_rename_onto_itself_keeps_the_lock() {
    let driver = Rc::new(SimDriver::new(16, Config::default()));
    run(&driver, async {
        let held = File::open("/a", &locked()).await.expect("lock");
        rename("/a", "/a").await.expect("rename");
        let refused = File::open("/a", &locked()).await.err().expect("refused");
        assert_eq!(refused.kind(), std::io::ErrorKind::ResourceBusy);
        drop(held);
    });
}
