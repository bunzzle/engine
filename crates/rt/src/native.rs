use std::cell::RefCell;
use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::collections::VecDeque;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::fs::FileExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use std::task::Waker;
use std::time::{self, Duration, SystemTime};

use sys::signal::Signals;
#[cfg(target_os = "linux")]
use sys::uring::{Done, Request, Ring};
use sys::{Event, Poller};

use crate::driver::{Completion, Driver, Handle, Op, OpId, OpenOptions, Stat, Unpark};
use crate::time::Instant;

#[cfg(target_os = "linux")]
const RING_ENTRIES: u32 = 256;
#[cfg(target_os = "linux")]
const RING_TOKEN: usize = usize::MAX;

enum Resource {
    File(Rc<fs::File>),
    Listener(TcpListener),
    Stream(TcpStream),
    Udp(UdpSocket),
    UnixListener(UnixListener),
    UnixStream(UnixStream),
    Signals(Signals),
}

impl Resource {
    fn fd(&self) -> Option<BorrowedFd<'_>> {
        match self {
            Self::File(_) | Self::Signals(_) => None,
            Self::Listener(s) => Some(s.as_fd()),
            Self::Stream(s) => Some(s.as_fd()),
            Self::Udp(s) => Some(s.as_fd()),
            Self::UnixListener(s) => Some(s.as_fd()),
            Self::UnixStream(s) => Some(s.as_fd()),
        }
    }

    fn connected(&self) -> io::Result<bool> {
        let (peer, error) = match self {
            Self::Stream(s) => (s.peer_addr().map(drop), s.take_error()),
            Self::UnixStream(s) => (s.peer_addr().map(drop), s.take_error()),
            _ => return Err(bad_handle()),
        };
        if let Some(e) = error? {
            return Err(e);
        }
        match peer {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotConnected => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Stream(s) => Read::read(&mut &*s, buf),
            Self::UnixStream(s) => Read::read(&mut &*s, buf),
            _ => Err(bad_handle()),
        }
    }

    fn write(&self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Stream(s) => Write::write(&mut &*s, buf),
            Self::UnixStream(s) => Write::write(&mut &*s, buf),
            _ => Err(bad_handle()),
        }
    }

    fn shutdown(&self) -> io::Result<()> {
        match self {
            Self::Stream(s) => s.shutdown(Shutdown::Write),
            Self::UnixStream(s) => s.shutdown(Shutdown::Write),
            _ => Err(bad_handle()),
        }
    }
}

enum Step {
    Run(Op),
    Connect(Handle, Resource),
}

struct Pending {
    step: Step,
    waker: Waker,
}

#[derive(Default)]
struct State {
    next_handle: u64,
    next_op: u64,
    resources: BTreeMap<Handle, Resource>,
    pending: BTreeMap<OpId, Pending>,
    done: BTreeMap<OpId, Completion>,
    events: Vec<Event>,
    #[cfg(target_os = "linux")]
    ring: Option<Ring>,
    #[cfg(target_os = "linux")]
    waiting: BTreeMap<OpId, Waker>,
    #[cfg(target_os = "linux")]
    backlog: VecDeque<(u64, Request)>,
    #[cfg(target_os = "linux")]
    finished: Vec<Done>,
}

pub struct Native {
    poller: Arc<Poller>,
    start: time::Instant,
    state: RefCell<State>,
}

struct Wake(Arc<Poller>);

impl Unpark for Wake {
    fn unpark(&self) {
        let _ = self.0.wake();
    }
}

fn failed(unix: bool, e: io::Error) -> Completion {
    if unix {
        Completion::Peer(Err(e))
    } else {
        Completion::Handle(Err(e))
    }
}

fn bad_handle() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "unknown handle")
}

fn blocked(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

fn signals(mask: u32) -> io::Result<Signals> {
    let wanted: Vec<_> = sys::signal::Signal::ALL
        .into_iter()
        .filter(|signal| mask & signal.bit() != 0)
        .collect();
    Signals::listen(&wanted)
}

fn open(path: &Path, options: &OpenOptions) -> io::Result<fs::File> {
    let mut open = fs::OpenOptions::new();
    open.read(options.read)
        .write(options.write)
        .create(options.create)
        .create_new(options.create_new)
        .truncate(options.truncate);
    if let Some(mode) = options.mode {
        std::os::unix::fs::OpenOptionsExt::mode(&mut open, mode);
    }
    let links = if options.no_follow {
        sys::fs::NO_FOLLOW
    } else {
        0
    };
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut open, links | flags(path, options));
    let file = open.open(path).map_err(|e| {
        if options.direct && e.kind() == io::ErrorKind::InvalidInput {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "the filesystem refuses direct reads",
            )
        } else {
            e
        }
    })?;
    if options.lock {
        match file.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => return Err(crate::driver::locked()),
            Err(fs::TryLockError::Error(e)) => return Err(e),
        }
    }
    Ok(file)
}

#[cfg(target_os = "linux")]
fn flags(path: &Path, options: &OpenOptions) -> i32 {
    let mut flags = 0;
    if options.lock && is_block_device(path) {
        flags |= sys::fs::EXCLUSIVE_DEVICE;
    }
    if options.direct {
        flags |= sys::fs::DIRECT;
    }
    flags
}

#[cfg(not(target_os = "linux"))]
fn flags(_: &Path, _: &OpenOptions) -> i32 {
    0
}

#[cfg(target_os = "linux")]
fn is_block_device(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    fs::metadata(path).is_ok_and(|m| m.file_type().is_block_device())
}

impl Native {
    pub fn new() -> io::Result<Self> {
        let native = Self::plain()?;
        #[cfg(target_os = "linux")]
        if let Ok(ring) = Ring::new(RING_ENTRIES) {
            native.poller.watch(ring.event(), RING_TOKEN)?;
            native.state.borrow_mut().ring = Some(ring);
        }
        Ok(native)
    }

    pub fn plain() -> io::Result<Self> {
        Ok(Self {
            poller: Arc::new(Poller::new()?),
            start: time::Instant::now(),
            state: RefCell::new(State::default()),
        })
    }

    pub fn uses_ring(&self) -> bool {
        #[cfg(target_os = "linux")]
        return self.state.borrow().ring.is_some();
        #[cfg(not(target_os = "linux"))]
        false
    }
}

impl State {
    fn add(&mut self, poller: &Poller, resource: Resource) -> io::Result<Handle> {
        self.next_handle += 1;
        let handle = Handle(self.next_handle);
        let token = usize::try_from(handle.0).expect("handle fits in usize");
        if let Resource::Signals(signals) = &resource {
            poller.watch_read(signals.as_fd(), token)?;
        } else if let Some(fd) = resource.fd() {
            poller.watch(fd, token)?;
        }
        self.resources.insert(handle, resource);
        Ok(handle)
    }

    fn file(&self, handle: Handle) -> io::Result<&fs::File> {
        match self.resources.get(&handle) {
            Some(Resource::File(f)) => Ok(f.as_ref()),
            _ => Err(bad_handle()),
        }
    }

    fn stream(&self, handle: Handle) -> io::Result<&Resource> {
        self.resources.get(&handle).ok_or_else(bad_handle)
    }

    fn udp(&self, handle: Handle) -> io::Result<&UdpSocket> {
        match self.resources.get(&handle) {
            Some(Resource::Udp(s)) => Ok(s),
            _ => Err(bad_handle()),
        }
    }

    fn step(&mut self, poller: &Poller, step: Step) -> Result<Completion, Step> {
        match step {
            Step::Run(op) => self.run(poller, op),
            Step::Connect(handle, resource) => match resource.connected() {
                Ok(true) => {
                    let peer = match &resource {
                        Resource::UnixStream(s) => Some(sys::net::peer_uid(s.as_fd())),
                        _ => None,
                    };
                    self.resources.insert(handle, resource);
                    Ok(match peer {
                        None => Completion::Handle(Ok(handle)),
                        Some(Ok(uid)) => Completion::Peer(Ok((handle, uid))),
                        Some(Err(e)) => {
                            self.resources.remove(&handle);
                            Completion::Peer(Err(e))
                        }
                    })
                }
                Ok(false) => Err(Step::Connect(handle, resource)),
                Err(e) => Ok(failed(matches!(resource, Resource::UnixStream(_)), e)),
            },
        }
    }

    fn connect(
        &mut self,
        poller: &Poller,
        made: io::Result<Resource>,
        unix: bool,
    ) -> Result<Completion, Step> {
        let resource = match made {
            Ok(resource) => resource,
            Err(e) => return Ok(failed(unix, e)),
        };
        self.next_handle += 1;
        let handle = Handle(self.next_handle);
        let token = usize::try_from(handle.0).expect("handle fits in usize");
        if let Some(fd) = resource.fd()
            && let Err(e) = poller.watch(fd, token)
        {
            return Ok(failed(unix, e));
        }
        self.step(poller, Step::Connect(handle, resource))
    }

    fn run(&mut self, poller: &Poller, op: Op) -> Result<Completion, Step> {
        match op {
            Op::Open { .. }
            | Op::ReadAt { .. }
            | Op::WriteAt { .. }
            | Op::SyncData { .. }
            | Op::SyncDir { .. }
            | Op::Rename { .. }
            | Op::Allocate { .. }
            | Op::Stat { .. } => Ok(self.run_file(poller, op)),
            Op::ListenSignals { mask } => Ok(Completion::Handle(
                signals(mask).and_then(|s| self.add(poller, Resource::Signals(s))),
            )),
            Op::RecvSignals { handle } => match self.resources.get(&handle) {
                Some(Resource::Signals(signals)) => match signals.take() {
                    0 => Err(Step::Run(Op::RecvSignals { handle })),
                    bits => Ok(Completion::Signals(Ok(bits))),
                },
                _ => Ok(Completion::Signals(Err(bad_handle()))),
            },
            op => self.run_net(poller, op),
        }
    }

    fn run_file(&mut self, poller: &Poller, op: Op) -> Completion {
        match op {
            Op::Open { path, options } => Completion::Handle(
                open(&path, &options).and_then(|f| self.add(poller, Resource::File(Rc::new(f)))),
            ),
            Op::ReadAt {
                handle,
                offset,
                mut buf,
            } => {
                buf.clear();
                let result = self
                    .file(handle)
                    .and_then(|f| f.read_at(buf.spare_mut(), offset));
                if let Ok(n) = result {
                    buf.set_len(n);
                }
                Completion::Bytes(result, buf)
            }
            Op::WriteAt {
                handle,
                offset,
                buf,
            } => {
                let result = self.file(handle).and_then(|f| f.write_at(&buf, offset));
                Completion::Bytes(result, buf)
            }
            Op::SyncData { handle } => {
                Completion::Unit(self.file(handle).and_then(sys::fs::full_sync))
            }
            Op::SyncDir { path } => {
                Completion::Unit(fs::File::open(path).and_then(|d| sys::fs::full_sync(&d)))
            }
            Op::Rename { from, to } => Completion::Unit(fs::rename(from, to)),
            Op::Allocate { handle, len } => {
                Completion::Unit(self.file(handle).and_then(|f| sys::fs::allocate(f, len)))
            }
            Op::Stat { handle } => Completion::Stat(self.file(handle).and_then(|f| {
                Ok(Stat {
                    len: f.metadata()?.len(),
                    sector_size: sys::fs::sector_size(f)?,
                })
            })),
            other => Completion::Unit(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("not a file operation: {other:?}"),
            ))),
        }
    }

    fn run_net(&mut self, poller: &Poller, op: Op) -> Result<Completion, Step> {
        match op {
            Op::Listen {
                addr,
                backlog,
                shared,
            } => Ok(Completion::Handle(
                sys::net::listen(addr, backlog, shared)
                    .and_then(|l| self.add(poller, Resource::Listener(l))),
            )),
            Op::Accept { handle } => {
                let accepted = match self.resources.get(&handle) {
                    Some(Resource::Listener(l)) => l.accept(),
                    _ => Err(bad_handle()),
                };
                match accepted {
                    Err(e) if blocked(&e) => Err(Step::Run(Op::Accept { handle })),
                    Err(e) => Ok(Completion::Accepted(Err(e))),
                    Ok((stream, addr)) => Ok(Completion::Accepted(
                        stream
                            .set_nonblocking(true)
                            .and_then(|()| self.add(poller, Resource::Stream(stream)))
                            .map(|h| (h, addr)),
                    )),
                }
            }
            Op::Connect { addr, from } => self.connect(
                poller,
                sys::net::connect(addr, from).map(Resource::Stream),
                false,
            ),
            Op::Recv { handle, mut buf } => {
                buf.clear();
                let result = self.stream(handle).and_then(|s| s.read(buf.spare_mut()));
                match result {
                    Err(e) if blocked(&e) => Err(Step::Run(Op::Recv { handle, buf })),
                    result => {
                        if let Ok(n) = result {
                            buf.set_len(n);
                        }
                        Ok(Completion::Bytes(result, buf))
                    }
                }
            }
            Op::Send { handle, buf } => match self.stream(handle).and_then(|s| s.write(&buf)) {
                Err(e) if blocked(&e) => Err(Step::Run(Op::Send { handle, buf })),
                result => Ok(Completion::Bytes(result, buf)),
            },
            Op::Shutdown { handle } => Ok(Completion::Unit(
                self.stream(handle).and_then(Resource::shutdown),
            )),
            Op::BindUdp { addr } => Ok(Completion::Handle(
                UdpSocket::bind(addr)
                    .and_then(|s| s.set_nonblocking(true).map(|()| s))
                    .and_then(|s| self.add(poller, Resource::Udp(s))),
            )),
            Op::SendTo { handle, buf, addr } => {
                match self.udp(handle).and_then(|s| s.send_to(&buf, addr)) {
                    Err(e) if blocked(&e) => Err(Step::Run(Op::SendTo { handle, buf, addr })),
                    result => Ok(Completion::Bytes(result, buf)),
                }
            }
            Op::RecvFrom { handle, mut buf } => {
                buf.clear();
                match self.udp(handle).and_then(|s| s.recv_from(buf.spare_mut())) {
                    Err(e) if blocked(&e) => Err(Step::Run(Op::RecvFrom { handle, buf })),
                    result => {
                        if let Ok((n, _)) = result {
                            buf.set_len(n);
                        }
                        Ok(Completion::From(result, buf))
                    }
                }
            }
            Op::LocalAddr { handle } => Ok(Completion::Addr(match self.resources.get(&handle) {
                Some(Resource::Listener(s)) => s.local_addr(),
                Some(Resource::Stream(s)) => s.local_addr(),
                Some(Resource::Udp(s)) => s.local_addr(),
                _ => Err(bad_handle()),
            })),
            unix @ (Op::ListenUnix { .. } | Op::AcceptUnix { .. } | Op::ConnectUnix { .. }) => {
                self.run_unix(poller, unix)
            }
            other => Ok(Completion::Unit(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("not a socket operation: {other:?}"),
            )))),
        }
    }

    fn run_unix(&mut self, poller: &Poller, op: Op) -> Result<Completion, Step> {
        match op {
            Op::ListenUnix { path } => Ok(Completion::Handle(
                UnixListener::bind(path)
                    .and_then(|l| l.set_nonblocking(true).map(|()| l))
                    .and_then(|l| self.add(poller, Resource::UnixListener(l))),
            )),
            Op::AcceptUnix { handle } => {
                let accepted = match self.resources.get(&handle) {
                    Some(Resource::UnixListener(l)) => l.accept(),
                    _ => Err(bad_handle()),
                };
                match accepted {
                    Err(e) if blocked(&e) => Err(Step::Run(Op::AcceptUnix { handle })),
                    Err(e) => Ok(Completion::Peer(Err(e))),
                    Ok((stream, _)) => Ok(Completion::Peer(
                        sys::net::peer_uid(stream.as_fd())
                            .and_then(|uid| stream.set_nonblocking(true).map(|()| uid))
                            .and_then(|uid| {
                                self.add(poller, Resource::UnixStream(stream))
                                    .map(|h| (h, uid))
                            }),
                    )),
                }
            }
            Op::ConnectUnix { path } => self.connect(
                poller,
                sys::net::unix_connect(&path).map(Resource::UnixStream),
                true,
            ),
            other => Ok(Completion::Unit(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("not a socket operation: {other:?}"),
            )))),
        }
    }

    fn remove(&mut self, poller: &Poller, handle: Handle) {
        if let Some(Resource::Signals(signals)) = self.resources.remove(&handle) {
            let _ = poller.unwatch_read(signals.as_fd());
        }
    }

    fn restore_signals(&self, bits: u32) {
        for resource in self.resources.values() {
            if let Resource::Signals(signals) = resource {
                signals.restore(bits);
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn ring_submit(&mut self, id: OpId, op: Op, waker: &Waker) -> Result<(), Op> {
        if self.ring.is_none() {
            return Err(op);
        }
        let file = match &op {
            Op::ReadAt { handle, .. } | Op::WriteAt { handle, .. } | Op::SyncData { handle } => {
                match self.resources.get(handle) {
                    Some(Resource::File(f)) => Rc::clone(f),
                    _ => return Err(op),
                }
            }
            _ => return Err(op),
        };
        let request = match op {
            Op::ReadAt {
                offset, mut buf, ..
            } => {
                buf.clear();
                Request::Read { file, offset, buf }
            }
            Op::WriteAt { offset, buf, .. } => Request::Write { file, offset, buf },
            _ => Request::SyncData { file },
        };
        if let Some(ring) = self.ring.as_mut()
            && let Err(request) = ring.push(id.0, request)
        {
            self.backlog.push_back((id.0, request));
        }
        self.waiting.insert(id, waker.clone());
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    #[allow(clippy::unused_self)]
    fn flush(&mut self) -> bool {
        false
    }

    #[cfg(target_os = "linux")]
    fn flush(&mut self) -> bool {
        let Some(ring) = self.ring.as_mut() else {
            return false;
        };
        ring.submit(&mut self.finished);
        let delivered = self.reap_ring();
        let queued = self.ring.as_ref().is_some_and(|r| r.queued() > 0);
        delivered || queued
    }

    #[cfg(target_os = "linux")]
    fn reap_ring(&mut self) -> bool {
        let Some(ring) = self.ring.as_mut() else {
            return false;
        };
        ring.drain_event();
        ring.complete(&mut self.finished);
        while let Some((id, request)) = self.backlog.pop_front() {
            if let Err(request) = ring.push(id, request) {
                self.backlog.push_front((id, request));
                break;
            }
        }
        self.deliver()
    }

    #[cfg(target_os = "linux")]
    fn deliver(&mut self) -> bool {
        let mut any = false;
        for done in std::mem::take(&mut self.finished) {
            let id = OpId(done.id);
            let Some(waker) = self.waiting.remove(&id) else {
                continue;
            };
            let completion = match done.buf {
                Some(buf) => Completion::Bytes(done.result, buf),
                None => Completion::Unit(done.result.map(drop)),
            };
            self.done.insert(id, completion);
            waker.wake();
            any = true;
        }
        any
    }

    fn retry(&mut self, poller: &Poller) {
        for (id, pending) in std::mem::take(&mut self.pending) {
            match self.step(poller, pending.step) {
                Ok(completion) => {
                    self.done.insert(id, completion);
                    pending.waker.wake();
                }
                Err(step) => {
                    self.pending.insert(
                        id,
                        Pending {
                            step,
                            waker: pending.waker,
                        },
                    );
                }
            }
        }
    }
}

impl Driver for Native {
    fn now(&self) -> Instant {
        let nanos = self.start.elapsed().as_nanos();
        Instant::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
    }

    fn wall_ms(&self) -> u64 {
        let since = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default();
        u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
    }

    fn submit(&self, op: Op, waker: &Waker) -> OpId {
        let mut state = self.state.borrow_mut();
        state.next_op += 1;
        let id = OpId(state.next_op);
        #[cfg(target_os = "linux")]
        let op = match state.ring_submit(id, op, waker) {
            Ok(()) => return id,
            Err(op) => op,
        };
        match state.step(&self.poller, Step::Run(op)) {
            Ok(completion) => {
                state.done.insert(id, completion);
            }
            Err(step) => {
                state.pending.insert(
                    id,
                    Pending {
                        step,
                        waker: waker.clone(),
                    },
                );
            }
        }
        id
    }

    fn poll(&self, id: OpId, waker: &Waker) -> Option<Completion> {
        let mut state = self.state.borrow_mut();
        if let Some(completion) = state.done.remove(&id) {
            return Some(completion);
        }
        if let Some(pending) = state.pending.get_mut(&id) {
            pending.waker.clone_from(waker);
        }
        #[cfg(target_os = "linux")]
        if let Some(waiting) = state.waiting.get_mut(&id) {
            waiting.clone_from(waker);
        }
        None
    }

    fn cancel(&self, id: OpId) {
        let mut state = self.state.borrow_mut();
        state.pending.remove(&id);
        #[cfg(target_os = "linux")]
        if state.waiting.remove(&id).is_some() {
            state.backlog.retain(|(queued, _)| *queued != id.0);
        }
        match state.done.remove(&id) {
            Some(
                Completion::Handle(Ok(handle))
                | Completion::Accepted(Ok((handle, _)))
                | Completion::Peer(Ok((handle, _))),
            ) => {
                state.remove(&self.poller, handle);
            }
            Some(Completion::Signals(Ok(bits))) => state.restore_signals(bits),
            _ => {}
        }
    }

    fn release(&self, handle: Handle) {
        self.state.borrow_mut().remove(&self.poller, handle);
    }

    fn park(&self, deadline: Option<Instant>) {
        let busy = self.state.borrow_mut().flush();
        let timeout = if busy {
            Some(Duration::ZERO)
        } else {
            deadline.map(|d| d.saturating_duration_since(self.now()))
        };
        let mut events = std::mem::take(&mut self.state.borrow_mut().events);
        events.clear();
        if self.poller.wait(&mut events, timeout).is_err() {
            events.clear();
        }
        let mut state = self.state.borrow_mut();
        state.events = events;
        #[cfg(target_os = "linux")]
        state.reap_ring();
        state.retry(&self.poller);
    }

    fn unparker(&self) -> Arc<dyn Unpark> {
        Arc::new(Wake(self.poller.clone()))
    }
}
