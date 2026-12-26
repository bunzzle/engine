use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::future::poll_fn;
use std::net::IpAddr;
use std::pin::pin;
use std::rc::Rc;
use std::task::{Poll, Waker};
use std::time::Duration;

use rt::{Buf, JoinHandle, Notify, TcpListener, TcpStream, spawn, timeout};
use sched::{Node, Transport};
use smtp::{Reply, reply};
use tls::Acceptor;

use crate::conn::Conn;
use crate::guard::{Guard, Refused};
use crate::mx::{self, Reports};
use crate::session::{Config, End, serve};

const ENDS: usize = 7;
const CONNECTIONS: Reply = Reply::new(421, "4.7.0", "Too many connections");
const BUSY: Reply = Reply::new(421, "4.3.2", "System busy");
const LEAVING: Reply = Reply::new(421, "4.3.2", "Service shutting down");
const LEAVE: Duration = Duration::from_secs(1);

#[derive(Clone, Default)]
pub struct Stopping(Rc<Cell<bool>>);

impl Stopping {
    pub fn get(&self) -> bool {
        self.0.get()
    }

    pub async fn unless<F: Future>(&self, idle: bool, work: F) -> Option<F::Output> {
        let mut work = pin!(work);
        poll_fn(|cx| match work.as_mut().poll(cx) {
            Poll::Ready(output) => Poll::Ready(Some(output)),
            Poll::Pending if idle && self.get() => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        })
        .await
    }
}

#[derive(Default)]
struct Shared {
    stop: Notify,
    idle: Notify,
    drain: Duration,
    stopping: Stopping,
    closing: Cell<bool>,
    waiting: RefCell<BTreeMap<usize, Waker>>,
    sessions: Cell<usize>,
    refused: Cell<u64>,
    ends: [Cell<u64>; ENDS],
}

pub struct Listener {
    shared: Rc<Shared>,
    task: JoinHandle<()>,
}

impl Listener {
    pub fn sessions(&self) -> usize {
        self.shared.sessions.get()
    }

    pub fn refused(&self) -> u64 {
        self.shared.refused.get()
    }

    pub fn ended(&self, end: End) -> u64 {
        self.shared.ends[index(end)].get()
    }

    pub async fn close(self) {
        self.shared.stop.notify();
        self.task.await;
        let shared = self.shared;
        shared.stopping.0.set(true);
        shared.wake();
        if timeout(shared.drain, idle(&shared)).await.is_err() {
            shared.closing.set(true);
            shared.wake();
            idle(&shared).await;
        }
    }
}

impl Shared {
    fn wake(&self) {
        let waiting = std::mem::take(&mut *self.waiting.borrow_mut());
        for waker in waiting.into_values() {
            waker.wake();
        }
    }
}

async fn idle(shared: &Shared) {
    while shared.sessions.get() > 0 {
        shared.idle.wait().await;
    }
}

pub fn listen<T: Transport + 'static>(
    node: Node<T>,
    socket: TcpListener,
    acceptor: Rc<Acceptor>,
    config: Rc<Config>,
    guard: Guard,
    implicit: bool,
    reports: Option<Rc<Reports>>,
) -> Listener {
    let (drain, gate) = (config.drain, guard.clone());
    Listener::start(socket, gate, drain, move |io, ip, count, stopping| {
        let (node, acceptor, config, guard, reports) = (
            node.clone(),
            Rc::clone(&acceptor),
            Rc::clone(&config),
            guard.clone(),
            reports.clone(),
        );
        async move {
            let peer = Peer {
                ip,
                implicit,
                count,
                stopping,
            };
            session(
                &node,
                &acceptor,
                io,
                &config,
                &guard,
                peer,
                reports.as_deref(),
            )
            .await
        }
    })
}

impl Listener {
    pub fn start<F, W>(socket: TcpListener, guard: Guard, drain: Duration, handler: F) -> Self
    where
        F: Fn(TcpStream, IpAddr, usize, Stopping) -> W + 'static,
        W: Future<Output = End> + 'static,
    {
        let shared = Rc::new(Shared {
            drain,
            ..Shared::default()
        });
        let state = Rc::clone(&shared);
        let task = spawn(async move {
            let mut count = 0usize;
            loop {
                let Some(accepted) = accept_or_stop(&socket, &state.stop).await else {
                    return;
                };
                let Ok((io, peer)) = accepted else {
                    continue;
                };
                let Some(admitted) = guard.admit() else {
                    state.refused.set(state.refused.get() + 1);
                    continue;
                };
                count = count.wrapping_add(1);
                state.sessions.set(state.sessions.get() + 1);
                let work = handler(io, peer.ip(), count, state.stopping.clone());
                let state = Rc::clone(&state);
                spawn(async move {
                    let end = until_closed(&state, count, work)
                        .await
                        .unwrap_or(End::Closed);
                    drop(admitted);
                    let slot = &state.ends[index(end)];
                    slot.set(slot.get() + 1);
                    state.sessions.set(state.sessions.get() - 1);
                    if state.sessions.get() == 0 {
                        state.idle.notify();
                    }
                });
            }
        });
        Self { shared, task }
    }
}

async fn accept_or_stop(
    socket: &TcpListener,
    stop: &Notify,
) -> Option<std::io::Result<(TcpStream, std::net::SocketAddr)>> {
    let mut accept = pin!(socket.accept());
    let mut stopped = pin!(stop.wait());
    poll_fn(|cx| {
        if stopped.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        accept.as_mut().poll(cx).map(Some)
    })
    .await
}

struct Peer {
    ip: IpAddr,
    implicit: bool,
    count: usize,
    stopping: Stopping,
}

async fn session<T: Transport + 'static>(
    node: &Node<T>,
    acceptor: &Acceptor,
    io: TcpStream,
    config: &Config,
    guard: &Guard,
    Peer {
        ip,
        implicit,
        count,
        stopping,
    }: Peer,
    reports: Option<&Reports>,
) -> End {
    let net = match guard.open(ip).await {
        Ok(net) => net,
        Err(refused) => {
            if !implicit {
                let reply = match refused {
                    Refused::Full => CONNECTIONS,
                    Refused::Banned => reply::AUTH_FAILURES,
                    Refused::Unanswered => BUSY,
                };
                let mut line = Vec::new();
                reply.write(&mut line);
                let _ = timeout(config.handshake, io.write_all(Buf::from_slice(&line))).await;
                let _ = io.shutdown().await;
            }
            return End::Refused;
        }
    };
    let conn = if implicit {
        let accepted = timeout(config.handshake, acceptor.accept(io));
        match stopping.unless(true, accepted).await {
            Some(Ok(Ok(stream))) => Conn::tls(stream),
            Some(_) => return End::Tls,
            None => return End::Closed,
        }
    } else {
        Conn::plain(io)
    };
    if let Some(reports) = reports {
        let peer = (net, stopping);
        mx::serve(node, acceptor, conn, config, guard, peer, reports).await
    } else {
        let peer = (ip, net, stopping);
        serve(node, acceptor, conn, config, guard, peer, count).await
    }
}

pub(crate) async fn leave(conn: &mut Conn) -> End {
    let mut line = Vec::new();
    LEAVING.write(&mut line);
    conn.end_reads();
    let _ = timeout(LEAVE, conn.write_all(&line)).await;
    End::Closed
}

async fn until_closed(shared: &Shared, id: usize, work: impl Future<Output = End>) -> Option<End> {
    let mut work = pin!(work);
    let ended = poll_fn(|cx| {
        if shared.closing.get() {
            return Poll::Ready(None);
        }
        if let Poll::Ready(end) = work.as_mut().poll(cx) {
            return Poll::Ready(Some(end));
        }
        let mut waiting = shared.waiting.borrow_mut();
        match waiting.get_mut(&id) {
            Some(waker) => waker.clone_from(cx.waker()),
            None => {
                waiting.insert(id, cx.waker().clone());
            }
        }
        Poll::Pending
    })
    .await;
    shared.waiting.borrow_mut().remove(&id);
    ended
}

fn index(end: End) -> usize {
    match end {
        End::Done => 0,
        End::Dropped => 1,
        End::Timeout => 2,
        End::Io => 3,
        End::Tls => 4,
        End::Refused => 5,
        End::Closed => 6,
    }
}
