use std::cell::{Cell, RefCell};
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use api::Forward;
use control::Naming;
use crypto::Secret;
use deliver::Hooks;
use dns::Resolver;
use intake::{Ask, Guard, LOADS, Listener, Reports, Watch, listen, watch};
use keys::{BatchSettings, Client, Connect, Group, Ring, RingSettings};
use rt::{
    JoinHandle, Mesh, Notify, Peers, Signal, Signals, TcpListener, UnixListener, sleep, spawn,
    timeout,
};
use sched::{Clock, Keyring, Meshes, Node, Parts, Running, Settings, Transport};
use store::{Changes, Core};
use tls::rustls::crypto::CryptoProvider;
use tls::{Acceptor, Certs, Connector};

use crate::backup::{Backup, Private};
use crate::ops;
use crate::report;
use crate::scrape;
use crate::{Config, Error, Listen, private_dir};

const BACKLOG: u32 = 1024;
const NAMES: usize = 65_536;
const RETENTION: u16 = 30;
const FAILURE_CHECK: Duration = Duration::from_secs(1);
const STOP: [Signal; 3] = [Signal::Hangup, Signal::Interrupt, Signal::Terminate];

#[derive(Clone)]
enum Order {
    Started(Result<(), String>),
    Go,
    Stop,
    Drained,
}

pub struct Plan {
    config: Config,
    certs: Arc<Certs>,
    provider: Arc<CryptoProvider>,
    naming: [u8; 16],
    key_group: Group,
    guard: [u8; 16],
    roots: Option<Vec<u8>>,
    meshes: Meshes,
    guards: Mesh<Ask>,
    mx_guards: Mesh<Ask>,
    orders: Mesh<Order>,
    forwards: Mesh<Forward>,
    board: Option<Arc<metrics::Board>>,
    engine: u32,
    private: Private,
}

impl Plan {
    pub fn new(
        config: Config,
        certs: Arc<Certs>,
        provider: Arc<CryptoProvider>,
        naming: [u8; 16],
        guard: [u8; 16],
    ) -> Self {
        let cores = config.cores;
        let threads = std::thread::available_parallelism().map_or(1, usize::from);
        let meshes = Meshes::limited(cores, config.queue).with_signing(3 * threads);
        let board = config
            .metrics
            .as_ref()
            .map(|m| scrape::board(cores, &m.tenants));
        Self {
            config,
            certs,
            provider,
            naming,
            key_group: Group::default(),
            guard,
            roots: None,
            meshes,
            guards: Mesh::new(cores),
            mx_guards: Mesh::new(cores),
            orders: Mesh::new(cores),
            forwards: Mesh::new(cores),
            board,
            engine: sys::process::euid(),
            private: private_dir,
        }
    }

    #[must_use]
    pub fn with_roots(mut self, roots: Option<Vec<u8>>) -> Self {
        self.roots = roots;
        self
    }

    #[must_use]
    pub fn with_engine(mut self, uid: u32) -> Self {
        self.engine = uid;
        self
    }

    #[must_use]
    pub fn with_private(mut self, private: Private) -> Self {
        self.private = private;
        self
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn metrics(&self) -> Option<&metrics::Board> {
        self.board.as_deref()
    }
}

pub async fn naming(config: &Config) -> Result<[u8; 16], Error> {
    let ring = ring(config, Group::default());
    ring.hello().await.map_err(Error::Keys)?;
    ring.naming().ok_or(Error::Keys(keys::Error::Bad))
}

fn ring(config: &Config, group: Group) -> Ring {
    let socket = config.keys.socket.clone();
    let server = config.keys.server;
    let connect: Connect = Rc::new(move || {
        let socket = socket.clone();
        Box::pin(async move { Client::connect(&socket, server).await })
    });
    Ring::grouped(connect, RingSettings::new(config.id), group)
}

#[derive(Default)]
struct Orders {
    ready: Cell<u16>,
    failed: RefCell<Option<(u16, String)>>,
    go: Cell<bool>,
    stop: Cell<bool>,
    drained: Cell<u16>,
    changed: Notify,
}

impl Orders {
    fn note(&self, from: u16, order: Order) {
        match order {
            Order::Started(Ok(())) => self.ready.set(self.ready.get() + 1),
            Order::Started(Err(message)) => {
                self.failed.borrow_mut().get_or_insert((from, message));
            }
            Order::Go => self.go.set(true),
            Order::Stop => self.stop.set(true),
            Order::Drained => self.drained.set(self.drained.get() + 1),
        }
        self.changed.notify();
    }

    async fn until(&self, done: impl Fn(&Self) -> bool) {
        while !done(self) {
            self.changed.wait().await;
        }
    }

    async fn started(&self, cores: u16) -> Result<(), Error> {
        self.until(|o| o.failed.borrow().is_some() || o.ready.get() == cores)
            .await;
        match self.failed.borrow_mut().take() {
            Some((core, message)) => Err(Error::Core(core, message)),
            None => Ok(()),
        }
    }

    async fn all_drained(&self, peers: &Peers<Order>, cores: u16) {
        for core in 0..cores {
            peers.send(core, Order::Drained);
        }
        self.until(|o| o.drained.get() == cores).await;
    }
}

struct Up<T> {
    node: Node<T>,
    running: Running,
    guard: Guard,
    guarding: JoinHandle<()>,
    mx: Guard,
    mx_guarding: JoinHandle<()>,
    acceptor: Rc<Acceptor>,
    hooks: Rc<dyn sched::Deliver>,
    keys: Rc<Keyring>,
    sockets: Vec<(TcpListener, bool, bool)>,
    apis: Vec<(TcpListener, bool, bool)>,
    scrapes: Vec<TcpListener>,
    admin: Option<UnixListener>,
}

pub async fn run<T: Transport + 'static>(
    core: Core,
    plan: Arc<Plan>,
    transport: T,
) -> Result<(), Error> {
    let index = core.index;
    let cores = plan.config.cores;
    let orders = Rc::new(Orders::default());
    let ends = plan.orders.take(index).expect("orders of each core");
    let (peers, _) = {
        let orders = Rc::clone(&orders);
        ends.start(move |from, order| orders.note(from, order))
    };
    let starting = {
        let (plan, peers) = (Arc::clone(&plan), peers.clone());
        spawn(async move {
            let started = start(core, &plan, transport).await;
            let report = started.as_ref().map(drop).map_err(ToString::to_string);
            peers.send(0, Order::Started(report));
            started
        })
    };
    let (watched, failed) = if index == 0 {
        lead(&plan, &orders, &peers).await
    } else {
        (None, None)
    };
    let up = match ready(starting, &orders, failed).await {
        Ok(up) => up,
        Err(e) => {
            peers.close();
            return Err(e);
        }
    };
    report::start(&up.node, &plan.config);
    let hooking = up.node.start_hooks(Rc::clone(&up.hooks));
    let listeners = smtp_listeners(
        &up.node,
        up.sockets,
        &up.acceptor,
        &plan.config.session,
        [&up.guard, &up.mx],
    );
    let apis: Option<api::Api> = plan.config.api.as_ref().map(|settings| {
        let sockets = up
            .apis
            .into_iter()
            .map(|(socket, secure, loopback)| api::Socket {
                socket,
                acceptor: secure.then(|| Rc::clone(&up.acceptor)),
                loopback,
            })
            .collect();
        let ends = plan.forwards.take(index).expect("forwards of each core");
        api::start(
            up.node.clone(),
            sockets,
            Rc::new(settings.settings.clone()),
            &up.guard,
            ends,
        )
    });
    let metrics = plan.board.as_ref().zip(plan.config.metrics.as_ref());
    let scrapes = scrape::listeners(metrics, up.scrapes);
    let admin = administer(&plan, &up.node, &up.keys, up.admin);
    let sources = scrape::Sources {
        node: &up.node,
        smtp: &listeners.submission,
        guard: &up.guard,
        mx: scrape::Mx {
            listeners: &listeners.mx,
            guard: &up.mx,
            reports: &listeners.reports,
        },
        keys: &up.keys,
        api: apis.as_ref(),
        admin: admin.as_ref(),
    };
    let publishing = scrape::publishing(metrics, index, sources);
    let changes = up.node.spool().changes();
    let stopping = stop(watched, changes, &orders, &peers, cores);
    let stopped = scrape::alongside(stopping, publishing).await;
    let mut closing: Vec<_> = (listeners.submission.into_iter())
        .chain(listeners.mx)
        .map(|listener| spawn(listener.close()))
        .collect();
    closing.extend(apis.into_iter().map(|api| spawn(api.close())));
    closing.extend(scrapes.into_iter().map(|scrape| spawn(scrape.close())));
    closing.extend(admin.into_iter().map(|admin| spawn(admin.close())));
    delivered(&up.node, plan.config.session.drain).await;
    for closed in closing {
        closed.await;
    }
    orders.all_drained(&peers, cores).await;
    halt(
        &up.node,
        up.running,
        [(up.guard, up.guarding), (up.mx, up.mx_guarding)],
    )
    .await;
    drop(hooking);
    peers.close();
    stopped
}

fn administer<T: Transport + 'static>(
    plan: &Plan,
    node: &Node<T>,
    keys: &Rc<Keyring>,
    listener: Option<UnixListener>,
) -> Option<admin::Admin> {
    let listener = listener?;
    let config = &plan.config;
    let backup = config
        .backup
        .as_ref()
        .map(|b| Backup::new(b.dir.clone(), plan.engine, plan.private, Rc::clone(keys)));
    let mx = config.listen.iter().any(|listen| listen.mx);
    let host = config.hosts().pop().filter(|_| mx);
    Some(ops::serve(
        listener,
        node,
        (config.cores, plan.engine),
        &config.dns,
        backup,
        host,
    ))
}

async fn stop(
    watched: Option<Watch>,
    changes: &Changes,
    orders: &Orders,
    peers: &Peers<Order>,
    cores: u16,
) -> Result<(), Error> {
    if let Some(watched) = watched {
        let requested = requested_or_failed(&watched, changes).await;
        watched.close().await;
        for core in 1..cores {
            peers.send(core, Order::Stop);
        }
        requested
    } else {
        orders.until(|o| o.stop.get()).await;
        Ok(())
    }
}

async fn failed(changes: &Changes) {
    while !changes.store_failed() {
        sleep(FAILURE_CHECK).await;
    }
}

async fn delivered<T: Transport + 'static>(node: &Node<T>, limit: Duration) {
    let mut drained = pin!(timeout(limit, node.sched().drain()));
    let mut failed = pin!(failed(node.spool().changes()));
    poll_fn(|cx| {
        if failed.as_mut().poll(cx).is_ready() {
            return Poll::Ready(());
        }
        drained.as_mut().poll(cx).map(drop)
    })
    .await;
}

async fn requested_or_failed(watched: &Watch, changes: &Changes) -> Result<(), Error> {
    let mut requested = pin!(watched.stop_requested());
    let mut failed = pin!(failed(changes));
    poll_fn(|cx| {
        if failed.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(Error::Store(store::Error::Failed)));
        }
        let requested = requested.as_mut().poll(cx);
        requested.map(|r| r.map(drop).map_err(Error::Io))
    })
    .await
}

async fn halt<T: Transport + 'static>(
    node: &Node<T>,
    running: Running,
    guards: [(Guard, JoinHandle<()>); 2],
) {
    for (guard, _) in &guards {
        guard.close();
    }
    node.close();
    drop(running.stop().await);
    drop(guards);
}

async fn ready<T: Transport + 'static>(
    starting: JoinHandle<Result<Up<T>, Error>>,
    orders: &Orders,
    failed: Option<Error>,
) -> Result<Up<T>, Error> {
    let up = started_or_stopped(starting, orders).await;
    if let Some(e) = failed {
        if let Some(Ok(up)) = up {
            halt(
                &up.node,
                up.running,
                [(up.guard, up.guarding), (up.mx, up.mx_guarding)],
            )
            .await;
        }
        return Err(e);
    }
    let up = up.ok_or(Error::Stopped)??;
    orders.until(|o| o.go.get() || o.stop.get()).await;
    if !orders.go.get() {
        halt(
            &up.node,
            up.running,
            [(up.guard, up.guarding), (up.mx, up.mx_guarding)],
        )
        .await;
        return Err(Error::Stopped);
    }
    Ok(up)
}

async fn started_or_stopped<T>(
    starting: JoinHandle<Result<Up<T>, Error>>,
    orders: &Orders,
) -> Option<Result<Up<T>, Error>> {
    let mut starting = pin!(starting);
    let mut stopped = pin!(orders.until(|o| o.stop.get()));
    poll_fn(|cx| match starting.as_mut().poll(cx) {
        Poll::Ready(up) => Poll::Ready(Some(up)),
        Poll::Pending => stopped.as_mut().poll(cx).map(|()| None),
    })
    .await
}

async fn lead(
    plan: &Plan,
    orders: &Orders,
    peers: &Peers<Order>,
) -> (Option<Watch>, Option<Error>) {
    let led = boot(plan, orders).await;
    let order = if led.is_ok() { Order::Go } else { Order::Stop };
    for core in 0..plan.config.cores {
        peers.send(core, order.clone());
    }
    match led {
        Ok(watching) => {
            crate::notify_ready();
            (Some(watching), None)
        }
        Err(e) => (None, Some(e)),
    }
}

async fn boot(plan: &Plan, orders: &Orders) -> Result<Watch, Error> {
    timeout(plan.config.boot, orders.started(plan.config.cores))
        .await
        .map_err(|_| Error::Deadline)??;
    let signals = Signals::listen(&STOP).await.map_err(Error::Io)?;
    let tls = &plan.config.tls;
    Ok(watch(
        signals,
        Arc::clone(&plan.certs),
        tls.chain.clone(),
        tls.key.clone(),
    ))
}

async fn start<T: Transport + 'static>(
    core: Core,
    plan: &Plan,
    transport: T,
) -> Result<Up<T>, Error> {
    let index = core.index;
    let config = &plan.config;
    let superblock = core.file.superblock();
    let shards = superblock.shards();
    let settings = Settings {
        node: config.id,
        spool: spool::Limits::default(),
        naming: Naming {
            key: plan.naming,
            shards,
            cache: NAMES,
        },
        sched: sched::Config::new(shards),
        budget: usize::try_from(superblock.region_size() / 2).unwrap_or(usize::MAX),
        watched: config
            .metrics
            .as_ref()
            .map(|m| m.tenants.clone())
            .unwrap_or_default(),
    };
    let links = plan.meshes.take(index).expect("links of each core");
    let keys = Rc::new(Keyring::new(
        ring(config, plan.key_group.clone()),
        RETENTION,
        BatchSettings::default(),
    ));
    let parts = Parts {
        keys: Rc::clone(&keys) as Rc<dyn sched::Keys>,
        transport,
        clock: Clock::at(rt::wall_ms(), rt::now()),
    };
    let (node, running) = Node::start(core, links, settings, parts)
        .await
        .map_err(Error::Start)?;
    let own = node.sched().transport().probe_own().await;
    if index == 0 {
        eprintln!(
            "bunzzle: own-address probing ipv4 {}, ipv6 {}, unclear {}",
            if own.ipv4_off { "off" } else { "on" },
            if own.ipv6_off { "off" } else { "on" },
            own.unclear,
        );
    }
    let acceptor =
        Acceptor::new(Arc::clone(&plan.provider), Arc::clone(&plan.certs)).map_err(Error::Tls)?;
    let hooks = hooks(&node, plan)?;
    let ends = plan.guards.take(index).expect("guard of each core");
    let (guard, guarding) = Guard::start(ends, plan.guard, config.limits);
    let ends = plan.mx_guards.take(index).expect("mx guard of each core");
    let (mx, mx_guarding) = Guard::start(ends, plan.guard, config.mx);
    let sockets = bind_smtp(&config.listen).await?;
    let mut apis = Vec::new();
    if let Some(api) = &config.api {
        let tls = api.listen.iter().map(|a| (*a, true));
        let clear = api.plain.iter().map(|a| (*a, false));
        for (address, secure) in tls.chain(clear) {
            let socket = TcpListener::bind_shared(address, BACKLOG)
                .await
                .map_err(|e| Error::Bind(address, e))?;
            apis.push((socket, secure, address.ip().is_loopback()));
        }
    }
    let mut scrapes = Vec::new();
    if let Some(metrics) = &config.metrics {
        for address in &metrics.listen {
            let socket = TcpListener::bind_shared(*address, BACKLOG)
                .await
                .map_err(|e| Error::Bind(*address, e))?;
            scrapes.push(socket);
        }
    }
    let admin = match &config.admin {
        Some(admin) if node.controls() => Some(
            UnixListener::bind(&admin.socket)
                .await
                .map_err(|e| Error::BindUnix(admin.socket.clone(), e))?,
        ),
        _ => None,
    };
    Ok(Up {
        node,
        running,
        guard,
        guarding,
        mx,
        mx_guarding,
        acceptor: Rc::new(acceptor),
        hooks,
        keys,
        sockets,
        apis,
        scrapes,
        admin,
    })
}

struct SmtpListeners {
    submission: Vec<Listener>,
    mx: Vec<Listener>,
    reports: Rc<Reports>,
}

fn smtp_listeners<T: Transport + 'static>(
    node: &Node<T>,
    sockets: Vec<(TcpListener, bool, bool)>,
    acceptor: &Rc<Acceptor>,
    session: &intake::Config,
    [submission, mx]: [&Guard; 2],
) -> SmtpListeners {
    let session = Rc::new(session.clone());
    let mut out = SmtpListeners {
        submission: Vec::new(),
        mx: Vec::new(),
        reports: Rc::new(Reports::new(LOADS)),
    };
    for (socket, implicit, is_mx) in sockets {
        let (guard, reports) = if is_mx {
            (mx.clone(), Some(Rc::clone(&out.reports)))
        } else {
            (submission.clone(), None)
        };
        let listener = listen(
            node.clone(),
            socket,
            Rc::clone(acceptor),
            Rc::clone(&session),
            guard,
            implicit,
            reports,
        );
        if is_mx {
            out.mx.push(listener);
        } else {
            out.submission.push(listener);
        }
    }
    out
}

async fn bind_smtp(listens: &[Listen]) -> Result<Vec<(TcpListener, bool, bool)>, Error> {
    let mut sockets = Vec::with_capacity(listens.len());
    for listen in listens {
        let socket = TcpListener::bind_shared(listen.address, BACKLOG)
            .await
            .map_err(|e| Error::Bind(listen.address, e))?;
        sockets.push((socket, listen.implicit, listen.mx));
    }
    Ok(sockets)
}

fn hooks<T: Transport + 'static>(
    node: &Node<T>,
    plan: &Plan,
) -> Result<Rc<dyn sched::Deliver>, Error> {
    let seed = Secret::<32>::random().map_err(|_| Error::Random)?;
    let resolver = Resolver::new(plan.config.dns.clone(), &seed);
    let tls =
        Connector::new(Arc::clone(&plan.provider), plan.roots.as_deref()).map_err(Error::Tls)?;
    let turn = Secret::<8>::random().map_err(|_| Error::Random)?;
    Ok(Rc::new(Hooks::new(
        node.clone(),
        resolver,
        tls,
        plan.config.webhooks.clone(),
        u64::from_le_bytes(*turn.expose()),
    )))
}
