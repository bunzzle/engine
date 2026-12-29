use std::cell::{Cell, Ref, RefCell};
use std::collections::BTreeMap;
use std::rc::{Rc, Weak};
use std::time::Duration;

use control::{
    Ask, Call, KeyError, KeySource, Leases, Name, Naming, Object, Queues, State, Table, Update,
    Writer, broadcast, limit_core,
};
use rt::{Ends, JoinHandle, Mesh, Notify, Peers, spawn};
use spool::Pending;
use store::Tiering;
use store::{Changes, Core, Keeper};

use crate::admin::{Desk, Desks};
use crate::clock::Clock;
use crate::delete::{Drops, sweep_queues};
use crate::error::Error;
use crate::events::{self, KIND_EVENT};
use crate::finder::Query;
use crate::inbound::{self, Reports as ReportService};
use crate::memory::{QUEUE_MEMORY, QueueMemory, queue_cost};
use crate::message::{self, MESSAGE_LIMIT, MessagePage};
use crate::node::{Config, Sched};
use crate::pause::{NoteEnds, NoteMesh};
use crate::reader::{self, EventPage, ReadError, Reader};
use crate::requests::{KIND_REQUEST, RequestInputs, Requests, retain_request};
use crate::sealing::{Holds, Keys};
use crate::search::{self, KIND_SEARCH};
use crate::status::{CallStats, HookStats, Reports};
use crate::suppress::{self, Inputs, KIND_SUPPRESS, Suppressions};
use crate::system::{self, RecordStats, Stored};
use crate::transport::{OwnStats, Transport};

pub const CONTROL_SHARD: u16 = 0;

pub struct Meshes {
    config: Mesh<control::Note>,
    names: Mesh<Call>,
    leases: Mesh<Ask<u32>>,
    sched: NoteMesh,
    suppress: Mesh<suppress::Ask>,
    events: Mesh<reader::Ask>,
    reports: Mesh<inbound::Ask>,
    steps: Mesh<()>,
    desks: Mesh<Desk>,
    memory: QueueMemory,
}

impl Meshes {
    pub fn new(cores: u16) -> Self {
        Self::limited(cores, QUEUE_MEMORY)
    }

    pub fn limited(cores: u16, memory: u64) -> Self {
        Self {
            config: Mesh::new(cores),
            names: Mesh::new(cores),
            leases: Mesh::new(cores),
            sched: NoteMesh::new(cores),
            suppress: Mesh::new(cores),
            events: Mesh::new(cores),
            reports: Mesh::new(cores),
            steps: Mesh::new(cores),
            desks: Mesh::new(cores),
            memory: QueueMemory::new(memory),
        }
    }

    #[must_use]
    pub fn with_signing(self, places: usize) -> Self {
        self.sched.signing.resize(places);
        self
    }

    pub fn take(&self, core: u16) -> Option<Links> {
        Some(Links {
            config: self.config.take(core)?,
            names: self.names.take(core)?,
            leases: self.leases.take(core)?,
            sched: self.sched.take(core)?,
            suppress: self.suppress.take(core)?,
            events: self.events.take(core)?,
            reports: self.reports.take(core)?,
            steps: self.steps.take(core)?,
            desks: self.desks.take(core)?,
            memory: self.memory.clone(),
        })
    }
}

pub struct Links {
    config: Ends<control::Note>,
    names: Ends<Call>,
    leases: Ends<Ask<u32>>,
    sched: NoteEnds,
    suppress: Ends<suppress::Ask>,
    events: Ends<reader::Ask>,
    reports: Ends<inbound::Ask>,
    steps: Ends<()>,
    desks: Ends<Desk>,
    memory: QueueMemory,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub node: u32,
    pub spool: spool::Limits,
    pub naming: Naming,
    pub sched: Config,
    pub budget: usize,
    pub watched: Vec<u32>,
}

pub struct Parts<T> {
    pub keys: Rc<dyn Keys>,
    pub transport: T,
    pub clock: Clock,
}

pub(crate) struct Inner<T> {
    pub(crate) settings: Settings,
    keys: Rc<dyn Keys>,
    pub(crate) holds: Holds,
    pub(crate) ticker: Rc<Ticker>,
    cores: u16,
    pub(crate) spool: spool::Spool,
    pub(crate) sched: Sched<T>,
    pub(crate) queues: Queues,
    pub(crate) leases: Leases<u32>,
    pub(crate) memory: QueueMemory,
    pub(crate) table: Rc<RefCell<Table>>,
    pub(crate) suppressions: Suppressions,
    pub(crate) desks: Rc<Desks<T>>,
    pub(crate) requests: Requests,
    pub(crate) reports: ReportService,
    reader: Reader,
    config: Peers<control::Note>,
    writer: RefCell<Option<Writer>>,
    writing: Cell<bool>,
    restored: u64,
    pub(crate) drops: Drops,
    pub(crate) delete_retries: Cell<u64>,
    pub(crate) cursored: RefCell<BTreeMap<u32, (u32, u32)>>,
    pub(crate) hook_reports: Rc<RefCell<Reports>>,
    records: Vec<Rc<Stored>>,
}

pub struct Node<T> {
    pub(crate) inner: Rc<Inner<T>>,
}

impl<T> Clone for Node<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Rc::clone(&self.inner),
        }
    }
}

pub(crate) struct Held<'a> {
    slot: &'a RefCell<Option<Writer>>,
    writing: &'a Cell<bool>,
    writer: Option<Writer>,
}

impl Held<'_> {
    pub(crate) fn writer(&mut self) -> &mut Writer {
        self.writer.as_mut().expect("held until drop")
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        *self.slot.borrow_mut() = self.writer.take();
        self.writing.set(false);
    }
}

pub struct Running {
    done: Vec<JoinHandle<()>>,
    owner: JoinHandle<Keeper>,
    changes: Changes,
}

impl Running {
    pub async fn stop(self) -> Keeper {
        for done in self.done {
            done.await;
        }
        self.changes.close();
        self.owner.await
    }
}

impl<T: Transport + 'static> Node<T> {
    pub async fn start(
        mut core: Core,
        links: Links,
        settings: Settings,
        parts: Parts<T>,
    ) -> Result<(Self, Running), Error> {
        let cores = links.config.cores();
        let control = load_control(&core, settings.budget, &*parts.keys).await?;
        let check = naming(control.as_ref().map(|(loaded, _)| loaded), &settings)?;
        let table = Rc::new(RefCell::new(Table::default()));
        let clock = parts.clock;
        retain_current(&mut core, &table, clock);
        let applied = Rc::new(Notify::default());
        let (hook_reports, drops, (config, config_done, deletions)) =
            start_config(links.config, &table, &applied, &parts.keys, clock);
        let control = control.map(|(loaded, snapshot)| {
            broadcast(&config, cores, &control::Note::Snapshot(snapshot));
            loaded
        });
        while !table.borrow().loaded() {
            applied.wait().await;
        }
        let gone = |tenant, generation| table.borrow().gone(tenant, generation);
        let loaded = Queues::load(&core, settings.naming, &*parts.keys, &gone).await?;
        let found = system::load_all(&core, &*parts.keys, settings.naming.key).await?;
        let (spool, shards, pending) =
            spool::Spool::open(core, settings.node, settings.spool).await?;
        let owner = spawn(shards.run());
        let changes = spool.changes().clone();

        let writer = match control {
            Some(loaded) => {
                Some(swept(loaded, &changes, check, &settings, (&table, &config, cores)).await?)
            }
            None => None,
        };

        let (suppressions, requests, reader, reports, mut index_done) = index_services(
            (links.suppress, links.events, links.reports),
            &parts,
            &changes,
            &table,
            (&settings, &found.shards),
            spool.clone(),
        )
        .await?;
        let (queues, names_done) = loaded.start(
            links.names,
            changes.clone(),
            Rc::clone(&parts.keys) as Rc<dyn KeySource>,
        );
        let (records, cursored) = system::restore_all(&parts, found, &changes).await;

        let (leases, ended) = start_leases(links.leases, &table, &spool, &links.memory, &settings);

        let (sched, sched_done) = Sched::start(
            links.sched,
            spool.clone(),
            parts.transport,
            Rc::new(queues.clone()),
            parts.clock,
            settings.sched,
            &settings.watched,
        );
        let restored = sched.use_node_config(&parts.keys, &table, &hook_reports, pending);
        let (desks, desks_done) = Desks::start(links.desks, settings.naming.shards);

        leases.opened().await;
        barrier(links.steps).await;

        let ticker = Rc::new(Ticker::default());
        let inner = Rc::new(Inner {
            settings,
            keys: Rc::clone(&parts.keys),
            holds: Holds::default(),
            ticker: Rc::clone(&ticker),
            cores,
            spool,
            sched,
            queues,
            leases,
            memory: links.memory,
            table,
            suppressions,
            desks,
            requests,
            reports,
            reader,
            config,
            writer: RefCell::new(writer),
            writing: Cell::new(false),
            restored,
            drops,
            delete_retries: Cell::new(0),
            cursored: RefCell::new(cursored),
            hook_reports,
            records,
        });
        attach(&inner);
        index_done.extend([config_done, names_done, ended, sched_done, desks_done]);
        index_done.push(maintain(Rc::downgrade(&inner), ticker));
        index_done.push(drop_deleted(Rc::downgrade(&inner), deletions));
        let running = Running {
            done: index_done,
            owner,
            changes,
        };
        let node = Self { inner };
        node.resume_deletes();
        Ok((node, running))
    }
}

fn attach<T: Transport + 'static>(inner: &Rc<Inner<T>>) {
    inner.sched.use_node(Rc::downgrade(inner));
    inner.desks.use_node(Rc::downgrade(inner));
}

impl<T: Transport + 'static> Node<T> {
    pub fn spool(&self) -> &spool::Spool {
        &self.inner.spool
    }

    pub(crate) fn keys(&self) -> &dyn Keys {
        &*self.inner.keys
    }

    pub fn ids(&self) -> Option<crypto::Secret<16>> {
        self.inner.keys.ids()
    }

    pub async fn load_ids(&self) -> Option<crypto::Secret<16>> {
        if self.ids().is_none() {
            self.inner.keys.system().await.ok()?;
        }
        self.ids()
    }

    pub fn cached_keys(&self, tenant: u32, generation: u32) -> Option<crypto::TenantKeys> {
        self.inner.keys.get(tenant, generation)
    }

    pub async fn load_keys(
        &self,
        tenant: u32,
        generation: u32,
    ) -> Result<crypto::TenantKeys, KeyError> {
        self.inner.keys.ready(tenant, generation).await
    }

    pub fn sched(&self) -> &Sched<T> {
        &self.inner.sched
    }

    pub fn own_stats(&self) -> OwnStats {
        self.inner.sched.transport().own_stats()
    }

    pub fn search_stats(&self) -> reader::SearchStats {
        self.inner.reader.search_stats()
    }

    pub fn event_stats(&self) -> spool::EventStats {
        self.spool().event_stats()
    }

    pub fn hook_stats(&self) -> HookStats {
        self.inner.hook_reports.borrow().stats()
    }

    pub fn call_stats(&self) -> CallStats {
        self.inner.hook_reports.borrow().call_stats()
    }

    pub fn queues(&self) -> &Queues {
        &self.inner.queues
    }

    pub fn memory(&self) -> &QueueMemory {
        &self.inner.memory
    }

    pub fn leases(&self) -> &Leases<u32> {
        &self.inner.leases
    }

    pub fn requests(&self) -> &Requests {
        &self.inner.requests
    }

    pub async fn events(
        &self,
        tenant: u32,
        after: Option<&str>,
        limit: usize,
    ) -> Result<EventPage, ReadError> {
        self.inner
            .reader
            .read(self.keys(), tenant, after, limit)
            .await
    }

    pub async fn search(
        &self,
        tenant: u32,
        query: &Query,
        after: Option<&str>,
        limit: usize,
    ) -> Result<EventPage, ReadError> {
        self.inner
            .reader
            .search(self.keys(), tenant, query, after, limit)
            .await
    }

    pub async fn message(
        &self,
        tenant: u32,
        generation: u32,
        id: spool::MessageId,
        after: Option<u32>,
        limit: usize,
    ) -> Result<Option<MessagePage>, ReadError> {
        if limit == 0 || limit > MESSAGE_LIMIT {
            return Err(ReadError::Limit);
        }
        if self.inner.reader.generation(tenant)? != generation {
            return Err(ReadError::Tenant);
        }
        let owner = (tenant, generation);
        let spool = self.spool();
        if let Some(page) = message::live(spool, self.keys(), owner, id, after, limit).await? {
            return Ok(Some(page));
        }
        let now = self.sched().clock().now();
        let query = message::finished_query(id, now).ok_or(ReadError::Failed)?;
        let page = self.search(tenant, &query, None, 1).await?;
        Ok((!page.events.is_empty()).then(MessagePage::finished))
    }

    pub fn suppressions(&self) -> &Suppressions {
        &self.inner.suppressions
    }

    pub fn table(&self) -> Ref<'_, Table> {
        self.inner.table.borrow()
    }

    pub fn settings(&self) -> Settings {
        self.inner.settings.clone()
    }

    pub fn restored(&self) -> u64 {
        self.inner.restored
    }

    pub fn system_records(&self) -> RecordStats {
        let mut all = RecordStats::default();
        for records in &self.inner.records {
            let stats = records.stats();
            all.put += stats.put;
            all.removed += stats.removed;
            all.failed += stats.failed;
        }
        all
    }

    pub fn controls(&self) -> bool {
        self.inner.writer.borrow().is_some()
    }

    pub fn control_records(&self) -> Option<usize> {
        self.inner
            .writer
            .borrow()
            .as_ref()
            .map(Writer::owned_records)
    }

    pub(crate) async fn write_state(
        &self,
        tenant: u32,
        generation: u32,
        state: State,
    ) -> Result<Update, Error> {
        let node = self.clone();
        spawn(async move {
            let held = node.hold()?;
            node.write_held(held, tenant, generation, state).await
        })
        .await
    }

    pub(crate) async fn write_held(
        &self,
        mut held: Held<'_>,
        tenant: u32,
        generation: u32,
        state: State,
    ) -> Result<Update, Error> {
        let current = self
            .table()
            .tenant(tenant)
            .filter(|t| t.generation == generation)
            .cloned()
            .ok_or(control::Error::Refused)?;
        let allowed = match state {
            State::Deleting => !current.state.deleted(),
            State::Deleted => current.state == State::Deleting,
            State::Active | State::Suspended => false,
        };
        if !allowed {
            return Err(control::Error::Refused.into());
        }
        let object = Object::Tenant(control::Tenant { state, ..current });
        let update = held.writer().write(object).await?;
        self.apply(&update);
        drop(held);
        self.broadcast(&update);
        Ok(update)
    }

    pub(crate) fn apply(&self, update: &Update) {
        self.note(control::Note::Update(update.clone()));
    }

    pub(crate) fn note(&self, note: control::Note) {
        let now = self.inner.sched.clock().now();
        self.inner
            .hook_reports
            .borrow_mut()
            .change(&note, &self.inner.table.borrow(), now);
        self.inner.table.borrow_mut().take(note);
        self.inner
            .hook_reports
            .borrow_mut()
            .prune(&self.inner.table.borrow(), now);
    }

    pub async fn write(&self, object: Object) -> Result<Update, Error> {
        let node = self.clone();
        spawn(async move {
            let held = node.hold()?;
            node.write_object(held, object).await
        })
        .await
    }

    pub async fn write_with<E, F>(&self, build: F) -> Result<Update, E>
    where
        E: From<Error> + 'static,
        F: FnOnce(&Table) -> Result<Object, E> + 'static,
    {
        let node = self.clone();
        spawn(async move {
            let held = node.hold()?;
            let object = build(&node.table())?;
            node.write_object(held, object).await.map_err(E::from)
        })
        .await
    }

    async fn write_object(&self, mut held: Held<'_>, object: Object) -> Result<Update, Error> {
        if matches!(
            object,
            Object::Dkim(_) | Object::Access(_) | Object::Domain(_) | Object::Hook(_)
        ) {
            return Err(control::Error::Invalid("kind").into());
        }
        object.check()?;
        self.create_keys(&object).await?;
        let update = held.writer().write(object).await?;
        self.apply(&update);
        drop(held);
        self.broadcast(&update);
        Ok(update)
    }

    pub(crate) fn hold(&self) -> Result<Held<'_>, Error> {
        let inner = &self.inner;
        if inner.writing.replace(true) {
            return Err(control::Error::Busy.into());
        }
        let Some(writer) = inner.writer.borrow_mut().take() else {
            inner.writing.set(false);
            return Err(control::Error::Invalid("core").into());
        };
        Ok(Held {
            slot: &inner.writer,
            writing: &inner.writing,
            writer: Some(writer),
        })
    }

    pub(crate) fn broadcast(&self, update: &Update) {
        self.send(&control::Note::Update(update.clone()));
    }

    pub(crate) fn send(&self, note: &control::Note) {
        broadcast(&self.inner.config, self.inner.cores, note);
    }

    async fn create_keys(&self, object: &Object) -> Result<(), control::Error> {
        let Object::Tenant(tenant) = object else {
            return Ok(());
        };
        let (id, generation) = (tenant.id, tenant.generation);
        if tenant.state.deleted() {
            return Err(control::Error::Refused);
        }
        let known = self
            .inner
            .table
            .borrow()
            .tenant(id)
            .map(|t| (t.generation, t.state));
        match known {
            Some((current, state)) if current == generation && !state.deleted() => return Ok(()),
            Some((current, State::Deleted))
                if generation == current + 1 && !tenant.state.deleted() => {}
            Some(_) => return Err(control::Error::Refused),
            None if generation != 1 || tenant.state.deleted() => {
                return Err(control::Error::Refused);
            }
            None => {}
        }
        self.inner
            .keys
            .create(id, generation)
            .await
            .map_err(|error| match error {
                KeyError::Conflict => control::Error::Refused,
                error => control::Error::Keys {
                    tenant: id,
                    generation,
                    error,
                },
            })
    }

    pub async fn rebind(&self, name: &Name, pool: u32) -> Result<u32, Error> {
        Ok(self.inner.queues.rebind(name, pool).await?)
    }

    pub fn holds_kept(&self) -> u64 {
        self.inner.holds.kept()
    }

    pub fn ticks_late(&self) -> u64 {
        self.inner.ticker.late.get()
    }

    pub fn close(&self) {
        let inner = &self.inner;
        inner.ticker.stopped.set(true);
        inner.ticker.wake.notify();
        inner.drops.close();
        inner.sched.close();
        inner.queues.close();
        inner.leases.close();
        inner.suppressions.close();
        inner.desks.close();
        inner.requests.close();
        inner.reports.close();
        inner.reader.close();
        inner.config.close();
    }
}

async fn index_services<T>(
    ends: (Ends<suppress::Ask>, Ends<reader::Ask>, Ends<inbound::Ask>),
    parts: &Parts<T>,
    changes: &Changes,
    table: &Rc<RefCell<Table>>,
    configured: (&Settings, &[u16]),
    spool: spool::Spool,
) -> Result<
    (
        Suppressions,
        Requests,
        Reader,
        ReportService,
        Vec<JoinHandle<()>>,
    ),
    Error,
> {
    let (ends, events, reports) = ends;
    let (settings, shards) = configured;
    let inputs = Inputs {
        keys: Rc::clone(&parts.keys),
        changes: changes.clone(),
        table: Rc::clone(table),
        clock: parts.clock,
        naming: settings.naming,
        shards: shards.to_vec(),
    };
    let (reader, reader_done) =
        Reader::start(events, inputs.changes.clone(), Rc::clone(&inputs.table));
    let request_inputs = RequestInputs {
        keys: Rc::clone(&inputs.keys) as Rc<dyn KeySource>,
        changes: inputs.changes.clone(),
        table: Rc::clone(&inputs.table),
        clock: inputs.clock,
        naming: inputs.naming,
        shards: inputs.shards.clone(),
    };
    let (suppressions, lists_done) = Suppressions::start(ends, inputs.clone());
    let report_inputs = inbound::Inputs {
        keys: Rc::clone(&parts.keys),
        changes: inputs.changes.clone(),
        table: Rc::clone(&inputs.table),
        clock: inputs.clock,
        spool,
        suppressions: suppressions.clone(),
    };
    let (reports, reports_done) = ReportService::start(reports, report_inputs);
    let (requests, requests_done) = Requests::start(request_inputs)
        .await
        .map_err(spool::Error::from)?;
    Ok((
        suppressions,
        requests,
        reader,
        reports,
        vec![lists_done, requests_done, reader_done, reports_done],
    ))
}

const TICK: Duration = Duration::from_secs(1);
const LOW_EVERY: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
pub(crate) struct KeyTick {
    at: rt::Instant,
    gap: Option<rt::Instant>,
}

thread_local! {
    static KEY_TICK: Cell<Option<KeyTick>> = const { Cell::new(None) };
}

impl KeyTick {
    pub(crate) fn current() -> Option<Self> {
        KEY_TICK.get()
    }

    fn overdue(self, now: rt::Instant) -> bool {
        now.saturating_duration_since(self.at) > TICK * 2
    }

    pub(crate) fn gap_at(self, now: rt::Instant) -> Option<rt::Instant> {
        if self.overdue(now) {
            Some(self.at + TICK * 2)
        } else {
            self.gap
        }
    }

    fn run(self, keys: &dyn Keys) {
        let previous = KEY_TICK.replace(Some(self));
        keys.tick();
        KEY_TICK.set(previous);
    }
}

fn drop_deleted<T: Transport + 'static>(
    inner: Weak<Inner<T>>,
    mut deletions: rt::Receiver<(u32, bool)>,
) -> JoinHandle<()> {
    spawn(async move {
        while let Some((tenant, now)) = deletions.recv().await {
            let Some(strong) = inner.upgrade() else {
                return;
            };
            strong.drops.begin(tenant);
            if now {
                Node { inner: strong }.drop_tenant(tenant).await;
            } else {
                drop(strong);
            }
            sweep_queues(&inner, tenant).await;
        }
    })
}

#[derive(Default)]
pub(crate) struct Ticker {
    pub(crate) stopped: Cell<bool>,
    wake: Notify,
    late: Cell<u64>,
}

fn maintain<T: Transport + 'static>(inner: Weak<Inner<T>>, ticker: Rc<Ticker>) -> JoinHandle<()> {
    let mut tick = KeyTick {
        at: rt::now(),
        gap: None,
    };
    if let Some(inner) = inner.upgrade() {
        tick.run(&*inner.keys);
    }
    spawn(async move {
        let mut low_at = tick.at;
        loop {
            let woken = rt::timeout(TICK, ticker.wake.wait()).await.is_ok();
            if ticker.stopped.get() {
                return;
            }
            if woken {
                continue;
            }
            let Some(inner) = inner.upgrade() else {
                return;
            };
            let now = rt::now();
            if tick.overdue(now) {
                ticker.late.set(ticker.late.get() + 1);
            }
            tick.gap = tick.gap_at(now);
            tick.at = now;
            tick.run(&*inner.keys);
            if now >= low_at {
                low_at = now + LOW_EVERY;
                settle(&inner);
            }
        }
    })
}

fn settle<T: Transport + 'static>(inner: &Inner<T>) {
    let low = [inner.spool.oldest_day(), inner.holds.oldest()]
        .into_iter()
        .flatten()
        .fold(keys::wall_day(), u32::min);
    inner.sched.report_low(low);
    if let Some(low) = inner.sched.settled_low()
        && low > 0
    {
        inner.keys.settled(low - 1);
    }
}

fn start_leases(
    ends: Ends<Ask<u32>>,
    table: &Rc<RefCell<Table>>,
    spool: &spool::Spool,
    memory: &QueueMemory,
    settings: &Settings,
) -> (Leases<u32>, JoinHandle<()>) {
    let shards = settings.naming.shards;
    let cores = ends.cores();
    let rules = Rc::clone(table);
    let (leases, done) = Leases::start(
        ends,
        move |tenant| limit_core(*tenant, shards, cores),
        move |tenant| rules.borrow().tenant(*tenant).map(|t| t.limits.into()),
    );
    leases.restore(spool.open_counts());
    for (tenant, messages, recipients) in spool.kept() {
        memory.restore(tenant, queue_cost(messages, recipients));
    }
    let (freed, memory) = (leases.clone(), memory.clone());
    spool.on_close(move |closed| {
        if closed.open > 0 {
            freed.free(&closed.tenant, closed.open);
        }
        if let Some(recipients) = closed.gone {
            memory.release(closed.tenant, queue_cost(1, u64::from(recipients)));
        }
    });
    (leases, done)
}

async fn load_control(
    core: &Core,
    budget: usize,
    keys: &dyn KeySource,
) -> Result<Option<(control::Loaded, control::Snapshot)>, Error> {
    if !core.shards.contains(&CONTROL_SHARD) {
        return Ok(None);
    }
    let (mut loaded, mut snapshot) = Writer::load(&core.keeper, CONTROL_SHARD, budget)?;
    loaded.open(&mut snapshot, &core.file, keys).await?;
    Ok(Some((loaded, snapshot)))
}

async fn sweep_at_start(
    mut writer: Writer,
    table: &RefCell<Table>,
    config: &Peers<control::Note>,
    cores: u16,
) -> Result<Writer, Error> {
    let mut removed = Vec::new();
    let gone = |tenant, generation| table.borrow().gone(tenant, generation);
    let result = writer.sweep(&gone, &mut removed).await;
    for removal in removed {
        broadcast(config, cores, &control::Note::Remove(removal));
    }
    match result {
        Err(control::Error::Store(store::Error::Full)) => {
            eprintln!("records of deleted tenants wait for space");
        }
        result => result?,
    }
    Ok(writer)
}

async fn swept(
    loaded: control::Loaded,
    changes: &Changes,
    check: u64,
    settings: &Settings,
    (table, config, cores): (&RefCell<Table>, &Peers<control::Note>, u16),
) -> Result<Writer, Error> {
    let writer = control_writer(loaded, changes.clone(), check, settings.node).await?;
    sweep_at_start(writer, table, config, cores).await
}

async fn control_writer(
    loaded: control::Loaded,
    changes: Changes,
    check: u64,
    node: u32,
) -> Result<Writer, Error> {
    let mut writer = loaded.writer(changes);
    if writer.naming_check().is_none() {
        writer.set_naming_check(check).await?;
    }
    if writer.node_id().is_none() {
        writer.set_node_id(u64::from(node)).await?;
    }
    Ok(writer)
}

fn naming(control: Option<&control::Loaded>, settings: &Settings) -> Result<u64, Error> {
    let check = control::naming_check(&settings.naming.key);
    if control
        .and_then(control::Loaded::naming_check)
        .is_some_and(|found| found != check)
    {
        return Err(Error::Naming);
    }
    if control
        .and_then(control::Loaded::node_id)
        .is_some_and(|found| found != u64::from(settings.node))
    {
        return Err(Error::Node);
    }
    Ok(check)
}

pub(crate) fn restore_live<T: Transport + 'static>(
    sched: &Sched<T>,
    pending: Vec<Pending>,
    table: &Rc<RefCell<Table>>,
) -> u64 {
    let restored = pending.len() as u64;
    let table = table.borrow();
    let live = pending
        .into_iter()
        .filter(|m| !table.tenant(m.tenant).is_some_and(|t| t.state.deleted()))
        .collect();
    sched.restore(live, |tenant| table.tenant(tenant).map(|t| t.generation));
    restored
}

type Started = (
    Peers<control::Note>,
    JoinHandle<()>,
    rt::Receiver<(u32, bool)>,
);

fn start_config(
    ends: Ends<control::Note>,
    table: &Rc<RefCell<Table>>,
    applied: &Rc<Notify>,
    keys: &Rc<dyn Keys>,
    clock: Clock,
) -> (Rc<RefCell<Reports>>, Drops, Started) {
    let (deleting, deletions) = rt::channel();
    let drops = Drops::new(deleting.clone());
    let table = Rc::clone(table);
    let applied = Rc::clone(applied);
    let keys = Rc::clone(keys);
    let reports = Rc::new(RefCell::new(Reports::new(ends.cores())));
    let tracking = Rc::clone(&reports);
    let (config, done) = ends.start(move |_, note| {
        for (tenant, generation, now) in deleted(&note) {
            keys.forget(tenant, generation);
            let _ = deleting.send((tenant, now));
        }
        if let control::Note::Remove(removal) = &note
            && removal.kind == control::KIND_HOOK
            && let Some(hook) = table.borrow().hook_by_id(removal.id)
        {
            keys.forget_hook(hook.tenant, hook.generation, removal.id);
        }
        let now = clock.now();
        tracking.borrow_mut().change(&note, &table.borrow(), now);
        table.borrow_mut().take(note);
        tracking.borrow_mut().prune(&table.borrow(), now);
        applied.notify();
    });
    (reports, drops, (config, done, deletions))
}

fn deleted(note: &control::Note) -> Vec<(u32, u32, bool)> {
    let gone = |object: &Object| match object {
        Object::Tenant(t) if t.state.deleted() => Some((t.id, t.generation, true)),
        Object::Tenant(t) if t.generation > 1 => Some((t.id, t.generation - 1, false)),
        _ => None,
    };
    match note {
        control::Note::Snapshot(snapshot) => snapshot.objects.iter().filter_map(gone).collect(),
        control::Note::Update(update) => gone(&update.object).into_iter().collect(),
        control::Note::Remove(_) => Vec::new(),
    }
}

fn retain_current(core: &mut Core, table: &Rc<RefCell<Table>>, clock: Clock) {
    let rules = Rc::clone(table);
    core.keeper.set_tiering(Tiering {
        retain: Rc::new(move |kind, entry, oldest| {
            let table = rules.borrow();
            match kind {
                KIND_SUPPRESS => suppress::retain(&table, clock.now(), entry, oldest),
                KIND_REQUEST => retain_request(&table, clock.now(), entry),
                KIND_EVENT => events::retain(&table, entry),
                KIND_SEARCH => search::retain(&table, entry),
                _ => true,
            }
        }),
        ..core.keeper.tiering().clone()
    });
}

async fn barrier(ends: Ends<()>) {
    let cores = ends.cores();
    let arrived = Rc::new(Cell::new(0_u16));
    let wake = Rc::new(Notify::default());
    let (peers, done) = {
        let arrived = Rc::clone(&arrived);
        let wake = Rc::clone(&wake);
        ends.start(move |_, ()| {
            arrived.set(arrived.get() + 1);
            wake.notify();
        })
    };
    for core in 0..cores {
        peers.send(core, ());
    }
    while arrived.get() < cores {
        wake.wait().await;
    }
    peers.close();
    done.await;
}
