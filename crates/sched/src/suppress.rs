use std::cell::{Cell, OnceCell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::time::Duration;

use control::{KeySource, Label, Naming, State, Table, siphash, tenant_keys};
use crypto::TenantKeys;
use index::{Entry, Key, Op, Shape};
use rt::{Ends, JoinHandle, Peers, Sender, channel, sleep, spawn};
use store::{Changes, Claim, IndexRecord, IndexStamp};

use crate::clock::Clock;
use crate::error::Refusal;
use crate::gate::Gate;
use crate::normal::normalize;
use crate::sealing::Keys;

pub const KIND_SUPPRESS: u8 = 1;
pub const SEAL_SUPPRESS: u8 = 0x81;
pub const SHAPE: Shape = Shape { value: 21 };

const PARTITION: (u8, u32) = (KIND_SUPPRESS, 0);
const LOAD_WAIT: Duration = Duration::from_secs(60);
const LOAD_PAUSE: Duration = Duration::from_millis(20);

pub type Hash = [u8; 16];

pub fn keyed_hash(keys: &TenantKeys, data: &[u8]) -> Hash {
    index::siphash128(keys.hash_key().expose(), data)
}

pub(crate) async fn keys_of(
    source: &dyn KeySource,
    tenant: u32,
    generation: u32,
) -> Result<TenantKeys, Refusal> {
    tenant_keys(source, tenant, generation)
        .await
        .map_err(|_| Refusal::Keys)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Bounce,
    Complaint,
    Unsubscribe,
    Manual,
}

impl Reason {
    fn code(self) -> u8 {
        match self {
            Self::Bounce => 1,
            Self::Complaint => 2,
            Self::Unsubscribe => 3,
            Self::Manual => 4,
        }
    }

    fn of(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Bounce),
            2 => Some(Self::Complaint),
            3 => Some(Self::Unsubscribe),
            4 => Some(Self::Manual),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Suppression {
    pub reason: Reason,
    pub created: u64,
    pub until: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    pub address: String,
    pub suppression: Suppression,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Page {
    pub listed: Vec<Listed>,
    pub next: Option<Hash>,
}

pub type Place = (u16, Key);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Raw {
    pub shard: u16,
    pub key: Key,
    pub value: Vec<u8>,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawPage {
    pub entries: Vec<Raw>,
    pub next: Option<Place>,
    pub sequence: u64,
}

impl Raw {
    pub fn owner(&self) -> Option<(u32, u32)> {
        let value = Value::decode(&self.value)?;
        Some((index::tenant(&self.key), value.generation))
    }
}

pub async fn load_suppressions(changes: &Changes, page: Vec<Raw>) -> Result<(), store::Error> {
    let mut shards: BTreeMap<u16, Vec<IndexRecord>> = BTreeMap::new();
    for raw in page {
        shards.entry(raw.shard).or_default().push(IndexRecord {
            stamp: IndexStamp::Off,
            kind: KIND_SUPPRESS,
            partition: PARTITION.1,
            entry: Entry::put(raw.key, raw.value, raw.payload),
        });
    }
    for (shard, records) in shards {
        let until = rt::now() + LOAD_WAIT;
        while let Err(error) = changes.index(shard, Claim::Control, records.clone()).await {
            if !matches!(error, store::Error::Busy) || rt::now() >= until {
                return Err(error);
            }
            sleep(LOAD_PAUSE).await;
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Value {
    generation: u32,
    suppression: Suppression,
}

impl Value {
    fn encode(&self) -> Vec<u8> {
        let s = &self.suppression;
        let mut out = Vec::with_capacity(usize::from(SHAPE.value));
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.push(s.reason.code());
        out.extend_from_slice(&s.created.to_le_bytes());
        out.extend_from_slice(&s.until.unwrap_or(0).to_le_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != usize::from(SHAPE.value) {
            return None;
        }
        let until = u64::from_le_bytes(bytes[13..21].try_into().ok()?);
        Some(Self {
            generation: u32::from_le_bytes(bytes[..4].try_into().ok()?),
            suppression: Suppression {
                reason: Reason::of(bytes[4])?,
                created: u64::from_le_bytes(bytes[5..13].try_into().ok()?),
                until: (until != 0).then_some(until),
            },
        })
    }

    fn live(&self, generation: u32, now: u64) -> bool {
        self.generation == generation && self.suppression.until.is_none_or(|until| until > now)
    }
}

pub fn retain(table: &Table, now: u64, entry: &Entry, oldest: bool) -> bool {
    if entry.op == Op::Delete {
        return true;
    }
    let Some(value) = Value::decode(&entry.value) else {
        return true;
    };
    let tenant = index::tenant(&entry.key);
    if table.gone(tenant, value.generation) {
        return false;
    }
    !(oldest && value.suppression.until.is_some_and(|until| until <= now))
}

#[derive(Clone, Copy)]
enum AddMode {
    Set,
    Keep,
    Complaint,
}

enum Request {
    Check {
        tenant: u32,
        generation: u32,
        keys: Vec<(u16, Hash)>,
    },
    Add {
        tenant: u32,
        generation: u32,
        shard: u16,
        hash: Hash,
        address: Box<str>,
        reason: Reason,
        until: Option<u64>,
        mode: AddMode,
    },
    Remove {
        tenant: u32,
        generation: u32,
        shard: u16,
        hash: Hash,
    },
    Get {
        tenant: u32,
        generation: u32,
        shard: u16,
        hash: Hash,
    },
    List {
        tenant: u32,
        generation: u32,
        after: Option<Hash>,
        limit: usize,
    },
    Copy {
        from: Option<Place>,
        limit: usize,
    },
}

enum Answer {
    Checked(Result<Vec<bool>, Refusal>),
    Added(Result<(), Refusal>),
    Removed(Result<bool, Refusal>),
    Got(Result<Option<Suppression>, Refusal>),
    Listed(Result<Vec<(Hash, Listed)>, Refusal>),
    Copied(Result<RawPage, Refusal>),
}

pub struct Ask(Message);

enum Message {
    Ask { ticket: u64, request: Request },
    Answer { ticket: u64, answer: Answer },
}

#[derive(Clone)]
pub struct Inputs {
    pub keys: Rc<dyn Keys>,
    pub changes: Changes,
    pub table: Rc<RefCell<Table>>,
    pub clock: Clock,
    pub naming: Naming,
    pub shards: Vec<u16>,
}

struct Inner {
    parts: Inputs,
    cores: u16,
    unopened: Cell<u64>,
    closed: Cell<bool>,
    peers: OnceCell<Peers<Ask>>,
    waiting: RefCell<BTreeMap<u64, Sender<Answer>>>,
    tickets: Cell<u64>,
    changing: Gate<(u32, Hash)>,
}

#[derive(Clone)]
pub struct Suppressions {
    inner: Rc<Inner>,
}

impl Suppressions {
    pub fn start(ends: Ends<Ask>, parts: Inputs) -> (Self, JoinHandle<()>) {
        let inner = Rc::new(Inner {
            parts,
            cores: ends.cores(),
            unopened: Cell::new(0),
            closed: Cell::new(false),
            peers: OnceCell::new(),
            waiting: RefCell::new(BTreeMap::new()),
            tickets: Cell::new(0),
            changing: Gate::default(),
        });
        let suppressions = Self { inner };
        let handler = suppressions.clone();
        let (peers, done) = ends.start(move |from, Ask(message)| handler.handle(from, message));
        let _ = suppressions.inner.peers.set(peers);
        (suppressions, done)
    }

    pub fn close(&self) {
        self.inner.closed.set(true);
        self.inner.waiting.borrow_mut().clear();
        if let Some(peers) = self.inner.peers.get() {
            peers.close();
        }
    }

    pub fn owner(&self, tenant: u32, hash: &Hash) -> u16 {
        owner_shard(&self.inner.parts.naming, tenant, hash)
    }

    pub fn unopened(&self) -> u64 {
        self.inner.unopened.get()
    }

    pub async fn hash(&self, tenant: u32, generation: u32, address: &str) -> Result<Hash, Refusal> {
        let normal = normalize(address).ok_or(Refusal::Address)?;
        let keys = keys_of(self.inner.parts.keys.as_ref(), tenant, generation).await?;
        Ok(keyed_hash(&keys, normal.as_bytes()))
    }

    pub async fn check(
        &self,
        tenant: u32,
        generation: u32,
        addresses: &[&str],
    ) -> Result<Vec<bool>, Refusal> {
        let normals = addresses
            .iter()
            .map(|address| normalize(address).ok_or(Refusal::Address))
            .collect::<Result<Vec<_>, _>>()?;
        let keys = keys_of(self.inner.parts.keys.as_ref(), tenant, generation).await?;
        let mut by_core: BTreeMap<u16, Vec<(usize, u16, Hash)>> = BTreeMap::new();
        for (at, normal) in normals.iter().enumerate() {
            let hash = keyed_hash(&keys, normal.as_bytes());
            let shard = self.owner(tenant, &hash);
            by_core
                .entry(shard % self.inner.cores)
                .or_default()
                .push((at, shard, hash));
        }
        drop(keys);
        let mut asked = Vec::new();
        for (core, keys) in by_core {
            let request = Request::Check {
                tenant,
                generation,
                keys: keys.iter().map(|&(_, s, h)| (s, h)).collect(),
            };
            asked.push((keys, self.send(core, request)));
        }
        let mut out = vec![false; addresses.len()];
        for (keys, mut answer) in asked {
            let Some(Answer::Checked(found)) = answer.recv().await else {
                return Err(Refusal::Failed);
            };
            let found = found?;
            if found.len() != keys.len() {
                return Err(Refusal::Failed);
            }
            for ((at, _, _), suppressed) in keys.into_iter().zip(found) {
                out[at] = suppressed;
            }
        }
        Ok(out)
    }

    pub async fn add(
        &self,
        tenant: u32,
        address: &str,
        reason: Reason,
        until: Option<u64>,
    ) -> Result<(), Refusal> {
        let generation = self.generation(tenant)?;
        self.put(tenant, generation, address, reason, until, AddMode::Set)
            .await
    }

    pub async fn bounce(&self, tenant: u32, generation: u32, address: &str) -> Result<(), Refusal> {
        self.holds(tenant, generation)?;
        self.put(
            tenant,
            generation,
            address,
            Reason::Bounce,
            None,
            AddMode::Keep,
        )
        .await
    }

    pub async fn complain(
        &self,
        tenant: u32,
        generation: u32,
        address: &str,
    ) -> Result<(), Refusal> {
        self.holds(tenant, generation)?;
        self.put(
            tenant,
            generation,
            address,
            Reason::Complaint,
            None,
            AddMode::Complaint,
        )
        .await
    }

    async fn put(
        &self,
        tenant: u32,
        generation: u32,
        address: &str,
        reason: Reason,
        until: Option<u64>,
        mode: AddMode,
    ) -> Result<(), Refusal> {
        let address = normalize(address).ok_or(Refusal::Address)?;
        let hash = self.hash(tenant, generation, &address).await;
        self.alive(tenant, generation)?;
        let hash = hash?;
        let shard = self.owner(tenant, &hash);
        let request = Request::Add {
            tenant,
            generation,
            shard,
            hash,
            address: address.into(),
            reason,
            until,
            mode,
        };
        match self.ask(shard, request).await? {
            Answer::Added(result) => result,
            _ => Err(Refusal::Failed),
        }
    }

    pub async fn remove(&self, tenant: u32, address: &str) -> Result<bool, Refusal> {
        let generation = self.generation(tenant)?;
        let hash = self.hash(tenant, generation, address).await?;
        let shard = self.owner(tenant, &hash);
        match self
            .ask(
                shard,
                Request::Remove {
                    tenant,
                    generation,
                    shard,
                    hash,
                },
            )
            .await?
        {
            Answer::Removed(result) => result,
            _ => Err(Refusal::Failed),
        }
    }

    pub async fn get(&self, tenant: u32, address: &str) -> Result<Option<Suppression>, Refusal> {
        let generation = self.generation(tenant)?;
        let hash = self.hash(tenant, generation, address).await?;
        let shard = self.owner(tenant, &hash);
        match self
            .ask(
                shard,
                Request::Get {
                    tenant,
                    generation,
                    shard,
                    hash,
                },
            )
            .await?
        {
            Answer::Got(result) => result,
            _ => Err(Refusal::Failed),
        }
    }

    pub async fn list(
        &self,
        tenant: u32,
        after: Option<Hash>,
        limit: usize,
    ) -> Result<Page, Refusal> {
        if limit == 0 {
            return Ok(Page::default());
        }
        let generation = self.generation(tenant)?;
        let mut asked = Vec::new();
        for core in 0..self.inner.cores {
            let request = Request::List {
                tenant,
                generation,
                after,
                limit,
            };
            asked.push(self.send(core, request));
        }
        let mut all = Vec::new();
        let mut full = false;
        for mut answer in asked {
            let Some(Answer::Listed(found)) = answer.recv().await else {
                return Err(Refusal::Failed);
            };
            let found = found?;
            full |= found.len() >= limit;
            all.extend(found);
        }
        self.holds(tenant, generation)?;
        self.alive(tenant, generation)?;
        all.sort_by_key(|(hash, _)| *hash);
        full |= all.len() > limit;
        all.truncate(limit);
        let next = all.last().filter(|_| full).map(|(hash, _)| *hash);
        Ok(Page {
            listed: all.into_iter().map(|(_, listed)| listed).collect(),
            next,
        })
    }

    pub async fn copy(
        &self,
        core: u16,
        from: Option<Place>,
        limit: usize,
    ) -> Result<RawPage, Refusal> {
        let mut answer = self.send(core, Request::Copy { from, limit });
        match answer.recv().await {
            Some(Answer::Copied(result)) => result,
            _ => Err(Refusal::Failed),
        }
    }

    async fn ask(&self, shard: u16, request: Request) -> Result<Answer, Refusal> {
        let mut answer = self.send(shard % self.inner.cores, request);
        answer.recv().await.ok_or(Refusal::Failed)
    }

    fn send(&self, core: u16, request: Request) -> rt::Receiver<Answer> {
        let (reply, answer) = channel();
        if self.inner.closed.get() {
            return answer;
        }
        let ticket = self.inner.tickets.get();
        self.inner.tickets.set(ticket + 1);
        self.inner.waiting.borrow_mut().insert(ticket, reply);
        if let Some(peers) = self.inner.peers.get() {
            peers.send(core, Ask(Message::Ask { ticket, request }));
        }
        answer
    }

    fn handle(&self, from: u16, message: Message) {
        match message {
            Message::Ask { ticket, request } => {
                let owner = self.clone();
                drop(spawn(async move {
                    let answer = owner.serve(request).await;
                    if let Some(peers) = owner.inner.peers.get() {
                        peers.send(from, Ask(Message::Answer { ticket, answer }));
                    }
                }));
            }
            Message::Answer { ticket, answer } => {
                if let Some(reply) = self.inner.waiting.borrow_mut().remove(&ticket) {
                    let _ = reply.send(answer);
                }
            }
        }
    }

    async fn serve(&self, request: Request) -> Answer {
        match request {
            Request::Check {
                tenant,
                generation,
                keys,
            } => Answer::Checked(self.checked(tenant, generation, keys).await),
            Request::Add {
                tenant,
                generation,
                shard,
                hash,
                address,
                reason,
                until,
                mode,
            } => {
                let _guard = self.inner.changing.lock((tenant, hash)).await;
                Answer::Added(match mode {
                    AddMode::Keep => self.kept(tenant, generation, shard, hash, &address).await,
                    AddMode::Complaint => {
                        self.complained(tenant, generation, shard, hash, &address)
                            .await
                    }
                    AddMode::Set => {
                        self.added(tenant, generation, shard, hash, &address, reason, until)
                            .await
                    }
                })
            }
            Request::Remove {
                tenant,
                generation,
                shard,
                hash,
            } => {
                let _guard = self.inner.changing.lock((tenant, hash)).await;
                Answer::Removed(self.removed(tenant, generation, shard, hash).await)
            }
            Request::Get {
                tenant,
                generation,
                shard,
                hash,
            } => Answer::Got(self.found(tenant, generation, shard, hash).await),
            Request::List {
                tenant,
                generation,
                after,
                limit,
            } => Answer::Listed(self.listed(tenant, generation, after, limit).await),
            Request::Copy { from, limit } => Answer::Copied(self.copied(from, limit).await),
        }
    }

    fn generation(&self, tenant: u32) -> Result<u32, Refusal> {
        self.inner
            .parts
            .table
            .borrow()
            .tenant(tenant)
            .filter(|t| t.state == State::Active)
            .map(|t| t.generation)
            .ok_or(Refusal::Tenant)
    }

    fn current(&self, tenant: u32, generation: u32) -> Result<(), Refusal> {
        if self.generation(tenant)? == generation {
            Ok(())
        } else {
            Err(Refusal::Tenant)
        }
    }

    fn holds(&self, tenant: u32, generation: u32) -> Result<(), Refusal> {
        self.inner
            .parts
            .table
            .borrow()
            .tenant(tenant)
            .filter(|t| t.generation == generation && !t.state.deleted())
            .map(|_| ())
            .ok_or(Refusal::Tenant)
    }

    fn alive(&self, tenant: u32, generation: u32) -> Result<(), Refusal> {
        if self.inner.parts.keys.forgotten(tenant, generation) {
            return Err(Refusal::Tenant);
        }
        Ok(())
    }

    async fn values(
        &self,
        tenant: u32,
        generation: u32,
        keys: &[(u16, Hash)],
    ) -> Result<Vec<Option<Value>>, Refusal> {
        self.current(tenant, generation)?;
        self.stored(tenant, generation, keys).await
    }

    async fn stored(
        &self,
        tenant: u32,
        generation: u32,
        keys: &[(u16, Hash)],
    ) -> Result<Vec<Option<Value>>, Refusal> {
        let asked = keys
            .iter()
            .map(|&(shard, hash)| (shard, index::key(tenant, hash)))
            .collect();
        let found = self
            .inner
            .parts
            .changes
            .lookup(PARTITION, asked)
            .await
            .map_err(|e| refusal(&e))?;
        let now = self.inner.parts.clock.now();
        Ok(found
            .into_iter()
            .map(|found| {
                found
                    .filter(|(op, _)| *op == Op::Put)
                    .and_then(|(_, value)| Value::decode(&value))
                    .filter(|value| value.live(generation, now))
            })
            .collect())
    }

    async fn checked(
        &self,
        tenant: u32,
        generation: u32,
        keys: Vec<(u16, Hash)>,
    ) -> Result<Vec<bool>, Refusal> {
        let values = self.values(tenant, generation, &keys).await?;
        Ok(values.iter().map(Option::is_some).collect())
    }

    async fn found(
        &self,
        tenant: u32,
        generation: u32,
        shard: u16,
        hash: Hash,
    ) -> Result<Option<Suppression>, Refusal> {
        let values = self.values(tenant, generation, &[(shard, hash)]).await?;
        Ok(values[0].map(|v| v.suppression))
    }

    async fn kept(
        &self,
        tenant: u32,
        generation: u32,
        shard: u16,
        hash: Hash,
        address: &str,
    ) -> Result<(), Refusal> {
        self.holds(tenant, generation)?;
        let stored = self.stored(tenant, generation, &[(shard, hash)]).await;
        self.alive(tenant, generation)?;
        if stored?[0].is_some() {
            return Ok(());
        }
        self.added(
            tenant,
            generation,
            shard,
            hash,
            address,
            Reason::Bounce,
            None,
        )
        .await
    }

    async fn complained(
        &self,
        tenant: u32,
        generation: u32,
        shard: u16,
        hash: Hash,
        address: &str,
    ) -> Result<(), Refusal> {
        self.holds(tenant, generation)?;
        let stored = self.stored(tenant, generation, &[(shard, hash)]).await;
        self.alive(tenant, generation)?;
        if let Some(value) = &stored?[0]
            && value.suppression.reason != Reason::Bounce
        {
            return Ok(());
        }
        self.added(
            tenant,
            generation,
            shard,
            hash,
            address,
            Reason::Complaint,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn added(
        &self,
        tenant: u32,
        generation: u32,
        shard: u16,
        hash: Hash,
        address: &str,
        reason: Reason,
        until: Option<u64>,
    ) -> Result<(), Refusal> {
        self.holds(tenant, generation)?;
        let parts = &self.inner.parts;
        let keys = keys_of(parts.keys.as_ref(), tenant, generation).await;
        self.alive(tenant, generation)?;
        let keys = keys?;
        let value = Value {
            generation,
            suppression: Suppression {
                reason,
                created: parts.clock.now(),
                until: until.filter(|&u| u != 0),
            },
        };
        let sealed = keys
            .seal(&label(tenant, generation, hash).bytes(), address.as_bytes())
            .map_err(|_| Refusal::Failed)?;
        drop(keys);
        if sealed.len() > index::MAX_PAYLOAD {
            return Err(Refusal::Address);
        }
        let record = IndexRecord {
            stamp: IndexStamp::Off,
            kind: KIND_SUPPRESS,
            partition: PARTITION.1,
            entry: Entry::put(index::key(tenant, hash), value.encode(), sealed),
        };
        parts
            .changes
            .index(shard, Claim::Control, vec![record])
            .await
            .map_err(|e| refusal(&e))
    }

    async fn removed(
        &self,
        tenant: u32,
        generation: u32,
        shard: u16,
        hash: Hash,
    ) -> Result<bool, Refusal> {
        let found = self.found(tenant, generation, shard, hash).await?;
        if found.is_none() {
            return Ok(false);
        }
        let record = IndexRecord {
            stamp: IndexStamp::Off,
            kind: KIND_SUPPRESS,
            partition: PARTITION.1,
            entry: Entry::delete(index::key(tenant, hash), SHAPE),
        };
        self.inner
            .parts
            .changes
            .index(shard, Claim::Control, vec![record])
            .await
            .map_err(|e| refusal(&e))?;
        Ok(true)
    }

    async fn listed(
        &self,
        tenant: u32,
        generation: u32,
        after: Option<Hash>,
        limit: usize,
    ) -> Result<Vec<(Hash, Listed)>, Refusal> {
        self.current(tenant, generation)?;
        let parts = &self.inner.parts;
        let keys = keys_of(parts.keys.as_ref(), tenant, generation).await;
        self.holds(tenant, generation)?;
        self.alive(tenant, generation)?;
        let keys = keys?;
        let from = match after {
            Some(hash) => next(index::key(tenant, hash)),
            None => Some(index::key(tenant, [0; 16])),
        };
        let Some(from) = from else {
            return Ok(Vec::new());
        };
        let to = tenant
            .checked_add(1)
            .map_or([0xff; 20], |t| index::key(t, [0; 16]));
        let mut out = Vec::new();
        for &shard in &parts.shards {
            let mut at = from;
            let mut found = 0;
            while found < limit && at < to {
                let page = parts.changes.scan(shard, PARTITION, at..to, limit).await;
                self.holds(tenant, generation)?;
                self.alive(tenant, generation)?;
                let page = page.map_err(|e| refusal(&e))?;
                let now = parts.clock.now();
                for entry in &page {
                    let live = (entry.op == Op::Put)
                        .then(|| Value::decode(&entry.value))
                        .flatten()
                        .filter(|v| v.live(generation, now));
                    let Some(value) = live else {
                        continue;
                    };
                    let hash: Hash = entry.key[4..].try_into().expect("16 bytes");
                    let opened = keys
                        .open(&label(tenant, generation, hash).bytes(), &entry.payload)
                        .ok()
                        .and_then(|address| String::from_utf8(address).ok());
                    if let Some(address) = opened {
                        out.push((
                            hash,
                            Listed {
                                address,
                                suppression: value.suppression,
                            },
                        ));
                        found += 1;
                    } else {
                        self.inner.unopened.set(self.inner.unopened.get() + 1);
                    }
                }
                let Some(last) = page.last().filter(|_| page.len() >= limit) else {
                    break;
                };
                match next(last.key) {
                    Some(key) => at = key,
                    None => break,
                }
            }
        }
        out.sort_by_key(|(hash, _)| *hash);
        out.truncate(limit);
        Ok(out)
    }

    async fn copied(&self, from: Option<Place>, limit: usize) -> Result<RawPage, Refusal> {
        const FIRST: Key = [0; 20];
        let parts = &self.inner.parts;
        let after = |shard: Option<u16>| {
            let later = parts.shards.iter().filter(|&&s| Some(s) > shard);
            later.min().map(|&s| (s, FIRST))
        };
        let Some((shard, at)) = from.or_else(|| after(None)) else {
            return Ok(RawPage {
                entries: Vec::new(),
                next: None,
                sequence: parts.changes.watch().head(),
            });
        };
        let page = parts
            .changes
            .scan(shard, PARTITION, at..[0xff; 20], limit)
            .await
            .map_err(|e| refusal(&e))?;
        let last = page.last().filter(|_| page.len() >= limit);
        let rest = last.and_then(|last| next(last.key)).map(|key| (shard, key));
        let now = parts.clock.now();
        let table = parts.table.borrow();
        let entries = page
            .into_iter()
            .filter(|entry| {
                let value = Value::decode(&entry.value).filter(|_| entry.op == Op::Put);
                value.is_some_and(|value| {
                    value.live(value.generation, now)
                        && !table.gone(index::tenant(&entry.key), value.generation)
                })
            })
            .map(|entry| Raw {
                shard,
                key: entry.key,
                value: entry.value,
                payload: entry.payload,
            })
            .collect();
        Ok(RawPage {
            entries,
            next: rest.or_else(|| after(Some(shard))),
            sequence: parts.changes.watch().head(),
        })
    }
}

pub(crate) fn owner_shard(naming: &Naming, tenant: u32, hash: &Hash) -> u16 {
    let mut data = [0; 20];
    data[..4].copy_from_slice(&tenant.to_le_bytes());
    data[4..].copy_from_slice(hash);
    u16::try_from(siphash(&naming.key, &data) % u64::from(naming.shards))
        .expect("shard fits in u16")
}

fn label(tenant: u32, generation: u32, hash: Hash) -> Label {
    Label {
        tenant,
        generation,
        kind: SEAL_SUPPRESS,
        id: 0,
        hash: Some(hash),
    }
}

fn next(mut key: Key) -> Option<Key> {
    for byte in key.iter_mut().rev() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            return Some(key);
        }
    }
    None
}

pub(crate) fn refusal(error: &store::Error) -> Refusal {
    match error {
        store::Error::Busy => Refusal::Busy,
        _ => Refusal::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::{SEAL_SUPPRESS, label};

    #[test]
    fn a_payload_label_binds_the_address_hash() {
        let bound = label(4, 2, [7; 16]);
        assert_eq!(
            (bound.tenant, bound.generation, bound.kind, bound.id),
            (4, 2, SEAL_SUPPRESS, 0)
        );
        assert_eq!(bound.hash, Some([7; 16]));
        assert_ne!(label(4, 2, [8; 16]).bytes(), bound.bytes());
    }
}
