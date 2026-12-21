use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Range as Keys;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rt::{Receiver, Sender, channel, sleep, spawn};

use crate::boot::Core;
use crate::committer::{Body, Client, Lease, Location, Submission, Write};
use crate::core_file::CoreFile;
use crate::error::Error;
use crate::ids::is_control;
use crate::indexes::{Budget, IndexRecord, IndexStamp, TailPart, Tails, after, scan_tails};
use crate::journal::{Dead, Range};
use crate::keeper::Keeper;
use crate::merge::{DELAY_RUNS, Done, REFUSE_RUNS, merge};
use crate::reader::{Owner, Reader};
use crate::record::{Record, rebase};
use crate::regions::Claim;
use crate::session::{Event, Owned, Results, Session};
use crate::shard::{Change, HEAD_ITEM, Index, Item, KIND_STATE, Key};
use crate::watch::Watch;
use sys::crc32c::checksum;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Applied {
    pub locations: Vec<Location>,
    pub indexed: Vec<Location>,
    pub busy: Option<u8>,
}

enum Reply {
    Caller(Sender<Result<Vec<Location>, Error>>),
    Indexed(Sender<Result<Applied, Error>>),
    Created(Sender<Result<Vec<Vec<Location>>, Error>>),
    Move,
}

impl Reply {
    fn refuse(self, error: Error) {
        match self {
            Self::Caller(reply) => {
                let _ = reply.send(Err(error));
            }
            Self::Created(reply) => {
                let _ = reply.send(Err(error));
            }
            Self::Indexed(reply) => {
                let _ = reply.send(Err(error));
            }
            Self::Move => {}
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Op {
    pub item: u32,
    pub change: Change,
    pub clear: Vec<u8>,
    pub bodies: Vec<Range>,
    pub sealed: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batch {
    pub shard: u16,
    pub message: u64,
    pub tenant: u32,
    pub ops: Vec<Op>,
}

impl Batch {
    fn index(&self, op: &Op) -> Index {
        Index {
            key: Key::new(self.message, op.item),
            tenant: self.tenant,
            change: op.change,
        }
    }
}

struct Compacting {
    region: u32,
    epoch: u64,
    copying: bool,
    moves: usize,
    skipped: Vec<(u16, u64)>,
    leases: Vec<Lease>,
}

struct Copied {
    region: u32,
    epoch: u64,
    batches: Vec<Batch>,
    leases: Vec<Lease>,
}

#[derive(Default)]
struct Target {
    leases: Vec<Lease>,
    offset: u64,
}

struct Itself;

impl Owner for Itself {
    fn locate(&self, _: Location) -> impl Future<Output = Option<Location>> {
        std::future::ready(None)
    }
}

struct Attached {
    shard: u16,
    records: Vec<IndexRecord>,
    delayed: bool,
    optional: bool,
}

struct Request {
    batches: Vec<Batch>,
    index: Option<Attached>,
    indexed: Vec<Location>,
    busy: Option<u8>,
    reply: Reply,
}

impl Request {
    fn keys(&self) -> impl Iterator<Item = (u16, u64)> + '_ {
        self.batches.iter().map(|b| (b.shard, b.message))
    }
}

pub type Found = Option<(index::Op, Vec<u8>)>;

const DELAY_STEP: Duration = Duration::from_millis(10);

fn delay(runs: usize) -> Duration {
    DELAY_STEP * u32::try_from(runs.saturating_sub(DELAY_RUNS)).expect("runs fit in u32")
}

struct Indexing {
    shard: u16,
    claim: Claim,
    records: Vec<IndexRecord>,
    delayed: bool,
    reply: Sender<Result<(), Error>>,
}

struct Lookup {
    partition: (u8, u32),
    keys: Vec<(u16, index::Key)>,
    payload: bool,
    reply: Sender<Result<Vec<Option<index::Entry>>, Error>>,
}

struct Items {
    shard: u16,
    keys: Vec<Key>,
    reply: Sender<Result<Vec<Option<Item>>, Error>>,
}

struct Scan {
    shard: u16,
    partition: (u8, u32),
    keys: Keys<index::Key>,
    limit: usize,
    reply: Sender<Result<Vec<index::Entry>, Error>>,
}

struct ScanKind {
    kind: u8,
    keys: Keys<index::Key>,
    limit: usize,
    reply: Sender<Result<Vec<(u16, index::Entry)>, Error>>,
}

struct ScanParts {
    kind: u8,
    parts: Vec<(u32, Keys<index::Key>)>,
    budget: Budget,
    reply: Sender<Result<Tails, Error>>,
}

struct Retire {
    kind: u8,
    close: u32,
    drop: u32,
    reply: Sender<()>,
}

enum Input {
    Change(Request),
    Index(Indexing),
    Lookup(Lookup),
    Items(Items),
    Scan(Scan),
    ScanKind(ScanKind),
    ScanParts(ScanParts),
    Partitions(u8, Sender<Vec<(u16, u32)>>),
    Retire(Retire),
    Event(Event),
    Copied(Copied),
    Merged(Done),
    Close,
}

#[derive(Clone)]
pub struct Changes {
    sender: Sender<Input>,
    watch: Rc<Watch>,
    failed: Arc<AtomicBool>,
}

impl Changes {
    pub fn store_failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    pub async fn change(
        &self,
        shard: u16,
        index: Index,
        sealed: Vec<u8>,
    ) -> Result<Location, Error> {
        let batch = Batch {
            shard,
            message: index.key.message,
            tenant: index.tenant,
            ops: vec![Op {
                item: index.key.item,
                change: index.change,
                clear: Vec::new(),
                bodies: Vec::new(),
                sealed,
            }],
        };
        let locations = self.apply(batch).await?;
        Ok(locations[0])
    }

    pub async fn apply(&self, batch: Batch) -> Result<Vec<Location>, Error> {
        let (reply, mut answer) = channel();
        let request = Request {
            batches: vec![batch],
            index: None,
            indexed: Vec::new(),
            busy: None,
            reply: Reply::Caller(reply),
        };
        if self.sender.send(Input::Change(request)).is_err() {
            return Err(Error::Failed);
        }
        answer.recv().await.unwrap_or(Err(Error::Failed))
    }

    pub async fn apply_indexed(
        &self,
        batch: Batch,
        shard: u16,
        records: Vec<IndexRecord>,
        optional: bool,
    ) -> Result<Applied, Error> {
        let (reply, mut answer) = channel();
        let request = Request {
            batches: vec![batch],
            index: Some(Attached {
                shard,
                records,
                delayed: false,
                optional,
            }),
            indexed: Vec::new(),
            busy: None,
            reply: Reply::Indexed(reply),
        };
        if self.sender.send(Input::Change(request)).is_err() {
            return Err(Error::Failed);
        }
        answer.recv().await.unwrap_or(Err(Error::Failed))
    }

    pub async fn create(&self, batches: Vec<Batch>) -> Result<Vec<Vec<Location>>, Error> {
        self.create_indexed(batches, None).await
    }

    pub async fn create_indexed(
        &self,
        batches: Vec<Batch>,
        index: Option<(u16, Vec<IndexRecord>)>,
    ) -> Result<Vec<Vec<Location>>, Error> {
        let (reply, mut answer) = channel();
        let request = Request {
            batches,
            index: index.map(|(shard, records)| Attached {
                shard,
                records,
                delayed: false,
                optional: false,
            }),
            indexed: Vec::new(),
            busy: None,
            reply: Reply::Created(reply),
        };
        if self.sender.send(Input::Change(request)).is_err() {
            return Err(Error::Failed);
        }
        answer.recv().await.unwrap_or(Err(Error::Failed))
    }

    pub async fn index(
        &self,
        shard: u16,
        claim: Claim,
        records: Vec<IndexRecord>,
    ) -> Result<(), Error> {
        let (reply, mut answer) = channel();
        let indexing = Indexing {
            shard,
            claim,
            records,
            delayed: false,
            reply,
        };
        if self.sender.send(Input::Index(indexing)).is_err() {
            return Err(Error::Failed);
        }
        answer.recv().await.unwrap_or(Err(Error::Failed))
    }

    pub async fn lookup(
        &self,
        partition: (u8, u32),
        keys: Vec<(u16, index::Key)>,
    ) -> Result<Vec<Found>, Error> {
        let found = self.get(partition, keys, false).await?;
        Ok(found
            .into_iter()
            .map(|entry| entry.map(|e| (e.op, e.value)))
            .collect())
    }

    pub async fn fetch(
        &self,
        partition: (u8, u32),
        keys: Vec<(u16, index::Key)>,
    ) -> Result<Vec<Option<index::Entry>>, Error> {
        self.get(partition, keys, true).await
    }

    async fn get(
        &self,
        partition: (u8, u32),
        keys: Vec<(u16, index::Key)>,
        payload: bool,
    ) -> Result<Vec<Option<index::Entry>>, Error> {
        let (reply, mut answer) = channel();
        let lookup = Lookup {
            partition,
            keys,
            payload,
            reply,
        };
        if self.sender.send(Input::Lookup(lookup)).is_err() {
            return Err(Error::Failed);
        }
        answer.recv().await.unwrap_or(Err(Error::Failed))
    }

    pub async fn items(&self, shard: u16, keys: Vec<Key>) -> Result<Vec<Option<Item>>, Error> {
        let (reply, mut answer) = channel();
        let items = Items { shard, keys, reply };
        if self.sender.send(Input::Items(items)).is_err() {
            return Err(Error::Failed);
        }
        answer.recv().await.unwrap_or(Err(Error::Failed))
    }

    pub async fn scan(
        &self,
        shard: u16,
        partition: (u8, u32),
        keys: Keys<index::Key>,
        limit: usize,
    ) -> Result<Vec<index::Entry>, Error> {
        let (reply, mut answer) = channel();
        let scan = Scan {
            shard,
            partition,
            keys,
            limit,
            reply,
        };
        if self.sender.send(Input::Scan(scan)).is_err() {
            return Err(Error::Failed);
        }
        answer.recv().await.unwrap_or(Err(Error::Failed))
    }

    pub async fn scan_kind(
        &self,
        kind: u8,
        keys: Keys<index::Key>,
        limit: usize,
    ) -> Result<Vec<(u16, index::Entry)>, Error> {
        let (reply, mut answer) = channel();
        let scan = ScanKind {
            kind,
            keys,
            limit,
            reply,
        };
        if self.sender.send(Input::ScanKind(scan)).is_err() {
            return Err(Error::Failed);
        }
        answer.recv().await.unwrap_or(Err(Error::Failed))
    }

    pub async fn scan_parts(
        &self,
        kind: u8,
        parts: Vec<(u32, Keys<index::Key>)>,
        budget: Budget,
    ) -> Result<Tails, Error> {
        let (reply, mut answer) = channel();
        let scan = ScanParts {
            kind,
            parts,
            budget,
            reply,
        };
        if self.sender.send(Input::ScanParts(scan)).is_err() {
            return Err(Error::Failed);
        }
        answer.recv().await.unwrap_or(Err(Error::Failed))
    }

    pub async fn partitions(&self, kind: u8) -> Result<Vec<(u16, u32)>, Error> {
        let (reply, mut answer) = channel();
        if self.sender.send(Input::Partitions(kind, reply)).is_err() {
            return Err(Error::Failed);
        }
        answer.recv().await.ok_or(Error::Failed)
    }

    pub async fn retire(&self, kind: u8, close: u32, drop: u32) -> Result<(), Error> {
        let (reply, mut answer) = channel();
        let retire = Retire {
            kind,
            close,
            drop,
            reply,
        };
        if self.sender.send(Input::Retire(retire)).is_err() {
            return Err(Error::Failed);
        }
        answer.recv().await.ok_or(Error::Failed)
    }

    pub fn close(&self) {
        let _ = self.sender.send(Input::Close);
    }

    pub fn watch(&self) -> &Rc<Watch> {
        &self.watch
    }
}

pub struct Shards {
    session: Session,
    results: Option<Results>,
    sender: Sender<Input>,
    file: CoreFile,
    keeper: Keeper,
    owned: Vec<u16>,
    watch: Rc<Watch>,
    inputs: Receiver<Input>,
    busy: BTreeMap<(u16, u64), VecDeque<Request>>,
    waiting: VecDeque<(u64, Submission)>,
    held: VecDeque<Request>,
    sent: BTreeMap<u64, Request>,
    indexed: BTreeMap<u64, Indexing>,
    tag: u64,
    compacting: Option<Compacting>,
    merging: bool,
    closing: bool,
}

impl Shards {
    pub fn new(core: Core) -> (Self, Changes) {
        let Core {
            shards,
            durable,
            session,
            results,
            file,
            keeper,
            ..
        } = core;
        let (sender, inputs) = channel();
        let watch = Rc::new(Watch::starting(durable));
        let failed = Arc::clone(&session.client().failed);
        let owner = Self {
            session,
            results: Some(results),
            sender: sender.clone(),
            file,
            keeper,
            owned: shards,
            watch: Rc::clone(&watch),
            inputs,
            busy: BTreeMap::new(),
            waiting: VecDeque::new(),
            held: VecDeque::new(),
            sent: BTreeMap::new(),
            indexed: BTreeMap::new(),
            tag: 0,
            compacting: None,
            merging: false,
            closing: false,
        };
        let changes = Changes {
            sender,
            watch,
            failed,
        };
        (owner, changes)
    }

    pub async fn run(mut self) -> Keeper {
        if let Some(mut results) = self.results.take() {
            let events = self.sender.clone();
            spawn(async move {
                while let Some(event) = results.recv().await {
                    if events.send(Input::Event(event)).is_err() {
                        break;
                    }
                }
            });
        }
        while !(self.closing
            && self.busy.is_empty()
            && self.held.is_empty()
            && self.indexed.is_empty())
        {
            let Some(input) = self.inputs.recv().await else {
                break;
            };
            match input {
                Input::Change(request) if self.compacting.as_ref().is_some_and(|c| c.copying) => {
                    self.held.push_back(request);
                }
                Input::Change(request) => self.request(request),
                Input::Index(indexing) => self.index(indexing),
                Input::Lookup(lookup) => self.lookup(lookup).await,
                Input::Items(items) => {
                    let _ = items.reply.send(self.items(items.shard, &items.keys));
                }
                Input::Scan(scan) => self.scan(scan).await,
                Input::ScanKind(scan) => self.scan_kind(scan).await,
                Input::ScanParts(scan) => self.scan_parts(scan).await,
                Input::Partitions(kind, reply) => {
                    let _ = reply.send(self.kept_partitions(kind));
                }
                Input::Retire(retire) => {
                    self.retire(&retire);
                    let _ = retire.reply.send(());
                }
                Input::Event(event) => self.event(event).await,
                Input::Copied(copied) => self.copied(copied),
                Input::Merged(done) => {
                    self.merging = false;
                    if self.keeper.merged(done).is_ok() {
                        self.start_merge();
                    }
                }
                Input::Close => self.closing = true,
            }
            self.flush();
        }
        self.keeper
    }

    fn request(&mut self, request: Request) {
        let error = if self.closing {
            Some(Error::Failed)
        } else if !request
            .batches
            .iter()
            .all(|b| self.owned.contains(&b.shard))
        {
            Some(Error::Invalid("owner"))
        } else if request.batches.is_empty() {
            Some(Error::Invalid("batch"))
        } else {
            None
        };
        if let Some(error) = error {
            request.reply.refuse(error);
            return;
        }
        if let Some(attached) = &request.index {
            let checked = self.index_valid(attached.shard, &attached.records);
            let runs = self.most_runs(attached.shard, &attached.records);
            if let Err(error) = checked {
                request.reply.refuse(error);
                return;
            }
            if attached.optional && (runs >= REFUSE_RUNS || runs > DELAY_RUNS) {
                let busy = self.busiest(attached.shard, &attached.records);
                let mut request = request;
                request.index = None;
                request.busy = busy;
                self.request(request);
                return;
            }
            if runs >= REFUSE_RUNS {
                request.reply.refuse(Error::Busy);
                return;
            }
            if runs > DELAY_RUNS && !attached.delayed {
                let sender = self.sender.clone();
                let mut request = request;
                if let Some(attached) = request.index.as_mut() {
                    attached.delayed = true;
                }
                spawn(async move {
                    sleep(delay(runs)).await;
                    let _ = sender.send(Input::Change(request));
                });
                return;
            }
        }
        if matches!(request.reply, Reply::Created(_)) {
            let mut keys = BTreeSet::new();
            let free = request
                .keys()
                .all(|key| keys.insert(key) && !self.busy.contains_key(&key));
            if !free {
                request.reply.refuse(Error::Invalid("busy"));
                return;
            }
            for key in keys {
                self.busy.insert(key, VecDeque::new());
            }
            self.start(request);
            return;
        }
        let key = (request.batches[0].shard, request.batches[0].message);
        if let Some(queue) = self.busy.get_mut(&key) {
            queue.push_back(request);
            return;
        }
        self.busy.insert(key, VecDeque::new());
        self.start(request);
    }

    fn index(&mut self, indexing: Indexing) {
        let checked = if self.closing {
            Err(Error::Failed)
        } else {
            self.index_valid(indexing.shard, &indexing.records)
        };
        if let Err(error) = checked {
            let _ = indexing.reply.send(Err(error));
            return;
        }
        let runs = self.most_runs(indexing.shard, &indexing.records);
        if runs >= REFUSE_RUNS {
            let _ = indexing.reply.send(Err(Error::Busy));
            return;
        }
        if runs > DELAY_RUNS && !indexing.delayed {
            let sender = self.sender.clone();
            spawn(async move {
                sleep(delay(runs)).await;
                let _ = sender.send(Input::Index(Indexing {
                    delayed: true,
                    ..indexing
                }));
            });
            return;
        }
        let submission = Submission {
            claim: indexing.claim,
            records: indexing
                .records
                .iter()
                .map(|r| r.write(indexing.shard))
                .collect(),
            bodies: Vec::new(),
            dead: Vec::new(),
        };
        self.tag += 1;
        self.indexed.insert(self.tag, indexing);
        self.waiting.push_back((self.tag, submission));
    }

    fn busiest(&self, shard: u16, records: &[IndexRecord]) -> Option<u8> {
        records
            .iter()
            .rev()
            .max_by_key(|r| self.keeper.runs(shard, (r.kind, r.partition)))
            .map(|r| r.kind)
    }

    fn most_runs(&self, shard: u16, records: &[IndexRecord]) -> usize {
        records
            .iter()
            .map(|r| self.keeper.runs(shard, (r.kind, r.partition)))
            .max()
            .unwrap_or(0)
    }

    fn index_valid(&self, shard: u16, records: &[IndexRecord]) -> Result<(), Error> {
        if !self.owned.contains(&shard) {
            return Err(Error::Invalid("owner"));
        }
        if records.is_empty() {
            return Err(Error::Invalid("batch"));
        }
        let mut shapes = BTreeMap::new();
        for record in records {
            if !record.unstamped()
                || (record.stamp != IndexStamp::Off && record.entry.op == index::Op::Delete)
            {
                return Err(Error::Invalid("index stamp"));
            }
            let partition = (record.kind, record.partition);
            let shape = index::Shape {
                value: u16::try_from(record.entry.value.len())
                    .map_err(|_| Error::Invalid("index shape"))?,
            };
            let kept = self.keeper.index_shape(shard, partition);
            let first = *shapes.entry(partition).or_insert(kept.unwrap_or(shape));
            if first != shape || shape.check(&record.entry).is_err() {
                return Err(Error::Invalid("index shape"));
            }
        }
        Ok(())
    }

    async fn lookup(&self, lookup: Lookup) {
        let mut found = Vec::with_capacity(lookup.keys.len());
        for (shard, key) in &lookup.keys {
            if !self.owned.contains(shard) {
                let _ = lookup.reply.send(Err(Error::Invalid("owner")));
                return;
            }
            match self
                .keeper
                .fetch(&self.file, *shard, lookup.partition, key, lookup.payload)
                .await
            {
                Ok(entry) => found.push(entry),
                Err(error) => {
                    let _ = lookup.reply.send(Err(error));
                    return;
                }
            }
        }
        let _ = lookup.reply.send(Ok(found));
    }

    fn items(&self, shard: u16, keys: &[Key]) -> Result<Vec<Option<Item>>, Error> {
        if !self.owned.contains(&shard) {
            return Err(Error::Invalid("owner"));
        }
        let state = self.keeper.state(shard).ok_or(Error::Invalid("owner"))?;
        Ok(keys.iter().map(|key| state.get(*key).cloned()).collect())
    }

    fn kept_partitions(&self, kind: u8) -> Vec<(u16, u32)> {
        let mut found = Vec::new();
        for &shard in &self.owned {
            for (k, partition) in self.keeper.partitions(shard) {
                if k == kind {
                    found.push((shard, partition));
                }
            }
        }
        found
    }

    fn retire(&mut self, retire: &Retire) {
        for (shard, partition) in self.kept_partitions(retire.kind) {
            if partition < retire.drop {
                self.keeper.drop_partition(shard, (retire.kind, partition));
            } else if partition < retire.close {
                self.keeper.close_partition(shard, (retire.kind, partition));
            }
        }
    }

    async fn scan(&self, scan: Scan) {
        let result = if self.owned.contains(&scan.shard) {
            self.keeper
                .range(
                    &self.file,
                    scan.shard,
                    scan.partition,
                    scan.keys,
                    scan.limit,
                )
                .await
        } else {
            Err(Error::Invalid("owner"))
        };
        let _ = scan.reply.send(result);
    }

    async fn scan_parts(&self, scan: ScanParts) {
        if scan
            .parts
            .iter()
            .any(|(_, keys)| keys.start[..12] != keys.end[..12] || keys.start > keys.end)
        {
            let _ = scan.reply.send(Err(Error::Invalid("part range")));
            return;
        }
        let mut parts = Vec::new();
        for (shard, partition) in self.kept_partitions(scan.kind) {
            for (part, (wanted, keys)) in scan.parts.iter().enumerate() {
                if *wanted == partition
                    && let Some(found) = self.keeper.partition(shard, (scan.kind, partition))
                {
                    parts.push(TailPart {
                        shard,
                        part,
                        partition: found,
                        keys: keys.clone(),
                    });
                }
            }
        }
        let result = scan_tails(&self.file, parts, scan.budget.clamped()).await;
        let _ = scan.reply.send(result);
    }

    async fn scan_kind(&self, scan: ScanKind) {
        let mut found = Vec::new();
        let mut result = Ok(());
        let mut keys = scan.keys.clone();
        for (shard, partition) in self.kept_partitions(scan.kind) {
            if keys.start >= keys.end {
                break;
            }
            match self
                .keeper
                .range(
                    &self.file,
                    shard,
                    (scan.kind, partition),
                    keys.clone(),
                    scan.limit,
                )
                .await
            {
                Ok(entries) => found.extend(entries.into_iter().map(|e| (shard, e))),
                Err(error) => {
                    result = Err(error);
                    break;
                }
            }
            if found.len() >= scan.limit {
                found.sort_by_key(|(shard, entry)| (entry.key, *shard));
                found.truncate(scan.limit);
                if let Some((_, last)) = found.last() {
                    keys.end = after(last.key);
                }
            }
        }
        found.sort_by_key(|(shard, entry)| (entry.key, *shard));
        found.truncate(scan.limit);
        let _ = scan.reply.send(result.map(|()| found));
    }

    fn start(&mut self, request: Request) {
        match self.merged(&request) {
            Ok(submission) => {
                self.tag += 1;
                self.sent.insert(self.tag, request);
                self.waiting.push_back((self.tag, submission));
            }
            Err(error) => self.finish(request, Err(error)),
        }
    }

    fn merged(&self, request: &Request) -> Result<Submission, Error> {
        let create = matches!(request.reply, Reply::Created(_));
        let mut merged: Option<Submission> = None;
        for batch in &request.batches {
            let next = self.submission(batch, create)?;
            match merged.as_mut() {
                None => merged = Some(next),
                Some(merged) => {
                    merged.records.extend(next.records);
                    merged.bodies.extend(next.bodies);
                    merged.dead.extend(next.dead);
                }
            }
        }
        let mut merged = merged.ok_or(Error::Invalid("batch"))?;
        if let Some(attached) = &request.index {
            merged
                .records
                .extend(attached.records.iter().map(|r| r.write(attached.shard)));
        }
        Ok(merged)
    }

    fn submission(&self, batch: &Batch, create: bool) -> Result<Submission, Error> {
        let state = self.keeper.state(batch.shard).expect("owned shard is kept");
        let ops = &batch.ops;
        let alone = |op: &Op| matches!(op.change, Change::Drop | Change::Move { .. });
        if ops.is_empty() || (ops.len() > 1 && ops.iter().any(alone)) {
            return Err(Error::Invalid("batch"));
        }
        let mut items = BTreeSet::new();
        if !ops.iter().all(|op| items.insert(op.item)) {
            return Err(Error::Invalid("item"));
        }
        let head = state.get(Key::head(batch.message));
        let creates = ops
            .iter()
            .any(|op| op.item == HEAD_ITEM && matches!(op.change, Change::Put(_)));
        match head {
            None if !creates => return Err(Error::NotFound),
            Some(_) if create => return Err(Error::Invalid("exists")),
            Some(head) if head.tenant != batch.tenant => return Err(Error::Invalid("tenant")),
            _ => {}
        }
        let tenant = batch.tenant;
        let mut dead = Vec::new();
        let mut bodies = Vec::new();
        let mut records = Vec::with_capacity(ops.len());
        for op in ops {
            let current = state.get(Key::new(batch.message, op.item));
            match op.change {
                Change::Delete | Change::Drop if !op.bodies.is_empty() => {
                    return Err(Error::Invalid("batch"));
                }
                Change::Delete if op.item == HEAD_ITEM => return Err(Error::Invalid("head")),
                Change::Delete if current.is_none() => return Err(Error::NotFound),
                Change::Move { old } if current.is_none_or(|item| item.location != old) => {
                    return Err(Error::Invalid("moved"));
                }
                Change::Put(_) | Change::Delete | Change::Move { .. } | Change::Drop => {}
            }
            let new: BTreeSet<Spot> = op.bodies.iter().map(spot).collect();
            if new.len() != op.bodies.len() {
                return Err(Error::Invalid("range"));
            }
            if matches!(op.change, Change::Drop) {
                for (_, item) in state.message(batch.message) {
                    dead.push(kill_record(tenant, item.location));
                    dead.extend(item.bodies.iter().map(|b| kill_body(tenant, b)));
                }
            } else if let Some(item) = current {
                let old: BTreeSet<Spot> = item.bodies.iter().map(spot).collect();
                dead.push(kill_record(tenant, item.location));
                dead.extend(
                    item.bodies
                        .iter()
                        .filter(|b| !new.contains(&spot(b)))
                        .map(|b| kill_body(tenant, b)),
                );
                bodies.extend(
                    op.bodies
                        .iter()
                        .filter(|b| !old.contains(&spot(b)))
                        .map(|&range| Body {
                            shard: batch.shard,
                            tenant,
                            range,
                        }),
                );
            } else {
                bodies.extend(op.bodies.iter().map(|&range| Body {
                    shard: batch.shard,
                    tenant,
                    range,
                }));
            }
            records.push(Write {
                kind: KIND_STATE,
                counted: matches!(op.change, Change::Put(_) | Change::Move { .. }),
                shard: batch.shard,
                tenant,
                payload: batch.index(op).record(&op.clear, &op.bodies, &op.sealed),
            });
        }
        let claim = match ops[0].change {
            Change::Move { .. } => Claim::Internal,
            _ if head.is_none() && !is_control(batch.message) => Claim::Intake,
            _ => Claim::Control,
        };
        Ok(Submission {
            claim,
            records,
            bodies,
            dead,
        })
    }

    fn flush(&mut self) {
        while self.session.credits() > 0
            && let Some((tag, submission)) = self.waiting.pop_front()
        {
            if let Err(error) = self.session.submit(tag, submission) {
                if let Some(indexing) = self.indexed.remove(&tag) {
                    let _ = indexing.reply.send(Err(error));
                    continue;
                }
                let request = self.sent.remove(&tag).expect("sent");
                self.finish(request, Err(error));
            }
        }
    }

    fn apply_record(
        &mut self,
        shard: u16,
        record: IndexRecord,
        sequence: u64,
    ) -> Result<(), Error> {
        let (kind, tenant) = (record.kind, index::tenant(&record.entry.key));
        self.keeper.apply_index(shard, record.stamped(sequence))?;
        self.watch.indexed(kind, tenant);
        Ok(())
    }

    fn durable(&self, locations: &[Location]) {
        if let Some(last) = locations.iter().map(|l| l.sequence).max() {
            self.watch.durable(last);
            self.watch.wake();
        }
    }

    async fn event(&mut self, event: Event) {
        match event {
            Event::Durable { tag, locations, .. } if self.indexed.contains_key(&tag) => {
                let indexing = self.indexed.remove(&tag).expect("indexed");
                let mut result = Ok(());
                for (record, location) in indexing.records.into_iter().zip(&locations) {
                    if let Err(error) = self.apply_record(indexing.shard, record, location.sequence)
                    {
                        result = Err(error);
                    }
                }
                self.durable(&locations);
                let _ = indexing.reply.send(result);
            }
            Event::Rejected { tag, error } if self.indexed.contains_key(&tag) => {
                let indexing = self.indexed.remove(&tag).expect("indexed");
                let _ = indexing.reply.send(Err(error));
            }
            Event::Durable {
                tag,
                sequence,
                locations,
            } => {
                let mut request = self.sent.remove(&tag).expect("result for a sent change");
                let attached = request.index.take();
                let mut locations = locations;
                let ops = request
                    .batches
                    .iter()
                    .flat_map(|batch| batch.ops.iter().map(move |op| (batch, op)));
                for ((batch, op), &location) in ops.zip(&locations) {
                    self.keeper.apply(
                        batch.shard,
                        &batch.index(op),
                        &op.clear,
                        &op.bodies,
                        location,
                        sequence,
                    );
                }
                if let Some(attached) = attached {
                    let indexed = locations.split_off(locations.len() - attached.records.len());
                    for (record, location) in attached.records.into_iter().zip(&indexed) {
                        let _ = self.apply_record(attached.shard, record, location.sequence);
                    }
                    request.indexed = indexed;
                }
                self.durable(&locations);
                self.durable(&request.indexed);
                self.finish(request, Ok(locations));
            }
            Event::Rejected { tag, error } => {
                let request = self.sent.remove(&tag).expect("result for a sent change");
                self.finish(request, Err(error));
            }
            Event::Cut { sequence } => {
                let _ = self.session.survey(sequence, self.owned_bytes());
                let _ = self.keeper.cut(&self.session, &self.file, sequence).await;
            }
            Event::Compact { region, epoch } => self.compact(region, epoch),
            Event::Published { sequence } => {
                self.keeper.published(sequence);
                self.start_merge();
            }
            Event::Abandoned { sequence } => self.keeper.abandoned(sequence),
        }
    }

    fn finish(&mut self, request: Request, result: Result<Vec<Location>, Error>) {
        let keys: Vec<(u16, u64)> = request.keys().collect();
        let Request {
            batches,
            reply,
            indexed,
            busy,
            ..
        } = request;
        match reply {
            Reply::Caller(reply) => {
                let _ = reply.send(result);
            }
            Reply::Indexed(reply) => {
                let _ = reply.send(result.map(|locations| Applied {
                    locations,
                    indexed,
                    busy,
                }));
            }
            Reply::Created(reply) => {
                let split = result.map(|locations| {
                    let mut rest = locations.as_slice();
                    batches
                        .iter()
                        .map(|batch| {
                            let (these, tail) = rest.split_at(batch.ops.len());
                            rest = tail;
                            these.to_vec()
                        })
                        .collect()
                });
                let _ = reply.send(split);
            }
            Reply::Move => {
                if let Some(compacting) = self.compacting.as_mut() {
                    compacting.moves -= 1;
                }
            }
        }
        for key in keys {
            let next = self.busy.get_mut(&key).and_then(VecDeque::pop_front);
            match next {
                Some(next) => self.start(next),
                None => {
                    self.busy.remove(&key);
                }
            }
        }
        self.settle_compaction();
    }

    fn owned_bytes(&self) -> Vec<Owned> {
        let mut owned = BTreeMap::<u32, Owned>::new();
        for &shard in &self.owned {
            let Some(state) = self.keeper.state(shard) else {
                continue;
            };
            for item in state.entries().values() {
                let records = std::iter::once((item.location.region, item.location.size));
                let bodies = item.bodies.iter().map(|b| (b.region, b.length));
                for (region, size) in records.chain(bodies) {
                    let entry = owned.entry(region).or_insert(Owned {
                        region,
                        ..Owned::default()
                    });
                    entry.extents += 1;
                    entry.bytes += u64::from(size);
                }
            }
        }
        owned.into_values().collect()
    }

    fn compact(&mut self, region: u32, epoch: u64) {
        let inside = |at: u32, at_epoch: u64| at == region && at_epoch == epoch;
        let mut found = Vec::new();
        let mut skipped = Vec::new();
        for &shard in &self.owned {
            let Some(state) = self.keeper.state(shard) else {
                continue;
            };
            for (&key, item) in state.entries() {
                let record = inside(item.location.region, item.location.epoch);
                if !record && !item.bodies.iter().any(|b| inside(b.region, b.epoch)) {
                    continue;
                }
                if self.busy.contains_key(&(shard, key.message)) {
                    skipped.push((shard, key.message));
                } else {
                    found.push((shard, key, item.clone()));
                }
            }
        }
        self.compacting = Some(Compacting {
            region,
            epoch,
            copying: true,
            moves: 0,
            skipped,
            leases: Vec::new(),
        });
        let file = self.file.clone();
        let client = self.session.client().clone();
        let sender = self.sender.clone();
        spawn(async move {
            let (batches, leases) = copy(&file, &client, region, epoch, found).await;
            let copied = Copied {
                region,
                epoch,
                batches,
                leases,
            };
            let _ = sender.send(Input::Copied(copied));
        });
    }

    fn start_merge(&mut self) {
        if self.merging || self.closing {
            return;
        }
        let Some(job) = self.keeper.plan(&self.file) else {
            return;
        };
        self.merging = true;
        let task = merge(
            job,
            self.file.clone(),
            self.session.clone(),
            self.keeper.tiering().clone(),
        );
        let sender = self.sender.clone();
        spawn(async move {
            let _ = sender.send(Input::Merged(task.await));
        });
    }

    fn copied(&mut self, copied: Copied) {
        let Some(compacting) = self.compacting.as_mut() else {
            return;
        };
        if (compacting.region, compacting.epoch) != (copied.region, copied.epoch) {
            return;
        }
        compacting.copying = false;
        compacting.moves = copied.batches.len();
        compacting.leases = copied.leases;
        for batch in copied.batches {
            self.request(Request {
                batches: vec![batch],
                index: None,
                indexed: Vec::new(),
                busy: None,
                reply: Reply::Move,
            });
        }
        while let Some(request) = self.held.pop_front() {
            self.request(request);
        }
        self.settle_compaction();
    }

    fn settle_compaction(&mut self) {
        let Some(compacting) = self.compacting.as_ref() else {
            return;
        };
        let resolved = !compacting.copying
            && compacting.moves == 0
            && compacting
                .skipped
                .iter()
                .all(|key| !self.busy.contains_key(key));
        if resolved {
            let _ = self.session.compacted(compacting.region, compacting.epoch);
            self.compacting = None;
        }
    }
}

type Spot = (u32, u64, u64, u32, u32);

fn spot(range: &Range) -> Spot {
    (
        range.region,
        range.epoch,
        range.offset,
        range.length,
        range.checksum,
    )
}

fn kill_record(tenant: u32, at: Location) -> Dead {
    Dead {
        tenant,
        region: at.region,
        epoch: at.epoch,
        offset: at.offset,
        length: at.size,
    }
}

fn kill_body(tenant: u32, range: &Range) -> Dead {
    Dead {
        tenant,
        region: range.region,
        epoch: range.epoch,
        offset: range.offset,
        length: range.length,
    }
}

async fn copy(
    file: &CoreFile,
    client: &Client,
    region: u32,
    epoch: u64,
    found: Vec<(u16, Key, Item)>,
) -> (Vec<Batch>, Vec<Lease>) {
    let reader = file.reader();
    let mut target = Target::default();
    let mut batches = Vec::new();
    'items: for (shard, key, item) in found {
        let Ok(buf) = reader.read(item.location, item.tenant, &Itself).await else {
            continue;
        };
        let Ok(record) = Record::decode(&buf) else {
            continue;
        };
        let Some(parts) = Index::parts(record.payload()) else {
            continue;
        };
        let mut bodies = Vec::with_capacity(item.bodies.len());
        for &body in &item.bodies {
            if body.region != region || body.epoch != epoch {
                bodies.push(body);
                continue;
            }
            match move_body(file, client, &reader, &mut target, body, item.tenant).await {
                Some(moved) => bodies.push(moved),
                None => continue 'items,
            }
        }
        batches.push(Batch {
            shard,
            message: key.message,
            tenant: item.tenant,
            ops: vec![Op {
                item: key.item,
                change: Change::Move { old: item.location },
                clear: parts.clear.to_vec(),
                bodies,
                sealed: parts.sealed.to_vec(),
            }],
        });
    }
    (batches, target.leases)
}

async fn move_body(
    file: &CoreFile,
    client: &Client,
    reader: &Reader,
    target: &mut Target,
    body: Range,
    tenant: u32,
) -> Option<Range> {
    let mut buf = reader.range(body).await.ok()?;
    let length = u64::from(body.length);
    if target.leases.is_empty() || target.offset + length > file.superblock().region_size() {
        let lease = client.allocate(Claim::Internal).await.ok()?;
        target.leases.push(lease);
        target.offset = 0;
    }
    let lease = target.leases.last()?;
    if !rebase(&mut buf, tenant, body.epoch, lease.epoch()) {
        return None;
    }
    let moved = Range {
        region: lease.region(),
        epoch: lease.epoch(),
        offset: target.offset,
        length: body.length,
        checksum: checksum(&buf),
    };
    let at = file.region_offset(moved.region) + moved.offset;
    let (written, _) = file.file().write_all_at(buf, at).await;
    written.ok()?;
    target.offset += length;
    Some(moved)
}
