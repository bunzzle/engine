use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;

use control::{KeyError, KeySource, Ready};
use crypto::{
    AAD, BatchKey, ChunkKey, DkimAlg, Opener as ChunkOpener, Sealer as ChunkSealer, Secret, TAG,
    Wrap, aad,
};
use keys::Batch;
use spool::{
    BODY_ITEM, Body, HEAD_CLEAR, Head, HeadClear, MessageId, Slice, Stamp, WRAP, slice_item,
    state_item,
};
use store::{HEAD_ITEM, INDEX_SIZE, MAX_PAYLOAD};

use crate::error::Refusal;
use crate::events::Written;
use crate::intake::Draft;
use crate::search::{self, DayKeys};
use crate::start::Node;
use crate::transport::Transport;

pub const LABEL_HEAD: u8 = 1;
pub const LABEL_BODY: u8 = 2;
pub const LABEL_SLICE: u8 = 3;
pub const LABEL_REPLY: u8 = 4;
pub const LABEL_EVENT: u8 = 5;

const HEAD_ROOM: usize = MAX_PAYLOAD - INDEX_SIZE - HEAD_CLEAR - WRAP - TAG - 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unsealable {
    Unavailable,
    Gone,
    Unknown,
    Bad,
    Failed,
}

pub type Batched<'a> = Pin<Box<dyn Future<Output = Result<Rc<Batch>, KeyError>> + 'a>>;
pub type Oldest<'a> = Pin<Box<dyn Future<Output = Result<u32, KeyError>> + 'a>>;
pub type Unwrapped<'a> = Pin<Box<dyn Future<Output = Result<Rc<BatchKey>, Unsealable>> + 'a>>;
pub type Made<'a> = Pin<Box<dyn Future<Output = Result<(Vec<u8>, Vec<u8>), KeyError>> + 'a>>;
pub type Loaded<'a> = Pin<Box<dyn Future<Output = Result<(), KeyError>> + 'a>>;
pub type Deleted<'a> = Pin<Box<dyn Future<Output = Result<(), KeyError>> + 'a>>;
pub type Signed<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>, KeyError>> + 'a>>;
pub type Searched<'a> = Pin<Box<dyn Future<Output = Result<DayKeys, KeyError>> + 'a>>;
pub type HookSecret<'a> = Pin<Box<dyn Future<Output = Result<Arc<Secret<32>>, KeyError>> + 'a>>;

pub trait Keys: KeySource {
    fn tick(&self) {}

    fn settled(&self, _day: u32) {}

    fn forget(&self, _tenant: u32, _generation: u32) {}

    fn forgotten(&self, _tenant: u32, _generation: u32) -> bool {
        false
    }

    fn forget_hook(&self, _tenant: u32, _generation: u32, _hook: u32) {}

    fn hook_secret(
        &self,
        _tenant: u32,
        _generation: u32,
        _hook: u32,
        _version: u8,
    ) -> HookSecret<'_> {
        Box::pin(async { Err(KeyError::Unavailable) })
    }

    fn delete(&self, _tenant: u32, _generation: u32) -> Deleted<'_> {
        Box::pin(async { Ok(()) })
    }

    fn oldest(&self, _tenant: u32, _generation: u32) -> Oldest<'_> {
        Box::pin(async { Err(KeyError::Unavailable) })
    }

    fn dkim_new(&self, _tenant: u32, _generation: u32, _key: u32, _alg: DkimAlg) -> Made<'_> {
        Box::pin(async { Err(KeyError::Unavailable) })
    }

    fn dkim_load<'a>(
        &'a self,
        _tenant: u32,
        _generation: u32,
        _key: u32,
        _alg: DkimAlg,
        _blob: &'a [u8],
    ) -> Loaded<'a> {
        Box::pin(async { Err(KeyError::Unavailable) })
    }

    fn ids(&self) -> Option<Secret<16>> {
        None
    }

    fn search(&self, _tenant: u32, _generation: u32) -> Searched<'_> {
        Box::pin(async { Ok(DayKeys::default()) })
    }

    fn system(&self) -> Ready<'_> {
        Box::pin(async { Err(KeyError::Unavailable) })
    }

    fn signing_places(&self) -> Option<usize> {
        None
    }

    fn sign(
        &self,
        _tenant: u32,
        _generation: u32,
        _key: u32,
        _alg: DkimAlg,
        _digest: [u8; 32],
    ) -> Signed<'_> {
        Box::pin(async { Err(KeyError::Unavailable) })
    }

    fn batch(&self, tenant: u32, generation: u32, shard: u16, first: u64) -> Batched<'_>;
    fn batch_key(
        &self,
        tenant: u32,
        generation: u32,
        shard: u16,
        id: u64,
        wrap: Wrap,
    ) -> Unwrapped<'_>;
}

type Counts = Rc<RefCell<BTreeMap<u32, u64>>>;

pub(crate) struct Counted {
    counts: Counts,
    key: u32,
}

impl Counted {
    fn new(counts: &Counts, key: u32) -> Self {
        *counts.borrow_mut().entry(key).or_default() += 1;
        Self {
            counts: Rc::clone(counts),
            key,
        }
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        let mut counts = self.counts.borrow_mut();
        if let Some(count) = counts.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.key);
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct Holds {
    days: Counts,
    works: Counts,
    kept: Rc<Cell<u64>>,
}

impl Holds {
    pub(crate) fn hold(&self, tenant: u32, day: u32) -> DayHold {
        DayHold {
            day: Counted::new(&self.days, day),
            _work: self.work(tenant),
            kept: Rc::clone(&self.kept),
        }
    }

    pub(crate) fn work(&self, tenant: u32) -> Counted {
        Counted::new(&self.works, tenant)
    }

    pub(crate) fn working(&self, tenant: u32) -> u64 {
        self.works.borrow().get(&tenant).copied().unwrap_or(0)
    }

    pub(crate) fn oldest(&self) -> Option<u32> {
        self.days.borrow().keys().next().copied()
    }

    pub(crate) fn kept(&self) -> u64 {
        self.kept.get()
    }
}

pub(crate) struct DayHold {
    day: Counted,
    _work: Counted,
    kept: Rc<Cell<u64>>,
}

impl DayHold {
    pub(crate) fn keep(self) {
        self.kept.set(self.kept.get() + 1);
        let mut days = self.day.counts.borrow_mut();
        *days.entry(self.day.key).or_default() += 1;
    }
}

pub struct Sealing {
    tenant: u32,
    generation: u32,
    id: MessageId,
    batch: Rc<Batch>,
    sealed: BTreeSet<u32>,
}

impl Sealing {
    pub fn id(&self) -> MessageId {
        self.id
    }

    pub fn tenant(&self) -> u32 {
        self.tenant
    }

    pub fn generation(&self) -> u32 {
        self.generation
    }

    pub fn head(
        &mut self,
        clear: HeadClear,
        expiry: u64,
        envelope: &[u8],
        headers: &[u8],
    ) -> Result<Head, Refusal> {
        if envelope.len() + headers.len() > HEAD_ROOM {
            return Err(Refusal::Message);
        }
        let length = u32::try_from(envelope.len()).map_err(|_| Refusal::Message)?;
        let (key, aad) = self.key(HEAD_ITEM, LABEL_HEAD)?;
        let mut clear_bytes = Vec::with_capacity(4 + envelope.len() + headers.len());
        clear_bytes.extend_from_slice(&length.to_le_bytes());
        clear_bytes.extend_from_slice(envelope);
        clear_bytes.extend_from_slice(headers);
        Ok(Head {
            clear: HeadClear {
                batch_key: self.batch.id,
                day: self.batch.day,
                ..clear
            },
            expiry,
            wrap: self.batch.wrap,
            sealed: key.seal_one(&aad, &clear_bytes),
        })
    }

    pub fn inline_body(&mut self, body: &[u8]) -> Result<Body, Refusal> {
        let (key, aad) = self.key(BODY_ITEM, LABEL_BODY)?;
        Ok(Body::Inline(key.seal_one(&aad, body)))
    }

    pub fn body_chunks(&mut self) -> Result<ChunkSealer, Refusal> {
        let (key, aad) = self.key(BODY_ITEM, LABEL_BODY)?;
        Ok(ChunkSealer::new(key, &aad))
    }

    pub fn slice(&mut self, n: u32, queues: Vec<u32>, recipients: &[u8]) -> Result<Slice, Refusal> {
        let (key, aad) = self.key(slice_item(n), LABEL_SLICE)?;
        Ok(Slice {
            queues,
            sealed: key.seal_one(&aad, recipients),
        })
    }

    fn key(&mut self, item: u32, label: u8) -> Result<(ChunkKey, [u8; AAD]), Refusal> {
        if !self.sealed.insert(item) {
            return Err(Refusal::Message);
        }
        let message = self.id.bytes();
        Ok((
            self.batch.key.record(&message, item, label),
            aad(self.tenant, self.generation, &message, item, label),
        ))
    }
}

pub struct Opener {
    tenant: u32,
    generation: u32,
    message: [u8; 16],
    key: Rc<BatchKey>,
    wrap: Box<[u8; WRAP]>,
    batch: u64,
    day: u32,
    stamped: RefCell<BTreeSet<(u8, u32, Stamp)>>,
    search: DayKeys,
}

impl Opener {
    pub fn generation(&self) -> u32 {
        self.generation
    }

    pub async fn searching(mut self, keys: &dyn Keys) -> Result<Self, Unsealable> {
        let search = keys.search(self.tenant, self.generation).await;
        if keys.forgotten(self.tenant, self.generation) {
            return Err(Unsealable::Gone);
        }
        self.search = search.unwrap_or_default();
        Ok(self)
    }

    pub fn head(&self, sealed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Unsealable> {
        let (key, aad) = self.key(HEAD_ITEM, LABEL_HEAD);
        let mut clear = key.open_one(&aad, sealed).map_err(|_| Unsealable::Bad)?;
        let (length, rest) = clear.split_first_chunk::<4>().ok_or(Unsealable::Bad)?;
        let length = usize::try_from(u32::from_le_bytes(*length)).map_err(|_| Unsealable::Bad)?;
        if length > rest.len() {
            return Err(Unsealable::Bad);
        }
        let headers = clear.split_off(4 + length);
        clear.drain(..4);
        Ok((clear, headers))
    }

    pub fn inline_body(&self, sealed: &[u8]) -> Result<Vec<u8>, Unsealable> {
        let (key, aad) = self.key(BODY_ITEM, LABEL_BODY);
        key.open_one(&aad, sealed).map_err(|_| Unsealable::Bad)
    }

    pub fn body_chunks(&self) -> ChunkOpener {
        let (key, aad) = self.key(BODY_ITEM, LABEL_BODY);
        ChunkOpener::new(key, &aad)
    }

    pub fn slice(&self, n: u32, sealed: &[u8]) -> Result<Vec<u8>, Unsealable> {
        let (key, aad) = self.key(slice_item(n), LABEL_SLICE);
        key.open_one(&aad, sealed).map_err(|_| Unsealable::Bad)
    }

    pub fn seal_reply(
        &self,
        recipient: u32,
        stamp: Stamp,
        reply: &[u8],
    ) -> Result<Vec<u8>, Unsealable> {
        if !self
            .stamped
            .borrow_mut()
            .insert((LABEL_REPLY, recipient, stamp))
        {
            return Err(Unsealable::Bad);
        }
        let (key, aad) = self.reply_key(recipient, stamp);
        Ok(key.seal_one(&aad, reply))
    }

    pub fn open_reply(
        &self,
        recipient: u32,
        stamp: Stamp,
        sealed: &[u8],
    ) -> Result<Vec<u8>, Unsealable> {
        let (key, aad) = self.reply_key(recipient, stamp);
        key.open_one(&aad, sealed).map_err(|_| Unsealable::Bad)
    }

    pub fn seal_event(
        &self,
        recipient: u32,
        stamp: Stamp,
        body: &[u8],
    ) -> Result<Vec<u8>, Unsealable> {
        if !self
            .stamped
            .borrow_mut()
            .insert((LABEL_EVENT, recipient, stamp))
        {
            return Err(Unsealable::Bad);
        }
        let (key, aad) = self.stamped_key(recipient, stamp, LABEL_EVENT);
        Ok(key.seal_one(&aad, body))
    }

    pub fn event(
        &self,
        recipient: u32,
        stamp: Stamp,
        body: &crate::events::Body,
    ) -> Result<Written, Unsealable> {
        let sealed = self.seal_event(recipient, stamp, &body.encode())?;
        let event = crate::events::Event {
            generation: self.generation,
            time: body.time,
            kind: body.kind,
            lost: 0,
            message: MessageId::from_bytes(self.message),
            recipient,
            stamp,
            batch: self.batch,
            day: self.day,
        };
        let record = crate::events::record(self.tenant, &event, &self.wrap, &sealed)
            .ok_or(Unsealable::Bad)?;
        let search = self
            .search
            .get(event.partition())
            .map(|key| search::records(self.tenant, &event, &body.address, key).to_vec())
            .unwrap_or_default();
        Ok(Written { record, search })
    }

    pub fn open_event(
        &self,
        recipient: u32,
        stamp: Stamp,
        sealed: &[u8],
    ) -> Result<Vec<u8>, Unsealable> {
        let (key, aad) = self.stamped_key(recipient, stamp, LABEL_EVENT);
        key.open_one(&aad, sealed).map_err(|_| Unsealable::Bad)
    }

    fn reply_key(&self, recipient: u32, stamp: Stamp) -> (ChunkKey, [u8; AAD]) {
        self.stamped_key(recipient, stamp, LABEL_REPLY)
    }

    fn stamped_key(&self, recipient: u32, stamp: Stamp, label: u8) -> (ChunkKey, [u8; AAD]) {
        let item = state_item(recipient);
        let key = self
            .key
            .stamped(&self.message, item, label, stamp.boot, stamp.write);
        let aad = aad(self.tenant, self.generation, &self.message, item, label);
        (key, aad)
    }

    fn key(&self, item: u32, label: u8) -> (ChunkKey, [u8; AAD]) {
        (
            self.key.record(&self.message, item, label),
            aad(self.tenant, self.generation, &self.message, item, label),
        )
    }
}

impl<T: Transport + 'static> Node<T> {
    pub async fn sealing(&self, draft: &mut Draft, shard: u16) -> Result<Sealing, Refusal> {
        let (tenant, generation) = (draft.tenant(), draft.generation());
        let id = self.spool().id(shard).await.map_err(|_| Refusal::Failed)?;
        let batch = self.keys().batch(tenant, generation, shard, id.key).await;
        if self.keys().forgotten(tenant, generation) {
            return Err(Refusal::Tenant);
        }
        let batch = batch.map_err(|_| Refusal::Keys)?;
        draft.hold(self.inner.holds.hold(tenant, batch.day));
        Ok(Sealing {
            tenant,
            generation,
            id,
            batch,
            sealed: BTreeSet::new(),
        })
    }

    pub fn live(&self, sealing: &Sealing) -> Result<(), Refusal> {
        if self.keys().forgotten(sealing.tenant, sealing.generation) {
            return Err(Refusal::Tenant);
        }
        Ok(())
    }

    pub async fn opener(
        &self,
        tenant: u32,
        generation: u32,
        id: MessageId,
        clear: &HeadClear,
        wrap: &[u8; WRAP],
    ) -> Result<Opener, Unsealable> {
        opener(self.keys(), tenant, generation, id, clear, wrap).await
    }

    pub async fn event_opener(
        &self,
        tenant: u32,
        event: &crate::events::Event,
        wrap: &[u8; WRAP],
    ) -> Result<Opener, Unsealable> {
        event_opener(self.keys(), tenant, event, wrap).await
    }

    pub async fn expiry_events(&self, id: MessageId, time: u64) -> Result<Vec<spool::Event>, u32> {
        crate::sign::expiry_events(self.spool(), self.keys(), id, time).await
    }
}

pub(crate) async fn opener(
    keys: &dyn Keys,
    tenant: u32,
    generation: u32,
    id: MessageId,
    clear: &HeadClear,
    wrap: &[u8; WRAP],
) -> Result<Opener, Unsealable> {
    let decoded = Wrap::decode(wrap).map_err(|_| Unsealable::Bad)?;
    if (decoded.generation, decoded.shard, decoded.day) != (generation, id.shard, clear.day) {
        return Err(Unsealable::Bad);
    }
    let key = keys
        .batch_key(tenant, generation, id.shard, clear.batch_key, decoded)
        .await?;
    Ok(Opener {
        tenant,
        generation,
        message: id.bytes(),
        key,
        wrap: Box::new(*wrap),
        batch: clear.batch_key,
        day: clear.day,
        stamped: RefCell::new(BTreeSet::new()),
        search: DayKeys::default(),
    })
}

pub(crate) async fn event_opener(
    keys: &dyn Keys,
    tenant: u32,
    event: &crate::events::Event,
    wrap: &[u8; WRAP],
) -> Result<Opener, Unsealable> {
    let clear = HeadClear {
        batch_key: event.batch,
        day: event.day,
        ..HeadClear::default()
    };
    opener(keys, tenant, event.generation, event.message, &clear, wrap).await
}
