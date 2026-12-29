use std::cell::{Cell, OnceCell, RefCell};
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::rc::Rc;
use std::time::Duration;

use control::{Table, tenant_keys};
use crypto::{DkimAlg, Ids, Opener as ChunkOpener, Wrap};
use rt::{Receiver, Sender};
use spool::{Chunks, Event, MessageId, Opened, Pinned, SLICE, Source, Spool, Stored};

use crate::dkim::{sign, signer};
use crate::envelope::{Envelope, Recipient, Ret, decode_slice};
use crate::error::Refusal;
use crate::pause::Pause;
use crate::policy::Answer;
use crate::returns::{RETURN_PREFIX, fits, return_sender};
use crate::sealing::{Keys, Opener, Unsealable, opener};
use crate::signing::{SigningPlace, SigningPlaces};
use crate::transport::{Answered, Claimed};

pub const SIGNED_BYTES: usize = 16 << 20;
pub const KEYS_WAIT: u64 = 30_000;
pub const SIGNING_WAIT: Duration = Duration::from_secs(60);
const SIGNING_AGAIN: u64 = 5_000;
const BUSY_PAUSE: u64 = 20;
const SIGNER_GONE: &[u8] = b"550 5.7.1 Signing key removed";
const UNSIGNABLE: &[u8] = b"554 5.3.0 Stored message cannot be signed";
const UNREADABLE: &[u8] = b"554 5.3.0 Stored recipients cannot be read";

pub enum Body {
    Inline(Vec<u8>),
    Chain(Plain),
}

pub struct Plain {
    chunks: Chunks,
    opener: ChunkOpener,
    keys: Rc<dyn Keys>,
    tenant: u32,
    generation: u32,
    ahead: Option<Vec<u8>>,
    started: bool,
}

impl Plain {
    pub async fn next(&mut self) -> Result<Option<Vec<u8>>, Unsealable> {
        let current = if self.started {
            Ok(self.ahead.take())
        } else {
            self.started = true;
            self.chunks.next().await
        };
        if self.keys.forgotten(self.tenant, self.generation) {
            return Err(Unsealable::Gone);
        }
        let Some(mut current) = current.map_err(|_| Unsealable::Bad)? else {
            self.opener.finish().map_err(|_| Unsealable::Bad)?;
            return Ok(None);
        };
        let ahead = self.chunks.next().await;
        if self.keys.forgotten(self.tenant, self.generation) {
            return Err(Unsealable::Gone);
        }
        self.ahead = ahead.map_err(|_| Unsealable::Bad)?;
        let last = self.ahead.is_none();
        let len = self
            .opener
            .open(last, &mut current)
            .map_err(|_| Unsealable::Bad)?
            .len();
        current.truncate(len);
        Ok(Some(current))
    }
}

pub struct Prepared {
    pub envelope: Envelope,
    pub recipients: Vec<(u32, Recipient)>,
    section: Cell<Vec<u8>>,
    header: OnceCell<Vec<u8>>,
    pub body: Body,
    pub opener: Opener,
    signing: Rc<Signing>,
    tenant: u32,
    id: MessageId,
    day: u32,
    pause: Pause,
    _pins: Pinned,
}

impl Prepared {
    pub fn header(&self) -> Option<&[u8]> {
        self.header.get().map(Vec::as_slice)
    }

    pub async fn sign(&self, turn: Turn<'_>) -> Result<Option<&[u8]>, Unsigned> {
        if self.header.get().is_none() {
            let section = self.section.take();
            let signed = self.signed(&section, turn).await;
            match signed {
                Ok(Some(header)) => self.header.get_or_init(|| header),
                Ok(None) => {
                    self.section.set(section);
                    return Ok(None);
                }
                Err(unsigned) => {
                    if unsigned == Unsigned::Format {
                        self.signing.count_unsigned();
                    }
                    self.section.set(section);
                    return Err(unsigned);
                }
            };
        }
        self.allowed()?;
        Ok(self.header())
    }

    fn allowed(&self) -> Result<(), Unsigned> {
        if self.forgotten() {
            return Err(Unsigned::Gone);
        }
        let signatures = &self.envelope.signatures;
        self.signing.signers(self.tenant, signatures)
    }

    async fn signed(&self, section: &[u8], turn: Turn<'_>) -> Result<Option<Vec<u8>>, Unsigned> {
        let signatures = &self.envelope.signatures;
        let count = signatures.len();
        let fields = dkim::parse(section).map_err(|_| Unsigned::Format)?;
        let owner = (self.tenant, self.opener.generation());
        let wanted = (self.id, owner, signatures.as_slice(), fields.as_slice());
        let Some(signed) = self.signing.signatures(wanted, turn).await? else {
            return Ok(None);
        };
        let mut header = Vec::with_capacity(section.len() + 512 * count);
        header.extend_from_slice(fields[0].raw());
        for field in signed.iter() {
            header.extend_from_slice(field);
        }
        for field in &fields[count + 1..] {
            header.extend_from_slice(field.raw());
        }
        Ok(Some(header))
    }

    pub fn fault(self, unsigned: Unsigned) -> Fault {
        match unsigned {
            Unsigned::Gone => Fault::Unopened {
                fault: Unsealable::Gone,
                generation: self.opener.generation(),
                day: self.day,
            },
            Unsigned::Signer => Fault::Signer(self.opener),
            Unsigned::Format => Fault::Format(self.opener),
            Unsigned::Keys => Fault::Keys,
            Unsigned::Busy => Fault::Busy,
        }
    }

    pub fn forgotten(&self) -> bool {
        let keys = &self.signing.keys;
        keys.forgotten(self.tenant, self.opener.generation())
    }

    pub fn begin(&self) -> bool {
        self.allowed().is_ok() && self.pause.begin()
    }
}

pub enum Fault {
    Unopened {
        fault: Unsealable,
        generation: u32,
        day: u32,
    },
    Keys,
    Busy,
    Signer(Opener),
    Format(Opener),
    Recipients(Opener),
}

impl Fault {
    pub fn answers(&self, claimed: &[Claimed]) -> Vec<Answered> {
        let (answer, failed) = match self {
            Self::Unopened {
                fault,
                generation,
                day,
            } => (
                Answer::Unopened {
                    fault: *fault,
                    generation: *generation,
                    day: *day,
                },
                None,
            ),
            Self::Keys => (Answer::Later(spread(KEYS_WAIT, claimed)), None),
            Self::Busy => (Answer::Later(spread(SIGNING_AGAIN, claimed)), None),
            Self::Signer(opener) => (Answer::Failed, Some((opener, SIGNER_GONE))),
            Self::Format(opener) => (Answer::Failed, Some((opener, UNSIGNABLE))),
            Self::Recipients(opener) => (Answer::Failed, Some((opener, UNREADABLE))),
        };
        claimed
            .iter()
            .map(|c| Answered {
                recipient: c.recipient,
                answer,
                reply: failed
                    .and_then(|(opener, text)| opener.seal_reply(c.recipient, c.stamp, text).ok())
                    .unwrap_or_default(),
                event: None,
                bounced: None,
            })
            .collect()
    }
}

fn mix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn spread(wait: u64, claimed: &[Claimed]) -> u64 {
    let seed = claimed.first().map_or(0, |c| c.stamp.write);
    wait + mix(seed) % (wait / 2)
}

fn busy_pause(place: &SigningPlace, tries: u64) -> Duration {
    let longer = mix(place.ticket() ^ (tries << 48)) % (3 * BUSY_PAUSE);
    Duration::from_millis(BUSY_PAUSE + longer)
}

pub(crate) struct Signing {
    keys: Rc<dyn Keys>,
    table: Rc<RefCell<Table>>,
    places: SigningPlaces,
    followers: RefCell<Followers>,
    cache: RefCell<Cache>,
    unsigned: Cell<u64>,
}

impl Signing {
    pub(crate) fn new(
        keys: Rc<dyn Keys>,
        table: Rc<RefCell<Table>>,
        places: SigningPlaces,
    ) -> Self {
        Self {
            keys,
            table,
            places,
            followers: RefCell::default(),
            cache: RefCell::new(Cache::default()),
            unsigned: Cell::new(0),
        }
    }

    pub(crate) fn unsigned(&self) -> u64 {
        self.unsigned.get()
    }

    fn count_unsigned(&self) {
        self.unsigned.set(self.unsigned.get() + 1);
    }

    pub(crate) fn cached(&self) -> usize {
        self.cache.borrow().len()
    }

    pub(crate) fn forget(&self, id: MessageId) {
        self.cache.borrow_mut().forget(id);
    }
}

pub struct Outgoing {
    pub stored: Stored,
    opened: Opened,
    signing: Option<Rc<Signing>>,
    wanted: Vec<u32>,
    pause: Pause,
}

impl Outgoing {
    pub(crate) fn new(
        stored: Stored,
        opened: Opened,
        signing: Option<Rc<Signing>>,
        wanted: Vec<u32>,
        pause: Pause,
    ) -> Self {
        Self {
            stored,
            opened,
            signing,
            wanted,
            pause,
        }
    }

    pub async fn open(self) -> Result<Prepared, Fault> {
        let Some(signing) = self.signing else {
            return Err(Fault::Keys);
        };
        let opened = open(
            &signing,
            &self.stored,
            self.opened,
            &self.wanted,
            self.pause,
        )
        .await;
        if matches!(opened, Err(Fault::Format(_))) {
            signing.count_unsigned();
        }
        opened
    }

    pub async fn prepare(self) -> Result<Prepared, Fault> {
        let prepared = self.open().await?;
        match prepared.sign(Turn::First(&|| false)).await {
            Ok(_) => Ok(prepared),
            Err(unsigned) => Err(prepared.fault(unsigned)),
        }
    }
}

type Fields = Rc<[Vec<u8>]>;

#[derive(Default)]
pub(crate) struct Cache {
    signed: BTreeMap<MessageId, (u64, Fields)>,
    order: BTreeMap<u64, MessageId>,
    next: u64,
    bytes: usize,
}

fn size(fields: &[Vec<u8>]) -> usize {
    fields.iter().map(Vec::len).sum()
}

impl Cache {
    fn get(&mut self, id: MessageId) -> Option<Fields> {
        let entry = self.signed.get_mut(&id)?;
        self.order.remove(&entry.0);
        entry.0 = self.next;
        self.order.insert(self.next, id);
        self.next += 1;
        Some(Rc::clone(&entry.1))
    }

    fn put(&mut self, id: MessageId, fields: Fields) {
        self.forget(id);
        self.bytes += size(&fields);
        self.signed.insert(id, (self.next, fields));
        self.order.insert(self.next, id);
        self.next += 1;
        while self.bytes > SIGNED_BYTES {
            let Some((_, old)) = self.order.pop_first() else {
                break;
            };
            if let Some((_, fields)) = self.signed.remove(&old) {
                self.bytes -= size(&fields);
            }
        }
    }

    fn forget(&mut self, id: MessageId) {
        if let Some((sequence, fields)) = self.signed.remove(&id) {
            self.order.remove(&sequence);
            self.bytes -= size(&fields);
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.signed.len()
    }
}

type Told = Result<(), Unsigned>;
type Followers = BTreeMap<(MessageId, bool), Vec<Sender<Told>>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unsigned {
    Gone,
    Signer,
    Format,
    Keys,
    Busy,
}

#[derive(Clone, Copy)]
pub enum Turn<'a> {
    First(&'a dyn Fn() -> bool),
    Connected,
}

impl Turn<'_> {
    fn left(self) -> bool {
        match self {
            Self::First(leave) => leave(),
            Self::Connected => false,
        }
    }
}

struct Leader<'a> {
    signing: &'a Signing,
    line: (MessageId, bool),
}

impl Leader<'_> {
    fn tell(self, told: Told) {
        let followers = self.signing.followers.borrow_mut().remove(&self.line);
        for follower in followers.unwrap_or_default() {
            let _ = follower.send(told);
        }
    }
}

impl Drop for Leader<'_> {
    fn drop(&mut self) {
        self.signing.followers.borrow_mut().remove(&self.line);
    }
}

type Wanted<'a> = (
    MessageId,
    (u32, u32),
    &'a [(u32, DkimAlg)],
    &'a [dkim::Field<'a>],
);

impl Signing {
    fn lead(&self, line: (MessageId, bool)) -> Result<Leader<'_>, Receiver<Told>> {
        match self.followers.borrow_mut().entry(line) {
            Entry::Vacant(free) => {
                free.insert(Vec::new());
                Ok(Leader {
                    signing: self,
                    line,
                })
            }
            Entry::Occupied(mut followers) => {
                let (tell, told) = rt::channel();
                followers.get_mut().push(tell);
                Err(told)
            }
        }
    }

    fn signers(&self, tenant: u32, signatures: &[(u32, DkimAlg)]) -> Result<(), Unsigned> {
        for (key, _) in signatures {
            match signer(&self.table.borrow(), tenant, *key, |_| ()) {
                Ok(()) => {}
                Err(Refusal::Signer) => return Err(Unsigned::Signer),
                Err(_) => return Err(Unsigned::Keys),
            }
        }
        Ok(())
    }

    async fn signatures(
        &self,
        wanted: Wanted<'_>,
        turn: Turn<'_>,
    ) -> Result<Option<Fields>, Unsigned> {
        let line = (wanted.0, matches!(turn, Turn::Connected));
        loop {
            if let Some(signed) = self.cache.borrow_mut().get(wanted.0) {
                return Ok(Some(signed));
            }
            if turn.left() {
                return Ok(None);
            }
            match self.lead(line) {
                Ok(leader) => {
                    let signed = self.sign_all(wanted, turn).await;
                    match &signed {
                        Ok(None) => {}
                        Ok(Some(_)) => leader.tell(Ok(())),
                        Err(unsigned) => leader.tell(Err(*unsigned)),
                    }
                    return signed;
                }
                Err(mut told) => {
                    if let Some(Err(unsigned)) = told.recv().await {
                        return Err(unsigned);
                    }
                }
            }
        }
    }

    async fn sign_all(
        &self,
        (id, owner, signatures, fields): Wanted<'_>,
        turn: Turn<'_>,
    ) -> Result<Option<Fields>, Unsigned> {
        if let Some(places) = self.keys.signing_places() {
            self.places.resize(places);
        }
        let end = rt::now() + SIGNING_WAIT;
        let entered = match turn {
            Turn::First(_) => rt::timeout(SIGNING_WAIT, self.places.enter(owner.0)).await,
            Turn::Connected => {
                rt::timeout(SIGNING_WAIT, self.places.enter_connected(owner.0)).await
            }
        };
        if self.keys.forgotten(owner.0, owner.1) {
            return Err(Unsigned::Gone);
        }
        if let Some(signed) = self.cache.borrow_mut().get(id) {
            return Ok(Some(signed));
        }
        let Ok(place) = entered else {
            self.places.give_up();
            return Err(Unsigned::Busy);
        };
        if turn.left() {
            return Ok(None);
        }
        let mut signed = Vec::with_capacity(signatures.len());
        for (at, (key, _)) in (1..).zip(signatures) {
            let digest = dkim::digest(fields, at).map_err(|_| Unsigned::Format)?;
            let signature = signature(self, owner, *key, digest, (&place, end)).await?;
            signed.push(dkim::signed(fields[at].raw(), &signature).map_err(|_| Unsigned::Format)?);
        }
        let signed: Fields = signed.into();
        self.cache.borrow_mut().put(id, Rc::clone(&signed));
        Ok(Some(signed))
    }
}

async fn signature(
    signing: &Signing,
    (tenant, generation): (u32, u32),
    key: u32,
    digest: [u8; 32],
    (place, end): (&SigningPlace, rt::Instant),
) -> Result<Vec<u8>, Unsigned> {
    let mut tries = 0;
    loop {
        let signature = sign(&signing.table, &*signing.keys, tenant, key, digest).await;
        if signing.keys.forgotten(tenant, generation) {
            return Err(Unsigned::Gone);
        }
        match signature {
            Ok(signature) => return Ok(signature),
            Err(Refusal::Signer) => return Err(Unsigned::Signer),
            Err(Refusal::Busy) if rt::now() < end => {
                tries += 1;
                rt::sleep(busy_pause(place, tries)).await;
            }
            Err(Refusal::Busy) => {
                signing.places.give_up();
                return Err(Unsigned::Busy);
            }
            Err(_) => return Err(Unsigned::Keys),
        }
    }
}

async fn open(
    signing: &Rc<Signing>,
    stored: &Stored,
    read: Opened,
    wanted: &[u32],
    pause: Pause,
) -> Result<Prepared, Fault> {
    let keys = &*signing.keys;
    let unopened = |fault, generation| Fault::Unopened {
        fault,
        generation,
        day: stored.clear.day,
    };
    let generation = Wrap::decode(&read.wrap)
        .map_err(|_| unopened(Unsealable::Bad, 0))?
        .generation;
    let check_forgotten = || {
        if keys.forgotten(stored.tenant, generation) {
            return Err(unopened(Unsealable::Gone, generation));
        }
        Ok(())
    };
    let opener = opener(
        keys,
        stored.tenant,
        generation,
        stored.id,
        &stored.clear,
        &read.wrap,
    )
    .await
    .map_err(|fault| unopened(fault, generation))?
    .searching(keys)
    .await
    .map_err(|fault| unopened(fault, generation))?;
    let (envelope, section) = opener
        .head(&read.head)
        .map_err(|fault| unopened(fault, generation))?;
    let Some(mut envelope) = check(&envelope, &section) else {
        return Err(Fault::Format(opener));
    };
    let recipients = match open_recipients(&opener, &read.slices, stored.clear.recipients, wanted) {
        Ok(recipients) => recipients,
        Err(Some(fault)) => return Err(unopened(fault, generation)),
        Err(None) => return Err(Fault::Recipients(opener)),
    };
    let rewritten = rewrite_sender(signing, stored, generation, &mut envelope, &recipients).await;
    check_forgotten()?;
    rewritten?;
    match signing.signers(stored.tenant, &envelope.signatures) {
        Ok(()) => {}
        Err(Unsigned::Signer) => return Err(Fault::Signer(opener)),
        Err(_) => return Err(Fault::Keys),
    }
    let body = open_body(&signing.keys, stored.tenant, &opener, read.body)
        .map_err(|fault| unopened(fault, generation))?;
    Ok(Prepared {
        envelope,
        recipients,
        section: Cell::new(section),
        header: OnceCell::new(),
        body,
        opener,
        signing: Rc::clone(signing),
        tenant: stored.tenant,
        id: stored.id,
        day: stored.clear.day,
        pause,
        _pins: read.pins,
    })
}

fn open_body(
    keys: &Rc<dyn Keys>,
    tenant: u32,
    opener: &Opener,
    source: Source,
) -> Result<Body, Unsealable> {
    match source {
        Source::Inline(sealed) => opener.inline_body(&sealed).map(Body::Inline),
        Source::Chain(chunks) => Ok(Body::Chain(Plain {
            chunks,
            opener: opener.body_chunks(),
            keys: keys.clone(),
            tenant,
            generation: opener.generation(),
            ahead: None,
            started: false,
        })),
    }
}

async fn rewrite_sender(
    signing: &Signing,
    stored: &Stored,
    generation: u32,
    envelope: &mut Envelope,
    recipients: &[(u32, Recipient)],
) -> Result<(), Fault> {
    let (keys, table, tenant) = (&*signing.keys, &*signing.table, stored.tenant);
    if !envelope.smtp
        && let Some((_, domain)) = envelope.sender.rsplit_once('@')
        && table
            .borrow()
            .return_path(tenant, domain)
            .is_some_and(|record| fits(RETURN_PREFIX, &record.name))
    {
        let tenant_keys = tenant_keys(keys, tenant, generation)
            .await
            .map_err(|_| Fault::Keys)?;
        let ids = keys.ids().ok_or(Fault::Keys)?;
        let ids = Ids::new(&ids).map_err(|_| Fault::Keys)?;
        let public = ids.hide(&stored.id.bytes());
        let recipient = match recipients {
            [(index, _)] => Some(*index),
            _ => None,
        };
        if let Some(sender) = return_sender(
            &table.borrow(),
            &tenant_keys,
            RETURN_PREFIX,
            envelope,
            tenant,
            public,
            recipient,
        ) {
            envelope.sender = sender;
            envelope.ret = Ret::Headers;
        }
    }
    Ok(())
}

pub(crate) async fn expiry_events(
    spool: &Spool,
    keys: &dyn Keys,
    id: MessageId,
    time: u64,
) -> Result<Vec<Event>, u32> {
    let open = spool.open_recipients(id);
    let lost = u32::try_from(open.len()).unwrap_or(u32::MAX);
    if open.is_empty() {
        return Ok(Vec::new());
    }
    let wanted: Vec<u32> = open.iter().map(|(r, _)| *r).collect();
    let stored = spool.stored(id, &wanted).await.map_err(|_| lost)?;
    let read = spool.open_stored(&stored).await.map_err(|_| lost)?;
    let generation = Wrap::decode(&read.wrap).map_err(|_| lost)?.generation;
    let opener = opener(
        keys,
        stored.tenant,
        generation,
        id,
        &stored.clear,
        &read.wrap,
    )
    .await
    .map_err(|_| lost)?
    .searching(keys)
    .await
    .map_err(|_| lost)?;
    let addresses = open_recipients(&opener, &read.slices, stored.clear.recipients, &wanted)
        .map_err(|_| lost)?;
    let mut events = Vec::with_capacity(open.len());
    for ((recipient, state), (_, address)) in open.into_iter().zip(addresses) {
        let Ok(stamp) = spool.stamp(id.shard) else {
            return Err(lost);
        };
        let body = crate::events::Body {
            kind: crate::events::Kind::Expired,
            time,
            address: address.address.into_bytes(),
            reply: Vec::new(),
            attempts: state.attempts,
            class: state.class,
        };
        let written = opener.event(recipient, stamp, &body).map_err(|_| lost)?;
        events.push(Event {
            recipient,
            record: written.record,
            search: written.search,
            stamp,
            carried: 0,
        });
    }
    Ok(events)
}

pub(crate) fn open_recipients(
    opener: &Opener,
    sealed: &[(u32, Vec<u8>)],
    total: u32,
    wanted: &[u32],
) -> Result<Vec<(u32, Recipient)>, Option<Unsealable>> {
    let mut slices = BTreeMap::new();
    for (n, sealed) in sealed {
        let plain = opener.slice(*n, sealed).map_err(Some)?;
        let size = total.saturating_sub(n.saturating_mul(SLICE)).min(SLICE);
        let list = decode_slice(&plain).ok_or(None)?;
        if list.len() != usize::try_from(size).map_err(|_| None)? {
            return Err(None);
        }
        slices.insert(*n, list);
    }
    wanted
        .iter()
        .map(|&r| {
            let list = slices.get(&(r / SLICE)).ok_or(None)?;
            let at = usize::try_from(r % SLICE).map_err(|_| None)?;
            list.get(at)
                .map(|recipient| (r, recipient.clone()))
                .ok_or(None)
        })
        .collect()
}

fn check(envelope: &[u8], section: &[u8]) -> Option<Envelope> {
    let envelope = Envelope::decode(envelope)?;
    let fields = dkim::parse(section).ok()?;
    let count = envelope.signatures.len();
    if count == 0 || fields.len() <= count || !fields[0].is("received") {
        return None;
    }
    let mut hash: Option<Vec<u8>> = None;
    for (field, (_, alg)) in fields[1..=count].iter().zip(&envelope.signatures) {
        let bh: Vec<u8> = dkim::pending(field, *alg)
            .ok()?
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        if *hash.get_or_insert_with(|| bh.clone()) != bh {
            return None;
        }
    }
    Some(envelope)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(key: u64) -> MessageId {
        MessageId {
            node: 1,
            shard: 0,
            key,
        }
    }

    fn fields(len: usize) -> Fields {
        vec![vec![0u8; len]].into()
    }

    #[test]
    fn the_cache_keeps_its_byte_limit() {
        let mut cache = Cache::default();
        let len = SIGNED_BYTES / 4;
        for key in 0..8 {
            cache.put(id(key), fields(len));
            assert!(cache.bytes <= SIGNED_BYTES);
        }
        assert_eq!(cache.len(), 4);
        assert!(cache.get(id(3)).is_none());
        assert!(cache.get(id(4)).is_some());
    }

    #[test]
    fn a_hit_moves_the_entry_last() {
        let mut cache = Cache::default();
        let len = SIGNED_BYTES / 4;
        for key in 0..4 {
            cache.put(id(key), fields(len));
        }
        assert!(cache.get(id(0)).is_some());
        cache.put(id(4), fields(len));
        assert!(cache.get(id(0)).is_some());
        assert!(cache.get(id(1)).is_none());
    }

    #[test]
    fn forget_and_replace_keep_the_byte_count() {
        let mut cache = Cache::default();
        cache.put(id(0), fields(100));
        cache.put(id(1), fields(50));
        cache.put(id(0), fields(30));
        assert_eq!(cache.bytes, 80);
        cache.forget(id(1));
        cache.forget(id(7));
        assert_eq!((cache.bytes, cache.len()), (30, 1));
        assert_eq!(cache.order.len(), 1);
        cache.forget(id(0));
        assert_eq!((cache.bytes, cache.len(), cache.order.len()), (0, 0, 0));
    }

    #[test]
    fn an_entry_over_the_limit_is_not_kept() {
        let mut cache = Cache::default();
        cache.put(id(0), fields(10));
        cache.put(id(1), fields(SIGNED_BYTES + 1));
        assert_eq!((cache.bytes, cache.len()), (0, 0));
    }
}
