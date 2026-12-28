use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read};

use control::{Object, Update};
use crypto::{Code, LOCKED, Lock, Mac, Plain};
use sched::Raw;

pub const HEAD: usize = 64;

const MAGIC: [u8; 4] = *b"bkpf";
const VERSION: u8 = 1;
const MAC: usize = 32;
const PREFIX: usize = 5;
const MAX_BOX: usize = 1 << 20;
const CHUNK: usize = 128 * 1024;
const NUMBERS: usize = 28;
const RAW: usize = 2 + 20 + 21 + 2;
const DELETED: usize = 8;
const ACCESS: usize = 36;
pub(crate) const RAW_PAGE: usize = 200;
const _: () = assert!(RAW_PAGE * (RAW + 4096) + LOCKED <= MAX_BOX);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Backup,
    Records,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Backup => "backup",
            Self::Records => "records",
        }
    }

    fn code(self) -> u8 {
        match self {
            Self::Backup => 1,
            Self::Records => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub kind: Kind,
    pub installation: u64,
    pub lock: [u8; 8],
    pub time: u64,
    pub node: u32,
    pub shards: u32,
}

impl Head {
    fn encode(&self) -> [u8; HEAD] {
        let mut out = [0; HEAD];
        out[..4].copy_from_slice(&MAGIC);
        out[4] = VERSION;
        out[5] = self.kind.code();
        out[8..16].copy_from_slice(&self.installation.to_le_bytes());
        out[16..24].copy_from_slice(&self.lock);
        out[24..32].copy_from_slice(&self.time.to_le_bytes());
        out[32..36].copy_from_slice(&self.node.to_le_bytes());
        out[36..40].copy_from_slice(&self.shards.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; HEAD] = bytes.first_chunk()?;
        let kind = [Kind::Backup, Kind::Records]
            .into_iter()
            .find(|kind| kind.code() == bytes[5])?;
        let head = Self {
            kind,
            installation: u64_at(bytes, 8)?,
            lock: *bytes[16..].first_chunk()?,
            time: u64_at(bytes, 24)?,
            node: u32_at(bytes, 32)?,
            shards: u32_at(bytes, 36)?,
        };
        (head.encode() == *bytes).then_some(head)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    Numbers,
    Objects,
    Suppressions,
    Keys,
    Deleted,
    Access,
}

impl Part {
    const ALL: [Self; 6] = [
        Self::Numbers,
        Self::Objects,
        Self::Suppressions,
        Self::Keys,
        Self::Deleted,
        Self::Access,
    ];

    fn code(self) -> u8 {
        match self {
            Self::Numbers => 1,
            Self::Objects => 2,
            Self::Suppressions => 3,
            Self::Keys => 4,
            Self::Deleted => 5,
            Self::Access => 6,
        }
    }

    fn label(self) -> &'static [u8] {
        match self {
            Self::Numbers => b"numbers",
            Self::Objects => b"objects",
            Self::Suppressions => b"suppressions",
            Self::Keys => b"keys",
            Self::Deleted => b"deleted",
            Self::Access => b"access",
        }
    }

    pub fn open(self, code: &Code, sealed: &[u8]) -> Result<Plain, Unusable> {
        code.open(self.label(), sealed)
            .map_err(|_| Unusable::Changed)
    }
}

pub struct Sealer {
    lock: Lock,
    mac: Mac,
    out: Vec<u8>,
}

impl Sealer {
    pub fn new(head: &Head, lock: Lock) -> Self {
        let mut sealer = Self {
            mac: lock.mac(),
            lock,
            out: Vec::new(),
        };
        sealer.push(&head.encode());
        sealer
    }

    fn push(&mut self, bytes: &[u8]) {
        self.mac.update(bytes);
        self.out.extend_from_slice(bytes);
    }

    pub fn part(&mut self, part: Part, clear: &[u8]) -> Result<(), crypto::Error> {
        let sealed = self.lock.seal(part.label(), clear)?;
        self.sealed(part, &sealed)
    }

    pub fn sealed(&mut self, part: Part, sealed: &[u8]) -> Result<(), crypto::Error> {
        let len = u32::try_from(sealed.len())
            .ok()
            .filter(|_| sealed.len() <= MAX_BOX)
            .ok_or(crypto::Error::Format("backup part"))?;
        self.push(&len.to_le_bytes());
        self.push(&[part.code()]);
        self.push(sealed);
        Ok(())
    }

    pub fn waiting(&self) -> usize {
        self.out.len()
    }

    pub fn take(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }

    pub fn finish(self) -> Vec<u8> {
        let mut out = self.out;
        out.extend_from_slice(&self.mac.finish());
        out
    }
}

#[derive(Debug)]
pub enum Unusable {
    Io(io::Error),
    Format,
    Code,
    Changed,
}

impl fmt::Display for Unusable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Format => write!(f, "not a backup file of this version"),
            Self::Code => write!(f, "made for another recovery code"),
            Self::Changed => write!(f, "changed or incomplete"),
        }
    }
}

fn filled(read: &mut impl Read, buf: &mut [u8]) -> Result<(), Unusable> {
    read.read_exact(buf).map_err(|e| match e.kind() {
        io::ErrorKind::UnexpectedEof => Unusable::Changed,
        _ => Unusable::Io(e),
    })
}

pub struct Parts<R> {
    read: R,
    left: u64,
    mac: Option<Mac>,
}

impl<R: Read> Parts<R> {
    pub fn open(mut read: R, len: u64, kind: Kind, lock: &Lock) -> Result<(Head, Self), Unusable> {
        if len < HEAD as u64 {
            return Err(Unusable::Format);
        }
        let mut bytes = [0; HEAD];
        filled(&mut read, &mut bytes)?;
        let head = Head::decode(&bytes)
            .filter(|head| head.kind == kind)
            .ok_or(Unusable::Format)?;
        if head.lock != lock.id() {
            return Err(Unusable::Code);
        }
        let left = (len - HEAD as u64)
            .checked_sub(MAC as u64)
            .ok_or(Unusable::Changed)?;
        let mut mac = lock.mac();
        mac.update(&bytes);
        let mac = Some(mac);
        Ok((head, Self { read, left, mac }))
    }

    pub fn part(&mut self) -> Result<Option<(Part, Vec<u8>)>, Unusable> {
        let Some(mac) = &mut self.mac else {
            return Ok(None);
        };
        if self.left == 0 {
            let mut expected = [0; MAC];
            filled(&mut self.read, &mut expected)?;
            let mac = self.mac.take().ok_or(Unusable::Changed)?;
            return if mac.matches(&expected) {
                Ok(None)
            } else {
                Err(Unusable::Changed)
            };
        }
        let mut prefix = [0; PREFIX];
        let left = self
            .left
            .checked_sub(PREFIX as u64)
            .ok_or(Unusable::Changed)?;
        filled(&mut self.read, &mut prefix)?;
        mac.update(&prefix);
        let len = u32_at(&prefix, 0).ok_or(Unusable::Changed)?;
        let part = Part::ALL.into_iter().find(|part| part.code() == prefix[4]);
        let part = part.ok_or(Unusable::Changed)?;
        if len as usize > MAX_BOX {
            return Err(Unusable::Changed);
        }
        self.left = left.checked_sub(len.into()).ok_or(Unusable::Changed)?;
        let mut sealed = vec![0; len as usize];
        filled(&mut self.read, &mut sealed)?;
        mac.update(&sealed);
        Ok(Some((part, sealed)))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Numbers {
    pub sequence: u64,
    pub boot: u32,
    pub dkim_next: u32,
    pub access_next: u32,
    pub domain_next: u32,
    pub hook_next: u32,
}

impl Numbers {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(NUMBERS);
        out.extend_from_slice(&self.sequence.to_le_bytes());
        for number in [
            self.boot,
            self.dkim_next,
            self.access_next,
            self.domain_next,
            self.hook_next,
        ] {
            out.extend_from_slice(&number.to_le_bytes());
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        (bytes.len() == NUMBERS).then_some(())?;
        Some(Self {
            sequence: u64_at(bytes, 0)?,
            boot: u32_at(bytes, 8)?,
            dkim_next: u32_at(bytes, 12)?,
            access_next: u32_at(bytes, 16)?,
            domain_next: u32_at(bytes, 20)?,
            hook_next: u32_at(bytes, 24)?,
        })
    }
}

pub fn encode_objects(objects: Vec<Object>) -> Vec<Vec<u8>> {
    let mut chunks = Vec::new();
    let mut chunk = Vec::new();
    for object in objects {
        let update = Update { version: 0, object };
        for bytes in [update.encode(), update.secret()] {
            let len = u16::try_from(bytes.len()).expect("control records are small");
            chunk.extend_from_slice(&len.to_le_bytes());
            chunk.extend_from_slice(&bytes);
        }
        if chunk.len() >= CHUNK {
            chunks.push(std::mem::take(&mut chunk));
        }
    }
    chunks.extend((!chunk.is_empty()).then_some(chunk));
    chunks
}

pub fn decode_objects(mut bytes: &[u8]) -> Option<Vec<Object>> {
    let mut objects = Vec::new();
    while !bytes.is_empty() {
        let clear = field(&mut bytes)?;
        let secret = field(&mut bytes)?;
        objects.push(Update::decode_sealed(clear, secret)?.object);
    }
    Some(objects)
}

pub fn encode_suppressions(page: &[Raw]) -> Vec<u8> {
    let mut out = Vec::new();
    for raw in page {
        out.extend_from_slice(&raw.shard.to_le_bytes());
        out.extend_from_slice(&raw.key);
        out.extend_from_slice(&raw.value);
        let len = u16::try_from(raw.payload.len()).expect("payloads fit a block");
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&raw.payload);
    }
    out
}

pub fn decode_suppressions(mut bytes: &[u8]) -> Option<Vec<Raw>> {
    let mut page = Vec::new();
    while !bytes.is_empty() {
        let (shard, rest) = bytes.split_first_chunk::<2>()?;
        let (key, rest) = rest.split_first_chunk::<20>()?;
        let (value, rest) = rest.split_first_chunk::<21>()?;
        bytes = rest;
        page.push(Raw {
            shard: u16::from_le_bytes(*shard),
            key: *key,
            value: value.to_vec(),
            payload: field(&mut bytes)?.to_vec(),
        });
    }
    Some(page)
}

fn field<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, rest) = bytes.split_first_chunk::<2>()?;
    let (field, rest) = rest.split_at_checked(u16::from_le_bytes(*len).into())?;
    *bytes = rest;
    Some(field)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Records {
    pub deleted: BTreeMap<u32, u32>,
    pub access: BTreeMap<u32, [u8; 32]>,
}

impl Records {
    pub fn encode(&self) -> Vec<(Part, Vec<u8>)> {
        let deleted: Vec<u8> = (self.deleted.iter())
            .flat_map(|(tenant, generation)| [tenant.to_le_bytes(), generation.to_le_bytes()])
            .flatten()
            .collect();
        let access: Vec<u8> = (self.access.iter())
            .flat_map(|(id, hash)| id.to_le_bytes().into_iter().chain(*hash))
            .collect();
        let deleted = deleted.chunks(CHUNK / DELETED * DELETED);
        let access = access.chunks(CHUNK / ACCESS * ACCESS);
        (deleted.map(|chunk| (Part::Deleted, chunk.to_vec())))
            .chain(access.map(|chunk| (Part::Access, chunk.to_vec())))
            .collect()
    }

    pub fn add(&mut self, part: Part, bytes: &[u8]) -> Option<()> {
        match part {
            Part::Deleted => {
                let (entries, rest) = bytes.as_chunks::<DELETED>();
                rest.is_empty().then_some(())?;
                for entry in entries {
                    self.deleted.insert(u32_at(entry, 0)?, u32_at(entry, 4)?);
                }
            }
            Part::Access => {
                let (entries, rest) = bytes.as_chunks::<ACCESS>();
                rest.is_empty().then_some(())?;
                for entry in entries {
                    self.access
                        .insert(u32_at(entry, 0)?, *entry[4..].first_chunk()?);
                }
            }
            _ => return None,
        }
        Some(())
    }
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    bytes
        .get(at..)?
        .first_chunk()
        .map(|b| u32::from_le_bytes(*b))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    bytes
        .get(at..)?
        .first_chunk()
        .map(|b| u64::from_le_bytes(*b))
}
