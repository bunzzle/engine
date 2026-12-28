use std::net::{IpAddr, Ipv6Addr};

use crypto::DkimAlg;

use crate::access::Scopes;
use crate::error::Error;
use crate::queue::{Label, MAX_DOMAIN, domain_ok};

pub const KIND_TENANT: u8 = 1;
pub const KIND_POOL: u8 = 2;
pub const KIND_QUEUE: u8 = 3;
pub const KIND_NODE: u8 = 4;
pub const KIND_DKIM: u8 = 5;
pub const KIND_ACCESS: u8 = 6;
pub const KIND_DOMAIN: u8 = 7;
pub const KIND_FLOOR: u8 = 8;
pub const KIND_STS: u8 = 9;
pub const KIND_RPT: u8 = 10;
pub const KIND_HOOK: u8 = 11;
pub const KIND_CURSOR: u8 = 12;
pub const SYSTEM: u32 = 0;
pub const MAX_POOLS: usize = 16;
pub const MAX_ADDRESSES: usize = 64;
pub const MAX_SELECTOR: usize = 63;
pub const MAX_PUBLIC: usize = 1024;
pub const MAX_BLOB: usize = 3072;
pub const MAX_URL: usize = 2048;
pub const ALL_EVENTS: u8 = 0xff;
const OLD_ALL_EVENTS: u8 = 0x3f;

const FORMAT: u8 = 1;
const HEAD: usize = 16;
const TENANT: usize = 32;
const POOL: usize = 4;
const ADDRESS: usize = 20;
const DKIM: usize = 16;
const DKIM_SECRET: usize = 4;
const ACCESS: usize = 48;
const DOMAIN: usize = 24;
const HOOK: usize = 24;
const DOMAINKEY: &str = "._domainkey.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Active,
    Suspended,
    Deleting,
    Deleted,
}

impl State {
    pub fn deleted(self) -> bool {
        matches!(self, Self::Deleting | Self::Deleted)
    }

    fn code(self) -> u8 {
        match self {
            Self::Active => 1,
            Self::Suspended => 2,
            Self::Deleting => 3,
            Self::Deleted => 4,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Active),
            2 => Some(Self::Suspended),
            3 => Some(Self::Deleting),
            4 => Some(Self::Deleted),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Limits {
    pub rate: u32,
    pub burst: u32,
    pub connections: u32,
    pub queued: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tenant {
    pub id: u32,
    pub generation: u32,
    pub state: State,
    pub default_pool: u32,
    pub pools: Vec<u32>,
    pub limits: Limits,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pool {
    pub id: u32,
    pub addresses: Vec<(IpAddr, u16)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dkim {
    pub id: u32,
    pub tenant: u32,
    pub generation: u32,
    pub alg: DkimAlg,
    pub domain: Box<str>,
    pub selector: Box<str>,
    pub public: Vec<u8>,
    pub blob: Vec<u8>,
}

impl Dkim {
    pub fn check_name(domain: &str, selector: &str) -> Result<(), Error> {
        if !domain_ok(domain) {
            return Err(Error::Invalid("domain"));
        }
        if !domain_ok(selector)
            || selector.len() > MAX_SELECTOR
            || selector.len() + DOMAINKEY.len() + domain.len() > MAX_DOMAIN
        {
            return Err(Error::Invalid("selector"));
        }
        Ok(())
    }

    pub fn name(&self) -> String {
        format!("{}{DOMAINKEY}{}", self.selector, self.domain)
    }

    pub fn txt(&self) -> String {
        let k = match self.alg {
            DkimAlg::RsaSha256 => "rsa",
            DkimAlg::Ed25519Sha256 => "ed25519",
        };
        format!("v=DKIM1; k={k}; p={}", dkim::base64::encode(&self.public))
    }

    fn check(&self) -> Result<(), Error> {
        if self.tenant == SYSTEM {
            return Err(Error::Invalid("tenant id"));
        }
        Self::check_name(&self.domain, &self.selector)?;
        let public_ok = match self.alg {
            DkimAlg::Ed25519Sha256 => self.public.len() == 32,
            DkimAlg::RsaSha256 => !self.public.is_empty() && self.public.len() <= MAX_PUBLIC,
        };
        if !public_ok {
            return Err(Error::Invalid("public key"));
        }
        if self.blob.is_empty() || self.blob.len() > MAX_BLOB {
            return Err(Error::Invalid("blob"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Access {
    pub id: u32,
    pub tenant: u32,
    pub generation: u32,
    pub scopes: Scopes,
    pub pool: u32,
    pub hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verification {
    Unverified,
    Verified,
}

impl Verification {
    fn code(self) -> u8 {
        match self {
            Self::Unverified => 1,
            Self::Verified => 2,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Unverified),
            2 => Some(Self::Verified),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Domain {
    pub id: u32,
    pub tenant: u32,
    pub generation: u32,
    pub state: Verification,
    pub return_path: bool,
    pub rsa: u32,
    pub ed25519: u32,
    pub name: Box<str>,
}

impl Domain {
    pub fn covers(&self, domain: &str) -> bool {
        let Some(at) = domain.len().checked_sub(self.name.len()) else {
            return false;
        };
        let domain = domain.as_bytes();
        domain[at..].eq_ignore_ascii_case(self.name.as_bytes())
            && (at == 0 || domain[at - 1] == b'.')
    }

    pub fn names(&self, key: u32) -> bool {
        key != 0 && (self.rsa == key || self.ed25519 == key)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookState {
    Active,
    Paused,
    Gone,
    Failing,
}

impl HookState {
    fn code(self) -> u8 {
        match self {
            Self::Active => 1,
            Self::Paused => 2,
            Self::Gone => 3,
            Self::Failing => 4,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Active),
            2 => Some(Self::Paused),
            3 => Some(Self::Gone),
            4 => Some(Self::Failing),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hook {
    pub id: u32,
    pub tenant: u32,
    pub generation: u32,
    pub state: HookState,
    pub events: u8,
    pub version: u8,
    pub previous_until: u64,
    pub url: Box<str>,
}

impl Hook {
    pub fn wants(&self, kind: u8) -> bool {
        kind < 8 && self.events & (1 << kind) != 0
    }
}

pub fn hook_url_ok(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let authority = &rest[..rest.find(['/', '?']).unwrap_or(rest.len())];
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    let port_ok = port.is_none_or(|port| {
        !port.starts_with('0') && port.parse::<u16>().is_ok_and(|port| port > 0)
    });
    let numeric = host
        .rsplit('.')
        .next()
        .is_some_and(|label| label.bytes().all(|b| b.is_ascii_digit()));
    url.len() <= MAX_URL
        && url.bytes().all(|b| b.is_ascii_graphic() && b != b'#')
        && port_ok
        && domain_ok(host)
        && host.contains('.')
        && !numeric
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Object {
    Tenant(Tenant),
    Pool(Pool),
    Dkim(Dkim),
    Access(Access),
    Domain(Domain),
    Hook(Hook),
}

impl Object {
    pub fn kind(&self) -> u8 {
        match self {
            Self::Tenant(_) => KIND_TENANT,
            Self::Pool(_) => KIND_POOL,
            Self::Dkim(_) => KIND_DKIM,
            Self::Access(_) => KIND_ACCESS,
            Self::Domain(_) => KIND_DOMAIN,
            Self::Hook(_) => KIND_HOOK,
        }
    }

    pub fn id(&self) -> u32 {
        match self {
            Self::Tenant(t) => t.id,
            Self::Pool(p) => p.id,
            Self::Dkim(d) => d.id,
            Self::Access(a) => a.id,
            Self::Domain(d) => d.id,
            Self::Hook(h) => h.id,
        }
    }

    pub fn tenant(&self) -> u32 {
        match self {
            Self::Tenant(t) => t.id,
            Self::Pool(_) => SYSTEM,
            Self::Dkim(d) => d.tenant,
            Self::Access(a) => a.tenant,
            Self::Domain(d) => d.tenant,
            Self::Hook(h) => h.tenant,
        }
    }

    pub fn owner(&self) -> Option<(u32, u32)> {
        match self {
            Self::Tenant(_) | Self::Pool(_) => None,
            Self::Dkim(d) => Some((d.tenant, d.generation)),
            Self::Access(a) => Some((a.tenant, a.generation)),
            Self::Domain(d) => Some((d.tenant, d.generation)),
            Self::Hook(h) => Some((h.tenant, h.generation)),
        }
    }

    pub fn sealed(&self) -> Option<Label> {
        match self {
            Self::Dkim(d) => Some(Label {
                tenant: d.tenant,
                generation: d.generation,
                kind: KIND_DKIM,
                id: d.id,
                hash: None,
            }),
            Self::Domain(d) => Some(Label {
                tenant: d.tenant,
                generation: d.generation,
                kind: KIND_DOMAIN,
                id: d.id,
                hash: None,
            }),
            Self::Hook(h) => Some(Label {
                tenant: h.tenant,
                generation: h.generation,
                kind: KIND_HOOK,
                id: h.id,
                hash: None,
            }),
            Self::Tenant(_) | Self::Pool(_) | Self::Access(_) => None,
        }
    }

    pub fn check(&self) -> Result<(), Error> {
        match self {
            Self::Tenant(t) => {
                if t.id == SYSTEM {
                    return Err(Error::Invalid("tenant id"));
                }
                if t.pools.is_empty() || t.pools.len() > MAX_POOLS {
                    return Err(Error::Invalid("pools"));
                }
                let mut sorted = t.pools.clone();
                sorted.sort_unstable();
                sorted.dedup();
                if sorted.len() != t.pools.len() {
                    return Err(Error::Invalid("pools"));
                }
                if !t.pools.contains(&t.default_pool) {
                    return Err(Error::Invalid("default pool"));
                }
            }
            Self::Pool(p) => {
                if p.addresses.len() > MAX_ADDRESSES || p.addresses.iter().any(|a| a.1 == 0) {
                    return Err(Error::Invalid("addresses"));
                }
            }
            Self::Dkim(d) => d.check()?,
            Self::Access(a) => {
                if a.id == 0 {
                    return Err(Error::Invalid("access id"));
                }
                if a.tenant == SYSTEM {
                    return Err(Error::Invalid("tenant id"));
                }
                if a.scopes == Scopes::default() || a.scopes.hooks && a.pool != 0 {
                    return Err(Error::Invalid("scopes"));
                }
            }
            Self::Domain(d) => {
                if d.id == 0 {
                    return Err(Error::Invalid("domain id"));
                }
                if d.tenant == SYSTEM {
                    return Err(Error::Invalid("tenant id"));
                }
                if !domain_ok(&d.name) {
                    return Err(Error::Invalid("domain"));
                }
                if d.rsa != 0 && d.rsa == d.ed25519 {
                    return Err(Error::Invalid("dkim keys"));
                }
                if d.return_path && d.state != Verification::Verified {
                    return Err(Error::Invalid("return path"));
                }
            }
            Self::Hook(h) => {
                if h.id == 0 {
                    return Err(Error::Invalid("hook id"));
                }
                if h.tenant == SYSTEM {
                    return Err(Error::Invalid("tenant id"));
                }
                if h.events == 0 {
                    return Err(Error::Invalid("events"));
                }
                if (h.version == 0 && h.state != HookState::Paused)
                    || (h.previous_until != 0 && h.version < 2)
                {
                    return Err(Error::Invalid("secret version"));
                }
                if !hook_url_ok(&h.url) {
                    return Err(Error::Invalid("url"));
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Update {
    pub version: u64,
    pub object: Object,
}

impl Update {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![0; HEAD];
        out[0] = FORMAT;
        out[1] = self.object.kind();
        out[4..8].copy_from_slice(&self.object.id().to_le_bytes());
        out[8..16].copy_from_slice(&self.version.to_le_bytes());
        match &self.object {
            Object::Tenant(t) => {
                let mut body = [0; TENANT];
                body[0..4].copy_from_slice(&t.generation.to_le_bytes());
                body[4] = t.state.code();
                body[5] = u8::try_from(t.pools.len()).expect("pools checked");
                body[8..12].copy_from_slice(&t.default_pool.to_le_bytes());
                body[12..16].copy_from_slice(&t.limits.rate.to_le_bytes());
                body[16..20].copy_from_slice(&t.limits.burst.to_le_bytes());
                body[20..24].copy_from_slice(&t.limits.connections.to_le_bytes());
                body[24..32].copy_from_slice(&t.limits.queued.to_le_bytes());
                out.extend_from_slice(&body);
                for pool in &t.pools {
                    out.extend_from_slice(&pool.to_le_bytes());
                }
            }
            Object::Pool(p) => {
                let count = u16::try_from(p.addresses.len()).expect("addresses checked");
                out.extend_from_slice(&count.to_le_bytes());
                out.extend_from_slice(&[0; POOL - 2]);
                for (ip, weight) in &p.addresses {
                    let v6 = match ip {
                        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                        IpAddr::V6(v6) => *v6,
                    };
                    out.extend_from_slice(&v6.octets());
                    out.extend_from_slice(&weight.to_le_bytes());
                    out.extend_from_slice(&[0; ADDRESS - 18]);
                }
            }
            Object::Dkim(d) => {
                let mut body = [0; DKIM];
                body[0..4].copy_from_slice(&d.generation.to_le_bytes());
                body[4] = d.alg.code();
                let blob = u16::try_from(d.blob.len()).expect("blob checked");
                body[8..10].copy_from_slice(&blob.to_le_bytes());
                body[12..16].copy_from_slice(&d.tenant.to_le_bytes());
                out.extend_from_slice(&body);
                out.extend_from_slice(&d.blob);
            }
            Object::Access(a) => {
                let mut body = [0; ACCESS];
                body[0..4].copy_from_slice(&a.generation.to_le_bytes());
                body[4] = a.scopes.code();
                body[8..12].copy_from_slice(&a.pool.to_le_bytes());
                body[12..16].copy_from_slice(&a.tenant.to_le_bytes());
                body[16..48].copy_from_slice(&a.hash);
                out.extend_from_slice(&body);
            }
            Object::Domain(d) => {
                let mut body = [0; DOMAIN];
                body[0..4].copy_from_slice(&d.generation.to_le_bytes());
                body[4] = d.state.code();
                body[5] = u8::from(d.return_path);
                body[8..12].copy_from_slice(&d.rsa.to_le_bytes());
                body[12..16].copy_from_slice(&d.tenant.to_le_bytes());
                body[16..20].copy_from_slice(&d.ed25519.to_le_bytes());
                out.extend_from_slice(&body);
            }
            Object::Hook(h) => {
                let mut body = [0; HOOK];
                body[0..4].copy_from_slice(&h.generation.to_le_bytes());
                body[4] = h.state.code();
                body[5] = h.events;
                body[6] = h.version;
                body[7] = u8::from(h.events == OLD_ALL_EVENTS);
                body[12..16].copy_from_slice(&h.tenant.to_le_bytes());
                body[16..24].copy_from_slice(&h.previous_until.to_le_bytes());
                out.extend_from_slice(&body);
            }
        }
        out
    }

    pub fn secret(&self) -> Vec<u8> {
        match &self.object {
            Object::Tenant(_) | Object::Pool(_) | Object::Access(_) => Vec::new(),
            Object::Domain(d) => d.name.as_bytes().to_vec(),
            Object::Hook(h) => h.url.as_bytes().to_vec(),
            Object::Dkim(d) => {
                let mut out = vec![0; DKIM_SECRET];
                out[0] = u8::try_from(d.domain.len()).expect("domain checked");
                out[1] = u8::try_from(d.selector.len()).expect("selector checked");
                let public = u16::try_from(d.public.len()).expect("public key checked");
                out[2..4].copy_from_slice(&public.to_le_bytes());
                out.extend_from_slice(d.domain.as_bytes());
                out.extend_from_slice(d.selector.as_bytes());
                out.extend_from_slice(&d.public);
                out
            }
        }
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        Self::decode_sealed(bytes, &[])
    }

    pub fn decode_sealed(clear: &[u8], secret: &[u8]) -> Option<Self> {
        let (kind, id, version) = peek(clear)?;
        let rest = &clear[HEAD..];
        let object = match kind {
            KIND_TENANT if secret.is_empty() => Object::Tenant(tenant(id, rest)?),
            KIND_POOL if secret.is_empty() => Object::Pool(pool(id, rest)?),
            KIND_DKIM => Object::Dkim(dkim(id, rest, secret)?),
            KIND_ACCESS if secret.is_empty() => Object::Access(access(id, rest)?),
            KIND_DOMAIN => Object::Domain(domain(id, rest, secret)?),
            KIND_HOOK => Object::Hook(hook(id, rest, secret)?),
            _ => return None,
        };
        object.check().ok()?;
        Some(Self { version, object })
    }
}

pub(crate) fn peek(clear: &[u8]) -> Option<(u8, u32, u64)> {
    let head = clear.get(..HEAD)?;
    if head[0] != FORMAT || head[2..4] != [0, 0] {
        return None;
    }
    let id = u32::from_le_bytes(head[4..8].try_into().ok()?);
    let version = u64::from_le_bytes(head[8..16].try_into().ok()?);
    Some((head[1], id, version))
}

pub(crate) fn sealed_label(clear: &[u8]) -> Option<Label> {
    let (kind, id, _) = peek(clear)?;
    let body = clear
        .get(HEAD..HEAD + DKIM)
        .filter(|_| matches!(kind, KIND_DKIM | KIND_DOMAIN | KIND_HOOK))?;
    Some(Label {
        tenant: u32_at(body, 12)?,
        generation: u32_at(body, 0)?,
        kind,
        id,
        hash: None,
    })
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn tenant(id: u32, rest: &[u8]) -> Option<Tenant> {
    let body = rest.get(..TENANT)?;
    if body[6..8] != [0, 0] {
        return None;
    }
    let count = usize::from(body[5]);
    let list = &rest[TENANT..];
    if list.len() != count * 4 {
        return None;
    }
    let pools = (0..count)
        .map(|i| u32_at(list, i * 4))
        .collect::<Option<_>>()?;
    Some(Tenant {
        id,
        generation: u32_at(body, 0)?,
        state: State::from_code(body[4])?,
        default_pool: u32_at(body, 8)?,
        pools,
        limits: Limits {
            rate: u32_at(body, 12)?,
            burst: u32_at(body, 16)?,
            connections: u32_at(body, 20)?,
            queued: u64::from_le_bytes(body[24..32].try_into().ok()?),
        },
    })
}

fn pool(id: u32, rest: &[u8]) -> Option<Pool> {
    let head = rest.get(..POOL)?;
    if head[2..4] != [0, 0] {
        return None;
    }
    let count = usize::from(u16::from_le_bytes(head[0..2].try_into().ok()?));
    let list = &rest[POOL..];
    if list.len() != count * ADDRESS {
        return None;
    }
    let addresses = list
        .as_chunks::<ADDRESS>()
        .0
        .iter()
        .map(|entry| {
            if entry[18..] != [0, 0] {
                return None;
            }
            let octets: [u8; 16] = entry[..16].try_into().ok()?;
            let weight = u16::from_le_bytes(entry[16..18].try_into().ok()?);
            Some((Ipv6Addr::from(octets).to_canonical(), weight))
        })
        .collect::<Option<_>>()?;
    Some(Pool { id, addresses })
}

fn dkim(id: u32, rest: &[u8], secret: &[u8]) -> Option<Dkim> {
    let body = rest.get(..DKIM)?;
    if body[5..8] != [0; 3] || body[10..12] != [0, 0] {
        return None;
    }
    let blob = &rest[DKIM..];
    if blob.len() != usize::from(u16::from_le_bytes(body[8..10].try_into().ok()?)) {
        return None;
    }
    let fixed = secret.get(..DKIM_SECRET)?;
    let lengths = [
        usize::from(fixed[0]),
        usize::from(fixed[1]),
        usize::from(u16::from_le_bytes(fixed[2..4].try_into().ok()?)),
    ];
    let mut list = &secret[DKIM_SECRET..];
    if list.len() != lengths.iter().sum::<usize>() {
        return None;
    }
    let [domain, selector, public] = lengths.map(|length| {
        let (part, next) = list.split_at(length);
        list = next;
        part
    });
    Some(Dkim {
        id,
        tenant: u32_at(body, 12)?,
        generation: u32_at(body, 0)?,
        alg: DkimAlg::from_code(body[4])?,
        domain: str::from_utf8(domain).ok()?.into(),
        selector: str::from_utf8(selector).ok()?.into(),
        public: public.to_vec(),
        blob: blob.to_vec(),
    })
}

fn access(id: u32, rest: &[u8]) -> Option<Access> {
    if rest.len() != ACCESS || rest[5..8] != [0; 3] {
        return None;
    }
    Some(Access {
        id,
        tenant: u32_at(rest, 12)?,
        generation: u32_at(rest, 0)?,
        scopes: Scopes::from_code(rest[4])?,
        pool: u32_at(rest, 8)?,
        hash: rest[16..48].try_into().ok()?,
    })
}

fn domain(id: u32, rest: &[u8], secret: &[u8]) -> Option<Domain> {
    if rest.len() != DOMAIN || rest[6..8] != [0; 2] || rest[20..24] != [0; 4] {
        return None;
    }
    Some(Domain {
        id,
        tenant: u32_at(rest, 12)?,
        generation: u32_at(rest, 0)?,
        state: Verification::from_code(rest[4])?,
        return_path: match rest[5] {
            0 => false,
            1 => true,
            _ => return None,
        },
        rsa: u32_at(rest, 8)?,
        ed25519: u32_at(rest, 16)?,
        name: str::from_utf8(secret).ok()?.into(),
    })
}

fn hook(id: u32, rest: &[u8], secret: &[u8]) -> Option<Hook> {
    if rest.len() != HOOK || rest[8..12] != [0; 4] {
        return None;
    }
    let events = match (rest[7], rest[5]) {
        (0, OLD_ALL_EVENTS) => ALL_EVENTS,
        (0, events) | (1, events @ OLD_ALL_EVENTS) => events,
        _ => return None,
    };
    Some(Hook {
        id,
        tenant: u32_at(rest, 12)?,
        generation: u32_at(rest, 0)?,
        state: HookState::from_code(rest[4])?,
        events,
        version: rest[6],
        previous_until: u64::from_le_bytes(rest[16..24].try_into().ok()?),
        url: str::from_utf8(secret).ok()?.into(),
    })
}
