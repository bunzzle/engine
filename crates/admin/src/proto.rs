use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const VERSION: u8 = 1;
pub const MAX_FRAME: usize = 64 * 1024;

const LEN: usize = 4;
const STATUS: u8 = 1;
const TENANT_CREATE: u8 = 2;
const TENANT_LIST: u8 = 3;
const TENANT_SUSPEND: u8 = 4;
const TENANT_RESUME: u8 = 5;
const POOL_SET: u8 = 6;
const POOL_LIST: u8 = 7;
const QUEUE_LIST: u8 = 8;
const QUEUE_RETRY: u8 = 9;
const QUEUE_REBIND: u8 = 10;
const KEY_CREATE: u8 = 11;
const KEY_REVOKE: u8 = 12;
const KEY_LIST: u8 = 13;
const SITE_LIST: u8 = 14;
const SITE_PAUSE: u8 = 15;
const SITE_RESUME: u8 = 16;
const DOMAIN_ADD: u8 = 17;
const DOMAIN_VERIFY: u8 = 18;
const DOMAIN_LIST: u8 = 19;
const SUPPRESSION_LIST: u8 = 20;
const SUPPRESSION_SHOW: u8 = 21;
const SUPPRESSION_REMOVE: u8 = 22;
const TENANT_DELETE: u8 = 23;
const BACKUP: u8 = 24;
const DOMAIN_BOUNCES: u8 = 25;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Frame,
    Version,
    Command,
    Body,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Frame => "frame too large or empty",
            Self::Version => "unknown protocol version",
            Self::Command => "unknown command",
            Self::Body => "malformed request",
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TenantSpec {
    pub id: u32,
    pub pools: Vec<u32>,
    pub rate: u32,
    pub burst: u32,
    pub connections: u32,
    pub queued: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolSpec {
    pub id: u32,
    pub addresses: Vec<(IpAddr, u16)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Status,
    TenantCreate(TenantSpec),
    TenantList(u32),
    TenantSuspend(u32),
    TenantResume(u32),
    TenantDelete {
        tenant: u32,
        domain: Option<String>,
    },
    PoolSet(PoolSpec),
    PoolList(u32),
    QueueList {
        tenant: u32,
        from: u32,
    },
    QueueRetry {
        tenant: u32,
        queue: u32,
    },
    QueueRebind {
        tenant: u32,
        queue: u32,
        pool: u32,
    },
    KeyCreate {
        tenant: u32,
        smtp: bool,
        api: bool,
        hooks: bool,
        pool: u32,
    },
    KeyRevoke {
        tenant: u32,
        id: u32,
    },
    KeyList {
        tenant: u32,
        from: u32,
    },
    SiteList {
        from: Option<(String, IpAddr)>,
    },
    SitePause {
        egress: IpAddr,
        site: String,
    },
    SiteResume {
        egress: IpAddr,
        site: String,
    },
    DomainAdd {
        tenant: u32,
        name: String,
    },
    DomainVerify {
        tenant: u32,
        name: String,
    },
    DomainList {
        tenant: u32,
        from: u32,
    },
    DomainBounces {
        tenant: u32,
        on: bool,
        name: String,
    },
    SuppressionList {
        tenant: u32,
        after: Option<String>,
    },
    SuppressionShow {
        tenant: u32,
        address: String,
    },
    SuppressionRemove {
        tenant: u32,
        address: String,
    },
    Backup,
}

impl Request {
    pub fn encode(&self) -> Vec<u8> {
        let mut body = vec![VERSION];
        match self {
            Self::Status => body.push(STATUS),
            Self::TenantCreate(spec) => encode_tenant(&mut body, spec),
            Self::TenantList(from) => {
                body.push(TENANT_LIST);
                body.extend_from_slice(&from.to_be_bytes());
            }
            Self::TenantSuspend(id) => {
                body.push(TENANT_SUSPEND);
                body.extend_from_slice(&id.to_be_bytes());
            }
            Self::TenantResume(id) => {
                body.push(TENANT_RESUME);
                body.extend_from_slice(&id.to_be_bytes());
            }
            Self::TenantDelete { tenant, domain } => {
                encode_optional(&mut body, TENANT_DELETE, *tenant, domain.as_deref());
            }
            Self::PoolSet(spec) => {
                body.push(POOL_SET);
                body.extend_from_slice(&spec.id.to_be_bytes());
                body.push(u8::try_from(spec.addresses.len()).expect("at most 255 addresses"));
                for (ip, weight) in &spec.addresses {
                    push_ip(&mut body, ip);
                    body.extend_from_slice(&weight.to_be_bytes());
                }
            }
            Self::PoolList(from) => {
                body.push(POOL_LIST);
                body.extend_from_slice(&from.to_be_bytes());
            }
            Self::QueueList { tenant, from } => encode_pair(&mut body, QUEUE_LIST, *tenant, *from),
            Self::QueueRetry { tenant, queue } => {
                encode_pair(&mut body, QUEUE_RETRY, *tenant, *queue);
            }
            Self::QueueRebind {
                tenant,
                queue,
                pool,
            } => {
                body.push(QUEUE_REBIND);
                body.extend_from_slice(&tenant.to_be_bytes());
                body.extend_from_slice(&queue.to_be_bytes());
                body.extend_from_slice(&pool.to_be_bytes());
            }
            Self::KeyCreate {
                tenant,
                smtp,
                api,
                hooks,
                pool,
            } => {
                body.push(KEY_CREATE);
                body.extend_from_slice(&tenant.to_be_bytes());
                body.push(u8::from(*smtp) | u8::from(*api) << 1 | u8::from(*hooks) << 2);
                body.extend_from_slice(&pool.to_be_bytes());
            }
            Self::KeyRevoke { tenant, id } => encode_pair(&mut body, KEY_REVOKE, *tenant, *id),
            Self::KeyList { tenant, from } => encode_pair(&mut body, KEY_LIST, *tenant, *from),
            Self::SiteList { from } => {
                body.push(SITE_LIST);
                match from {
                    None => body.push(0),
                    Some((site, ip)) => {
                        body.push(1);
                        push_name(&mut body, site);
                        push_ip(&mut body, ip);
                    }
                }
            }
            Self::SitePause { egress, site } => encode_site(&mut body, SITE_PAUSE, egress, site),
            Self::SiteResume { egress, site } => encode_site(&mut body, SITE_RESUME, egress, site),
            Self::DomainAdd { tenant, name } => encode_named(&mut body, DOMAIN_ADD, *tenant, name),
            Self::DomainVerify { tenant, name } => {
                encode_named(&mut body, DOMAIN_VERIFY, *tenant, name);
            }
            Self::DomainList { tenant, from } => {
                encode_pair(&mut body, DOMAIN_LIST, *tenant, *from);
            }
            Self::DomainBounces { tenant, on, name } => {
                body.push(DOMAIN_BOUNCES);
                body.extend_from_slice(&tenant.to_be_bytes());
                body.push(u8::from(*on));
                push_name(&mut body, name);
            }
            Self::SuppressionList { tenant, after } => {
                encode_optional(&mut body, SUPPRESSION_LIST, *tenant, after.as_deref());
            }
            Self::SuppressionShow { tenant, address } => {
                encode_named(&mut body, SUPPRESSION_SHOW, *tenant, address);
            }
            Self::SuppressionRemove { tenant, address } => {
                encode_named(&mut body, SUPPRESSION_REMOVE, *tenant, address);
            }
            Self::Backup => body.push(BACKUP),
        }
        framed(&body)
    }

    pub fn decode(body: &[u8]) -> Result<Self, Error> {
        let (version, op, rest) = head(body)?;
        if version != VERSION {
            return Err(Error::Version);
        }
        let mut fields = Fields(rest);
        let request = match op {
            STATUS => Self::Status,
            TENANT_CREATE => Self::TenantCreate(fields.tenant()?),
            TENANT_LIST => Self::TenantList(fields.u32()?),
            TENANT_SUSPEND => Self::TenantSuspend(fields.u32()?),
            TENANT_RESUME => Self::TenantResume(fields.u32()?),
            TENANT_DELETE => Self::TenantDelete {
                tenant: fields.u32()?,
                domain: fields.optional()?,
            },
            POOL_SET => Self::PoolSet(fields.pool()?),
            POOL_LIST => Self::PoolList(fields.u32()?),
            QUEUE_LIST => Self::QueueList {
                tenant: fields.u32()?,
                from: fields.u32()?,
            },
            QUEUE_RETRY => Self::QueueRetry {
                tenant: fields.u32()?,
                queue: fields.u32()?,
            },
            QUEUE_REBIND => Self::QueueRebind {
                tenant: fields.u32()?,
                queue: fields.u32()?,
                pool: fields.u32()?,
            },
            KEY_CREATE => fields.key()?,
            KEY_REVOKE => Self::KeyRevoke {
                tenant: fields.u32()?,
                id: fields.u32()?,
            },
            KEY_LIST => Self::KeyList {
                tenant: fields.u32()?,
                from: fields.u32()?,
            },
            SITE_LIST => {
                let from = match fields.u8()? {
                    0 => None,
                    1 => Some((fields.name()?, fields.ip()?)),
                    _ => return Err(Error::Body),
                };
                Self::SiteList { from }
            }
            SITE_PAUSE => Self::SitePause {
                egress: fields.ip()?,
                site: fields.name()?,
            },
            SITE_RESUME => Self::SiteResume {
                egress: fields.ip()?,
                site: fields.name()?,
            },
            DOMAIN_ADD => Self::DomainAdd {
                tenant: fields.u32()?,
                name: fields.name()?,
            },
            DOMAIN_VERIFY => Self::DomainVerify {
                tenant: fields.u32()?,
                name: fields.name()?,
            },
            DOMAIN_LIST => Self::DomainList {
                tenant: fields.u32()?,
                from: fields.u32()?,
            },
            DOMAIN_BOUNCES => Self::DomainBounces {
                tenant: fields.u32()?,
                on: fields.flag()?,
                name: fields.name()?,
            },
            SUPPRESSION_LIST => Self::SuppressionList {
                tenant: fields.u32()?,
                after: fields.optional()?,
            },
            SUPPRESSION_SHOW => Self::SuppressionShow {
                tenant: fields.u32()?,
                address: fields.name()?,
            },
            SUPPRESSION_REMOVE => Self::SuppressionRemove {
                tenant: fields.u32()?,
                address: fields.name()?,
            },
            BACKUP => Self::Backup,
            _ => return Err(Error::Command),
        };
        if !fields.0.is_empty() {
            return Err(Error::Body);
        }
        Ok(request)
    }
}

struct Fields<'a>(&'a [u8]);

impl Fields<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let (first, rest) = self.0.split_first_chunk::<N>().ok_or(Error::Body)?;
        self.0 = rest;
        Ok(*first)
    }

    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take::<1>()?[0])
    }

    fn flag(&mut self) -> Result<bool, Error> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Body),
        }
    }

    fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(self.take()?))
    }

    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.take()?))
    }

    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.take()?))
    }

    fn ip(&mut self) -> Result<IpAddr, Error> {
        match self.u8()? {
            4 => Ok(IpAddr::V4(Ipv4Addr::from(self.take::<4>()?))),
            6 => Ok(IpAddr::V6(Ipv6Addr::from(self.take::<16>()?))),
            _ => Err(Error::Body),
        }
    }

    fn tenant(&mut self) -> Result<TenantSpec, Error> {
        let id = self.u32()?;
        let rate = self.u32()?;
        let burst = self.u32()?;
        let connections = self.u32()?;
        let queued = self.u64()?;
        let count = self.u8()?;
        let pools = (0..count).map(|_| self.u32()).collect::<Result<_, _>>()?;
        Ok(TenantSpec {
            id,
            pools,
            rate,
            burst,
            connections,
            queued,
        })
    }

    fn key(&mut self) -> Result<Request, Error> {
        let tenant = self.u32()?;
        let scopes = self.u8()?;
        if scopes & !7 != 0 {
            return Err(Error::Body);
        }
        Ok(Request::KeyCreate {
            tenant,
            smtp: scopes & 1 != 0,
            api: scopes & 2 != 0,
            hooks: scopes & 4 != 0,
            pool: self.u32()?,
        })
    }

    fn pool(&mut self) -> Result<PoolSpec, Error> {
        let id = self.u32()?;
        let count = self.u8()?;
        let addresses = (0..count)
            .map(|_| Ok((self.ip()?, self.u16()?)))
            .collect::<Result<_, _>>()?;
        Ok(PoolSpec { id, addresses })
    }

    fn optional(&mut self) -> Result<Option<String>, Error> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.name()?)),
            _ => Err(Error::Body),
        }
    }

    fn name(&mut self) -> Result<String, Error> {
        let len = usize::from(self.u8()?);
        if len == 0 || self.0.len() < len {
            return Err(Error::Body);
        }
        let (bytes, rest) = self.0.split_at(len);
        let name = std::str::from_utf8(bytes).map_err(|_| Error::Body)?;
        self.0 = rest;
        Ok(name.to_owned())
    }
}

fn push_ip(body: &mut Vec<u8>, ip: &IpAddr) {
    match ip {
        IpAddr::V4(v4) => {
            body.push(4);
            body.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            body.push(6);
            body.extend_from_slice(&v6.octets());
        }
    }
}

fn push_name(body: &mut Vec<u8>, name: &str) {
    body.push(u8::try_from(name.len()).expect("name length fits in a byte"));
    body.extend_from_slice(name.as_bytes());
}

fn encode_tenant(body: &mut Vec<u8>, spec: &TenantSpec) {
    body.push(TENANT_CREATE);
    body.extend_from_slice(&spec.id.to_be_bytes());
    body.extend_from_slice(&spec.rate.to_be_bytes());
    body.extend_from_slice(&spec.burst.to_be_bytes());
    body.extend_from_slice(&spec.connections.to_be_bytes());
    body.extend_from_slice(&spec.queued.to_be_bytes());
    body.push(u8::try_from(spec.pools.len()).expect("at most 255 pools"));
    for pool in &spec.pools {
        body.extend_from_slice(&pool.to_be_bytes());
    }
}

fn encode_pair(body: &mut Vec<u8>, command: u8, first: u32, second: u32) {
    body.push(command);
    body.extend_from_slice(&first.to_be_bytes());
    body.extend_from_slice(&second.to_be_bytes());
}

fn encode_named(body: &mut Vec<u8>, command: u8, tenant: u32, name: &str) {
    body.push(command);
    body.extend_from_slice(&tenant.to_be_bytes());
    push_name(body, name);
}

fn encode_optional(body: &mut Vec<u8>, command: u8, tenant: u32, name: Option<&str>) {
    body.push(command);
    body.extend_from_slice(&tenant.to_be_bytes());
    body.push(u8::from(name.is_some()));
    if let Some(name) = name {
        push_name(body, name);
    }
}

fn encode_site(body: &mut Vec<u8>, command: u8, egress: &IpAddr, site: &str) {
    body.push(command);
    push_ip(body, egress);
    push_name(body, site);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    Ok,
    Refused,
    NotFound,
    Busy,
    Failed,
}

impl Code {
    fn byte(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::Refused => 1,
            Self::NotFound => 2,
            Self::Busy => 3,
            Self::Failed => 4,
        }
    }

    fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            0 => Self::Ok,
            1 => Self::Refused,
            2 => Self::NotFound,
            3 => Self::Busy,
            4 => Self::Failed,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    pub code: Code,
    pub text: String,
}

impl Reply {
    pub fn new(code: Code, text: impl Into<String>) -> Self {
        Self {
            code,
            text: text.into(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let room = MAX_FRAME - 2;
        let mut end = self.text.len().min(room);
        while !self.text.is_char_boundary(end) {
            end -= 1;
        }
        let mut body = Vec::with_capacity(2 + end);
        body.extend_from_slice(&[VERSION, self.code.byte()]);
        body.extend_from_slice(&self.text.as_bytes()[..end]);
        framed(&body)
    }

    pub fn decode(body: &[u8]) -> Result<Self, Error> {
        let (version, code, rest) = head(body)?;
        if version != VERSION {
            return Err(Error::Version);
        }
        let code = Code::from_byte(code).ok_or(Error::Body)?;
        let text = std::str::from_utf8(rest).map_err(|_| Error::Body)?;
        Ok(Self::new(code, text))
    }
}

fn head(body: &[u8]) -> Result<(u8, u8, &[u8]), Error> {
    match body {
        [version, op, rest @ ..] => Ok((*version, *op, rest)),
        _ => Err(Error::Body),
    }
}

fn framed(body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(body.len()).expect("frame fits");
    let mut out = Vec::with_capacity(LEN + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    out
}

#[derive(Default)]
pub struct Frames {
    buf: Vec<u8>,
}

impl Frames {
    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn pop(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let Some(len) = self.buf.first_chunk::<LEN>() else {
            return Ok(None);
        };
        let len = usize::try_from(u32::from_be_bytes(*len)).map_err(|_| Error::Frame)?;
        if len == 0 || len > MAX_FRAME {
            return Err(Error::Frame);
        }
        if self.buf.len() < LEN + len {
            return Ok(None);
        }
        let body = self.buf[LEN..LEN + len].to_vec();
        self.buf.drain(..LEN + len);
        Ok(Some(body))
    }
}
