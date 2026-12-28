use std::collections::BTreeMap;
use std::path::Path;

use crypto::{Code, LOCKED, Lock, Plain, Secret};
use rt::{Buf, File, OpenOptions};

use crate::proto::MAX_FRAME;
use crate::{Error, MAX_RETENTION, MODE};

pub const PAGE: usize = 75;

const NAME: &str = "recovery";
const MAGIC: [u8; 4] = *b"bkr1";
const FILE: usize = 4 + 32 + 32 + 4;
const KIND: &[u8] = b"keys";
const FORMAT: u8 = 1;
const FIXED: usize = 1 + 16 + 32;
const TENANT: usize = 4 + 4 + 2 + 32;
const _: () = assert!(FIXED + PAGE * (TENANT + 8) + LOCKED + 64 <= MAX_FRAME);

pub struct TenantKey {
    pub generation: u32,
    pub retention: u16,
    pub key: Secret<32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exported {
    pub next: u32,
    pub tenants: Vec<(u32, u32)>,
    pub sealed: Vec<u8>,
}

pub struct KeyExport {
    pub naming: Secret<16>,
    pub system: Secret<32>,
    pub tenants: BTreeMap<u32, TenantKey>,
}

impl KeyExport {
    pub(crate) fn seal(&self, lock: &Lock) -> Result<Vec<u8>, Error> {
        let mut clear = Plain::with_capacity(FIXED + TENANT * self.tenants.len());
        clear.push(FORMAT);
        clear.extend_from_slice(self.naming.expose());
        clear.extend_from_slice(self.system.expose());
        for (tenant, entry) in &self.tenants {
            clear.extend_from_slice(&tenant.to_le_bytes());
            clear.extend_from_slice(&entry.generation.to_le_bytes());
            clear.extend_from_slice(&entry.retention.to_le_bytes());
            clear.extend_from_slice(entry.key.expose());
        }
        Ok(lock.seal(KIND, &clear)?)
    }

    pub fn open(code: &Code, sealed: &[u8]) -> Result<Self, Error> {
        let clear = code.open(KIND, sealed)?;
        let bad = Error::Corrupt("key export");
        let (fixed, rest) = clear.split_at_checked(FIXED).ok_or(bad)?;
        let (entries, left) = rest.as_chunks::<TENANT>();
        if fixed[0] != FORMAT || !left.is_empty() {
            return Err(bad);
        }
        let mut tenants = BTreeMap::new();
        for entry in entries {
            let u32_at =
                |at: usize| u32::from_le_bytes(entry[at..at + 4].try_into().expect("4 bytes"));
            let tenant = u32_at(0);
            let retention = u16::from_le_bytes([entry[8], entry[9]]);
            let key = TenantKey {
                generation: u32_at(4),
                retention,
                key: Secret::from_slice(&entry[10..])?,
            };
            let valid = tenant != 0 && (1..=MAX_RETENTION).contains(&retention);
            if !valid || tenants.insert(tenant, key).is_some() {
                return Err(bad);
            }
        }
        Ok(Self {
            naming: Secret::from_slice(&fixed[1..17])?,
            system: Secret::from_slice(&fixed[17..])?,
            tenants,
        })
    }
}

pub async fn set_recovery(dir: &Path, lock: &Lock) -> Result<(), Error> {
    let mut bytes = Plain::with_capacity(FILE);
    bytes.extend_from_slice(&MAGIC);
    bytes.extend_from_slice(lock.public());
    bytes.extend_from_slice(lock.mac_key().expose());
    bytes.extend_from_slice(&sys::crc32c::checksum(&bytes).to_le_bytes());
    let options = OpenOptions {
        write: true,
        create: true,
        truncate: true,
        no_follow: true,
        mode: Some(MODE),
        ..OpenOptions::default()
    };
    let next = dir.join("recovery.next");
    let file = File::open(&next, &options).await?;
    let (written, mut buf) = file.write_all_at(Buf::from_slice(&bytes), 0).await;
    sys::mem::wipe(&mut buf);
    written?;
    file.sync_data().await?;
    rt::rename(&next, dir.join(NAME)).await?;
    rt::sync_dir(dir).await?;
    Ok(())
}

pub async fn recovery(dir: &Path) -> Result<Lock, Error> {
    let options = OpenOptions {
        read: true,
        ..OpenOptions::default()
    };
    let read = async {
        let file = File::open(dir.join(NAME), &options).await?;
        let (read, buf) = file.read_at(Buf::new(FILE + 1), 0).await;
        read.map(|_| buf)
    };
    let mut buf = read.await.map_err(|_| Error::Recovery)?;
    let lock = decode(&buf);
    sys::mem::wipe(&mut buf);
    lock.ok_or(Error::Recovery)
}

fn decode(bytes: &[u8]) -> Option<Lock> {
    let bytes: &[u8; FILE] = bytes.try_into().ok()?;
    let (body, crc) = bytes.split_last_chunk::<4>()?;
    if body[..4] != MAGIC || sys::crc32c::checksum(body).to_le_bytes() != *crc {
        return None;
    }
    let mac = Secret::from_slice(&body[36..]).ok()?;
    Some(Lock::new(body[4..36].try_into().ok()?, mac))
}
