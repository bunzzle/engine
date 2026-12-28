use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::error::Refusal;

pub const QUEUE_MEMORY: u64 = 1 << 30;
const MESSAGE: u64 = 2_000;
const RECIPIENT: u64 = 3_000;
const SHARE: u64 = 4;

pub fn share(free: u64, held: u64) -> u64 {
    free.saturating_mul(SHARE)
        .saturating_sub(held)
        .div_ceil(SHARE + 1)
}

pub fn queue_cost(messages: u64, recipients: u64) -> u64 {
    let messages = messages.saturating_mul(MESSAGE);
    messages.saturating_add(recipients.saturating_mul(RECIPIENT))
}

fn cost(recipients: u64) -> u64 {
    queue_cost(u64::from(recipients > 0), recipients)
}

#[derive(Default)]
struct Book {
    used: u64,
    tenants: BTreeMap<u32, u64>,
    over_share: u64,
    full: u64,
}

struct Shared {
    limit: u64,
    book: Mutex<Book>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryStats {
    pub limit: u64,
    pub used: u64,
    pub over_share: u64,
    pub full: u64,
}

#[derive(Clone)]
pub struct QueueMemory(Arc<Shared>);

impl QueueMemory {
    pub fn new(limit: u64) -> Self {
        Self(Arc::new(Shared {
            limit,
            book: Mutex::new(Book::default()),
        }))
    }

    fn book(&self) -> MutexGuard<'_, Book> {
        self.0.book.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn hold(&self, tenant: u32) -> Hold {
        Hold {
            memory: self.clone(),
            tenant,
            recipients: 0,
        }
    }

    pub fn restore(&self, tenant: u32, bytes: u64) {
        self.book().add(tenant, bytes);
    }

    pub fn release(&self, tenant: u32, bytes: u64) {
        self.book().remove(tenant, bytes);
    }

    pub fn held(&self, tenant: u32) -> u64 {
        self.book().tenants.get(&tenant).copied().unwrap_or(0)
    }

    pub fn stats(&self) -> MemoryStats {
        let book = self.book();
        MemoryStats {
            limit: self.0.limit,
            used: book.used,
            over_share: book.over_share,
            full: book.full,
        }
    }

    fn take(&self, tenant: u32, bytes: u64) -> Result<(), Refusal> {
        let mut book = self.book();
        let free = self.0.limit.saturating_sub(book.used);
        if bytes > free {
            book.full += 1;
            return Err(Refusal::Full);
        }
        let held = book.tenants.get(&tenant).copied().unwrap_or(0);
        if bytes > share(free, held) {
            book.over_share += 1;
            return Err(Refusal::Busy);
        }
        book.add(tenant, bytes);
        Ok(())
    }
}

impl Book {
    fn add(&mut self, tenant: u32, bytes: u64) {
        if bytes > 0 {
            self.used += bytes;
            *self.tenants.entry(tenant).or_default() += bytes;
        }
    }

    fn remove(&mut self, tenant: u32, bytes: u64) {
        let Some(held) = self.tenants.get_mut(&tenant) else {
            return;
        };
        let bytes = bytes.min(*held);
        *held -= bytes;
        self.used -= bytes;
        if *held == 0 {
            self.tenants.remove(&tenant);
        }
    }
}

pub struct Hold {
    memory: QueueMemory,
    tenant: u32,
    recipients: u64,
}

impl Hold {
    pub fn add(&mut self) -> Result<(), Refusal> {
        let more = cost(self.recipients + 1) - cost(self.recipients);
        self.memory.take(self.tenant, more)?;
        self.recipients += 1;
        Ok(())
    }

    pub fn keep_only(&mut self, recipients: u64) {
        let recipients = recipients.min(self.recipients);
        let back = cost(self.recipients) - cost(recipients);
        self.memory.release(self.tenant, back);
        self.recipients = recipients;
    }

    pub fn settle(&mut self, recipients: u64) {
        self.keep_only(recipients);
        self.recipients = 0;
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.keep_only(0);
    }
}
