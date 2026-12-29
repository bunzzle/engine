use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::future::poll_fn;
use std::ops::Bound;
use std::pin::pin;
use std::rc::{Rc, Weak};
use std::task::Poll;

use rt::Notify;

use crate::pool::{Key, Link, Remote};

#[derive(Default)]
struct Turns {
    waiting: BTreeSet<(u32, u64)>,
    served: u32,
}

impl Turns {
    fn next(&mut self) -> Option<u64> {
        let others = (Bound::Excluded((self.served, u64::MAX)), Bound::Unbounded);
        let next = match self.waiting.range(others).next() {
            Some(next) => *next,
            None => *self.waiting.first()?,
        };
        self.waiting.remove(&next);
        self.served = next.0;
        Some(next.1)
    }
}

struct Line {
    first: u64,
    turns: Turns,
}

#[derive(Default)]
struct Turn {
    wake: Rc<Notify>,
    link: Option<Link>,
}

#[derive(Default)]
struct Book {
    sites: BTreeMap<Remote, Line>,
    links: BTreeMap<Key, Turns>,
    turns: BTreeMap<u64, Turn>,
    ticket: u64,
}

#[derive(Default)]
pub(crate) struct Lines(Rc<RefCell<Book>>);

pub(crate) struct Freed(Weak<RefCell<Book>>);

pub(crate) struct Waiting<'a> {
    lines: &'a Lines,
    remote: &'a Remote,
    key: &'a Key,
    tenant: u32,
    ticket: u64,
    wake: Rc<Notify>,
}

impl Lines {
    pub(crate) fn len(&self) -> usize {
        self.0.borrow().turns.len()
    }

    pub(crate) fn others(&self, remote: &Remote, key: &Key) -> bool {
        let book = self.0.borrow();
        let same = book.links.get(key);
        book.sites.contains_key(remote) && same.is_none_or(|same| same.waiting.is_empty())
    }

    pub(crate) fn freed(&self) -> Freed {
        Freed(Rc::downgrade(&self.0))
    }

    pub(crate) fn enter<'a>(
        &'a self,
        remote: &'a Remote,
        key: &'a Key,
        tenant: u32,
    ) -> Waiting<'a> {
        let mut book = self.0.borrow_mut();
        book.ticket += 1;
        let ticket = book.ticket;
        if let Some(line) = book.sites.get_mut(remote) {
            line.turns.waiting.insert((tenant, ticket));
        } else {
            let turns = Turns::default();
            let line = Line {
                first: ticket,
                turns,
            };
            book.sites.insert(remote.clone(), line);
        }
        let links = book.links.entry(key.clone()).or_default();
        links.waiting.insert((tenant, ticket));
        let wake = Rc::clone(&book.turns.entry(ticket).or_default().wake);
        Waiting {
            lines: self,
            remote,
            key,
            tenant,
            ticket,
            wake,
        }
    }

    pub(crate) fn offer(&self, key: &Key, link: Link) -> Option<Link> {
        let mut book = self.0.borrow_mut();
        let next = book.links.get_mut(key).and_then(Turns::next);
        let Some(turn) = next.and_then(|ticket| book.turns.get_mut(&ticket)) else {
            return Some(link);
        };
        turn.link = Some(link);
        turn.wake.notify();
        None
    }
}

impl Freed {
    pub(crate) fn wake(&self, remote: &Remote) {
        let Some(book) = self.0.upgrade() else {
            return;
        };
        let book = book.borrow();
        let line = book.sites.get(remote);
        if let Some(turn) = line.and_then(|line| book.turns.get(&line.first)) {
            turn.wake.notify();
        }
    }
}

impl Waiting<'_> {
    pub(crate) fn is_first(&self) -> bool {
        let book = self.lines.0.borrow();
        let line = book.sites.get(self.remote);
        line.is_some_and(|line| line.first == self.ticket)
    }

    pub(crate) async fn or<T>(&self, other: impl Future<Output = T>) -> Result<Option<Link>, T> {
        let (mut woken, mut other) = (pin!(self.wake.wait()), pin!(other));
        poll_fn(|cx| match woken.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(Ok(self.link())),
            Poll::Pending => other.as_mut().poll(cx).map(Err),
        })
        .await
    }

    fn link(&self) -> Option<Link> {
        let mut book = self.lines.0.borrow_mut();
        book.turns.get_mut(&self.ticket)?.link.take()
    }

    fn leave(&self) -> Option<Link> {
        let mut book = self.lines.0.borrow_mut();
        let book = &mut *book;
        let place = (self.tenant, self.ticket);
        if let Some(line) = book.sites.get_mut(self.remote) {
            if line.first != self.ticket {
                line.turns.waiting.remove(&place);
            } else if let Some(next) = line.turns.next() {
                line.first = next;
                if let Some(turn) = book.turns.get(&next) {
                    turn.wake.notify();
                }
            } else {
                book.sites.remove(self.remote);
            }
        }
        if let Some(links) = book.links.get_mut(self.key) {
            links.waiting.remove(&place);
            if links.waiting.is_empty() {
                book.links.remove(self.key);
            }
        }
        book.turns.remove(&self.ticket)?.link
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        let link = self.leave();
        drop(link.and_then(|link| self.lines.offer(self.key, link)));
    }
}

#[cfg(test)]
mod tests {
    use std::future::pending;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use dns::Name;
    use rt::sim::{Config, SimDriver};
    use rt::{Mesh, Runtime, timeout};

    use super::*;
    use crate::pool::{Level, Pool, limits};

    async fn woken(waiting: &Waiting<'_>) -> bool {
        let wait = waiting.or(pending::<()>());
        matches!(timeout(Duration::ZERO, wait).await, Ok(Ok(None)))
    }

    #[test]
    fn a_freed_connection_wakes_only_the_first_in_line() {
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let remote = Remote::Site(ip, "mx.example".into());
        let key = Key {
            egress: ip,
            domain: "example.com".into(),
            site: "mx.example".into(),
            host: Name::parse("mx.example").expect("name"),
            remote: ip,
            level: Level::Any,
        };
        let driver = Rc::new(SimDriver::new(1, Config::default()));
        Runtime::new(driver).block_on(async move {
            let ends = Mesh::new(1).take(0).expect("ends");
            let (leases, _done) = limits(ends, 1, &[], &[], [7; 16]);
            let pool = Pool::new(Duration::from_secs(5), 10);
            let slot = pool.slot(leases, remote.clone());
            let first = pool.wait(&remote, &key, 1);
            let other = pool.wait(&remote, &key, 1);
            let small = pool.wait(&remote, &key, 2);
            assert!(first.is_first() && !other.is_first() && !small.is_first());
            assert!(!woken(&first).await);
            drop(slot);
            assert!(woken(&first).await && !woken(&first).await);
            assert!(!woken(&other).await && !woken(&small).await);
            drop(first);
            assert!(other.is_first() && woken(&other).await);
            assert!(!small.is_first() && !woken(&small).await);
            let later = pool.wait(&remote, &key, 1);
            drop(other);
            assert!(small.is_first() && woken(&small).await);
            assert!(!later.is_first() && !woken(&later).await);
            drop(small);
            assert!(later.is_first() && woken(&later).await);
            drop(later);
            assert_eq!(pool.waiting(), 0);
            let book = pool.lines.0.borrow();
            assert!(book.sites.is_empty() && book.links.is_empty());
        });
    }
}
