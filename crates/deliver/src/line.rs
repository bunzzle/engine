use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::future::poll_fn;
use std::mem;
use std::ops::Bound;
use std::pin::pin;
use std::rc::{Rc, Weak};
use std::task::Poll;

use rt::Notify;

use crate::pool::{Key, Link, Remote};

const SHARED_USES: u32 = 10;

#[derive(Default)]
struct Turns {
    waiting: BTreeSet<(u32, u64)>,
    served: u32,
}

impl Turns {
    fn peek(&self) -> Option<(u32, u64)> {
        let others = (Bound::Excluded((self.served, u64::MAX)), Bound::Unbounded);
        let next = self.waiting.range(others).next();
        next.or_else(|| self.waiting.first()).copied()
    }

    fn next(&mut self) -> Option<(u32, u64)> {
        let next = self.peek()?;
        self.waiting.remove(&next);
        self.served = next.0;
        Some(next)
    }

    fn has(&self, tenant: u32) -> bool {
        let own = (tenant, 0)..=(tenant, u64::MAX);
        self.waiting.range(own).next().is_some()
    }
}

struct Line {
    first: (u32, u64),
    turns: Turns,
}

pub(crate) enum Passed {
    Taken,
    Kept(Link),
    Ended(Link),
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
                first: (tenant, ticket),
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
        book.offer(key, link)
    }

    pub(crate) fn pass(&self, remote: &Remote, key: &Key, link: Link) -> Passed {
        let mut book = self.0.borrow_mut();
        if !book.sites.contains_key(remote) {
            return Passed::Kept(link);
        }
        if link.used >= SHARED_USES && book.yields(remote, key) {
            return Passed::Ended(link);
        }
        book.offer(key, link).map_or(Passed::Taken, Passed::Ended)
    }
}

impl Book {
    fn wake(&self, ticket: u64) {
        if let Some(turn) = self.turns.get(&ticket) {
            turn.wake.notify();
        }
    }

    fn offer(&mut self, key: &Key, link: Link) -> Option<Link> {
        let next = self.links.get_mut(key).and_then(Turns::next);
        let Some(turn) = next.and_then(|(_, ticket)| self.turns.get_mut(&ticket)) else {
            return Some(link);
        };
        turn.link = Some(link);
        turn.wake.notify();
        None
    }

    fn yields(&mut self, remote: &Remote, key: &Key) -> bool {
        let same = self.links.get(key);
        let served = |tenant| same.is_some_and(|same| same.has(tenant));
        let Some(line) = self.sites.get_mut(remote) else {
            return false;
        };
        if !served(line.first.0) {
            return true;
        }
        let Some(next) = line.turns.peek() else {
            return false;
        };
        line.turns.served = next.0;
        if served(next.0) {
            return false;
        }
        line.turns.waiting.remove(&next);
        let before = mem::replace(&mut line.first, next);
        line.turns.waiting.insert(before);
        self.wake(before.1);
        self.wake(next.1);
        true
    }
}

impl Freed {
    pub(crate) fn wake(&self, remote: &Remote) {
        let Some(book) = self.0.upgrade() else {
            return;
        };
        let book = book.borrow();
        if let Some(line) = book.sites.get(remote) {
            book.wake(line.first.1);
        }
    }
}

impl Waiting<'_> {
    pub(crate) fn is_first(&self) -> bool {
        let book = self.lines.0.borrow();
        let line = book.sites.get(self.remote);
        line.is_some_and(|line| line.first.1 == self.ticket)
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
            if line.first != place {
                line.turns.waiting.remove(&place);
            } else if let Some(next) = line.turns.next() {
                line.first = next;
                book.wake(next.1);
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

    const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    fn to(domain: &str) -> Key {
        Key {
            egress: IP,
            domain: domain.into(),
            site: "mx.example".into(),
            host: Name::parse("mx.example").expect("name"),
            remote: IP,
            level: Level::Any,
        }
    }

    #[test]
    fn a_tenant_with_another_domain_gets_its_turn() {
        let remote = Remote::Site(IP, "mx.example".into());
        let (key, other) = (to("example.com"), to("example.net"));
        let driver = Rc::new(SimDriver::new(1, Config::default()));
        Runtime::new(driver).block_on(async move {
            let lines = Lines::default();
            let yields = || lines.0.borrow_mut().yields(&remote, &key);
            assert!(!yields());
            let large = lines.enter(&remote, &key, 1);
            assert!(!yields());
            let more = lines.enter(&remote, &key, 1);
            let small = lines.enter(&remote, &key, 2);
            assert!(!yields() && !yields() && !yields());
            let last = lines.enter(&remote, &other, 3);
            assert!([yields(), yields(), yields()].contains(&true));
            assert!(last.is_first() && !large.is_first());
            assert!(woken(&last).await && woken(&large).await);
            assert!(!woken(&small).await && !woken(&more).await);
            assert!(yields() && last.is_first());
            drop(last);
            assert!(!yields() && !yields() && !yields());
            drop((small, more));
            assert!(large.is_first() && woken(&large).await);
            drop(large);
            let book = lines.0.borrow();
            assert!(book.sites.is_empty() && book.links.is_empty());
        });
    }

    #[test]
    fn a_freed_connection_wakes_only_the_first_in_line() {
        let remote = Remote::Site(IP, "mx.example".into());
        let key = to("example.com");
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
