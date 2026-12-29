use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::ops::Bound;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rt::Sender;

pub const SIGNING_PLACES: usize = 3;

#[derive(Default)]
struct Line {
    connected: BTreeMap<u64, Sender<()>>,
    others: BTreeMap<u64, Sender<()>>,
    others_next: bool,
}

struct Book {
    places: usize,
    held: usize,
    waiting: BTreeMap<u32, Line>,
    served: u32,
    ticket: u64,
    waited: u64,
    given_up: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigningStats {
    pub places: usize,
    pub held: usize,
    pub waiting: usize,
    pub waited: u64,
    pub given_up: u64,
}

#[derive(Clone)]
pub struct SigningPlaces(Arc<Mutex<Book>>);

pub struct SigningPlace {
    places: SigningPlaces,
    tenant: u32,
    connected: bool,
    ticket: u64,
}

impl SigningPlaces {
    pub fn new(places: usize) -> Self {
        Self(Arc::new(Mutex::new(Book {
            places: places.max(1),
            held: 0,
            waiting: BTreeMap::new(),
            served: 0,
            ticket: 0,
            waited: 0,
            given_up: 0,
        })))
    }

    fn book(&self) -> MutexGuard<'_, Book> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn resize(&self, places: usize) {
        let mut book = self.book();
        let places = places.max(1);
        if book.places != places {
            book.places = places;
            hand_on(book);
        }
    }

    pub async fn enter(&self, tenant: u32) -> SigningPlace {
        self.wait(tenant, false).await
    }

    pub async fn enter_connected(&self, tenant: u32) -> SigningPlace {
        self.wait(tenant, true).await
    }

    async fn wait(&self, tenant: u32, connected: bool) -> SigningPlace {
        let (place, turn) = {
            let mut book = self.book();
            book.ticket += 1;
            let ticket = book.ticket;
            let turn = if book.held < book.places {
                book.held += 1;
                book.served = tenant;
                None
            } else {
                let (sender, turn) = rt::channel();
                let line = book.waiting.entry(tenant).or_default();
                line.of(connected).insert(ticket, sender);
                book.waited += 1;
                Some(turn)
            };
            let place = SigningPlace {
                places: self.clone(),
                tenant,
                connected,
                ticket,
            };
            (place, turn)
        };
        if let Some(mut turn) = turn {
            turn.recv().await;
        }
        place
    }

    pub(crate) fn give_up(&self) {
        self.book().given_up += 1;
    }

    pub fn stats(&self) -> SigningStats {
        let book = self.book();
        SigningStats {
            places: book.places,
            held: book.held,
            waiting: book.waiting.values().map(Line::len).sum(),
            waited: book.waited,
            given_up: book.given_up,
        }
    }
}

impl SigningPlace {
    pub(crate) fn ticket(&self) -> u64 {
        self.ticket
    }
}

impl Line {
    fn of(&mut self, connected: bool) -> &mut BTreeMap<u64, Sender<()>> {
        if connected {
            &mut self.connected
        } else {
            &mut self.others
        }
    }

    fn len(&self) -> usize {
        self.connected.len() + self.others.len()
    }

    fn next(&mut self) -> Option<Sender<()>> {
        let connected = !self.connected.is_empty() && !self.others_next;
        self.others_next = connected && !self.others.is_empty();
        let connected = connected || self.others.is_empty();
        self.of(connected).pop_first().map(|(_, turn)| turn)
    }
}

impl Book {
    fn next(&mut self) -> Option<Sender<()>> {
        let others = (Bound::Excluded(self.served), Bound::Unbounded);
        let tenant = match self.waiting.range(others).next() {
            Some((tenant, _)) => *tenant,
            None => *self.waiting.first_key_value()?.0,
        };
        self.served = tenant;
        let Entry::Occupied(mut line) = self.waiting.entry(tenant) else {
            return None;
        };
        let turn = line.get_mut().next();
        if line.get().len() == 0 {
            line.remove();
        }
        turn
    }

    fn leave(&mut self, place: &SigningPlace) -> bool {
        let Entry::Occupied(mut line) = self.waiting.entry(place.tenant) else {
            return false;
        };
        let left = line.get_mut().of(place.connected).remove(&place.ticket);
        if line.get().len() == 0 {
            line.remove();
        }
        left.is_some()
    }
}

fn hand_on(mut book: MutexGuard<'_, Book>) {
    let mut turns = Vec::new();
    while book.held < book.places
        && let Some(turn) = book.next()
    {
        book.held += 1;
        turns.push(turn);
    }
    drop(book);
    for turn in turns {
        let _ = turn.send(());
    }
}

impl Drop for SigningPlace {
    fn drop(&mut self) {
        let mut book = self.places.book();
        if !book.leave(self) {
            book.held -= 1;
            hand_on(book);
        }
    }
}
