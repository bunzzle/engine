use std::cell::Cell;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rt::{Ends, Mesh};
use store::Changes;

use crate::node::Note;
use crate::signing::{SIGNING_PLACES, SigningPlaces};

#[derive(Clone)]
pub(crate) struct Unsaved(Arc<[AtomicU64]>);

impl Unsaved {
    fn new(cores: u16) -> Self {
        Self((0..cores).map(|_| AtomicU64::new(0)).collect())
    }

    pub(crate) fn add(&self, core: u16) {
        self.0[usize::from(core)].fetch_add(1, Ordering::AcqRel);
    }

    pub(crate) fn remove(&self, core: u16) {
        self.0[usize::from(core)].fetch_sub(1, Ordering::AcqRel);
    }

    pub(crate) fn count(&self, core: u16) -> u64 {
        self.0[usize::from(core)].load(Ordering::Acquire)
    }
}

pub struct NoteMesh {
    notes: Mesh<Note>,
    unsaved: Unsaved,
    pub(crate) signing: SigningPlaces,
}

impl NoteMesh {
    pub fn new(cores: u16) -> Self {
        Self {
            notes: Mesh::new(cores),
            unsaved: Unsaved::new(cores),
            signing: SigningPlaces::new(SIGNING_PLACES),
        }
    }

    pub fn take(&self, core: u16) -> Option<NoteEnds> {
        Some(NoteEnds {
            notes: self.notes.take(core)?,
            unsaved: self.unsaved.clone(),
            signing: self.signing.clone(),
        })
    }
}

pub struct NoteEnds {
    pub(crate) notes: Ends<Note>,
    pub(crate) unsaved: Unsaved,
    pub(crate) signing: SigningPlaces,
}

#[derive(Clone)]
pub struct Pause {
    changes: Changes,
    unsaved: Unsaved,
    owner: u16,
    draining: Rc<Cell<bool>>,
    begun: Rc<Cell<bool>>,
}

impl Pause {
    pub(crate) fn new(
        changes: Changes,
        unsaved: Unsaved,
        owner: u16,
        draining: Rc<Cell<bool>>,
    ) -> Self {
        Self {
            changes,
            unsaved,
            owner,
            draining,
            begun: Rc::default(),
        }
    }

    pub(crate) fn begin(&self) -> bool {
        if self.stopped() {
            return false;
        }
        self.begun.set(true);
        true
    }

    pub(crate) fn abandoned(&self) -> bool {
        self.draining.get() && !self.begun.get()
    }

    pub(crate) fn stopped(&self) -> bool {
        self.draining.get() || self.changes.store_failed() || self.unsaved.count(self.owner) > 0
    }
}
