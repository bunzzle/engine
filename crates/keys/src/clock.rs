use std::cmp::Ordering;
use std::time::Duration;

use rt::Instant;

pub const MIN_GAP: Duration = Duration::from_hours(20);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Wait,
    Move,
    Behind,
    Ahead,
}

pub struct Clock {
    hold: Duration,
    sighting: Option<Sighting>,
    last_move: Option<Instant>,
}

struct Sighting {
    day: u32,
    first_seen: Instant,
    last_seen: Instant,
}

impl Clock {
    pub fn new(hold: Duration) -> Self {
        Self {
            hold,
            sighting: None,
            last_move: None,
        }
    }

    pub fn step(&mut self, day: u32, wall_day: u32, now: Instant) -> Step {
        if day.checked_add(1) != Some(wall_day) {
            self.sighting = None;
            return match wall_day.cmp(&day) {
                Ordering::Less => Step::Behind,
                Ordering::Equal => Step::Wait,
                Ordering::Greater => Step::Ahead,
            };
        }

        let first_seen = match &self.sighting {
            Some(seen)
                if seen.day == wall_day
                    && now.saturating_duration_since(seen.last_seen) <= self.hold / 2 =>
            {
                seen.first_seen
            }
            _ => now,
        };
        self.sighting = Some(Sighting {
            day: wall_day,
            first_seen,
            last_seen: now,
        });
        if now.saturating_duration_since(first_seen) < self.hold
            || self
                .last_move
                .is_some_and(|last| now.saturating_duration_since(last) < MIN_GAP)
        {
            Step::Wait
        } else {
            Step::Move
        }
    }

    pub fn moved(&mut self, now: Instant) {
        self.sighting = None;
        self.last_move = Some(now);
    }
}
