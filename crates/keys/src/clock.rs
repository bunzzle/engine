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
    started: Option<Instant>,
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
            started: None,
            last_move: None,
        }
    }

    pub fn step(&mut self, day: u32, wall_day: u32, now: Instant) -> Step {
        let started = *self.started.get_or_insert(now);
        if wall_day <= day {
            self.sighting = None;
            return if wall_day < day {
                Step::Behind
            } else {
                Step::Wait
            };
        }
        let Some(target) = day.checked_add(1) else {
            self.sighting = None;
            return Step::Ahead;
        };

        let first_seen = match &self.sighting {
            Some(seen)
                if seen.day == target
                    && now.saturating_duration_since(seen.last_seen) <= self.hold / 2 =>
            {
                seen.first_seen
            }
            _ => now,
        };
        self.sighting = Some(Sighting {
            day: target,
            first_seen,
            last_seen: now,
        });
        let catching_up = wall_day > target;
        let gap_start = self.last_move.max(catching_up.then_some(started));
        if now.saturating_duration_since(first_seen) < self.hold
            || gap_start.is_some_and(|since| now.saturating_duration_since(since) < MIN_GAP)
        {
            if catching_up { Step::Ahead } else { Step::Wait }
        } else {
            Step::Move
        }
    }

    pub fn moved(&mut self, now: Instant) {
        self.sighting = None;
        self.last_move = Some(now);
    }
}
