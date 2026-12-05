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
    gap_end: Option<Instant>,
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
            gap_end: None,
        }
    }

    pub fn step(&mut self, day: u32, wall_day: u32, now: Instant) -> Step {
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
        if now.saturating_duration_since(first_seen) < self.hold
            || self.gap_end.is_some_and(|end| now < end)
        {
            if wall_day > target {
                Step::Ahead
            } else {
                Step::Wait
            }
        } else {
            Step::Move
        }
    }

    pub fn moved(&mut self, now: Instant) {
        self.sighting = None;
        self.gap_left(now, MIN_GAP);
    }

    pub fn gap_left(&mut self, now: Instant, left: Duration) {
        self.gap_end = Some(now + left);
    }
}
