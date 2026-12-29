use std::cell::RefCell;
use std::collections::BTreeMap;

use rt::{Instant, now};

use crate::pool::Remote;

const MOST: usize = 10_000;

#[derive(Default)]
pub(crate) struct Crowded(RefCell<BTreeMap<Remote, Instant>>);

impl Crowded {
    pub(crate) fn mark(&self, remote: &Remote, until: Instant) {
        if self.0.borrow().len() >= MOST {
            self.prune();
        }
        let mut marks = self.0.borrow_mut();
        if marks.len() < MOST || marks.contains_key(remote) {
            marks.insert(remote.clone(), until);
        }
    }

    pub(crate) fn holds(&self, remote: &Remote) -> bool {
        let marks = self.0.borrow();
        marks.get(remote).is_some_and(|until| *until > now())
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.borrow().is_empty()
    }

    pub(crate) fn prune(&self) {
        let now = now();
        self.0.borrow_mut().retain(|_, until| *until > now);
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use rt::Runtime;
    use rt::sim::{Config, SimDriver};
    use rt::sleep;

    use super::*;

    fn site(n: usize) -> Remote {
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        Remote::Site(ip, format!("mx{n}.example").into())
    }

    #[test]
    fn marks_end_and_stay_within_the_limit() {
        let driver = std::rc::Rc::new(SimDriver::new(1, Config::default()));
        Runtime::new(driver).block_on(async {
            let crowded = Crowded::default();
            let until = now() + Duration::from_secs(10);
            for n in 0..MOST + 5 {
                crowded.mark(&site(n), until);
            }
            assert_eq!(crowded.0.borrow().len(), MOST);
            assert!(crowded.holds(&site(0)) && !crowded.holds(&site(MOST)));
            sleep(Duration::from_secs(5)).await;
            crowded.mark(&site(0), now() + Duration::from_secs(10));
            sleep(Duration::from_secs(6)).await;
            assert!(crowded.holds(&site(0)) && !crowded.holds(&site(1)));
            crowded.mark(&site(MOST), now() + Duration::from_secs(10));
            assert!(crowded.holds(&site(MOST)));
            assert_eq!(crowded.0.borrow().len(), 2);
            sleep(Duration::from_secs(20)).await;
            crowded.prune();
            assert!(crowded.is_empty());
        });
    }
}
