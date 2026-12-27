use std::time::Duration;

use control::Object;
use rt::sleep;

use crate::error::Error;
use crate::start::Node;
use crate::transport::Transport;

const WAIT: Duration = Duration::from_secs(30);
const PAUSE: Duration = Duration::from_millis(20);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Copied {
    pub sequence: u64,
    pub boot: u32,
    pub dkim_next: u32,
    pub access_next: u32,
    pub domain_next: u32,
    pub hook_next: u32,
    pub lost: u64,
    pub objects: Vec<Object>,
}

impl<T: Transport + 'static> Node<T> {
    pub async fn copy_settings(&self) -> Result<Copied, Error> {
        let until = rt::now() + WAIT;
        let mut held = loop {
            match self.hold() {
                Err(Error::Control(control::Error::Busy)) if rt::now() < until => {
                    sleep(PAUSE).await;
                }
                held => break held?,
            }
        };
        let writer = held.writer();
        let table = self.table();
        Ok(Copied {
            sequence: self.spool().changes().watch().head(),
            boot: self.spool().boot(),
            dkim_next: writer.dkim_next(),
            access_next: writer.access_next(),
            domain_next: writer.domain_next(),
            hook_next: writer.hook_next(),
            lost: writer.lost(),
            objects: table.objects(),
        })
    }
}
