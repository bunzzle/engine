use std::cell::Cell;
use std::fmt::Write;
use std::net::IpAddr;
use std::rc::Rc;

use admin::{Admin, Code, Handler, PoolSpec, Reply, Request, TenantSpec};
use control::{
    Domain, Limits, Object, Pool, Scopes, SiteHealth, State, Table, Tenant, Update, Verification,
};
use crypto::Secret;
use dns::{Name, Resolver};
use rt::UnixListener;
use sched::{Node, QueueDone, QueueRefusal, Reason, Refusal, Suppression, Transport};

use crate::backup::{Backup, Failed, Kind};
use crate::domains::{self, Unverified};
use crate::returns::{self, Refused, Unready};

const LIST_BYTES: usize = 60 * 1024;
const SUPPRESSIONS: usize = 100;
const NO_MX: &str = "the config has no [[listen]] with mx = true";

enum Stop {
    Reply(Reply),
    Error(sched::Error),
}

impl From<Reply> for Stop {
    fn from(reply: Reply) -> Self {
        Self::Reply(reply)
    }
}

impl From<sched::Error> for Stop {
    fn from(error: sched::Error) -> Self {
        Self::Error(error)
    }
}

struct Ops<T: Transport + 'static> {
    node: Node<T>,
    cores: u16,
    dns: dns::Settings,
    adding: Cell<bool>,
    turning: Cell<bool>,
    backup: Option<Backup>,
    mx: Option<Name>,
}

struct Alone<'a>(&'a Cell<bool>);

impl Drop for Alone<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

impl<T: Transport + 'static> Handler for Ops<T> {
    async fn handle(&self, request: Request) -> Reply {
        match request {
            Request::Status => self.status().await,
            Request::TenantList(from) => self.tenants(from),
            Request::PoolList(from) => self.pools(from),
            Request::TenantCreate(spec) => self.create(spec).await,
            Request::TenantSuspend(id) => self.switch(id, State::Active, State::Suspended).await,
            Request::TenantResume(id) => self.switch(id, State::Suspended, State::Active).await,
            Request::TenantDelete { tenant, domain } => self.delete(tenant, domain).await,
            Request::PoolSet(spec) => self.pool(spec).await,
            Request::QueueList { tenant, from } => self.queues(tenant, from).await,
            Request::QueueRetry { tenant, queue } => {
                let done = self.node.queue_retry(tenant, queue).await;
                queued(
                    &format!("queue retry {tenant} {queue}"),
                    tenant,
                    queue,
                    done,
                )
            }
            Request::QueueRebind {
                tenant,
                queue,
                pool,
            } => {
                let done = self.node.queue_rebind(tenant, queue, pool).await;
                queued(
                    &format!("queue rebind {tenant} {queue} {pool}"),
                    tenant,
                    queue,
                    done,
                )
            }
            Request::KeyCreate {
                tenant,
                smtp,
                api,
                hooks,
                pool,
            } => {
                let reply = self
                    .key_create(tenant, Scopes { smtp, api, hooks }, pool)
                    .await;
                if reply.code != Code::Ok {
                    logged(&format!("key create {tenant}"), &reply);
                }
                reply
            }
            Request::KeyRevoke { tenant, id } => {
                let reply = self.recorded(self.key_revoke(tenant, id).await).await;
                logged(&format!("key revoke {tenant} {id}"), &reply);
                reply
            }
            Request::KeyList { tenant, from } => self.keys(tenant, from),
            Request::SiteList { from } => self.sites(from).await,
            Request::SitePause { egress, site } => self.site_switch(&site, egress, true),
            Request::SiteResume { egress, site } => self.site_switch(&site, egress, false),
            Request::DomainAdd { tenant, name } => {
                let reply = self.domain_add(tenant, &name).await;
                logged_line(&format!("domain add {tenant} {name:?}"), &reply);
                reply
            }
            Request::DomainVerify { tenant, name } => {
                let reply = self.domain_verify(tenant, &name).await;
                logged_line(&format!("domain verify {tenant} {name:?}"), &reply);
                reply
            }
            Request::DomainList { tenant, from } => self.domains(tenant, from),
            Request::DomainBounces { tenant, on, name } => {
                let reply = either(self.domain_bounces(tenant, &name, on).await);
                let state = if on { "on" } else { "off" };
                logged_line(&format!("domain bounces {tenant} {name:?} {state}"), &reply);
                reply
            }
            Request::SuppressionList { tenant, after } => {
                either(self.suppressions(tenant, after.as_deref()).await)
            }
            Request::SuppressionShow { tenant, address } => {
                either(self.suppression_show(tenant, &address).await)
            }
            Request::SuppressionRemove { tenant, address } => {
                let reply = either(self.suppression_remove(tenant, &address).await);
                eprintln!("admin suppression remove {tenant}: {:?}", reply.code);
                reply
            }
            Request::Backup => {
                let reply = either(self.back_up().await);
                logged("backup", &reply);
                reply
            }
        }
    }
}

impl<T: Transport + 'static> Ops<T> {
    async fn back_up(&self) -> Result<Reply, Reply> {
        let Some(backup) = &self.backup else {
            let text = "the config has no [backup] section";
            return Err(Reply::new(Code::Refused, text));
        };
        let written = backup.run(&self.node, self.cores).await.map_err(failed)?;
        let mut text = format!(
            "backup {} bytes {} suppressions {}\n",
            http::rfc3339(written.time),
            written.bytes,
            written.suppressions
        );
        let records = backup.records(&self.node).await.map_err(|error| {
            let text = format!("the backup is written, but the recovery records are not: {error}");
            Reply::new(Code::Failed, text)
        })?;
        let _ = writeln!(text, "records {}", http::rfc3339(records));
        if written.lost > 0 {
            let _ = writeln!(
                text,
                "warning: {} settings could not be read at the start and are not in the backup",
                written.lost
            );
        }
        Ok(Reply::new(Code::Ok, text))
    }

    async fn recorded(&self, mut reply: Reply) -> Reply {
        if reply.code == Code::Ok
            && let Some(backup) = &self.backup
            && let Err(error) = backup.records(&self.node).await
        {
            if !reply.text.ends_with('\n') {
                reply.text.push('\n');
            }
            let _ = writeln!(
                reply.text,
                "warning: the recovery records were not written: {error}"
            );
        }
        reply
    }

    async fn status(&self) -> Reply {
        let mut text = String::new();
        let _ = writeln!(text, "node {}", self.node.settings().node);
        let _ = writeln!(text, "cores {}", self.cores);
        let _ = writeln!(text, "control version {}", self.node.table().version());
        match &self.backup {
            Some(backup) => {
                for kind in [Kind::Backup, Kind::Records] {
                    let _ = writeln!(text, "{} {}", kind.name(), backup.time(kind).await);
                }
            }
            None => text.push_str("backup off\n"),
        }
        Reply::new(Code::Ok, text)
    }

    fn tenants(&self, from: u32) -> Reply {
        let table = self.node.table();
        let lines = table.tenants().filter(|t| t.id >= from).map(|t| {
            let pools: Vec<String> = t.pools.iter().map(u32::to_string).collect();
            let line = format!(
                "tenant {} {} generation {} pools {} default {} connections {} queued {} rate {} burst {}\n",
                t.id,
                state(t.state),
                t.generation,
                pools.join(","),
                t.default_pool,
                t.limits.connections,
                t.limits.queued,
                t.limits.rate,
                t.limits.burst,
            );
            (t.id, line)
        });
        Reply::new(Code::Ok, listed(lines, None))
    }

    fn pools(&self, from: u32) -> Reply {
        let table = self.node.table();
        let lines = table.pools().filter(|p| p.id >= from).map(|p| {
            let addresses: Vec<String> = p
                .addresses
                .iter()
                .map(|(ip, weight)| format!("{ip}={weight}"))
                .collect();
            (
                p.id,
                format!("pool {} addresses {}\n", p.id, addresses.join(",")),
            )
        });
        Reply::new(Code::Ok, listed(lines, None))
    }

    fn keys(&self, tenant: u32, from: u32) -> Reply {
        let table = self.node.table();
        let Some(current) = table.tenant(tenant).filter(|t| !t.state.deleted()) else {
            return tenant_not_found(tenant);
        };
        let generation = current.generation;
        let lines = table
            .accesses(tenant)
            .filter(move |a| a.id >= from && a.generation == generation)
            .map(|a| {
                let line = format!(
                    "key {} scopes {} pool {} generation {}\n",
                    a.id,
                    scope_list(a.scopes),
                    a.pool,
                    a.generation,
                );
                (a.id, line)
            });
        Reply::new(Code::Ok, listed(lines, None))
    }

    async fn key_create(&self, tenant: u32, scopes: Scopes, pool: u32) -> Reply {
        {
            let table = self.node.table();
            let Some(current) = table.tenant(tenant).filter(|t| !t.state.deleted()) else {
                return tenant_not_found(tenant);
            };
            if current.state != State::Active {
                return Reply::new(Code::Refused, format!("tenant {tenant} is not active"));
            }
        }
        let (access, secret) = match self.node.access_new(tenant, scopes, pool).await {
            Ok(created) => created,
            Err(error) => return key_failed(error),
        };
        let id = access.id;
        eprintln!("admin key create {tenant}: Ok id {id}");
        let secret = std::str::from_utf8(&secret).expect("access tokens are ASCII");
        let mut text = String::with_capacity(secret.len() + 24);
        let _ = write!(text, "key {id} secret ");
        text.push_str(secret);
        text.push('\n');
        Reply::new(Code::Ok, text)
    }

    async fn key_revoke(&self, tenant: u32, id: u32) -> Reply {
        {
            let table = self.node.table();
            if table
                .tenant(tenant)
                .is_none_or(|tenant| tenant.state.deleted())
            {
                return tenant_not_found(tenant);
            }
            let Some(access) = table.access(id).filter(|a| a.tenant == tenant) else {
                return key_not_found(tenant, id);
            };
            if table.gone(tenant, access.generation) {
                return key_not_found(tenant, id);
            }
        }
        match self.node.access_revoke(tenant, id).await {
            Ok(removal) => Reply::new(
                Code::Ok,
                format!("key {id} revoked, version {}\n", removal.version),
            ),
            Err(sched::Error::Control(control::Error::Refused)) => key_not_found(tenant, id),
            Err(error) => key_failed(error),
        }
    }

    fn domains(&self, tenant: u32, from: u32) -> Reply {
        let table = self.node.table();
        let Some(current) = table.tenant(tenant).filter(|t| !t.state.deleted()) else {
            return tenant_not_found(tenant);
        };
        let generation = current.generation;
        let lines = table
            .domains(tenant)
            .filter(move |d| d.id >= from && d.generation == generation)
            .map(|d| (d.id, self.domain_line(d)));
        Reply::new(Code::Ok, listed(lines, None))
    }

    fn active(&self, tenant: u32) -> Result<u32, Reply> {
        let table = self.node.table();
        match table.tenant(tenant).filter(|t| !t.state.deleted()) {
            None => Err(tenant_not_found(tenant)),
            Some(current) if current.state != State::Active => Err(Reply::new(
                Code::Refused,
                format!("tenant {tenant} is not active"),
            )),
            Some(current) => Ok(current.generation),
        }
    }

    async fn suppressions(&self, tenant: u32, after: Option<&str>) -> Result<Reply, Reply> {
        let generation = self.active(tenant)?;
        let lists = self.node.suppressions();
        let after = match after {
            Some(address) => Some(
                lists
                    .hash(tenant, generation, address)
                    .await
                    .map_err(unanswered)?,
            ),
            None => None,
        };
        let mut listed = lists
            .list(tenant, after, SUPPRESSIONS + 1)
            .await
            .map_err(unanswered)?
            .listed;
        let more = listed.len() > SUPPRESSIONS;
        listed.truncate(SUPPRESSIONS);
        let mut text = String::new();
        for row in &listed {
            text.push_str(&suppression_line(&row.address, &row.suppression));
        }
        if let Some(last) = listed.last().filter(|_| more) {
            let _ = writeln!(text, "more after {}", last.address);
        }
        Ok(Reply::new(Code::Ok, text))
    }

    async fn suppression_show(&self, tenant: u32, address: &str) -> Result<Reply, Reply> {
        self.active(tenant)?;
        let address = sched::normalize(address).ok_or_else(|| unanswered(Refusal::Address))?;
        let found = self.node.suppressions().get(tenant, &address).await;
        let suppression = found
            .map_err(unanswered)?
            .ok_or_else(|| not_suppressed(tenant, &address))?;
        Ok(Reply::new(
            Code::Ok,
            suppression_line(&address, &suppression),
        ))
    }

    async fn suppression_remove(&self, tenant: u32, address: &str) -> Result<Reply, Reply> {
        self.active(tenant)?;
        let address = sched::normalize(address).ok_or_else(|| unanswered(Refusal::Address))?;
        let removed = self.node.suppressions().remove(tenant, &address).await;
        if !removed.map_err(unanswered)? {
            return Err(not_suppressed(tenant, &address));
        }
        Ok(Reply::new(
            Code::Ok,
            format!("suppression {address} removed\n"),
        ))
    }

    async fn domain_add(&self, tenant: u32, name: &str) -> Reply {
        if let Err(reply) = self.active(tenant) {
            return reply;
        }
        if self.adding.replace(true) {
            return Reply::new(Code::Busy, "another domain is being added");
        }
        let _adding = Alone(&self.adding);
        let domain = match domains::add(&self.node, tenant, name).await {
            Ok(domain) => domain,
            Err(error) => return key_failed(error),
        };
        let mut text = self.domain_line(&domain);
        for dkim in domains::keys(&self.node.table(), &domain) {
            text.push_str(&domains::record(dkim));
        }
        Reply::new(Code::Ok, text)
    }

    async fn domain_verify(&self, tenant: u32, name: &str) -> Reply {
        if let Err(reply) = self.active(tenant) {
            return reply;
        }
        let found = domains::find(&self.node.table(), tenant, name).cloned();
        let Some(domain) = found else {
            return domain_not_found(tenant, name);
        };
        let resolver = match self.resolver() {
            Ok(resolver) => resolver,
            Err(reply) => return reply,
        };
        match domains::verify(&self.node, &resolver, domain).await {
            Ok(domain) => Reply::new(Code::Ok, self.domain_line(&domain)),
            Err(Unverified::Keyless) => Reply::new(
                Code::Refused,
                format!("domain {name:?} has no complete keys, run `domain add` again"),
            ),
            Err(Unverified::Missing(records)) => Reply::new(
                Code::Refused,
                format!(
                    "not verified, publish each line as the only TXT record of its name:\n{}",
                    records.concat()
                ),
            ),
            Err(Unverified::Dns(name)) => {
                Reply::new(Code::Failed, format!("DNS lookup of {name} failed"))
            }
            Err(Unverified::Error(error)) => key_failed(error),
        }
    }

    async fn domain_bounces(&self, tenant: u32, name: &str, on: bool) -> Result<Reply, Reply> {
        self.active(tenant)?;
        let found = domains::find(&self.node.table(), tenant, name).cloned();
        let domain = found.ok_or_else(|| domain_not_found(tenant, name))?;
        if self.turning.replace(true) {
            let text = "bounces are being turned on or off by another command";
            return Err(Reply::new(Code::Busy, text));
        }
        let _turning = Alone(&self.turning);
        let changed = if on {
            self.bounces_on(&domain).await?
        } else {
            returns::disable(&self.node, tenant, domain.id)
                .await
                .map_err(key_failed)?
        };
        Ok(Reply::new(Code::Ok, self.domain_line(&changed)))
    }

    async fn bounces_on(&self, domain: &Domain) -> Result<Domain, Reply> {
        let host = self
            .mx
            .as_ref()
            .ok_or_else(|| Reply::new(Code::Refused, NO_MX))?;
        let resolver = self.resolver()?;
        let hosts = std::slice::from_ref(host);
        returns::enable(&self.node, &resolver, hosts, domain.tenant, domain.id)
            .await
            .map_err(|unready| match unready {
                Unready::Unverified => Reply::new(
                    Code::Refused,
                    format!(
                        "domain {} is not verified, run `domain verify` first",
                        domain.name
                    ),
                ),
                Unready::Dns(refused) => unpublished(&domain.name, host, refused),
                Unready::Error(error) => key_failed(error),
            })
    }

    fn resolver(&self) -> Result<Resolver, Reply> {
        let seed =
            Secret::<32>::random().map_err(|_| Reply::new(Code::Failed, "no random bytes"))?;
        Ok(Resolver::new(self.dns.clone(), &seed))
    }

    fn domain_line(&self, domain: &Domain) -> String {
        let state = match domain.state {
            Verification::Unverified => "unverified",
            Verification::Verified => "verified",
        };
        let bounces = match (domain.return_path, &self.mx) {
            (false, _) => String::new(),
            (true, Some(_)) => " bounces on".to_owned(),
            (true, None) => format!(" bounces on, but {NO_MX}"),
        };
        format!("domain {} {} {state}{bounces}\n", domain.id, domain.name)
    }

    async fn queues(&self, tenant: u32, from: u32) -> Reply {
        let known = self
            .node
            .table()
            .tenant(tenant)
            .is_some_and(|t| !t.state.deleted());
        if !known {
            return Reply::new(Code::NotFound, format!("tenant {tenant} not found"));
        }
        let page = match self.node.queue_list(tenant, from).await {
            Ok(page) => page,
            Err(refusal) => return refused(tenant, 0, refusal),
        };
        let lines = page.rows.iter().map(|row| {
            let draining = if row.draining { " draining" } else { "" };
            let line = format!(
                "queue {} domain {} generation {} pool {} waiting {} in-flight {}{draining}\n",
                row.id,
                row.domain,
                row.generation,
                row.pool,
                row.waiting.recipients,
                row.waiting.in_flight,
            );
            (row.id, line)
        });
        Reply::new(Code::Ok, listed(lines, page.next))
    }

    async fn sites(&self, from: Option<(String, IpAddr)>) -> Reply {
        let page = match self
            .node
            .site_list(from.map(|(site, egress)| (site.into_boxed_str(), egress)))
            .await
        {
            Ok(page) => page,
            Err(refusal) => return refused(0, 0, refusal),
        };
        let mut text = String::new();
        let mut cut = None;
        for row in &page.rows {
            let state = if row.paused {
                "paused"
            } else {
                match row.health {
                    SiteHealth::Normal => "normal",
                    SiteHealth::Probe => "probe",
                    SiteHealth::Dead => "dead",
                }
            };
            let rate = row
                .rate
                .map_or_else(|| "none".to_owned(), |rate| format!("{rate}/h"));
            let line = format!(
                "site {} egress {} window {} limit {} in-use {} state {} rate {}\n",
                row.site, row.egress, row.window, row.limit, row.in_use, state, rate,
            );
            if text.len() + line.len() > LIST_BYTES {
                cut = Some((row.site.clone(), row.egress));
                break;
            }
            text.push_str(&line);
        }
        if let Some((site, egress)) = cut.or(page.next) {
            let _ = writeln!(text, "more from {site} {egress}");
        }
        Reply::new(Code::Ok, text)
    }

    fn site_switch(&self, site: &str, egress: IpAddr, on: bool) -> Reply {
        let verb = if on { "pause" } else { "resume" };
        let reply = if self.node.site_pause(egress, site, on) {
            let done = if on { "paused" } else { "resumed" };
            Reply::new(Code::Ok, format!("site {site} egress {egress} {done}\n"))
        } else {
            Reply::new(Code::Refused, "site control is off")
        };
        logged(&format!("site {verb} {egress} {site}"), &reply);
        reply
    }

    async fn create(&self, spec: TenantSpec) -> Reply {
        let id = spec.id;
        let wanted = Tenant {
            id,
            generation: 1,
            state: State::Active,
            default_pool: spec.pools.first().copied().unwrap_or(0),
            pools: spec.pools,
            limits: Limits {
                rate: spec.rate,
                burst: spec.burst,
                connections: spec.connections,
                queued: spec.queued,
            },
        };
        let command = format!("tenant create {id}");
        self.write(command, format!("tenant {id} created"), move |table| {
            if let Some(current) = table.tenant(id) {
                let reply = if current.state.deleted() {
                    let state = state(current.state);
                    let text = format!("tenant {id} is {state}, its id cannot be used again");
                    Reply::new(Code::Refused, text)
                } else if *current == wanted {
                    Reply::new(Code::Ok, format!("tenant {id} exists with this spec"))
                } else {
                    Reply::new(Code::Refused, format!("tenant {id} exists"))
                };
                return Err(Stop::Reply(reply));
            }
            if let Some(missing) = wanted.pools.iter().find(|p| table.pool(**p).is_none()) {
                return Err(Stop::Reply(Reply::new(
                    Code::NotFound,
                    format!("pool {missing} not found"),
                )));
            }
            Ok(Object::Tenant(wanted))
        })
        .await
    }

    async fn switch(&self, id: u32, from: State, to: State) -> Reply {
        let command = format!("tenant {} {id}", verb(to));
        self.write(
            command,
            format!("tenant {id} {}", state(to)),
            move |table| {
                let Some(tenant) = table.tenant(id) else {
                    return Err(Stop::Reply(Reply::new(
                        Code::NotFound,
                        format!("tenant {id} not found"),
                    )));
                };
                if tenant.state == to {
                    return Err(Stop::Reply(Reply::new(
                        Code::Ok,
                        format!("tenant {id} already {}", state(to)),
                    )));
                }
                if tenant.state != from {
                    return Err(Stop::Reply(Reply::new(
                        Code::Refused,
                        format!("tenant {id} is {}", state(tenant.state)),
                    )));
                }
                Ok(Object::Tenant(Tenant {
                    state: to,
                    ..tenant.clone()
                }))
            },
        )
        .await
    }

    async fn delete(&self, id: u32, domain: Option<String>) -> Reply {
        let command = match &domain {
            Some(name) => format!("tenant delete {id} domain {name:?}"),
            None => format!("tenant delete {id} without-domains"),
        };
        let allow = move |table: &Table| deletable(table, id, domain.as_deref());
        let result = self.node.delete_tenant_if(id, allow).await;
        let reply = written(&format!("tenant {id} deleting"), result);
        let reply = self.recorded(reply).await;
        logged(&command, &reply);
        reply
    }

    async fn pool(&self, spec: PoolSpec) -> Reply {
        let id = spec.id;
        let addresses: Vec<(IpAddr, u16)> = spec
            .addresses
            .into_iter()
            .map(|(ip, weight)| (ip.to_canonical(), weight))
            .collect();
        let mut ips: Vec<IpAddr> = addresses.iter().map(|a| a.0).collect();
        ips.sort_unstable();
        ips.dedup();
        if ips.len() != addresses.len()
            || ips
                .iter()
                .any(|ip| ip.is_unspecified() || ip.is_multicast())
        {
            return Reply::new(Code::Refused, "invalid addresses");
        }
        let pool = Pool { id, addresses };
        self.write(
            format!("pool set {id}"),
            format!("pool {id} set"),
            move |_| Ok(Object::Pool(pool)),
        )
        .await
    }

    async fn write<F>(&self, command: String, done: String, build: F) -> Reply
    where
        F: FnOnce(&Table) -> Result<Object, Stop> + 'static,
    {
        let reply = written(&done, self.node.write_with(build).await);
        logged(&command, &reply);
        reply
    }
}

fn failed(failed: Failed) -> Reply {
    match failed {
        Failed::Busy(what) => Reply::new(Code::Busy, what),
        Failed::Refused(what) => Reply::new(Code::Refused, what),
        Failed::Other(what) => Reply::new(Code::Failed, what),
    }
}

fn written(done: &str, result: Result<Update, Stop>) -> Reply {
    match result {
        Ok(update) => Reply::new(Code::Ok, format!("{done}, version {}\n", update.version)),
        Err(Stop::Reply(reply)) => reply,
        Err(Stop::Error(sched::Error::Control(control::Error::Busy))) => {
            Reply::new(Code::Busy, "another change is being written")
        }
        Err(Stop::Error(sched::Error::Control(
            error @ (control::Error::Invalid(_) | control::Error::Refused),
        ))) => Reply::new(Code::Refused, error.to_string()),
        Err(Stop::Error(error)) => Reply::new(Code::Failed, error.to_string()),
    }
}

fn deletable(table: &Table, id: u32, domain: Option<&str>) -> Result<(), Stop> {
    let tenant = table.tenant(id).ok_or_else(|| tenant_not_found(id))?;
    match tenant.state {
        State::Suspended => {}
        State::Active => {
            let text = format!("tenant {id} is active, suspend it first");
            return Err(Reply::new(Code::Refused, text).into());
        }
        State::Deleting | State::Deleted => {
            let text = format!("tenant {id} already {}", state(tenant.state));
            return Err(Reply::new(Code::Ok, text).into());
        }
    }
    let Some(name) = domain else {
        let mut domains = table.domains(id);
        if domains.any(|d| d.generation == tenant.generation) {
            let text = format!("tenant {id} has domains, name one of them");
            return Err(Reply::new(Code::Refused, text).into());
        }
        return Ok(());
    };
    if domains::find(table, id, name).is_none() {
        return Err(domain_not_found(id, name).into());
    }
    Ok(())
}

fn unpublished(name: &str, host: &Name, refused: Refused) -> Reply {
    let bounce = format!("{}.{name}", sched::RETURN_PREFIX);
    let why = match refused {
        Refused::Name => {
            let text = format!("domain {name} is too long for bounce addresses");
            return Reply::new(Code::Refused, text);
        }
        Refused::Dns => {
            return Reply::new(Code::Failed, format!("DNS lookup of {bounce} failed"));
        }
        Refused::Cname => format!("{bounce} is not a CNAME of {host}"),
        Refused::Mx => format!("the MX records of {host} must name only {host}"),
        Refused::Spf => format!("{host} must have exactly one SPF record"),
        Refused::Address => format!("{host} has no address record"),
    };
    Reply::new(
        Code::Refused,
        format!(
            "{why}, bounces need these records:\n\
             {bounce}. IN CNAME {host}.\n\
             {host}. IN MX 10 {host}.\n\
             {host}. IN TXT \"v=spf1 ...\" with every sending address\n\
             {host}. IN A or AAAA with the public address of this server\n"
        ),
    )
}

fn suppression_line(address: &str, suppression: &Suppression) -> String {
    let reason = match suppression.reason {
        Reason::Bounce => "bounce",
        Reason::Complaint => "complaint",
        Reason::Unsubscribe => "unsubscribe",
        Reason::Manual => "manual",
    };
    let created = http::rfc3339(suppression.created);
    let until = suppression
        .until
        .map(|until| format!(" until {}", http::rfc3339(until)))
        .unwrap_or_default();
    format!("suppression reason {reason} created {created}{until} address {address}\n")
}

fn not_suppressed(tenant: u32, address: &str) -> Reply {
    Reply::new(
        Code::NotFound,
        format!("address {address:?} of tenant {tenant} is not suppressed"),
    )
}

fn unanswered(refusal: Refusal) -> Reply {
    let code = match refusal {
        Refusal::Busy => Code::Busy,
        refusal if refusal.temporary() => Code::Failed,
        _ => Code::Refused,
    };
    Reply::new(code, refusal.to_string())
}

fn either(reply: Result<Reply, Reply>) -> Reply {
    match reply {
        Ok(reply) | Err(reply) => reply,
    }
}

pub(crate) fn scope_list(scopes: Scopes) -> String {
    let mut names = Vec::new();
    if scopes.smtp {
        names.push("smtp");
    }
    if scopes.api {
        names.push("api");
    }
    if scopes.hooks {
        names.push("hooks");
    }
    names.join(",")
}

fn logged(command: &str, reply: &Reply) {
    eprintln!(
        "admin {command}: {:?} {}",
        reply.code,
        reply.text.trim_end()
    );
}

fn logged_line(command: &str, reply: &Reply) {
    let line = reply.text.lines().next().unwrap_or_default();
    eprintln!("admin {command}: {:?} {line}", reply.code);
}

fn tenant_not_found(tenant: u32) -> Reply {
    Reply::new(Code::NotFound, format!("tenant {tenant} not found"))
}

fn domain_not_found(tenant: u32, name: &str) -> Reply {
    Reply::new(
        Code::NotFound,
        format!("domain {name:?} of tenant {tenant} not found"),
    )
}

fn key_not_found(tenant: u32, id: u32) -> Reply {
    Reply::new(
        Code::NotFound,
        format!("key {id} of tenant {tenant} not found"),
    )
}

fn key_failed(error: sched::Error) -> Reply {
    match error {
        sched::Error::Control(control::Error::Busy) => {
            Reply::new(Code::Busy, "another change is being written")
        }
        sched::Error::Control(error @ (control::Error::Invalid(_) | control::Error::Refused)) => {
            Reply::new(Code::Refused, error.to_string())
        }
        error => Reply::new(Code::Failed, error.to_string()),
    }
}

fn queued(command: &str, tenant: u32, queue: u32, done: Result<QueueDone, QueueRefusal>) -> Reply {
    let reply = match done {
        Ok(QueueDone::Retried(waiting)) => Reply::new(
            Code::Ok,
            format!("queue {queue} retry now, {waiting} recipients waiting\n"),
        ),
        Ok(QueueDone::Rebound(id)) => {
            Reply::new(Code::Ok, format!("queue {queue} rebound, now queue {id}\n"))
        }
        Err(refusal) => refused(tenant, queue, refusal),
    };
    eprintln!(
        "admin {command}: {:?} {}",
        reply.code,
        reply.text.trim_end()
    );
    reply
}

fn refused(tenant: u32, queue: u32, refusal: QueueRefusal) -> Reply {
    match refusal {
        QueueRefusal::NotFound => Reply::new(
            Code::NotFound,
            format!("queue {queue} of tenant {tenant} not found"),
        ),
        QueueRefusal::Tenant => Reply::new(Code::Refused, format!("tenant {tenant} is not active")),
        QueueRefusal::Pool => Reply::new(
            Code::Refused,
            format!("pool not allowed for tenant {tenant}"),
        ),
        QueueRefusal::Draining => Reply::new(
            Code::Refused,
            format!("queue {queue} is draining into another queue"),
        ),
        QueueRefusal::Unanswered => Reply::new(Code::Failed, "a core did not answer"),
        QueueRefusal::Failed(error) => Reply::new(Code::Failed, error.to_string()),
    }
}

fn listed(lines: impl Iterator<Item = (u32, String)>, next: Option<u32>) -> String {
    let mut text = String::new();
    for (id, line) in lines {
        if text.len() + line.len() > LIST_BYTES {
            let _ = writeln!(text, "more from {id}");
            return text;
        }
        text.push_str(&line);
    }
    if let Some(next) = next {
        let _ = writeln!(text, "more from {next}");
    }
    text
}

fn verb(to: State) -> &'static str {
    match to {
        State::Suspended => "suspend",
        _ => "resume",
    }
}

pub(crate) fn state(state: State) -> &'static str {
    match state {
        State::Active => "active",
        State::Suspended => "suspended",
        State::Deleting => "deleting",
        State::Deleted => "deleted",
    }
}

pub(crate) fn serve<T: Transport + 'static>(
    listener: UnixListener,
    node: &Node<T>,
    (cores, engine): (u16, u32),
    dns: &dns::Settings,
    backup: Option<Backup>,
    mx: Option<Name>,
) -> Admin {
    let ops = Ops {
        node: node.clone(),
        cores,
        dns: dns.clone(),
        adding: Cell::new(false),
        turning: Cell::new(false),
        backup,
        mx,
    };
    admin::serve(listener, vec![engine, 0], Rc::new(ops))
}
