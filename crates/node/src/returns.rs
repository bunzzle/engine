use control::{Domain, Verification};
use dns::{Found, Name, Record, Resolver, Type};
use sched::{Error, Node, RETURN_PREFIX, Transport};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    Name,
    Dns,
    Mx,
    Cname,
    Spf,
    Address,
}

#[derive(Debug)]
pub enum Unready {
    Unverified,
    Dns(Refused),
    Error(Error),
}

pub async fn check(resolver: &Resolver, name: &str, hosts: &[Name]) -> Result<(), Refused> {
    let long = !sched::returnable(name);
    let name = Name::parse(name).map_err(|_| Refused::Name)?;
    if long || name.is_root() {
        return Err(Refused::Name);
    }
    let name = name.prefixed(RETURN_PREFIX).map_err(|_| Refused::Name)?;
    let mx = resolver
        .lookup(&name, Type::Mx)
        .await
        .map_err(|_| Refused::Dns)?;
    if mx.name == name || !hosts.contains(&mx.name) {
        return Err(Refused::Cname);
    }
    let Found::Records(records) = &mx.found else {
        return Err(Refused::Mx);
    };
    let mut exchanges = records.iter().filter_map(|record| match record {
        Record::Mx { exchange, .. } => Some(exchange),
        _ => None,
    });
    if !exchanges.next().is_some_and(|first| hosts.contains(first))
        || !exchanges.all(|exchange| hosts.contains(exchange))
    {
        return Err(Refused::Mx);
    }
    let txt = resolver
        .lookup(&name, Type::Txt)
        .await
        .map_err(|_| Refused::Dns)?;
    if txt.name != mx.name {
        return Err(Refused::Cname);
    }
    let Found::Records(records) = &txt.found else {
        return Err(Refused::Spf);
    };
    let spf_count = records
        .iter()
        .filter(|record| {
            matches!(record, Record::Txt(value) if value
                .split(|&byte| byte == b' ')
                .next()
                .is_some_and(|version| version.eq_ignore_ascii_case(b"v=spf1")))
        })
        .take(2)
        .count();
    if spf_count != 1 {
        return Err(Refused::Spf);
    }
    for kind in [Type::A, Type::Aaaa] {
        let host = resolver.lookup(&mx.name, kind).await;
        if matches!(host.map_err(|_| Refused::Dns)?.found, Found::Records(_)) {
            return Ok(());
        }
    }
    Err(Refused::Address)
}

pub async fn enable<T: Transport + 'static>(
    node: &Node<T>,
    resolver: &Resolver,
    hosts: &[Name],
    tenant: u32,
    id: u32,
) -> Result<Domain, Unready> {
    let domain = read_domain(node, tenant, id).map_err(Unready::Error)?;
    if domain.state != Verification::Verified {
        return Err(Unready::Unverified);
    }
    check(resolver, &domain.name, hosts)
        .await
        .map_err(Unready::Dns)?;
    let current = read_domain(node, tenant, id).map_err(Unready::Error)?;
    if current.name != domain.name || current.generation != domain.generation {
        return Err(Unready::Error(control::Error::Refused.into()));
    }
    node.return_path_set(tenant, id, true)
        .await
        .map_err(Unready::Error)
}

pub async fn disable<T: Transport + 'static>(
    node: &Node<T>,
    tenant: u32,
    id: u32,
) -> Result<Domain, Error> {
    node.return_path_set(tenant, id, false).await
}

fn read_domain<T: Transport + 'static>(
    node: &Node<T>,
    tenant: u32,
    id: u32,
) -> Result<Domain, Error> {
    node.table()
        .domain(tenant, id)
        .cloned()
        .ok_or_else(|| control::Error::Refused.into())
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;
    use std::time::Duration;

    use super::{Refused, check};

    #[test]
    fn invalid_names_are_refused_before_dns() {
        let driver = Rc::new(rt::sim::SimDriver::new(1, rt::sim::Config::default()));
        rt::Runtime::new(driver).block_on(async {
            rt::timeout(Duration::from_secs(1), async {
                let resolver = dns::Resolver::new(
                    dns::Settings::new(Vec::new()),
                    &crypto::Secret::new([1; 32]),
                );
                assert_eq!(check(&resolver, "", &[]).await, Err(Refused::Name));
                assert_eq!(
                    check(&resolver, "a..example", &[]).await,
                    Err(Refused::Name)
                );
                let long = ["a".repeat(62).as_str(); 4].join(".");
                assert_eq!(check(&resolver, &long, &[]).await, Err(Refused::Name));
                assert_eq!(resolver.sent(), 0);
            })
            .await
            .expect("check in time");
        });
    }
}
