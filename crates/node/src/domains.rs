use std::fmt::Write;

use control::{Dkim, Domain, Table, Verification};
use crypto::{DkimAlg, Secret};
use dns::{Found, Name, Record, Resolver, Type};
use sched::{Error, Node, Transport};

const TEXT: usize = 255;

#[derive(Debug)]
pub enum Unverified {
    Keyless,
    Missing(Vec<String>),
    Dns(String),
    Error(Error),
}

pub fn find<'a>(table: &'a Table, tenant: u32, name: &str) -> Option<&'a Domain> {
    let generation = table.tenant(tenant)?.generation;
    table
        .domains(tenant)
        .find(|d| d.generation == generation && d.name.eq_ignore_ascii_case(name))
}

pub fn keys<'a>(table: &'a Table, domain: &Domain) -> impl Iterator<Item = &'a Dkim> {
    let (tenant, generation) = (domain.tenant, domain.generation);
    [domain.rsa, domain.ed25519]
        .into_iter()
        .filter_map(move |id| table.dkim(tenant, id))
        .filter(move |dkim| dkim.generation == generation)
}

pub fn record(dkim: &Dkim) -> String {
    let mut line = format!("{}. IN TXT", dkim.name());
    let text = dkim.txt();
    let mut rest = text.as_str();
    while !rest.is_empty() {
        let (part, after) = rest.split_at(rest.len().min(TEXT));
        let _ = write!(line, " \"{part}\"");
        rest = after;
    }
    line.push('\n');
    line
}

pub async fn add<T: Transport + 'static>(
    node: &Node<T>,
    tenant: u32,
    name: &str,
) -> Result<Domain, Error> {
    let name = name.to_ascii_lowercase();
    if !control::verifiable(&name) {
        return Err(control::Error::Invalid("domain").into());
    }
    if Dkim::check_name(&name, &selector(DkimAlg::RsaSha256)?).is_err() {
        return Err(control::Error::Invalid("domain: too long for a DKIM record").into());
    }
    let found = find(&node.table(), tenant, &name).cloned();
    let mut domain = match found {
        Some(domain) => domain,
        None => node.domain_new(tenant, &name).await?,
    };
    if domain.rsa != 0 && domain.ed25519 != 0 {
        return Ok(domain);
    }
    if domain.rsa == 0 {
        domain.rsa = key(node, &domain, DkimAlg::RsaSha256).await?;
    }
    if domain.ed25519 == 0 {
        domain.ed25519 = key(node, &domain, DkimAlg::Ed25519Sha256).await?;
    }
    node.domain_write(domain).await
}

async fn key<T: Transport + 'static>(
    node: &Node<T>,
    domain: &Domain,
    alg: DkimAlg,
) -> Result<u32, Error> {
    let made = node
        .table()
        .dkims(domain.tenant)
        .find(|d| d.alg == alg && d.generation == domain.generation && d.domain == domain.name)
        .map(|d| d.id);
    if let Some(id) = made {
        return Ok(id);
    }
    let selector = selector(alg)?;
    let dkim = node
        .dkim_new(domain.tenant, alg, &domain.name, &selector)
        .await?;
    Ok(dkim.id)
}

fn selector(alg: DkimAlg) -> Result<String, Error> {
    let random = Secret::<4>::random().map_err(|_| control::Error::Invalid("random source"))?;
    let kind = match alg {
        DkimAlg::RsaSha256 => 'r',
        DkimAlg::Ed25519Sha256 => 'e',
    };
    Ok(format!(
        "bz{:08x}{kind}",
        u32::from_be_bytes(*random.expose())
    ))
}

pub async fn verify<T: Transport + 'static>(
    node: &Node<T>,
    resolver: &Resolver,
    domain: Domain,
) -> Result<Domain, Unverified> {
    if domain.state == Verification::Verified {
        return Ok(domain);
    }
    let wanted: Vec<Dkim> = keys(&node.table(), &domain).cloned().collect();
    if wanted.is_empty() {
        return Err(Unverified::Keyless);
    }
    let mut missing = Vec::new();
    for dkim in &wanted {
        if !published(resolver, dkim).await? {
            missing.push(record(dkim));
        }
    }
    if !missing.is_empty() {
        return Err(Unverified::Missing(missing));
    }
    node.domain_write(Domain {
        state: Verification::Verified,
        ..domain
    })
    .await
    .map_err(Unverified::Error)
}

async fn published(resolver: &Resolver, dkim: &Dkim) -> Result<bool, Unverified> {
    let name = dkim.name();
    let failed = || Unverified::Dns(name.clone());
    let query = Name::parse(&name).map_err(|_| failed())?;
    let answer = resolver
        .lookup(&query, Type::Txt)
        .await
        .map_err(|_| failed())?;
    let Found::Records(records) = &answer.found else {
        return Ok(false);
    };
    let wanted = compact(dkim.txt().as_bytes());
    let mut texts = records.iter().filter_map(|record| match record {
        Record::Txt(text) => Some(text),
        _ => None,
    });
    Ok(match (texts.next(), texts.next()) {
        (Some(text), None) => compact(text) == wanted,
        _ => false,
    })
}

fn compact(text: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = text
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    if out.last() == Some(&b';') {
        out.pop();
    }
    out
}
