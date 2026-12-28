use std::cell::Cell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use control::{
    Created, Domain, KeyError, KeySource, Limits, Object, Ready, State, Tenant, Verification,
};
use crypto::{DkimAlg, Secret, TenantKeys, Wrap};
use dns::{Name, Resolver, Type};
use node::domains::{self, Unverified};
use node::returns::{Refused, Unready, check, disable, enable};
use rt::{Buf, JoinHandle, Runtime, UdpSocket, spawn, timeout};
use sched::{
    Answered, Attempt, Batched, Clock, Keys, Made, Meshes, Node, Parts, Transport, Unsealable,
    Unwrapped,
};
use store::{DataFile, Options, SLOT_SIZE, Setup, boot};

use crate::packets;

const DNS_AT: SocketAddr = SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 53)),
    53,
);
const DOMAIN: &str = "sender.example";
const QUERY: &str = "bounce.sender.example";
const HOST: &str = "mx.example.net";
const WAIT: Duration = Duration::from_secs(30);

fn sim(future: impl Future<Output = ()> + 'static) {
    let driver = Rc::new(rt::sim::SimDriver::new(23, rt::sim::Config::default()));
    Runtime::new(driver).block_on(async {
        timeout(WAIT, future).await.expect("test in time");
    });
}

fn resolver() -> Resolver {
    let mut settings = dns::Settings::new(vec![DNS_AT]);
    settings.tries = 1;
    Resolver::new(settings, &Secret::new([7; 32]))
}

fn host() -> Name {
    Name::parse("MX.Example.NET.").expect("host")
}

fn mx(owner: &str) -> packets::Rr {
    mx_to(owner, HOST)
}

fn mx_to(owner: &str, exchange: &str) -> packets::Rr {
    packets::rr(owner, Type::Mx.code(), 300, packets::mx(10, exchange))
}

fn cname(target: &str) -> packets::Rr {
    packets::rr(QUERY, 5, 300, packets::wire(target))
}

fn txt(texts: &[&[u8]]) -> Vec<packets::Rr> {
    txt_at(HOST, texts)
}

fn txt_at(target: &str, texts: &[&[u8]]) -> Vec<packets::Rr> {
    let mut answers = vec![cname(target)];
    answers.extend(texts.iter().map(|text| {
        let mut data = vec![u8::try_from(text.len()).expect("short TXT")];
        data.extend_from_slice(text);
        packets::rr(target, Type::Txt.code(), 300, data)
    }));
    answers
}

async fn respond(socket: &UdpSocket, name: &str, kind: Type, answers: &[packets::Rr]) {
    let (got, query) = socket.recv_from(Buf::new(512)).await;
    let (_, from) = got.expect("query");
    let name = Name::parse(name).expect("query name");
    assert_eq!(query[2..], dns::wire::query(0, &name, kind, false)[2..]);
    let packet = packets::reply(&query, 0, answers, &[]);
    let (sent, _) = socket.send_to(Buf::from_slice(&packet), from).await;
    assert_eq!(sent.expect("reply"), packet.len());
}

async fn serve(mx: Vec<packets::Rr>, txt: Option<Vec<packets::Rr>>) -> JoinHandle<()> {
    serve_all(mx, txt, Vec::new()).await
}

async fn serve_all(
    mx: Vec<packets::Rr>,
    txt: Option<Vec<packets::Rr>>,
    addresses: Vec<(Type, Vec<packets::Rr>)>,
) -> JoinHandle<()> {
    let socket = UdpSocket::bind(DNS_AT).await.expect("bind DNS");
    spawn(async move {
        timeout(WAIT, async {
            respond(&socket, QUERY, Type::Mx, &mx).await;
            if let Some(txt) = txt {
                respond(&socket, QUERY, Type::Txt, &txt).await;
            }
            for (kind, answers) in addresses {
                respond(&socket, HOST, kind, &answers).await;
            }
        })
        .await
        .expect("reply in time");
    })
}

fn refused(mx: Vec<packets::Rr>, txt: Option<Vec<packets::Rr>>, reason: Refused) {
    sim(async move {
        let server = serve(mx, txt).await;
        let hosts = [host(), Name::parse(QUERY).expect("host")];
        assert_eq!(check(&resolver(), DOMAIN, &hosts).await, Err(reason));
        server.await;
    });
}

#[test]
fn direct_mx_is_refused() {
    refused(vec![mx(QUERY)], None, Refused::Cname);
}

#[test]
fn cname_to_another_host_is_refused() {
    let other = "other.example.net";
    refused(vec![cname(other), mx(other)], None, Refused::Cname);
}

#[test]
fn cname_without_mx_is_refused() {
    refused(vec![cname(HOST)], None, Refused::Mx);
}

#[test]
fn an_mx_record_that_names_another_server_is_refused() {
    let other = || mx_to(HOST, "other.example.net");
    refused(vec![cname(HOST), other()], None, Refused::Mx);
    refused(vec![cname(HOST), mx(HOST), other()], None, Refused::Mx);
}

#[test]
fn a_name_too_long_for_a_bounce_address_is_refused_before_dns() {
    sim(async {
        let resolver = resolver();
        let name = |last: usize| {
            let label = "a".repeat(62);
            format!("{label}.{label}.{}.b", "a".repeat(last))
        };
        assert!(sched::returnable(&name(62)));
        let long = name(63);
        assert_eq!(check(&resolver, &long, &[host()]).await, Err(Refused::Name));
        assert_eq!(resolver.sent(), 0);
    });
}

#[test]
fn cname_with_null_mx_is_refused() {
    let null_mx = packets::rr(HOST, Type::Mx.code(), 300, packets::mx(0, "."));
    refused(vec![cname(HOST), null_mx], None, Refused::Mx);
}

#[test]
fn cname_with_nonzero_root_mx_is_refused() {
    let root_mx = packets::rr(HOST, Type::Mx.code(), 300, packets::mx(10, "."));
    refused(vec![cname(HOST), root_mx], None, Refused::Mx);
}

#[test]
fn txt_cname_to_a_different_target_is_refused() {
    refused(
        vec![cname(HOST), mx(HOST)],
        Some(txt_at("other.example.net", &[b"v=spf1 -all"])),
        Refused::Cname,
    );
}

#[test]
fn cname_without_spf_is_refused() {
    refused(
        vec![cname(HOST), mx(HOST)],
        Some(txt(&[b"v="])),
        Refused::Spf,
    );
}

#[test]
fn cname_with_spf10_is_refused() {
    refused(
        vec![cname(HOST), mx(HOST)],
        Some(txt(&[b"v=spf10 -all"])),
        Refused::Spf,
    );
}

#[test]
fn cname_with_two_spf_records_is_refused() {
    refused(
        vec![cname(HOST), mx(HOST)],
        Some(txt(&[b"v=spf1 -all", b"V=SpF1"])),
        Refused::Spf,
    );
}

fn at(kind: Type, data: &[u8]) -> (Type, Vec<packets::Rr>) {
    let answer = packets::rr(HOST, kind.code(), 300, data.to_vec());
    (kind, vec![answer])
}

#[test]
fn a_host_needs_an_address_of_either_kind() {
    let none = |kind| (kind, Vec::new());
    for (addresses, expected) in [
        (vec![at(Type::A, &[192, 0, 2, 1])], Ok(())),
        (vec![none(Type::A), at(Type::Aaaa, &[32; 16])], Ok(())),
        (vec![none(Type::A), none(Type::Aaaa)], Err(Refused::Address)),
    ] {
        sim(async move {
            let txt = Some(txt(&[b"v=spf1 -all"]));
            let server = serve_all(vec![cname(HOST), mx(HOST)], txt, addresses).await;
            assert_eq!(check(&resolver(), DOMAIN, &[host()]).await, expected);
            server.await;
        });
    }
}

struct Idle;

impl Transport for Idle {
    fn send(&self, _: Attempt) -> impl Future<Output = Vec<Answered>> {
        std::future::ready(Vec::new())
    }
}

#[derive(Default)]
struct TestKeys {
    refused: Cell<bool>,
}

impl KeySource for TestKeys {
    fn get(&self, tenant: u32, generation: u32) -> Option<TenantKeys> {
        let root = crypto::Tenant::new(&Secret::new([7; 32]));
        Some(TenantKeys::derive(tenant, generation, &root, 1))
    }

    fn ready(&self, tenant: u32, generation: u32) -> Ready<'_> {
        Box::pin(async move { self.get(tenant, generation).ok_or(KeyError::Unknown) })
    }

    fn create(&self, _: u32, _: u32) -> Created<'_> {
        Box::pin(async { Ok(()) })
    }
}

impl Keys for TestKeys {
    fn batch(&self, _: u32, _: u32, _: u16, _: u64) -> Batched<'_> {
        Box::pin(async { Err(KeyError::Unavailable) })
    }

    fn batch_key(&self, _: u32, _: u32, _: u16, _: u64, _: Wrap) -> Unwrapped<'_> {
        Box::pin(async { Err(Unsealable::Unavailable) })
    }

    fn dkim_new(&self, _: u32, _: u32, _: u32, alg: DkimAlg) -> Made<'_> {
        let refuse = alg == DkimAlg::Ed25519Sha256 && !self.refused.replace(true);
        Box::pin(async move {
            if refuse {
                return Err(KeyError::Unavailable);
            }
            Ok((vec![7; 32], vec![1]))
        })
    }
}

async fn start() -> Node<Idle> {
    let options = Options {
        journal_size: 8 * SLOT_SIZE,
        region_size: 8 * SLOT_SIZE,
        region_count: 96,
        shards: 4,
    };
    let setup = Setup {
        cores: 1,
        credits: 4,
        reserve: 4,
        flush: 1,
    };
    let path = "/data/store";
    DataFile::create(path, &options)
        .await
        .expect("create store");
    let booted = boot(path, setup).await.expect("boot store");
    drop(spawn(booted.committer.run()));
    let core = booted
        .starts
        .into_iter()
        .next()
        .expect("core")
        .open()
        .await
        .expect("open core");
    let settings = sched::Settings {
        node: 3,
        spool: spool::Limits {
            recipients: 100,
            inline: 2048,
            body: 1024 * 1024,
            read: 1024 * 1024,
        },
        naming: control::Naming {
            key: *b"naming key 16 by",
            shards: options.shards,
            cache: 16,
        },
        sched: sched::Config::new(options.shards),
        budget: usize::try_from(options.region_size / 2).expect("budget"),
        watched: Vec::new(),
    };
    let parts = Parts {
        keys: Rc::new(TestKeys::default()),
        transport: Idle,
        clock: Clock::at(rt::wall_ms(), rt::now()),
    };
    let (node, _) = Node::start(
        core,
        Meshes::new(1).take(0).expect("links"),
        settings,
        parts,
    )
    .await
    .expect("start node");
    node.write(Object::Tenant(Tenant {
        id: 1,
        generation: 1,
        state: State::Active,
        default_pool: 1,
        pools: vec![1],
        limits: Limits {
            rate: 1000,
            burst: 1000,
            connections: 10,
            queued: 1000,
        },
    }))
    .await
    .expect("write tenant");
    node
}

#[test]
fn only_verified_domains_can_enable_and_disable_needs_no_dns() {
    sim(async {
        let node = start().await;
        let unverified = node.domain_new(1, DOMAIN).await.expect("new domain");
        let id = unverified.id;
        let dns = resolver();
        assert!(matches!(
            enable(&node, &dns, &[host()], 1, id).await,
            Err(Unready::Unverified)
        ));
        assert_eq!(dns.sent(), 0);
        assert!(matches!(
            node.return_path_set(1, id, true).await,
            Err(sched::Error::Control(control::Error::Invalid(
                "return path"
            )))
        ));
        assert_eq!(node.table().domain(1, id), Some(&unverified));
        let verified = node
            .domain_write(Domain {
                state: Verification::Verified,
                ..unverified
            })
            .await
            .expect("verify");
        let records = (vec![cname(HOST), mx(HOST)], Some(txt(&[b"V=SpF1 -all"])));
        let address = vec![at(Type::A, &[192, 0, 2, 1])];
        let server = serve_all(records.0, records.1, address).await;
        let enabled = enable(&node, &dns, &[host()], 1, id).await.expect("enable");
        server.await;
        assert_eq!(
            enabled,
            Domain {
                return_path: true,
                ..verified.clone()
            }
        );
        assert_eq!(node.table().domain(1, id), Some(&enabled));
        assert_eq!(disable(&node, 1, id).await.expect("disable"), verified);
        assert_eq!(node.table().domain(1, id), Some(&verified));
        node.close();
    });
}

#[test]
fn an_interrupted_domain_add_keeps_the_key_it_made() {
    sim(async {
        let node = start().await;
        assert!(domains::add(&node, 1, DOMAIN).await.is_err());
        let made: Vec<u32> = node.table().dkims(1).map(|d| d.id).collect();
        assert_eq!(made.len(), 1);
        let begun = domains::find(&node.table(), 1, DOMAIN).cloned();
        let begun = begun.expect("domain");
        assert_eq!((begun.rsa, begun.ed25519), (0, 0));
        assert!(matches!(
            domains::verify(&node, &resolver(), begun.clone()).await,
            Err(Unverified::Keyless)
        ));

        let added = domains::add(&node, 1, DOMAIN).await.expect("second add");
        assert_eq!((added.id, added.rsa), (begun.id, made[0]));
        assert_eq!(added.state, Verification::Unverified);
        assert_eq!(node.table().dkims(1).count(), 2);
        assert_eq!(domains::add(&node, 1, DOMAIN).await.expect("third"), added);
        assert_eq!(node.table().dkims(1).count(), 2);
        node.close();
    });
}
