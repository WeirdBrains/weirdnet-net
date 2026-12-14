//! 0.8.5 network additions over loopback TCP: a relay that learns its external address from
//! what peers see, the "not advertising" event, and Kademlia's server mode on a LAN.
use crate::node::{DhtMode, Handler, Node, NodeConfig, Status};
use crate::{Event, Keypair, Multiaddr, PeerId, Protocol, WEIRDNET};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Q;
#[derive(Debug, Clone, Serialize, Deserialize)]
struct R;
struct H;
impl Handler<Q, R> for H {
    fn request(&self, _: &PeerId, _: Q) -> R {
        R
    }
}
type N = Node<Q, R>;

fn start(cfg: NodeConfig) -> N {
    Node::start(&WEIRDNET, Keypair::generate_ed25519(), cfg, Arc::new(H)).unwrap()
}

fn loopback(relay_server: bool) -> NodeConfig {
    NodeConfig { listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()], relay_server, ..Default::default() }
}

fn tcp_addr(n: &N) -> Multiaddr {
    n.reachable_addrs().into_iter().find(|a| a.starts_with("/ip4/127.0.0.1/tcp/")).unwrap().parse().unwrap()
}

fn wait(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !f() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn a_loopback_relay_takes_the_address_two_peers_see_and_then_grants_reservations() {
    let relay = start(loopback(true));
    let raddr = tcp_addr(&relay);
    let mut events = relay.events();
    assert!(!relay.status().relay_advertising(), "loopback is not routable: no external address yet");
    // with no peers seeing it anywhere, the relay says why clients can't reserve
    let e = events.wait_for(Duration::from_secs(20), |e| matches!(e, Event::RelayNotAdvertising { .. }));
    assert!(matches!(e, Some(Event::RelayNotAdvertising { reason }) if reason.contains("external")));
    // one peer's word is not enough
    let p1 = start(NodeConfig::default());
    assert_eq!(p1.dial(raddr.clone()).unwrap(), relay.peer_id());
    std::thread::sleep(Duration::from_secs(2));
    assert!(!relay.status().relay_advertising(), "one observation must not make an external address");
    // a second peer seeing the same address on the listen port is
    let p2 = start(NodeConfig::default());
    assert_eq!(p2.dial(raddr.clone()).unwrap(), relay.peer_id());
    wait("the relay to take the observed address", 20, || relay.status().relay_advertising());
    let base: Multiaddr = raddr.iter().filter(|p| !matches!(p, Protocol::P2p(_))).collect();
    assert!(relay.status().external.contains(&base.to_string()), "{:?}", relay.status().external);
    // and now a client gets a reservation
    let client = start(NodeConfig { relays: vec![raddr], ..Default::default() });
    wait("a reservation on the relay", 20, || client.status().reservations.contains(&relay.peer_id().to_string()));
}

#[test]
fn a_relay_with_a_configured_external_address_ignores_observations() {
    let ext: Multiaddr = "/dns4/relay.example/tcp/4001".parse().unwrap();
    let relay = start(NodeConfig { external: vec![ext.clone()], ..loopback(true) });
    let raddr = tcp_addr(&relay);
    let (p1, p2) = (start(NodeConfig::default()), start(NodeConfig::default()));
    p1.dial(raddr.clone()).unwrap();
    p2.dial(raddr).unwrap();
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(relay.status().external, vec![ext.to_string()]);
    assert!(relay.status().relay_advertising());
}

#[test]
fn relay_advertising_needs_both_relaying_and_an_external_address() {
    let s =
        |relay_server, external: &[&str]| Status { relay_server, external: external.iter().map(|x| x.to_string()).collect(), ..Default::default() };
    assert!(s(true, &["/ip4/203.0.113.7/tcp/4001"]).relay_advertising());
    assert!(!s(true, &[]).relay_advertising());
    assert!(!s(false, &["/ip4/203.0.113.7/tcp/4001"]).relay_advertising());
}

#[test]
fn a_lan_dht_works_once_a_node_is_set_to_server_mode() {
    let a = start(loopback(false));
    // no public address: libp2p leaves it a client, so a LAN-only DHT would store nothing
    assert!(!a.dht_server().unwrap());
    a.set_dht_mode(DhtMode::Server).unwrap();
    assert!(a.dht_server().unwrap());
    let aaddr = tcp_addr(&a);
    let b = start(NodeConfig { bootstrap: vec![aaddr.clone()], ..loopback(false) });
    let c = start(NodeConfig { bootstrap: vec![aaddr], ..loopback(false) });
    let aid = a.peer_id().to_string();
    wait("bootstrap", 20, || b.status().connected.contains(&aid) && c.status().connected.contains(&aid));
    let key = crate::content::provider_key(&[7; 32]);
    b.provide(&key).unwrap();
    wait("c to find b through a", 40, || c.providers(&key).unwrap_or_default().contains(&b.peer_id()));
    a.set_dht_mode(DhtMode::Client).unwrap();
    assert!(!a.dht_server().unwrap());
    a.set_dht_mode(DhtMode::Auto).unwrap();
    assert!(!a.dht_server().unwrap());
    assert_eq!(DhtMode::default(), DhtMode::Auto);
}

#[test]
fn a_relay_server_is_a_dht_server_in_auto_mode() {
    let r = start(NodeConfig { memory: true, listen: vec!["/memory/0".parse().unwrap()], relay_server: true, ..Default::default() });
    assert!(r.dht_server().unwrap());
    r.set_dht_mode(DhtMode::Client).unwrap();
    assert!(!r.dht_server().unwrap());
}

#[test]
fn multiaddr_protocols_are_reexported() {
    let a: Multiaddr = "/ip4/192.0.2.1/udp/4001/quic-v1".parse().unwrap();
    let parts: Vec<Protocol> = a.iter().collect();
    assert_eq!(parts[1], Protocol::Udp(4001));
    assert!(matches!(parts[2], Protocol::QuicV1));
    let b = Multiaddr::empty().with(Protocol::Ip4([10, 0, 0, 1].into())).with(Protocol::Tcp(9));
    assert_eq!(b.to_string(), "/ip4/10.0.0.1/tcp/9");
}
