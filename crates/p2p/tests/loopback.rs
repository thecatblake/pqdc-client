//! Three nodes on the loopback interface, connected in a line.

use std::time::{Duration, Instant};

use pqdc_network::{Error, Event, Network, Validation};
use pqdc_p2p::{Libp2pNetwork, Options};

fn node(peers: Vec<libp2p::Multiaddr>) -> Libp2pNetwork {
    Libp2pNetwork::new(Options { listen: "/ip4/127.0.0.1/tcp/0".parse().unwrap(), peers }).unwrap()
}

fn address(node: &mut Libp2pNetwork) -> libp2p::Multiaddr {
    let deadline = Instant::now() + Duration::from_secs(10);
    while node.listen_addresses().is_empty() {
        assert!(Instant::now() < deadline, "the node does not listen");
        std::thread::sleep(Duration::from_millis(10));
    }
    node.listen_addresses()[0].clone()
}

/// The next event of `node` that `wanted` selects, skipping the others.
fn wait<T>(node: &mut Libp2pNetwork, what: &str, mut wanted: impl FnMut(Event) -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match node.poll() {
            Some(event) => {
                if let Some(found) = wanted(event) {
                    return found;
                }
            }
            None => {
                assert!(Instant::now() < deadline, "timed out waiting for {what}");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

#[test]
fn gossip_is_forwarded_once_accepted_and_requests_are_answered() {
    let mut a = node(Vec::new());
    let mut b = node(vec![address(&mut a)]);
    let mut c = node(vec![address(&mut b)]);
    for node in [&mut a, &mut b, &mut c] {
        node.subscribe("blocks");
        node.serve("range");
    }
    let (a_id, b_id, c_id) = (a.local_peer_id(), b.local_peer_id(), c.local_peer_id());
    assert_eq!(wait(&mut a, "a's peer", |e| matches!(e, Event::PeerConnected(_)).then_some(e)), Event::PeerConnected(b_id));
    wait(&mut c, "c's peer", |e| (e == Event::PeerConnected(b_id)).then_some(()));
    let mut connected = Vec::new();
    while connected.len() < 2 {
        connected.push(wait(&mut b, "b's peers", |e| match e {
            Event::PeerConnected(peer) => Some(peer),
            _ => None,
        }));
    }
    connected.sort();
    let mut expected = vec![a_id, c_id];
    expected.sort();
    assert_eq!(connected, expected);
    assert_eq!(b.peers(), expected);

    // Gossip: published until b hears it, since subscriptions take a moment
    // to reach the peers. Each attempt is a distinct message.
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut attempt = 0u8;
    let (id, data) = 'heard: loop {
        assert!(Instant::now() < deadline, "b never hears a");
        attempt += 1;
        let published = a.publish("blocks", vec![attempt; 5000]).unwrap();
        let until = Instant::now() + Duration::from_millis(300);
        while Instant::now() < until {
            if let Some(Event::Gossip { id, source, topic, data }) = b.poll() {
                assert_eq!((source, topic.as_str()), (a_id, "blocks"));
                if id == published {
                    break 'heard (id, data);
                }
                b.validate(id, Validation::Ignore).unwrap();
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    assert_eq!(data, vec![attempt; 5000]);
    // Until b accepts, c hears nothing.
    std::thread::sleep(Duration::from_millis(1500));
    assert!(!std::iter::from_fn(|| c.poll()).any(|event| matches!(event, Event::Gossip { .. })));
    b.validate(id, Validation::Accept).unwrap();
    assert_eq!(b.validate(id, Validation::Accept), Err(Error::UnknownMessage));
    let (forwarded, source) = wait(&mut c, "the forwarded message", |e| match e {
        Event::Gossip { id, source, data, .. } => Some(((id, data), source)),
        _ => None,
    });
    assert_eq!((forwarded, source), ((id, vec![attempt; 5000]), b_id));

    // A request, answered in three chunks, one of them empty.
    assert_eq!(c.request(a_id, "range", vec![1]), Err(Error::NotConnected));
    let request = c.request(b_id, "range", vec![7, 8]).unwrap();
    let inbound = wait(&mut b, "the request", |e| match e {
        Event::Request { id, peer, protocol, data } => {
            assert_eq!((peer, protocol.as_str(), data.as_slice()), (c_id, "range", &[7u8, 8][..]));
            Some(id)
        }
        _ => None,
    });
    b.respond(inbound, vec![1; 100_000]).unwrap();
    b.respond(inbound, Vec::new()).unwrap();
    b.respond(inbound, vec![3]).unwrap();
    b.finish_response(inbound, Ok(())).unwrap();
    assert_eq!(b.respond(inbound, vec![4]), Err(Error::UnknownRequest));
    let mut chunks = Vec::new();
    wait(&mut c, "the answer", |e| match e {
        Event::Response { id, peer, data } => {
            assert_eq!((id, peer), (request, b_id));
            chunks.push(data);
            None
        }
        Event::ResponseEnd { id, result, .. } => {
            assert_eq!((id, result), (request, Ok(())));
            Some(())
        }
        _ => None,
    });
    assert_eq!(chunks, [vec![1; 100_000], Vec::new(), vec![3]]);

    // A protocol the peer does not serve.
    let request = c.request(b_id, "unknown", Vec::new()).unwrap();
    let result = wait(&mut c, "the refusal", |e| match e {
        Event::ResponseEnd { id, result, .. } if id == request => Some(result),
        _ => None,
    });
    assert_eq!(result, Err(Error::UnsupportedProtocol));

    // A dropped node is noticed.
    drop(a);
    wait(&mut b, "the disconnection", |e| (e == Event::PeerDisconnected(a_id)).then_some(()));
}
