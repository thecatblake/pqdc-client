//! An in-memory network: nodes joined by explicit links, with gossip that
//! floods along the links only after each hop accepts the message, as
//! gossipsub does. Delivery is immediate and in order; there is no loss.
//!
//! All nodes of a [`Hub`] live in one process. A node handle is cheap to
//! move to another thread.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{Arc, Mutex, MutexGuard},
};

use pqdc_crypto::sha256;

use crate::{Error, Event, MessageId, Network, PeerId, RequestId, Result, Validation};

#[derive(Default)]
struct Node {
    events: VecDeque<Event>,
    topics: BTreeSet<String>,
    protocols: BTreeSet<String>,
    /// Gossip seen, with what is needed to forward it once accepted.
    seen: BTreeMap<MessageId, Option<(PeerId, String, Vec<u8>)>>,
    /// Peers that sent us a message we rejected, with the count.
    penalties: BTreeMap<PeerId, u64>,
}

#[derive(Default)]
struct State {
    nodes: BTreeMap<PeerId, Node>,
    links: BTreeSet<(PeerId, PeerId)>,
    /// Open requests: who asked, who answers.
    requests: BTreeMap<RequestId, (PeerId, PeerId)>,
    next_request: u64,
}

impl State {
    fn linked(&self, a: PeerId, b: PeerId) -> bool {
        self.links.contains(&(a.min(b), a.max(b)))
    }

    fn neighbours(&self, of: PeerId) -> Vec<PeerId> {
        self.nodes.keys().copied().filter(|peer| self.linked(of, *peer)).collect()
    }

    /// Hand a gossip message from `from` to each neighbour that subscribes and
    /// has not seen it.
    fn forward(&mut self, from: PeerId, skip: Option<PeerId>, id: MessageId, topic: &str, data: &[u8]) {
        for peer in self.neighbours(from) {
            let node = self.nodes.get_mut(&peer).unwrap();
            if Some(peer) == skip || !node.topics.contains(topic) || node.seen.contains_key(&id) {
                continue;
            }
            node.seen.insert(id, Some((from, topic.to_string(), data.to_vec())));
            node.events.push_back(Event::Gossip {
                id,
                source: from,
                topic: topic.to_string(),
                data: data.to_vec(),
            });
        }
    }
}

/// The shared medium. Create nodes with [`Hub::node`] and join them with
/// [`Hub::connect`].
#[derive(Clone, Default)]
pub struct Hub(Arc<Mutex<State>>);

impl Hub {
    pub fn new() -> Self {
        Self::default()
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }

    /// Add a node, connected to nobody.
    pub fn node(&self) -> LocalNetwork {
        let mut state = self.state();
        let id = PeerId(state.nodes.len() as u64);
        state.nodes.insert(id, Node::default());
        LocalNetwork { hub: self.clone(), id }
    }

    pub fn connect(&self, a: PeerId, b: PeerId) {
        let mut state = self.state();
        if a != b && state.links.insert((a.min(b), a.max(b))) {
            state.nodes.get_mut(&a).unwrap().events.push_back(Event::PeerConnected(b));
            state.nodes.get_mut(&b).unwrap().events.push_back(Event::PeerConnected(a));
        }
    }

    pub fn disconnect(&self, a: PeerId, b: PeerId) {
        let mut state = self.state();
        if state.links.remove(&(a.min(b), a.max(b))) {
            state.nodes.get_mut(&a).unwrap().events.push_back(Event::PeerDisconnected(b));
            state.nodes.get_mut(&b).unwrap().events.push_back(Event::PeerDisconnected(a));
        }
    }

    /// How many messages from `peer` the node `at` has rejected.
    pub fn penalties(&self, at: PeerId, peer: PeerId) -> u64 {
        self.state().nodes[&at].penalties.get(&peer).copied().unwrap_or(0)
    }
}

/// One node of a [`Hub`].
pub struct LocalNetwork {
    hub: Hub,
    id: PeerId,
}

fn message_id(topic: &str, data: &[u8]) -> MessageId {
    let mut input = (topic.len() as u64).to_le_bytes().to_vec();
    input.extend_from_slice(topic.as_bytes());
    input.extend_from_slice(data);
    MessageId(sha256(&input))
}

impl Network for LocalNetwork {
    fn local_peer_id(&self) -> PeerId {
        self.id
    }

    fn peers(&self) -> Vec<PeerId> {
        self.hub.state().neighbours(self.id)
    }

    fn subscribe(&mut self, topic: &str) {
        self.hub.state().nodes.get_mut(&self.id).unwrap().topics.insert(topic.to_string());
    }

    fn unsubscribe(&mut self, topic: &str) {
        self.hub.state().nodes.get_mut(&self.id).unwrap().topics.remove(topic);
    }

    fn publish(&mut self, topic: &str, data: Vec<u8>) -> Result<MessageId> {
        let mut state = self.hub.state();
        let id = message_id(topic, &data);
        // Our own message needs no validation and must not come back to us.
        state.nodes.get_mut(&self.id).unwrap().seen.insert(id, None);
        state.forward(self.id, None, id, topic, &data);
        Ok(id)
    }

    fn validate(&mut self, id: MessageId, validation: Validation) -> Result {
        let mut state = self.hub.state();
        let node = state.nodes.get_mut(&self.id).unwrap();
        let (source, topic, data) =
            node.seen.get_mut(&id).and_then(Option::take).ok_or(Error::UnknownMessage)?;
        match validation {
            Validation::Accept => state.forward(self.id, Some(source), id, &topic, &data),
            Validation::Ignore => {}
            Validation::Reject => *node.penalties.entry(source).or_default() += 1,
        }
        Ok(())
    }

    fn serve(&mut self, protocol: &str) {
        self.hub.state().nodes.get_mut(&self.id).unwrap().protocols.insert(protocol.to_string());
    }

    fn request(&mut self, peer: PeerId, protocol: &str, data: Vec<u8>) -> Result<RequestId> {
        let mut state = self.hub.state();
        if !state.linked(self.id, peer) {
            return Err(Error::NotConnected);
        }
        if !state.nodes[&peer].protocols.contains(protocol) {
            return Err(Error::UnsupportedProtocol);
        }
        let id = RequestId(state.next_request);
        state.next_request += 1;
        state.requests.insert(id, (self.id, peer));
        state.nodes.get_mut(&peer).unwrap().events.push_back(Event::Request {
            id,
            peer: self.id,
            protocol: protocol.to_string(),
            data,
        });
        Ok(id)
    }

    fn respond(&mut self, id: RequestId, data: Vec<u8>) -> Result {
        let mut state = self.hub.state();
        let requester = match state.requests.get(&id) {
            Some((requester, responder)) if *responder == self.id => *requester,
            _ => return Err(Error::UnknownRequest),
        };
        state.nodes.get_mut(&requester).unwrap().events.push_back(Event::Response {
            id,
            peer: self.id,
            data,
        });
        Ok(())
    }

    fn finish_response(&mut self, id: RequestId, result: Result) -> Result {
        let mut state = self.hub.state();
        let requester = match state.requests.get(&id) {
            Some((requester, responder)) if *responder == self.id => *requester,
            _ => return Err(Error::UnknownRequest),
        };
        state.requests.remove(&id);
        state.nodes.get_mut(&requester).unwrap().events.push_back(Event::ResponseEnd {
            id,
            peer: self.id,
            result,
        });
        Ok(())
    }

    fn poll(&mut self) -> Option<Event> {
        self.hub.state().nodes.get_mut(&self.id).unwrap().events.pop_front()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Three nodes in a line, all subscribed to `topic`, with the connection
    /// events already drained.
    fn line(topic: &str) -> (Hub, [LocalNetwork; 3]) {
        let hub = Hub::new();
        let mut nodes = [hub.node(), hub.node(), hub.node()];
        hub.connect(PeerId(0), PeerId(1));
        hub.connect(PeerId(1), PeerId(2));
        for node in &mut nodes {
            node.subscribe(topic);
            while node.poll().is_some() {}
        }
        (hub, nodes)
    }

    fn gossip(node: &mut LocalNetwork) -> (MessageId, PeerId, Vec<u8>) {
        match node.poll() {
            Some(Event::Gossip { id, source, data, .. }) => (id, source, data),
            other => panic!("expected gossip, got {other:?}"),
        }
    }

    #[test]
    fn links_are_reported_to_both_ends() {
        let hub = Hub::new();
        let (mut a, mut b) = (hub.node(), hub.node());
        hub.connect(a.local_peer_id(), b.local_peer_id());
        assert_eq!(a.poll(), Some(Event::PeerConnected(PeerId(1))));
        assert_eq!(b.poll(), Some(Event::PeerConnected(PeerId(0))));
        assert_eq!(a.peers(), [PeerId(1)]);
        hub.disconnect(PeerId(1), PeerId(0));
        assert_eq!(a.poll(), Some(Event::PeerDisconnected(PeerId(1))));
        assert!(a.peers().is_empty());
    }

    #[test]
    fn gossip_travels_one_hop_per_acceptance() {
        let (_, [mut a, mut b, mut c]) = line("blocks");
        let id = a.publish("blocks", vec![1, 2, 3]).unwrap();
        // The far node hears nothing until the middle one accepts.
        assert_eq!(c.poll(), None);
        assert_eq!(gossip(&mut b), (id, PeerId(0), vec![1, 2, 3]));
        b.validate(id, Validation::Accept).unwrap();
        assert_eq!(gossip(&mut c), (id, PeerId(1), vec![1, 2, 3]));
        c.validate(id, Validation::Accept).unwrap();
        // Nothing echoes back to a node that has seen the message.
        assert_eq!(a.poll(), None);
        assert_eq!(b.poll(), None);
        // A message is validated once.
        assert_eq!(b.validate(id, Validation::Accept), Err(Error::UnknownMessage));
    }

    #[test]
    fn rejected_and_ignored_gossip_stops() {
        let (hub, [mut a, mut b, mut c]) = line("votes");
        let bad = a.publish("votes", vec![0]).unwrap();
        let (id, ..) = gossip(&mut b);
        b.validate(id, Validation::Reject).unwrap();
        let dull = a.publish("votes", vec![1]).unwrap();
        let (id, ..) = gossip(&mut b);
        b.validate(id, Validation::Ignore).unwrap();
        assert_ne!(bad, dull);
        assert_eq!(c.poll(), None);
        assert_eq!(hub.penalties(PeerId(1), PeerId(0)), 1);
    }

    #[test]
    fn only_subscribers_receive() {
        let (_, [mut a, mut b, _]) = line("blocks");
        b.unsubscribe("blocks");
        a.publish("blocks", vec![7]).unwrap();
        a.publish("other", vec![7]).unwrap();
        assert_eq!(b.poll(), None);
    }

    #[test]
    fn request_and_chunked_response() {
        let (_, [mut a, mut b, mut c]) = line("blocks");
        assert_eq!(a.request(PeerId(2), "status", vec![]), Err(Error::NotConnected));
        assert_eq!(a.request(PeerId(1), "status", vec![]), Err(Error::UnsupportedProtocol));
        b.serve("blocks_by_range");
        let id = a.request(PeerId(1), "blocks_by_range", vec![9]).unwrap();
        assert_eq!(
            b.poll(),
            Some(Event::Request { id, peer: PeerId(0), protocol: "blocks_by_range".into(), data: vec![9] })
        );
        // Only the node that was asked may answer.
        assert_eq!(c.respond(id, vec![]), Err(Error::UnknownRequest));
        b.respond(id, vec![1]).unwrap();
        b.respond(id, vec![2]).unwrap();
        b.finish_response(id, Ok(())).unwrap();
        assert_eq!(b.respond(id, vec![3]), Err(Error::UnknownRequest));
        assert_eq!(a.poll(), Some(Event::Response { id, peer: PeerId(1), data: vec![1] }));
        assert_eq!(a.poll(), Some(Event::Response { id, peer: PeerId(1), data: vec![2] }));
        assert_eq!(a.poll(), Some(Event::ResponseEnd { id, peer: PeerId(1), result: Ok(()) }));
        assert_eq!(a.poll(), None);
    }

    #[test]
    fn nodes_work_from_separate_threads() {
        let (_, [mut a, mut b, _]) = line("blocks");
        let sender = std::thread::spawn(move || {
            for i in 0..100u8 {
                a.publish("blocks", vec![i]).unwrap();
            }
        });
        sender.join().unwrap();
        let received: Vec<u8> = std::iter::from_fn(|| b.poll()).map(|event| match event {
            Event::Gossip { data, .. } => data[0],
            other => panic!("unexpected {other:?}"),
        }).collect();
        assert_eq!(received, (0..100).collect::<Vec<u8>>());
    }
}
