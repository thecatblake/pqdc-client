//! What the client needs from a peer-to-peer network, as one trait.
//!
//! The trait carries opaque bytes: topic names, protocol ids, SSZ and
//! compression belong to the caller. It is poll-based and has no async
//! runtime in its signature, so a backend (rust-libp2p first, a PQ-ready
//! stack later) can sit behind it on its own threads.
//!
//! [`local`] is an in-memory backend for tests and single-process networks.

pub mod local;

/// A peer, as the backend names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerId(pub u64);

/// A gossip message, for reporting its validation result. Equal payloads on
/// one topic have equal ids.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MessageId(pub [u8; 32]);

/// A request, either one we sent or one we must answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RequestId(pub u64);

/// The outcome of validating a gossip message, as in gossipsub.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Validation {
    /// Valid: forward it to our peers.
    Accept,
    /// Not forwarded, and the sender is not blamed (a duplicate, or too early to judge).
    Ignore,
    /// Invalid: not forwarded, and the sender is penalized.
    Reject,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    PeerConnected(PeerId),
    PeerDisconnected(PeerId),
    /// A message on a topic we subscribe to. It is not forwarded until the
    /// client calls [`Network::validate`] with [`Validation::Accept`].
    Gossip { id: MessageId, source: PeerId, topic: String, data: Vec<u8> },
    /// A peer asks us something. Answer with [`Network::respond`], then
    /// [`Network::finish_response`].
    Request { id: RequestId, peer: PeerId, protocol: String, data: Vec<u8> },
    /// One chunk of the answer to a request we sent.
    Response { id: RequestId, peer: PeerId, data: Vec<u8> },
    /// The answer to a request we sent is complete, or failed.
    ResponseEnd { id: RequestId, peer: PeerId, result: Result<(), Error> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    NotConnected,
    NotSubscribed,
    UnknownMessage,
    UnknownRequest,
    /// The peer does not speak the protocol.
    UnsupportedProtocol,
}

pub type Result<T = (), E = Error> = core::result::Result<T, E>;

pub trait Network {
    fn local_peer_id(&self) -> PeerId;

    fn peers(&self) -> Vec<PeerId>;

    /// Start receiving the messages of `topic`.
    fn subscribe(&mut self, topic: &str);

    fn unsubscribe(&mut self, topic: &str);

    /// Publish our own message to the peers subscribed to `topic`.
    fn publish(&mut self, topic: &str, data: Vec<u8>) -> Result<MessageId>;

    /// Report the validation of a received gossip message.
    fn validate(&mut self, id: MessageId, validation: Validation) -> Result;

    /// Announce that we answer requests of `protocol`.
    fn serve(&mut self, protocol: &str);

    /// Send a request. The answer arrives as [`Event::Response`] chunks and one
    /// [`Event::ResponseEnd`].
    fn request(&mut self, peer: PeerId, protocol: &str, data: Vec<u8>) -> Result<RequestId>;

    /// Send one chunk of the answer to a received request.
    fn respond(&mut self, id: RequestId, data: Vec<u8>) -> Result;

    /// Close the answer to a received request.
    fn finish_response(&mut self, id: RequestId, result: Result) -> Result;

    /// The next event, if one is waiting. Never blocks.
    fn poll(&mut self) -> Option<Event>;
}
