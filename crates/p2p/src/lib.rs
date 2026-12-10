//! [`Network`] on rust-libp2p: gossipsub with caller-side validation and
//! request-response, over TCP with Noise and Yamux.
//!
//! This is the interim stack of the roadmap. It is **not** wire-compatible
//! with the consensus p2p spec: topics are bare names, gossip payloads are raw
//! snappy, and every request protocol of the client shares one libp2p stream
//! protocol, with the answer as one message instead of a stream of chunks.
//! Peers are static addresses; there is no discovery.
//!
//! The swarm runs on its own thread with a Tokio runtime; the methods of
//! [`Libp2pNetwork`] exchange commands and events with it and never block.

use std::{
    collections::{HashMap, HashSet},
    io,
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc as std_mpsc, Arc, Mutex,
    },
    time::Duration,
};

use futures::{AsyncReadExt, AsyncWriteExt, StreamExt};
use libp2p::{
    gossipsub, noise,
    request_response::{self, ProtocolSupport},
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, yamux, Multiaddr, StreamProtocol, Swarm,
};
use pqdc_crypto::sha256;
use pqdc_network::{Error, Event, MessageId, Network, PeerId, RequestId, Result, Validation};
use tokio::sync::mpsc;

/// The largest gossip message and the largest request or answer, in bytes.
const MAX_MESSAGE_SIZE: usize = 64 << 20;
/// How often addresses of [`Options::peers`] that are not connected are dialed again.
const REDIAL_INTERVAL: Duration = Duration::from_secs(2);
/// How long a dial may take before another is started beside it.
const DIAL_PATIENCE: Duration = Duration::from_secs(4);

pub struct Options {
    /// Where to listen, for example `/ip4/0.0.0.0/tcp/9000`.
    pub listen: Multiaddr,
    /// Peers to stay connected to.
    pub peers: Vec<Multiaddr>,
}

/// The libp2p protocol that carries every request.
const REQUEST_PROTOCOL: StreamProtocol = StreamProtocol::new("/pqdc/request/1");
/// The first byte of an answer.
const ANSWER_OK: u8 = 0;
const ANSWER_UNSUPPORTED: u8 = 1;

/// Requests and answers are opaque bytes, read to the end of the stream.
#[derive(Clone, Default)]
struct BytesCodec;

async fn read_all<T: futures::AsyncRead + Unpin + Send>(io: &mut T) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    io.take(MAX_MESSAGE_SIZE as u64 + 1).read_to_end(&mut bytes).await?;
    if bytes.len() > MAX_MESSAGE_SIZE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message too large"));
    }
    Ok(bytes)
}

impl request_response::Codec for BytesCodec {
    type Protocol = StreamProtocol;
    type Request = Vec<u8>;
    type Response = Vec<u8>;

    async fn read_request<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<Vec<u8>>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        read_all(io).await
    }

    async fn read_response<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<Vec<u8>>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        read_all(io).await
    }

    async fn write_request<T>(&mut self, _: &StreamProtocol, io: &mut T, request: Vec<u8>) -> io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        io.write_all(&request).await?;
        io.close().await
    }

    async fn write_response<T>(&mut self, _: &StreamProtocol, io: &mut T, response: Vec<u8>) -> io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        io.write_all(&response).await?;
        io.close().await
    }
}

#[derive(NetworkBehaviour)]
struct Behaviour {
    gossipsub: gossipsub::Behaviour,
    requests: request_response::Behaviour<BytesCodec>,
}

enum Command {
    Subscribe(String),
    Unsubscribe(String),
    Publish { topic: String, data: Vec<u8> },
    Validate { id: MessageId, validation: Validation },
    Request { id: RequestId, peer: PeerId, protocol: String, data: Vec<u8> },
    Respond { id: RequestId, data: Vec<u8> },
    Finish { id: RequestId, result: Result },
}

#[derive(Default)]
struct Shared {
    peers: HashSet<PeerId>,
    /// Requests received and not yet answered.
    inbound: HashSet<RequestId>,
    /// Gossip messages delivered and not yet validated.
    unvalidated: HashSet<MessageId>,
    /// The request protocols the client answers.
    served: HashSet<String>,
}

pub struct Libp2pNetwork {
    local: libp2p::PeerId,
    commands: mpsc::UnboundedSender<Command>,
    events: std_mpsc::Receiver<Event>,
    shared: Arc<Mutex<Shared>>,
    next_request: AtomicU64,
    listen: std_mpsc::Receiver<Multiaddr>,
    listen_addresses: Vec<Multiaddr>,
}

/// The id under which the [`Network`] trait names a libp2p peer.
fn short_id(peer: &libp2p::PeerId) -> PeerId {
    PeerId(u64::from_le_bytes(sha256(&peer.to_bytes())[..8].try_into().expect("8 bytes")))
}

/// Equal payloads on one topic have equal ids, as on the in-memory network.
fn message_id(topic: &str, data: &[u8]) -> MessageId {
    let mut preimage = (topic.len() as u64).to_le_bytes().to_vec();
    preimage.extend_from_slice(topic.as_bytes());
    preimage.extend_from_slice(data);
    MessageId(sha256(&preimage))
}

fn compress(data: &[u8]) -> Vec<u8> {
    snap::raw::Encoder::new().compress_vec(data).expect("snappy compresses any input")
}

fn decompress(data: &[u8]) -> Option<Vec<u8>> {
    if snap::raw::decompress_len(data).ok()? > MAX_MESSAGE_SIZE {
        return None;
    }
    snap::raw::Decoder::new().decompress_vec(data).ok()
}

/// A request: the client's protocol name behind its length, then the data.
fn encode_request(protocol: &str, data: &[u8]) -> Vec<u8> {
    let mut out = (protocol.len() as u16).to_le_bytes().to_vec();
    out.extend_from_slice(protocol.as_bytes());
    out.extend_from_slice(data);
    out
}

fn decode_request(bytes: &[u8]) -> Option<(String, Vec<u8>)> {
    let length = u16::from_le_bytes(bytes.get(..2)?.try_into().ok()?) as usize;
    let protocol = std::str::from_utf8(bytes.get(2..2 + length)?).ok()?;
    Some((protocol.to_string(), bytes[2 + length..].to_vec()))
}

/// An answer: a status byte, then its chunks, each behind its length.
fn encode_chunks(chunks: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![ANSWER_OK];
    for chunk in chunks {
        out.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

fn decode_chunks(mut bytes: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut chunks = Vec::new();
    while !bytes.is_empty() {
        let length = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?) as usize;
        chunks.push(bytes.get(4..4 + length)?.to_vec());
        bytes = &bytes[4 + length..];
    }
    Some(chunks)
}

impl Libp2pNetwork {
    pub fn new(options: Options) -> std::result::Result<Self, Box<dyn std::error::Error>> {
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
        let mut swarm = runtime.block_on(async {
            let swarm = libp2p::SwarmBuilder::with_new_identity()
                .with_tokio()
                .with_tcp(tcp::Config::default().nodelay(true), noise::Config::new, yamux::Config::default)?
                .with_dns()?
                .with_behaviour(|key| {
                    let config = gossipsub::ConfigBuilder::default()
                        .validate_messages()
                        .validation_mode(gossipsub::ValidationMode::Strict)
                        .max_transmit_size(MAX_MESSAGE_SIZE)
                        .heartbeat_interval(Duration::from_millis(700))
                        // Small networks: a mesh of a few peers is complete.
                        .mesh_n(4)
                        .mesh_n_low(2)
                        .mesh_n_high(8)
                        .mesh_outbound_min(1)
                        .message_id_fn(|message: &gossipsub::Message| {
                            // The id covers the payload as the client sees it.
                            let data = decompress(&message.data).unwrap_or_else(|| message.data.clone());
                            gossipsub::MessageId::from(message_id(message.topic.as_str(), &data).0.to_vec())
                        })
                        .build()
                        .map_err(|e| io::Error::other(e.to_string()))?;
                    let gossipsub = gossipsub::Behaviour::new(
                        gossipsub::MessageAuthenticity::Signed(key.clone()),
                        config,
                    )
                    .map_err(|e| io::Error::other(e.to_string()))?;
                    let requests = request_response::Behaviour::with_codec(
                        BytesCodec,
                        [(REQUEST_PROTOCOL, ProtocolSupport::Full)],
                        request_response::Config::default().with_request_timeout(Duration::from_secs(20)),
                    );
                    Ok(Behaviour { gossipsub, requests })
                })?
                .with_swarm_config(|config| config.with_idle_connection_timeout(Duration::from_secs(3600)))
                .build();
            Ok::<_, Box<dyn std::error::Error>>(swarm)
        })?;
        {
            // Binding the listener needs the runtime's reactor.
            let _runtime = runtime.enter();
            swarm.listen_on(options.listen)?;
        }

        let local = *swarm.local_peer_id();
        let (commands, command_receiver) = mpsc::unbounded_channel();
        let (event_sender, events) = std_mpsc::channel();
        let (listen_sender, listen) = std_mpsc::channel();
        let shared = Arc::new(Mutex::new(Shared::default()));
        let driver = Driver {
            swarm,
            commands: command_receiver,
            events: event_sender,
            listen: listen_sender,
            shared: shared.clone(),
            dial: options.peers,
            dialing: HashMap::new(),
            dialed: HashMap::new(),
            peers: HashMap::new(),
            gossip: HashMap::new(),
            outbound: HashMap::new(),
            inbound: HashMap::new(),
            next_inbound: 1,
        };
        std::thread::Builder::new().name("pqdc-p2p".into()).spawn(move || runtime.block_on(driver.run()))?;
        Ok(Self {
            local,
            commands,
            events,
            shared,
            next_request: AtomicU64::new(0),
            listen,
            listen_addresses: Vec::new(),
        })
    }

    /// The libp2p identity of this node.
    pub fn libp2p_peer_id(&self) -> libp2p::PeerId {
        self.local
    }

    /// The addresses the node listens on so far.
    pub fn listen_addresses(&mut self) -> &[Multiaddr] {
        self.listen_addresses.extend(self.listen.try_iter());
        &self.listen_addresses
    }

    fn send(&self, command: Command) {
        // The driver only stops with the process.
        let _ = self.commands.send(command);
    }
}

impl Network for Libp2pNetwork {
    fn local_peer_id(&self) -> PeerId {
        short_id(&self.local)
    }

    fn peers(&self) -> Vec<PeerId> {
        let mut peers: Vec<PeerId> = self.shared.lock().unwrap().peers.iter().copied().collect();
        peers.sort();
        peers
    }

    fn subscribe(&mut self, topic: &str) {
        self.send(Command::Subscribe(topic.to_string()));
    }

    fn unsubscribe(&mut self, topic: &str) {
        self.send(Command::Unsubscribe(topic.to_string()));
    }

    fn publish(&mut self, topic: &str, data: Vec<u8>) -> Result<MessageId> {
        let id = message_id(topic, &data);
        self.send(Command::Publish { topic: topic.to_string(), data });
        Ok(id)
    }

    fn validate(&mut self, id: MessageId, validation: Validation) -> Result {
        if !self.shared.lock().unwrap().unvalidated.remove(&id) {
            return Err(Error::UnknownMessage);
        }
        self.send(Command::Validate { id, validation });
        Ok(())
    }

    fn serve(&mut self, protocol: &str) {
        self.shared.lock().unwrap().served.insert(protocol.to_string());
    }

    fn request(&mut self, peer: PeerId, protocol: &str, data: Vec<u8>) -> Result<RequestId> {
        if !self.shared.lock().unwrap().peers.contains(&peer) {
            return Err(Error::NotConnected);
        }
        // Even ids are ours, odd ids are the requests of peers.
        let id = RequestId(self.next_request.fetch_add(2, Ordering::Relaxed));
        self.send(Command::Request { id, peer, protocol: protocol.to_string(), data });
        Ok(id)
    }

    fn respond(&mut self, id: RequestId, data: Vec<u8>) -> Result {
        if !self.shared.lock().unwrap().inbound.contains(&id) {
            return Err(Error::UnknownRequest);
        }
        self.send(Command::Respond { id, data });
        Ok(())
    }

    fn finish_response(&mut self, id: RequestId, result: Result) -> Result {
        if !self.shared.lock().unwrap().inbound.remove(&id) {
            return Err(Error::UnknownRequest);
        }
        self.send(Command::Finish { id, result });
        Ok(())
    }

    fn poll(&mut self) -> Option<Event> {
        self.events.try_recv().ok()
    }
}

/// The side that owns the swarm.
struct Driver {
    swarm: Swarm<Behaviour>,
    commands: mpsc::UnboundedReceiver<Command>,
    events: std_mpsc::Sender<Event>,
    listen: std_mpsc::Sender<Multiaddr>,
    shared: Arc<Mutex<Shared>>,
    dial: Vec<Multiaddr>,
    /// The address of each dial in progress.
    dialing: HashMap<libp2p::swarm::ConnectionId, (Multiaddr, std::time::Instant)>,
    /// The peer found at each address of `dial`.
    dialed: HashMap<Multiaddr, libp2p::PeerId>,
    peers: HashMap<PeerId, libp2p::PeerId>,
    /// Delivered gossip, until the client validates it.
    gossip: HashMap<MessageId, (gossipsub::MessageId, libp2p::PeerId)>,
    outbound: HashMap<request_response::OutboundRequestId, (RequestId, PeerId)>,
    /// The channel and the chunks so far of each request being answered.
    inbound: HashMap<RequestId, (request_response::ResponseChannel<Vec<u8>>, Vec<Vec<u8>>)>,
    next_inbound: u64,
}

impl Driver {
    async fn run(mut self) {
        let mut redial = tokio::time::interval(REDIAL_INTERVAL);
        loop {
            tokio::select! {
                command = self.commands.recv() => match command {
                    Some(command) => self.on_command(command),
                    // The handle is gone: stop.
                    None => return,
                },
                event = self.swarm.select_next_some() => self.on_event(event),
                _ = redial.tick() => self.redial(),
            }
        }
    }

    fn emit(&self, event: Event) {
        let _ = self.events.send(event);
    }

    /// Dial the configured addresses that have no connection.
    fn redial(&mut self) {
        for address in self.dial.clone() {
            let is_connected = self.dialed.get(&address).is_some_and(|peer| self.swarm.is_connected(peer));
            // A dial that neither succeeds nor fails within a few seconds is
            // not waited for: another one is started beside it.
            let is_dialing = self
                .dialing
                .values()
                .any(|(dialing, since)| *dialing == address && since.elapsed() < DIAL_PATIENCE);
            if !is_connected && !is_dialing {
                // Dial from a fresh port: from the listen port, a node restarted
                // within the TCP time-wait of its old connection cannot connect.
                let dial = libp2p::swarm::dial_opts::DialOpts::unknown_peer_id()
                    .address(address.clone())
                    .allocate_new_port()
                    .build();
                let connection = dial.connection_id();
                if self.swarm.dial(dial).is_ok() {
                    self.dialing.insert(connection, (address, std::time::Instant::now()));
                }
            }
        }
    }

    fn on_command(&mut self, command: Command) {
        let behaviour = self.swarm.behaviour_mut();
        match command {
            Command::Subscribe(topic) => {
                let _ = behaviour.gossipsub.subscribe(&gossipsub::IdentTopic::new(topic));
            }
            Command::Unsubscribe(topic) => {
                let _ = behaviour.gossipsub.unsubscribe(&gossipsub::IdentTopic::new(topic));
            }
            Command::Publish { topic, data } => {
                // Without peers on the topic there is nobody to tell.
                let _ = behaviour.gossipsub.publish(gossipsub::IdentTopic::new(topic), compress(&data));
            }
            Command::Validate { id, validation } => {
                if let Some((message_id, source)) = self.gossip.remove(&id) {
                    let acceptance = match validation {
                        Validation::Accept => gossipsub::MessageAcceptance::Accept,
                        Validation::Ignore => gossipsub::MessageAcceptance::Ignore,
                        Validation::Reject => gossipsub::MessageAcceptance::Reject,
                    };
                    let _ = behaviour.gossipsub.report_message_validation_result(&message_id, &source, acceptance);
                }
            }
            Command::Request { id, peer, protocol, data } => {
                let Some(target) = self.peers.get(&peer) else {
                    self.emit(Event::ResponseEnd { id, peer, result: Err(Error::NotConnected) });
                    return;
                };
                let outbound = behaviour.requests.send_request(target, encode_request(&protocol, &data));
                self.outbound.insert(outbound, (id, peer));
            }
            Command::Respond { id, data } => {
                if let Some((_, chunks)) = self.inbound.get_mut(&id) {
                    chunks.push(data);
                }
            }
            Command::Finish { id, result } => {
                if let Some((channel, chunks)) = self.inbound.remove(&id) {
                    // Dropping the channel fails the request at the peer.
                    if result.is_ok() {
                        let _ = behaviour.requests.send_response(channel, encode_chunks(&chunks));
                    }
                }
            }
        }
    }

    fn on_event(&mut self, event: SwarmEvent<BehaviourEvent>) {
        match event {
            SwarmEvent::NewListenAddr { address, .. } => {
                let _ = self.listen.send(address);
            }
            SwarmEvent::ConnectionEstablished { peer_id, num_established, connection_id, .. } => {
                if std::env::var_os("PQDC_P2P_DEBUG").is_some() {
                    eprintln!("p2p: connection {connection_id} with {peer_id} ({num_established} open)");
                }
                if let Some((address, _)) = self.dialing.remove(&connection_id) {
                    self.dialed.insert(address, peer_id);
                }
                if num_established.get() == 1 {
                    let peer = short_id(&peer_id);
                    self.peers.insert(peer, peer_id);
                    self.shared.lock().unwrap().peers.insert(peer);
                    self.emit(Event::PeerConnected(peer));
                }
            }
            SwarmEvent::ConnectionClosed { peer_id, num_established, .. } => {
                if num_established == 0 {
                    let peer = short_id(&peer_id);
                    self.peers.remove(&peer);
                    self.shared.lock().unwrap().peers.remove(&peer);
                    self.emit(Event::PeerDisconnected(peer));
                }
            }
            SwarmEvent::Behaviour(BehaviourEvent::Gossipsub(gossipsub::Event::Message {
                propagation_source,
                message_id,
                message,
            })) => {
                let topic = message.topic.as_str().to_string();
                let Some(data) = decompress(&message.data) else {
                    let _ = self.swarm.behaviour_mut().gossipsub.report_message_validation_result(
                        &message_id,
                        &propagation_source,
                        gossipsub::MessageAcceptance::Reject,
                    );
                    return;
                };
                let id = pqdc_network::MessageId(message_id.0.as_slice().try_into().unwrap_or([0; 32]));
                self.gossip.insert(id, (message_id, propagation_source));
                self.shared.lock().unwrap().unvalidated.insert(id);
                self.emit(Event::Gossip { id, source: short_id(&propagation_source), topic, data });
            }
            SwarmEvent::Behaviour(BehaviourEvent::Requests(request_response::Event::Message {
                peer, message, ..
            })) => match message {
                request_response::Message::Request { request, channel, .. } => {
                    let request = decode_request(&request)
                        .filter(|(protocol, _)| self.shared.lock().unwrap().served.contains(protocol));
                    let Some((protocol, data)) = request else {
                        let answer = vec![ANSWER_UNSUPPORTED];
                        let _ = self.swarm.behaviour_mut().requests.send_response(channel, answer);
                        return;
                    };
                    let id = RequestId(self.next_inbound);
                    self.next_inbound += 2;
                    self.inbound.insert(id, (channel, Vec::new()));
                    self.shared.lock().unwrap().inbound.insert(id);
                    self.emit(Event::Request { id, peer: short_id(&peer), protocol, data });
                }
                request_response::Message::Response { request_id, response } => {
                    let Some((id, peer)) = self.outbound.remove(&request_id) else { return };
                    let chunks = match response.split_first() {
                        Some((&ANSWER_OK, chunks)) => decode_chunks(chunks),
                        Some((&ANSWER_UNSUPPORTED, _)) => {
                            self.emit(Event::ResponseEnd { id, peer, result: Err(Error::UnsupportedProtocol) });
                            return;
                        }
                        _ => None,
                    };
                    match chunks {
                        Some(chunks) => {
                            for data in chunks {
                                self.emit(Event::Response { id, peer, data });
                            }
                            self.emit(Event::ResponseEnd { id, peer, result: Ok(()) });
                        }
                        None => self.emit(Event::ResponseEnd { id, peer, result: Err(Error::UnknownRequest) }),
                    }
                }
            },
            SwarmEvent::Behaviour(BehaviourEvent::Requests(request_response::Event::OutboundFailure {
                request_id,
                error,
                ..
            })) => {
                if let Some((id, peer)) = self.outbound.remove(&request_id) {
                    let error = match error {
                        request_response::OutboundFailure::UnsupportedProtocols => Error::UnsupportedProtocol,
                        _ => Error::NotConnected,
                    };
                    self.emit(Event::ResponseEnd { id, peer, result: Err(error) });
                }
            }
            SwarmEvent::OutgoingConnectionError { connection_id, error, .. } => {
                if let Some((address, _)) = self.dialing.remove(&connection_id) {
                    if std::env::var_os("PQDC_P2P_DEBUG").is_some() {
                        eprintln!("p2p: dialing {address} failed: {error}");
                    }
                }
            }
            _ => {}
        }
    }
}
