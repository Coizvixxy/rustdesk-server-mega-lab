use crate::common::*;
use crate::peer::*;
use hbb_common::{
    allow_err, bail,
    bytes::{Bytes, BytesMut},
    bytes_codec::BytesCodec,
    config,
    futures::future::join_all,
    futures_util::{
        sink::SinkExt,
        stream::{SplitSink, SplitStream, StreamExt},
    },
    log,
    protobuf::{Message as _, MessageField},
    rendezvous_proto::*,
    tcp::FramedStream,
    timeout,
    tokio::{
        self,
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::{mpsc, Mutex},
        time::{interval, Duration},
    },
    tokio_util::codec::Framed,
    try_into_v4,
    udp::FramedSocket,
    AddrMangle, ResultType,
};
use ipnetwork::{IpNetwork, Ipv4Network};
use sodiumoxide::crypto::sign;
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    sync::Arc,
    time::Instant,
};

#[derive(Clone, Debug)]
enum Data {
    Msg(Box<RendezvousMessage>, SocketAddr),
    RelayServers0(String),
    RelayServers(RelayServers),
}

const REG_TIMEOUT: i64 = 30_000;
type TcpStreamSink = SplitSink<Framed<TcpStream, BytesCodec>, Bytes>;
type WsSink = SplitSink<tokio_tungstenite::WebSocketStream<TcpStream>, tungstenite::Message>;
enum Sink {
    TcpStream(TcpStreamSink),
    Ws(WsSink),
}
// The writer of one accepted connection, shared by the task reading that connection with
// the tasks that deliver messages on it.
type SharedSink = Arc<TokioMutex<Option<Sink>>>;
type Sender = mpsc::UnboundedSender<Data>;
type Receiver = mpsc::UnboundedReceiver<Data>;
static ROTATION_RELAY_SERVER: AtomicUsize = AtomicUsize::new(0);
type RelayServers = Vec<String>;
const CHECK_RELAY_TIMEOUT: u64 = 3_000;
static ALWAYS_USE_RELAY: AtomicBool = AtomicBool::new(false);
const MAX_RELAY_UUID_LEN: usize = 128;
// A connection is closed when nothing has arrived on it for this long.
const READ_TIMEOUT: Duration = Duration::from_secs(30);
// A peer registered over TCP or WebSocket is sent an empty frame this often; it answers with
// an empty frame, which is how a peer that went away without closing is noticed.
const PING_INTERVAL: Duration = Duration::from_secs(15);
// A client with a request sends it as soon as it is connected. One that waits for the server
// to speak first (clients up to 1.4.x in `secure_tcp`) is still silent here; it is sent a
// heartbeat, which is not the key exchange it is waiting for, so it goes on without one.
const GREET_DELAY: Duration = Duration::from_millis(3_000);

// The peer sends this uuid to whatever relay_server names, so keep control bytes out of it.
fn validate_relay_uuid(value: &str) -> Result<(), &'static str> {
    if value.is_empty()
        || value.len() > MAX_RELAY_UUID_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("Invalid relay UUID");
    }
    Ok(())
}

// A peer acknowledging a RequestRelay leaves both fields empty.
fn validate_relay_response(uuid: &str, relay_server: &str) -> Result<(), &'static str> {
    if uuid.is_empty() && relay_server.is_empty() {
        return Ok(());
    }
    validate_relay_uuid(uuid)
}

fn relay_request_for_peer(request: RequestRelay, addr: SocketAddr) -> RequestRelay {
    RequestRelay {
        socket_addr: AddrMangle::encode(addr).into(),
        token: Default::default(),
        // The peer expects permission overrides and audit context to come from the server.
        control_permissions: MessageField::none(),
        controlled_context: MessageField::none(),
        ..request
    }
}

// An online query for about 5000 ids is the largest message a client sends here.
const DEFAULT_MAX_MESSAGE_KB: usize = 64;
// A knob that can be turned to unbounded is not a bound.
const MAX_MESSAGE_KB_CAP: usize = 64 << 10;
// tungstenite's default, so raising MAX_MESSAGE_KB does not widen a frame past it.
const WS_DEFAULT_MAX_FRAME_SIZE: usize = 16 << 20;
// Every connection pays its read buffer up front, and tungstenite's default is 128 KiB.
const WS_BUFFER_SIZE: usize = 8 << 10;
static MAX_MESSAGE: Lazy<usize> =
    Lazy::new(|| max_message_kb(&get_arg("MAX_MESSAGE_KB")) << 10);

fn max_message_kb(arg: &str) -> usize {
    match arg.parse::<usize>() {
        Ok(kb) if kb > 0 => kb.min(MAX_MESSAGE_KB_CAP),
        _ => DEFAULT_MAX_MESSAGE_KB,
    }
}

// Store punch hole requests
use once_cell::sync::Lazy;
use tokio::sync::Mutex as TokioMutex; // differentiate if needed
#[derive(Clone)]
struct PunchReqEntry { tm: Instant, from_ip: String, to_ip: String, to_id: String }
static PUNCH_REQS: Lazy<TokioMutex<VecDeque<PunchReqEntry>>> = Lazy::new(|| TokioMutex::new(VecDeque::new()));
const PUNCH_REQ_DEDUPE_SEC: u64 = 60;
static PUNCH_REQ_MAX: Lazy<usize> =
    Lazy::new(|| get_arg("MAX_PUNCH_REQUESTS").parse().unwrap_or(100_000));

async fn record_punch_req(from_ip: String, to_ip: String, to_id: String) {
    let max = *PUNCH_REQ_MAX;
    if max == 0 { return; }
    let mut lock = PUNCH_REQS.lock().await;
    let mut dup = false;
    for e in lock.iter().rev().take(30) { // only check recent tail subset for speed
        if e.from_ip == from_ip && e.to_id == to_id {
            if e.tm.elapsed().as_secs() < PUNCH_REQ_DEDUPE_SEC { dup = true; }
            break;
        }
    }
    if !dup {
        if lock.len() >= max { lock.pop_front(); }
        lock.push_back(PunchReqEntry { tm: Instant::now(), from_ip, to_ip, to_id });
    }
}

#[derive(Clone)]
struct Inner {
    serial: i32,
    version: String,
    software_url: String,
    mask: Option<Ipv4Network>,
    local_ip: String,
    sk: Option<sign::SecretKey>,
    key_enforced: bool,
    // whose X-Real-IP is believed on the websocket port
    trusted_proxies: Vec<IpNetwork>,
}

// The live TCP or WebSocket connection of a registered peer. It keeps the peer online and
// carries what the server has to say to it.
struct PeerChannel {
    sink: SharedSink,
    addr: SocketAddr,
    // Tells this connection from an earlier or later one registered for the same peer.
    generation: Arc<()>,
    ws: bool,
    connected: Instant,
    last_seen: Instant,
}

// One accepted TCP or WebSocket connection.
struct Connection {
    sink: SharedSink,
    addr: SocketAddr,
    ws: bool,
    // The peer id this connection registered with a RegisterPk, and the generation it was
    // given, once it has.
    binding: Option<(String, Arc<()>)>,
}

enum Reader {
    Tcp(SplitStream<Framed<TcpStream, BytesCodec>>),
    Ws(SplitStream<tokio_tungstenite::WebSocketStream<TcpStream>>),
}

impl Reader {
    /// The next data frame; `None` once the peer has closed the connection.
    async fn next_frame(&mut self) -> Option<Result<BytesMut, String>> {
        loop {
            match self {
                Reader::Tcp(reader) => {
                    return reader.next().await.map(|res| res.map_err(|err| err.to_string()))
                }
                Reader::Ws(reader) => match reader.next().await {
                    // ping, pong and close frames carry no rendezvous message
                    Some(Ok(tungstenite::Message::Binary(bytes))) => {
                        return Some(Ok(bytes.into()))
                    }
                    Some(Ok(_)) => continue,
                    Some(Err(err)) => return Some(Err(err.to_string())),
                    None => return None,
                },
            }
        }
    }
}

#[derive(Clone)]
pub struct RendezvousServer {
    // Every live connection by the address its messages come from: the reply to a
    // PunchHoleRequest, a PunchHoleSent, a RelayResponse... is addressed to it.
    tcp_punch: Arc<Mutex<HashMap<SocketAddr, SharedSink>>>,
    // Registered peers that have a live connection, by peer id.
    peer_channels: Arc<Mutex<HashMap<String, PeerChannel>>>,
    pm: PeerMap,
    tx: Sender,
    relay_servers: Arc<RelayServers>,
    relay_servers0: Arc<RelayServers>,
    rendezvous_servers: Arc<Vec<String>>,
    inner: Arc<Inner>,
    udp_enabled: bool,
    started: Instant,
}

enum LoopFailure {
    UdpSocket,
    Listener3,
    Listener2,
    Listener,
    ConsoleListener,
}

impl RendezvousServer {
    pub fn start(port: i32, serial: i32, key: &str, rmem: usize) -> ResultType<()> {
        Self::start_with_bind(None, port, serial, key, rmem)
    }

    // What `start_with_bind` needs before anything listens: the server, the channel its
    // tasks talk back on, the key clients have to present, and the UDP socket, if any.
    async fn create(
        pm: PeerMap,
        bind_addr: Option<IpAddr>,
        port: i32,
        serial: i32,
        key: &str,
        rmem: usize,
        udp_enabled: bool,
        trusted_proxies: Vec<IpNetwork>,
    ) -> ResultType<(Self, Receiver, String, Option<FramedSocket>)> {
        let (key, sk) = Self::get_server_sk(key)?;
        let rendezvous_servers = get_servers(&get_arg("rendezvous-servers"), "rendezvous-servers");
        let socket = if udp_enabled {
            Some(create_udp_listener(bind_addr, port, rmem).await?)
        } else {
            None
        };
        let (tx, rx) = mpsc::unbounded_channel::<Data>();
        let software_url = get_arg("software-url");
        let version = hbb_common::get_version_from_url(&software_url);
        if !version.is_empty() {
            log::info!("software_url: {}, version: {}", software_url, version);
        }
        let mask = get_arg("mask").parse().ok();
        let local_ip = if mask.is_none() {
            "".to_owned()
        } else {
            get_arg_or(
                "local-ip",
                local_ip_address::local_ip()
                    .map(|x| x.to_string())
                    .unwrap_or_default(),
            )
        };
        let mut rs = Self {
            tcp_punch: Arc::new(Mutex::new(HashMap::new())),
            peer_channels: Arc::new(Mutex::new(HashMap::new())),
            pm,
            tx: tx.clone(),
            relay_servers: Default::default(),
            relay_servers0: Default::default(),
            rendezvous_servers: Arc::new(rendezvous_servers),
            inner: Arc::new(Inner {
                serial,
                version,
                software_url,
                sk,
                mask,
                local_ip,
                key_enforced: !key.is_empty(),
                trusted_proxies,
            }),
            udp_enabled,
            started: Instant::now(),
        };
        rs.parse_relay_servers(&get_arg("relay-servers"));
        Ok((rs, rx, key, socket))
    }

    #[tokio::main(flavor = "multi_thread")]
    pub async fn start_with_bind(
        bind_addr: Option<IpAddr>,
        port: i32,
        serial: i32,
        key: &str,
        rmem: usize,
    ) -> ResultType<()> {
        let udp_enabled = !tcp_only();
        let nat_port = port - 1;
        let ws_port = port + 2;
        let pm = PeerMap::new().await?;
        log::info!("serial={}", serial);
        let (mut rs, mut rx, key, mut socket) = Self::create(
            pm,
            bind_addr,
            port,
            serial,
            key,
            rmem,
            udp_enabled,
            trusted_proxies(),
        )
        .await?;
        log::info!("mask: {:?}", rs.inner.mask);
        log::info!("local-ip: {:?}", rs.inner.local_ip);
        std::env::set_var("PORT_FOR_API", port.to_string());
        let mut listener = create_tcp_listener(bind_addr, port).await?;
        let mut listener2 = create_tcp_listener(bind_addr, nat_port).await?;
        let mut listener3 = create_tcp_listener(bind_addr, ws_port).await?;
        let mut listener_console = listen_console(bind_addr, nat_port as _).await?;
        log::info!(
            "Listening on tcp{} {}",
            if udp_enabled { "/udp" } else { "" },
            listener.local_addr()?
        );
        log::info!(
            "Listening on tcp {}, extra port for NAT test",
            listener2.local_addr()?
        );
        log::info!("Listening on websocket {}", listener3.local_addr()?);
        log::info!("MAX_MESSAGE_KB={}", *MAX_MESSAGE >> 10);
        log::info!(
            "TCP_ONLY={} ({})",
            !udp_enabled as u8,
            if udp_enabled {
                "clients may register over UDP"
            } else {
                "no UDP socket; clients register over TCP or websocket"
            }
        );
        let test_addr = get_arg("TEST_HBBS");
        let always_relay = get_arg("ALWAYS_USE_RELAY");
        // Without UDP there is no hole punching to fall back on, so every session goes through
        // a relay unless direct TCP connections are asked for explicitly.
        if always_relay.to_uppercase() == "Y" || (always_relay.is_empty() && !udp_enabled) {
            ALWAYS_USE_RELAY.store(true, Ordering::SeqCst);
        }
        log::info!(
            "ALWAYS_USE_RELAY={}",
            if ALWAYS_USE_RELAY.load(Ordering::SeqCst) {
                "Y"
            } else {
                "N"
            }
        );
        // The self-test is a UDP round trip, so there is none to run without UDP.
        if udp_enabled && test_addr.to_lowercase() != "no" {
            let test_addr = if test_addr.is_empty() {
                listener.local_addr()?
            } else {
                test_addr.parse()?
            };
            tokio::spawn(async move {
                if let Err(err) = test_hbbs(test_addr).await {
                    if test_addr.is_ipv6() && test_addr.ip().is_unspecified() {
                        let mut test_addr = test_addr;
                        test_addr.set_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                        if let Err(err) = test_hbbs(test_addr).await {
                            log::error!("Failed to run hbbs test with {test_addr}: {err}");
                            std::process::exit(1);
                        }
                    } else {
                        log::error!("Failed to run hbbs test with {test_addr}: {err}");
                        std::process::exit(1);
                    }
                }
            });
        };
        let main_task = async move {
            loop {
                log::info!("Start");
                match rs
                    .io_loop(
                        &mut rx,
                        &mut listener,
                        &mut listener2,
                        &mut listener3,
                        &mut listener_console,
                        &mut socket,
                        &key,
                    )
                    .await
                {
                    LoopFailure::UdpSocket => {
                        drop(socket.take());
                        socket = Some(create_udp_listener(bind_addr, port, rmem).await?);
                    }
                    LoopFailure::Listener => {
                        drop(listener);
                        listener = create_tcp_listener(bind_addr, port).await?;
                    }
                    LoopFailure::Listener2 => {
                        drop(listener2);
                        listener2 = create_tcp_listener(bind_addr, nat_port).await?;
                    }
                    LoopFailure::ConsoleListener => {
                        drop(listener_console.take());
                        listener_console = listen_console(bind_addr, nat_port as _).await?;
                    }
                    LoopFailure::Listener3 => {
                        drop(listener3);
                        listener3 = create_tcp_listener(bind_addr, ws_port).await?;
                    }
                }
            }
        };
        let listen_signal = listen_signal();
        tokio::select!(
            res = main_task => res,
            res = listen_signal => res,
        )
    }

    async fn io_loop(
        &mut self,
        rx: &mut Receiver,
        listener: &mut TcpListener,
        listener2: &mut TcpListener,
        listener3: &mut TcpListener,
        listener_console: &mut Option<TcpListener>,
        socket: &mut Option<FramedSocket>,
        key: &str,
    ) -> LoopFailure {
        let mut timer_check_relay = interval(Duration::from_millis(CHECK_RELAY_TIMEOUT));
        loop {
            tokio::select! {
                _ = timer_check_relay.tick() => {
                    if self.relay_servers0.len() > 1 {
                        let rs = self.relay_servers0.clone();
                        let tx = self.tx.clone();
                        tokio::spawn(async move {
                            check_relay_servers(rs, tx).await;
                        });
                    }
                }
                Some(data) = rx.recv() => {
                    match data {
                        Data::Msg(msg, addr) => {
                            if let Some(udp) = socket.as_mut() {
                                allow_err!(udp.send(msg.as_ref(), addr).await);
                            }
                        }
                        Data::RelayServers0(rs) => { self.parse_relay_servers(&rs); }
                        Data::RelayServers(rs) => { self.relay_servers = Arc::new(rs); }
                    }
                }
                res = udp_next(socket.as_mut()) => {
                    match res {
                        Some(Ok((bytes, addr))) => {
                            // udp_next only answers while there is a socket to read from
                            let handled = match socket.as_mut() {
                                Some(udp) => self.handle_udp(&bytes, addr.into(), udp, key).await,
                                None => Ok(()),
                            };
                            if let Err(err) = handled {
                                log::error!("udp failure: {}", err);
                                return LoopFailure::UdpSocket;
                            }
                        }
                        Some(Err(err)) => {
                            log::error!("udp failure: {}", err);
                            return LoopFailure::UdpSocket;
                        }
                        None => {
                            // unreachable!() ?
                        }
                    }
                }
                res = listener2.accept() => {
                    match res {
                        Ok((stream, addr))  => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener2(stream, addr).await;
                        }
                        Err(err) => {
                           log::error!("listener2.accept failed: {}", err);
                           return LoopFailure::Listener2;
                        }
                    }
                }
                res = accept_or_pending(listener_console.as_ref()) => {
                    match res {
                        Ok((stream, addr))  => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener2(stream, addr).await;
                        }
                        Err(err) => {
                           log::error!("console listener.accept failed: {}", err);
                           return LoopFailure::ConsoleListener;
                        }
                    }
                }
                res = listener3.accept() => {
                    match res {
                        Ok((stream, addr))  => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener(stream, addr, key, true).await;
                        }
                        Err(err) => {
                           log::error!("listener3.accept failed: {}", err);
                           return LoopFailure::Listener3;
                        }
                    }
                }
                res = listener.accept() => {
                    match res {
                        Ok((stream, addr)) => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener(stream, addr, key, false).await;
                        }
                       Err(err) => {
                           log::error!("listener.accept failed: {}", err);
                           return LoopFailure::Listener;
                       }
                    }
                }
            }
        }
    }

    #[inline]
    async fn handle_udp(
        &mut self,
        bytes: &BytesMut,
        addr: SocketAddr,
        socket: &mut FramedSocket,
        key: &str,
    ) -> ResultType<()> {
        if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(bytes) {
            match msg_in.union {
                Some(rendezvous_message::Union::RegisterPeer(rp)) => {
                    // B registered
                    if !rp.id.is_empty() && rp.id.len() <= MAX_PEER_ID_LEN {
                        log::trace!("New peer registered: {:?} {:?}", &rp.id, &addr);
                        self.update_addr(rp.id, addr, socket).await?;
                        if self.inner.serial > rp.serial {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_configure_update(ConfigUpdate {
                                serial: self.inner.serial,
                                rendezvous_servers: (*self.rendezvous_servers).clone(),
                                ..Default::default()
                            });
                            socket.send(&msg_out, addr).await?;
                        }
                    }
                }
                Some(rendezvous_message::Union::RegisterPk(rk)) => {
                    if let Some(res) = self.register_pk(&rk, addr).await {
                        return send_rk_res(socket, addr, res).await;
                    }
                }
                Some(rendezvous_message::Union::PunchHoleRequest(ph)) => {
                    // UDP PunchHoleRequest is intentionally unsupported.
                    // The supported client path sends PunchHoleRequest over TCP/WS.
                }
                Some(rendezvous_message::Union::PunchHoleSent(phs)) => {
                    // UDP PunchHoleSent is intentionally unsupported to avoid UDP reflection/amplification
                }
                Some(rendezvous_message::Union::LocalAddr(la)) => {
                    // UDP LocalAddr is intentionally unsupported to avoid UDP reflection/amplification
                }
                Some(rendezvous_message::Union::ConfigureUpdate(mut cu)) => {
                    if try_into_v4(addr).ip().is_loopback() && cu.serial > self.inner.serial {
                        let mut inner: Inner = (*self.inner).clone();
                        inner.serial = cu.serial;
                        self.inner = Arc::new(inner);
                        self.rendezvous_servers = Arc::new(
                            cu.rendezvous_servers
                                .drain(..)
                                .filter(|x| {
                                    !x.is_empty()
                                        && test_if_valid_server(x, "rendezvous-server").is_ok()
                                })
                                .collect(),
                        );
                        log::info!(
                            "configure updated: serial={} rendezvous-servers={:?}",
                            self.inner.serial,
                            self.rendezvous_servers
                        );
                    }
                }
                Some(rendezvous_message::Union::SoftwareUpdate(su)) => {
                    if !self.inner.version.is_empty() && su.url != self.inner.version {
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_software_update(SoftwareUpdate {
                            url: self.inner.software_url.clone(),
                            ..Default::default()
                        });
                        socket.send(&msg_out, addr).await?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    // Checks a RegisterPk that arrived over UDP, TCP or WebSocket and stores a key that
    // changed. `None` for a request that gets no answer.
    async fn register_pk(
        &mut self,
        rk: &RegisterPk,
        addr: SocketAddr,
    ) -> Option<register_pk_response::Result> {
        use register_pk_response::Result::{TOO_FREQUENT, UUID_MISMATCH};
        if rk.uuid.is_empty() || rk.pk.is_empty() {
            return None;
        }
        let id = rk.id.clone();
        let ip = addr.ip().to_string();
        if id.len() < 6 || id.len() > MAX_PEER_ID_LEN {
            return Some(UUID_MISMATCH);
        } else if !self.check_ip_blocker(&ip, &id).await {
            return Some(TOO_FREQUENT);
        }
        let peer = self.pm.get_or(&id).await;
        let (changed, ip_changed) = {
            let peer = peer.read().await;
            if peer.uuid.is_empty() {
                (true, false)
            } else {
                if peer.uuid == rk.uuid {
                    if peer.info.ip != ip && peer.pk != rk.pk {
                        log::warn!(
                            "Peer {} ip/pk mismatch: {}/{:?} vs {}/{:?}",
                            id,
                            ip,
                            rk.pk,
                            peer.info.ip,
                            peer.pk,
                        );
                        return Some(UUID_MISMATCH);
                    }
                } else {
                    log::warn!(
                        "Peer {} uuid mismatch: {:?} vs {:?}",
                        id,
                        rk.uuid,
                        peer.uuid
                    );
                    return Some(UUID_MISMATCH);
                }
                let ip_changed = peer.info.ip != ip;
                (
                    peer.uuid != rk.uuid || peer.pk != rk.pk || ip_changed,
                    ip_changed,
                )
            }
        };
        let mut req_pk = peer.read().await.reg_pk;
        if req_pk.1.elapsed().as_secs() > 6 {
            req_pk.0 = 0;
        } else if req_pk.0 > 2 {
            return Some(TOO_FREQUENT);
        }
        req_pk.0 += 1;
        req_pk.1 = Instant::now();
        peer.write().await.reg_pk = req_pk;
        if ip_changed {
            let mut lock = IP_CHANGES.lock().await;
            if let Some((tm, ips)) = lock.get_mut(&id) {
                if tm.elapsed().as_secs() > IP_CHANGE_DUR {
                    *tm = Instant::now();
                    ips.clear();
                    ips.insert(ip.clone(), 1);
                } else if let Some(v) = ips.get_mut(&ip) {
                    *v += 1;
                } else {
                    ips.insert(ip.clone(), 1);
                }
            } else {
                lock.insert(
                    id.clone(),
                    (Instant::now(), HashMap::from([(ip.clone(), 1)])),
                );
            }
        }
        if !changed {
            return Some(register_pk_response::Result::OK);
        }
        Some(
            self.pm
                .update_pk(id, peer, addr, rk.uuid.clone(), rk.pk.clone(), ip)
                .await,
        )
    }

    #[inline]
    async fn handle_tcp(&mut self, bytes: &[u8], conn: &mut Connection, key: &str) -> bool {
        if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(bytes) {
            match msg_in.union {
                Some(rendezvous_message::Union::PunchHoleRequest(ph)) => {
                    allow_err!(
                        self.handle_tcp_punch_hole_request(conn.addr, ph, key, conn.ws)
                            .await
                    );
                    return true;
                }
                Some(rendezvous_message::Union::RequestRelay(rf)) => {
                    if let Err(err) = validate_relay_uuid(&rf.uuid) {
                        log::warn!(
                            "Drop RequestRelay from {}: {err} (length {})",
                            conn.addr,
                            rf.uuid.len()
                        );
                        return false;
                    }
                    let id = rf.id.clone();
                    if let Some(peer) = self.pm.get_in_memory(&id).await {
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_request_relay(relay_request_for_peer(rf, conn.addr));
                        let peer_addr = peer.read().await.socket_addr;
                        self.send_to_peer(&id, peer_addr, msg_out).await;
                    }
                    return true;
                }
                Some(rendezvous_message::Union::RelayResponse(mut rr)) => {
                    if let Err(err) = validate_relay_response(&rr.uuid, &rr.relay_server) {
                        log::warn!(
                            "Drop RelayResponse from {}: {err} (length {})",
                            conn.addr,
                            rr.uuid.len()
                        );
                        return false;
                    }
                    let addr_b = AddrMangle::decode(&rr.socket_addr);
                    rr.socket_addr = Default::default();
                    let id = rr.id();
                    if !id.is_empty() {
                        let pk = self.get_pk(&rr.version, id.to_owned()).await;
                        rr.set_pk(pk);
                    }
                    let mut msg_out = RendezvousMessage::new();
                    if !rr.relay_server.is_empty() {
                        if self.is_lan(addr_b) {
                            // https://github.com/rustdesk/rustdesk-server/issues/24
                            rr.relay_server = self.inner.local_ip.clone();
                        } else if rr.relay_server == self.inner.local_ip {
                            rr.relay_server = self.get_relay_server(conn.addr.ip(), addr_b.ip());
                        }
                    }
                    msg_out.set_relay_response(rr);
                    allow_err!(self.send_to_tcp_sync(msg_out, addr_b).await);
                }
                Some(rendezvous_message::Union::PunchHoleSent(phs)) => {
                    allow_err!(self.handle_hole_sent(phs, conn.addr, None).await);
                }
                Some(rendezvous_message::Union::LocalAddr(la)) => {
                    allow_err!(self.handle_local_addr(la, conn.addr, None).await);
                }
                Some(rendezvous_message::Union::TestNatRequest(tar)) => {
                    let mut msg_out = RendezvousMessage::new();
                    let mut res = TestNatResponse {
                        port: conn.addr.port() as _,
                        ..Default::default()
                    };
                    if self.inner.serial > tar.serial {
                        let mut cu = ConfigUpdate::new();
                        cu.serial = self.inner.serial;
                        cu.rendezvous_servers = (*self.rendezvous_servers).clone();
                        res.cu = MessageField::from_option(Some(cu));
                    }
                    msg_out.set_test_nat_response(res);
                    Self::send_to_sink(&conn.sink, msg_out).await;
                }
                Some(rendezvous_message::Union::RegisterPk(rk)) => {
                    if let Some(res) = self.register_pk(&rk, conn.addr).await {
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_register_pk_response(RegisterPkResponse {
                            result: res.into(),
                            ..Default::default()
                        });
                        Self::send_to_sink(&conn.sink, msg_out).await;
                        // Only an accepted registration makes this connection the peer's
                        // channel; the connection stays open to carry it.
                        if res == register_pk_response::Result::OK {
                            self.bind(conn, &rk.id).await;
                        }
                    }
                    return true;
                }
                Some(rendezvous_message::Union::RegisterPeer(rp)) => {
                    // A peer without a key is asked for one, as it is over UDP.
                    if !rp.id.is_empty() && rp.id.len() <= MAX_PEER_ID_LEN {
                        self.touch(conn).await;
                        let request_pk = match self.pm.get_in_memory(&rp.id).await {
                            Some(peer) => peer.read().await.pk.is_empty(),
                            None => true,
                        };
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_register_peer_response(RegisterPeerResponse {
                            request_pk,
                            ..Default::default()
                        });
                        Self::send_to_sink(&conn.sink, msg_out).await;
                    }
                    return true;
                }
                _ => {}
            }
        }
        false
    }

    // Makes the connection the peer's channel: the peer is online while the connection
    // lasts, and what the server has to say to the peer is written on it. A connection the
    // same peer had before is replaced.
    async fn bind(&mut self, conn: &mut Connection, id: &str) {
        let generation = Arc::new(());
        conn.binding = Some((id.to_owned(), generation.clone()));
        let previous = self
            .peer_channels
            .lock()
            .await
            .insert(
                id.to_owned(),
                PeerChannel {
                    sink: conn.sink.clone(),
                    addr: conn.addr,
                    generation,
                    ws: conn.ws,
                    connected: Instant::now(),
                    last_seen: Instant::now(),
                },
            );
        match previous {
            Some(previous) if !Arc::ptr_eq(&previous.sink, &conn.sink) => {
                log::info!(
                    "Peer {} online via {} from {} (replacing {})",
                    id,
                    transport(conn.ws),
                    conn.addr,
                    previous.addr
                );
            }
            None => {
                log::info!(
                    "Peer {} online via {} from {}",
                    id,
                    transport(conn.ws),
                    conn.addr
                );
            }
            _ => {}
        }
        self.touch(conn).await;
    }

    // Records that the peer registered on this connection has just been heard from.
    async fn touch(&mut self, conn: &Connection) {
        let Some((id, generation)) = &conn.binding else {
            return;
        };
        let now = Instant::now();
        {
            let mut channels = self.peer_channels.lock().await;
            if let Some(channel) = channels.get_mut(id) {
                if Arc::ptr_eq(&channel.generation, generation) {
                    channel.last_seen = now;
                }
            }
        }
        if let Some(peer) = self.pm.get_in_memory(id).await {
            peer.write().await.last_reg_time = now;
        }
    }

    // Forgets the peer's channel when this connection was it.
    async fn unbind(&mut self, conn: &Connection) {
        let Some((id, generation)) = &conn.binding else {
            return;
        };
        let mut channels = self.peer_channels.lock().await;
        if !channels
            .get(id)
            .map(|channel| Arc::ptr_eq(&channel.generation, generation))
            .unwrap_or(false)
        {
            return;
        }
        let Some(channel) = channels.remove(id) else {
            return;
        };
        // The connection was what kept the peer reachable: a registration it made earlier
        // does not count now that the connection is gone.
        if let Some(peer) = self.pm.get_in_memory(id).await {
            peer.write().await.last_reg_time = get_expired_time();
        }
        log::info!(
            "Peer {} offline via {} from {} after {}s",
            id,
            transport(conn.ws),
            conn.addr,
            channel.connected.elapsed().as_secs()
        );
    }

    // Whether the peer keeps a connection open or, with UDP enabled, has registered lately.
    async fn is_online(&self, id: &str, peer: &LockPeer) -> bool {
        if self.peer_channels.lock().await.contains_key(id) {
            return true;
        }
        (peer.read().await.last_reg_time.elapsed().as_millis() as i64) < REG_TIMEOUT
    }

    // Delivers a message to a registered peer: on its connection when it has one, over UDP
    // otherwise.
    async fn send_to_peer(&mut self, id: &str, addr: SocketAddr, msg: RendezvousMessage) {
        let channel = self
            .peer_channels
            .lock()
            .await
            .get(id)
            .map(|channel| channel.sink.clone());
        if let Some(sink) = channel {
            Self::send_to_sink(&sink, msg).await;
        } else if self.udp_enabled {
            self.tx.send(Data::Msg(msg.into(), addr)).ok();
        }
    }

    #[inline]
    async fn update_addr(
        &mut self,
        id: String,
        socket_addr: SocketAddr,
        socket: &mut FramedSocket,
    ) -> ResultType<()> {
        let (request_pk, ip_change) = if let Some(old) = self.pm.get_in_memory(&id).await {
            let mut old = old.write().await;
            let ip = socket_addr.ip();
            let ip_change = if old.socket_addr.port() != 0 {
                ip != old.socket_addr.ip()
            } else {
                ip.to_string() != old.info.ip
            } && !ip.is_loopback();
            let request_pk = old.pk.is_empty() || ip_change;
            if !request_pk {
                old.socket_addr = socket_addr;
                old.last_reg_time = Instant::now();
            }
            let ip_change = if ip_change && old.reg_pk.0 <= 2 {
                Some(if old.socket_addr.port() == 0 {
                    old.info.ip.clone()
                } else {
                    old.socket_addr.to_string()
                })
            } else {
                None
            };
            (request_pk, ip_change)
        } else {
            (true, None)
        };
        if let Some(old) = ip_change {
            log::info!("IP change of {} from {} to {}", id, old, socket_addr);
        }
        let mut msg_out = RendezvousMessage::new();
        msg_out.set_register_peer_response(RegisterPeerResponse {
            request_pk,
            ..Default::default()
        });
        socket.send(&msg_out, socket_addr).await
    }

    #[inline]
    async fn handle_hole_sent<'a>(
        &mut self,
        phs: PunchHoleSent,
        addr: SocketAddr,
        socket: Option<&'a mut FramedSocket>,
    ) -> ResultType<()> {
        // punch hole sent from B, tell A that B is ready to be connected
        let addr_a = AddrMangle::decode(&phs.socket_addr);
        log::debug!(
            "{} punch hole response to {:?} from {:?}",
            if socket.is_none() { "TCP" } else { "UDP" },
            &addr_a,
            &addr
        );
        let mut msg_out = RendezvousMessage::new();
        let mut p = PunchHoleResponse {
            socket_addr: AddrMangle::encode(addr).into(),
            pk: self.get_pk(&phs.version, phs.id).await,
            relay_server: phs.relay_server.clone(),
            ..Default::default()
        };
        if let Ok(t) = phs.nat_type.enum_value() {
            p.set_nat_type(t);
        }
        msg_out.set_punch_hole_response(p);
        if let Some(socket) = socket {
            socket.send(&msg_out, addr_a).await?;
        } else {
            self.send_to_tcp(msg_out, addr_a).await;
        }
        Ok(())
    }

    #[inline]
    async fn handle_local_addr<'a>(
        &mut self,
        la: LocalAddr,
        addr: SocketAddr,
        socket: Option<&'a mut FramedSocket>,
    ) -> ResultType<()> {
        // relay local addrs of B to A
        let addr_a = AddrMangle::decode(&la.socket_addr);
        log::debug!(
            "{} local addrs response to {:?} from {:?}",
            if socket.is_none() { "TCP" } else { "UDP" },
            &addr_a,
            &addr
        );
        let mut msg_out = RendezvousMessage::new();
        let mut p = PunchHoleResponse {
            socket_addr: la.local_addr.clone(),
            pk: self.get_pk(&la.version, la.id).await,
            relay_server: la.relay_server,
            ..Default::default()
        };
        p.set_is_local(true);
        msg_out.set_punch_hole_response(p);
        if let Some(socket) = socket {
            socket.send(&msg_out, addr_a).await?;
        } else {
            self.send_to_tcp(msg_out, addr_a).await;
        }
        Ok(())
    }

    #[inline]
    async fn handle_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
        ws: bool,
    ) -> ResultType<(RendezvousMessage, Option<(String, SocketAddr)>)> {
        let mut ph = ph;
        if !key.is_empty() && ph.licence_key != key {
            log::warn!("Authentication failed from {} for peer {} - invalid key", addr, ph.id);
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_punch_hole_response(PunchHoleResponse {
                failure: punch_hole_response::Failure::LICENSE_MISMATCH.into(),
                ..Default::default()
            });
            return Ok((msg_out, None));
        }
        let id = ph.id;
        // punch hole request from A, relay to B,
        // check if in same intranet first,
        // fetch local addrs if in same intranet.
        // because punch hole won't work if in the same intranet,
        // all routers will drop such self-connections.
        if let Some(peer) = self.pm.get(&id).await {
            if !self.is_online(&id, &peer).await {
                let mut msg_out = RendezvousMessage::new();
                msg_out.set_punch_hole_response(PunchHoleResponse {
                    failure: punch_hole_response::Failure::OFFLINE.into(),
                    ..Default::default()
                });
                return Ok((msg_out, None));
            }
            let peer_addr = peer.read().await.socket_addr;

            // record punch hole request (from addr -> peer id/peer_addr)
            record_punch_req(
                try_into_v4(addr).ip().to_string(),
                try_into_v4(peer_addr).ip().to_string(),
                id.clone(),
            )
            .await;

            let mut msg_out = RendezvousMessage::new();
            let peer_is_lan = self.is_lan(peer_addr);
            let is_lan = self.is_lan(addr);
            let mut relay_server = self.get_relay_server(addr.ip(), peer_addr.ip());
            if ALWAYS_USE_RELAY.load(Ordering::SeqCst) || (peer_is_lan ^ is_lan) {
                if peer_is_lan {
                    // https://github.com/rustdesk/rustdesk-server/issues/24
                    relay_server = self.inner.local_ip.clone()
                }
                ph.nat_type = NatType::SYMMETRIC.into(); // will force relay
            }
            // With relay forced, which is the TCP only default, two peers on one network
            // meet through the relay as well.
            let same_intranet: bool = !ws
                && (self.udp_enabled || !ALWAYS_USE_RELAY.load(Ordering::SeqCst))
                && (peer_is_lan && is_lan || {
                    match (peer_addr, addr) {
                        (SocketAddr::V4(a), SocketAddr::V4(b)) => a.ip() == b.ip(),
                        (SocketAddr::V6(a), SocketAddr::V6(b)) => a.ip() == b.ip(),
                        _ => false,
                    }
                });
            let socket_addr = AddrMangle::encode(addr).into();
            if same_intranet {
                log::debug!(
                    "Fetch local addr {:?} {:?} request from {:?}",
                    id,
                    peer_addr,
                    addr
                );
                msg_out.set_fetch_local_addr(FetchLocalAddr {
                    socket_addr,
                    relay_server,
                    ..Default::default()
                });
            } else {
                log::debug!(
                    "Punch hole {:?} {:?} request from {:?}",
                    id,
                    peer_addr,
                    addr
                );
                msg_out.set_punch_hole(PunchHole {
                    socket_addr,
                    nat_type: ph.nat_type,
                    relay_server,
                    ..Default::default()
                });
            }
            Ok((msg_out, Some((id, peer_addr))))
        } else {
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_punch_hole_response(PunchHoleResponse {
                failure: punch_hole_response::Failure::ID_NOT_EXIST.into(),
                ..Default::default()
            });
            Ok((msg_out, None))
        }
    }

    #[inline]
    async fn handle_online_request(
        &mut self,
        stream: &mut FramedStream,
        peers: Vec<String>,
    ) -> ResultType<()> {
        let mut states = BytesMut::zeroed((peers.len() + 7) / 8);
        for (i, peer_id) in peers.iter().enumerate() {
            if let Some(peer) = self.pm.get_in_memory(peer_id).await {
                if self.is_online(peer_id, &peer).await {
                    // bytes index from left to right
                    let states_idx = i / 8;
                    let bit_idx = 7 - i % 8;
                    states[states_idx] |= 0x01 << bit_idx;
                }
            }
        }

        let mut msg_out = RendezvousMessage::new();
        msg_out.set_online_response(OnlineResponse {
            states: states.into(),
            ..Default::default()
        });
        stream.send(&msg_out).await?;

        Ok(())
    }

    #[inline]
    async fn send_to_tcp(&mut self, msg: RendezvousMessage, addr: SocketAddr) {
        let sink = self
            .tcp_punch
            .lock()
            .await
            .get(&try_into_v4(addr))
            .cloned();
        tokio::spawn(async move {
            if let Some(sink) = sink {
                Self::send_to_sink(&sink, msg).await;
            }
        });
    }

    // Writes a message on a connection. A connection whose writer is already gone, which is
    // how it ends, gets nothing.
    #[inline]
    async fn send_to_sink(sink: &SharedSink, msg: RendezvousMessage) {
        let mut sink = sink.lock().await;
        if let (Some(sink), Ok(bytes)) = (sink.as_mut(), msg.write_to_bytes()) {
            match sink {
                Sink::TcpStream(s) => {
                    allow_err!(s.send(Bytes::from(bytes)).await);
                }
                Sink::Ws(ws) => {
                    allow_err!(ws.send(tungstenite::Message::Binary(Bytes::from(bytes))).await);
                }
            }
        }
    }

    #[inline]
    async fn send_to_tcp_sync(
        &mut self,
        msg: RendezvousMessage,
        addr: SocketAddr,
    ) -> ResultType<()> {
        let sink = self
            .tcp_punch
            .lock()
            .await
            .get(&try_into_v4(addr))
            .cloned();
        if let Some(sink) = sink {
            Self::send_to_sink(&sink, msg).await;
        }
        Ok(())
    }

    #[inline]
    async fn handle_tcp_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
        ws: bool,
    ) -> ResultType<()> {
        let (msg, to) = self.handle_punch_hole_request(addr, ph, key, ws).await?;
        match to {
            Some((id, peer_addr)) => self.send_to_peer(&id, peer_addr, msg).await,
            None => self.send_to_tcp_sync(msg, addr).await?,
        }
        Ok(())
    }

    async fn check_ip_blocker(&self, ip: &str, id: &str) -> bool {
        let mut lock = IP_BLOCKER.lock().await;
        let now = Instant::now();
        if let Some(old) = lock.get_mut(ip) {
            let counter = &mut old.0;
            if counter.1.elapsed().as_secs() > IP_BLOCK_DUR {
                counter.0 = 0;
            } else if counter.0 > 30 {
                return false;
            }
            counter.0 += 1;
            counter.1 = now;

            let counter = &mut old.1;
            let is_new = counter.0.get(id).is_none();
            if counter.1.elapsed().as_secs() > DAY_SECONDS {
                counter.0.clear();
            } else if counter.0.len() > 300 {
                return !is_new;
            }
            if is_new {
                counter.0.insert(id.to_owned());
            }
            counter.1 = now;
        } else {
            lock.insert(ip.to_owned(), ((0, now), (Default::default(), now)));
        }
        true
    }

    fn parse_relay_servers(&mut self, relay_servers: &str) {
        let rs = get_servers(relay_servers, "relay-servers");
        self.relay_servers0 = Arc::new(rs);
        self.relay_servers = self.relay_servers0.clone();
    }

    fn get_relay_server(&self, _pa: IpAddr, _pb: IpAddr) -> String {
        if self.relay_servers.is_empty() {
            return "".to_owned();
        } else if self.relay_servers.len() == 1 {
            return self.relay_servers[0].clone();
        }
        let i = ROTATION_RELAY_SERVER.fetch_add(1, Ordering::SeqCst) % self.relay_servers.len();
        self.relay_servers[i].clone()
    }

    async fn check_cmd(&self, cmd: &str) -> String {
        use std::fmt::Write as _;

        let mut res = "".to_owned();
        let mut fds = cmd.trim().split(' ');
        match fds.next() {
            Some("h") => {
                res = format!(
                    "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
                    "relay-servers(rs) <separated by ,>",
                    "reload-geo(rg)",
                    "ip-blocker(ib) [<ip>|<number>] [-]",
                    "ip-changes(ic) [<id>|<number>] [-]",
                    "punch-requests(pr) [<number>] [-]",
                    "always-use-relay(aur)",
                    "test-geo(tg) <ip1> <ip2>",
                    "peers(p) [<first>] [<number>]",
                    "status(st)"
                )
            }
            Some("peers" | "p") => {
                // "<total>", then "id ip transport seconds_since_heard seconds_connected"
                // for the registered peers that have a live connection.
                let lock = self.peer_channels.lock().await;
                let mut channels: Vec<(&String, &PeerChannel)> = lock.iter().collect();
                channels.sort_by(|a, b| a.0.cmp(b.0));
                res = format!("{}\n", channels.len());
                let mut numbers = fds.map(|x| x.parse::<usize>().ok()).flatten();
                let start = numbers.next().unwrap_or(0);
                let count = numbers.next().unwrap_or(100);
                for (id, channel) in channels.into_iter().skip(start).take(count) {
                    let _ = writeln!(
                        res,
                        "{} {} {} {} {}",
                        id,
                        try_into_v4(channel.addr).ip(),
                        transport(channel.ws),
                        channel.last_seen.elapsed().as_secs(),
                        channel.connected.elapsed().as_secs()
                    );
                }
            }
            Some("status" | "st") => {
                let channels = self.peer_channels.lock().await;
                let ws_peers = channels.values().filter(|channel| channel.ws).count();
                let _ = writeln!(res, "edition={}", EDITION);
                let _ = writeln!(res, "version={}", crate::version::VERSION);
                let _ = writeln!(res, "udp_enabled={}", self.udp_enabled as u8);
                let _ = writeln!(
                    res,
                    "always_use_relay={}",
                    ALWAYS_USE_RELAY.load(Ordering::SeqCst) as u8
                );
                let _ = writeln!(res, "key_enforced={}", self.inner.key_enforced as u8);
                let _ = writeln!(res, "serial={}", self.inner.serial);
                let _ = writeln!(res, "online_peers={}", channels.len());
                let _ = writeln!(res, "tcp_peers={}", channels.len() - ws_peers);
                let _ = writeln!(res, "ws_peers={}", ws_peers);
                let _ = writeln!(res, "connections={}", self.tcp_punch.lock().await.len());
                let _ = writeln!(res, "relay_servers={}", self.relay_servers.join(","));
                let _ = writeln!(res, "uptime_secs={}", self.started.elapsed().as_secs());
            }
            Some("relay-servers" | "rs") => {
                if let Some(rs) = fds.next() {
                    self.tx.send(Data::RelayServers0(rs.to_owned())).ok();
                } else {
                    for ip in self.relay_servers.iter() {
                        let _ = writeln!(res, "{ip}");
                    }
                }
            }
            Some("ip-blocker" | "ib") => {
                let mut lock = IP_BLOCKER.lock().await;
                lock.retain(|&_, (a, b)| {
                    a.1.elapsed().as_secs() <= IP_BLOCK_DUR
                        || b.1.elapsed().as_secs() <= DAY_SECONDS
                });
                res = format!("{}\n", lock.len());
                let ip = fds.next();
                let mut start = ip.map(|x| x.parse::<i32>().unwrap_or(-1)).unwrap_or(-1);
                if start < 0 {
                    if let Some(ip) = ip {
                        if let Some((a, b)) = lock.get(ip) {
                            let _ = writeln!(
                                res,
                                "{}/{}s {}/{}s",
                                a.0,
                                a.1.elapsed().as_secs(),
                                b.0.len(),
                                b.1.elapsed().as_secs()
                            );
                        }
                        if fds.next() == Some("-") {
                            lock.remove(ip);
                        }
                    } else {
                        start = 0;
                    }
                }
                if start >= 0 {
                    let mut it = lock.iter();
                    for i in 0..(start + 10) {
                        let x = it.next();
                        if x.is_none() {
                            break;
                        }
                        if i < start {
                            continue;
                        }
                        if let Some((ip, (a, b))) = x {
                            let _ = writeln!(
                                res,
                                "{}: {}/{}s {}/{}s",
                                ip,
                                a.0,
                                a.1.elapsed().as_secs(),
                                b.0.len(),
                                b.1.elapsed().as_secs()
                            );
                        }
                    }
                }
            }
            Some("ip-changes" | "ic") => {
                let mut lock = IP_CHANGES.lock().await;
                lock.retain(|&_, v| v.0.elapsed().as_secs() < IP_CHANGE_DUR_X2 && v.1.len() > 1);
                res = format!("{}\n", lock.len());
                let id = fds.next();
                let mut start = id.map(|x| x.parse::<i32>().unwrap_or(-1)).unwrap_or(-1);
                if !(0..=10_000_000).contains(&start) {
                    if let Some(id) = id {
                        if let Some((tm, ips)) = lock.get(id) {
                            let _ = writeln!(res, "{}s {:?}", tm.elapsed().as_secs(), ips);
                        }
                        if fds.next() == Some("-") {
                            lock.remove(id);
                        }
                    } else {
                        start = 0;
                    }
                }
                if start >= 0 {
                    let mut it = lock.iter();
                    for i in 0..(start + 10) {
                        let x = it.next();
                        if x.is_none() {
                            break;
                        }
                        if i < start {
                            continue;
                        }
                        if let Some((id, (tm, ips))) = x {
                            let _ = writeln!(res, "{}: {}s {:?}", id, tm.elapsed().as_secs(), ips,);
                        }
                    }
                }
            }
            Some("punch-requests" | "pr") => {
                use std::fmt::Write as _;
                let mut lock = PUNCH_REQS.lock().await;
                let arg = fds.next();
                if let Some("-") = arg { lock.clear(); }
                else {
                    let mut start = arg.and_then(|x| x.parse::<usize>().ok()).unwrap_or(0);
                    let mut page_size = fds.next().and_then(|x| x.parse::<usize>().ok()).unwrap_or(10);
                    if page_size == 0 { page_size = 10; }
                    for (_, e) in lock.iter().enumerate().skip(start).take(page_size) {
                        let age = e.tm.elapsed();
                        let event_system = std::time::SystemTime::now() - age;
                        let event_iso = chrono::DateTime::<chrono::Utc>::from(event_system)
                            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                        let _ = writeln!(res, "{} {} -> {}@{}", event_iso, e.from_ip, e.to_id, e.to_ip);
                    }
                }
            }
            Some("always-use-relay" | "aur") => {
                if let Some(rs) = fds.next() {
                    if rs.to_uppercase() == "Y" {
                        ALWAYS_USE_RELAY.store(true, Ordering::SeqCst);
                    } else {
                        ALWAYS_USE_RELAY.store(false, Ordering::SeqCst);
                    }
                    self.tx.send(Data::RelayServers0(rs.to_owned())).ok();
                } else {
                    let _ = writeln!(
                        res,
                        "ALWAYS_USE_RELAY: {:?}",
                        ALWAYS_USE_RELAY.load(Ordering::SeqCst)
                    );
                }
            }
            Some("test-geo" | "tg") => {
                if let Some(rs) = fds.next() {
                    if let Ok(a) = rs.parse::<IpAddr>() {
                        if let Some(rs) = fds.next() {
                            if let Ok(b) = rs.parse::<IpAddr>() {
                                res = format!("{:?}", self.get_relay_server(a, b));
                            }
                        } else {
                            res = format!("{:?}", self.get_relay_server(a, a));
                        }
                    }
                }
            }
            _ => {}
        }
        res
    }

    /// Handles loopback console requests and external NAT or online-status queries.
    async fn handle_listener2(&self, stream: TcpStream, addr: SocketAddr) {
        let mut rs = self.clone();
        let ip = try_into_v4(addr).ip();
        if ip.is_loopback() {
            tokio::spawn(async move {
                let mut stream = stream;
                let mut buffer = [0; 1024];
                if let Ok(Ok(n)) = timeout(1000, stream.read(&mut buffer[..])).await {
                    if let Ok(data) = std::str::from_utf8(&buffer[..n]) {
                        let res = rs.check_cmd(data).await;
                        if let Err(err) = timeout(1000, stream.write_all(res.as_bytes()))
                            .await
                            .unwrap_or_else(|elapsed| Err(elapsed.into()))
                        {
                            log::warn!("Failed to send the console reply: {err}");
                        }
                    }
                }
            });
            return;
        }
        let mut stream = FramedStream::from(stream, addr);
        stream.codec_mut().set_max_packet_length(*MAX_MESSAGE);
        tokio::spawn(async move {
            let mut stream = stream;
            if let Some(Ok(bytes)) = stream.next_timeout(30_000).await {
                if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
                    match msg_in.union {
                        Some(rendezvous_message::Union::TestNatRequest(_)) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_test_nat_response(TestNatResponse {
                                port: addr.port() as _,
                                ..Default::default()
                            });
                            stream.send(&msg_out).await.ok();
                        }
                        Some(rendezvous_message::Union::OnlineRequest(or)) => {
                            allow_err!(rs.handle_online_request(&mut stream, or.peers).await);
                        }
                        _ => {}
                    }
                }
            }
        });
    }

    async fn handle_listener(&self, stream: TcpStream, addr: SocketAddr, key: &str, ws: bool) {
        log::debug!("Tcp connection from {:?}, ws: {}", addr, ws);
        let mut rs = self.clone();
        let key = key.to_owned();
        tokio::spawn(async move {
            allow_err!(rs.handle_listener_inner(stream, addr, &key, ws).await);
        });
    }

    /// Processes rendezvous messages on an accepted TCP or WebSocket connection until the
    /// client closes it or falls silent.
    #[inline]
    async fn handle_listener_inner(
        &mut self,
        stream: TcpStream,
        mut addr: SocketAddr,
        key: &str,
        ws: bool,
    ) -> ResultType<()> {
        let (sink, mut reader) = if ws {
            use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
            let callback = |req: &Request, response: Response| {
                // Behind a reverse proxy (WSS) the connection comes from the proxy, and
                // the client's address is in a header. Only a trusted proxy's word is
                // taken for it: anyone who can reach this port directly could otherwise
                // spoof an address, bypassing IP-based limits and corrupting logged IPs.
                // https://github.com/rustdesk/rustdesk-server/issues/634
                let header = |name: &str| req.headers().get(name).and_then(|value| value.to_str().ok());
                addr = websocket_client_addr(
                    addr,
                    header("X-Real-IP"),
                    header("X-Forwarded-For"),
                    &self.inner.trusted_proxies,
                );
                Ok(response)
            };
            let ws_config = tungstenite::protocol::WebSocketConfig::default()
                .max_message_size(Some(*MAX_MESSAGE))
                .max_frame_size(Some((*MAX_MESSAGE).min(WS_DEFAULT_MAX_FRAME_SIZE)))
                .read_buffer_size(WS_BUFFER_SIZE)
                .write_buffer_size(WS_BUFFER_SIZE);
            let ws_stream = timeout(
                30_000,
                tokio_tungstenite::accept_hdr_async_with_config(stream, callback, Some(ws_config)),
            )
            .await??;
            let (a, b) = ws_stream.split();
            (Sink::Ws(a), Reader::Ws(b))
        } else {
            let mut framed = Framed::new(stream, BytesCodec::new());
            framed.codec_mut().set_max_packet_length(*MAX_MESSAGE);
            let (a, b) = framed.split();
            (Sink::TcpStream(a), Reader::Tcp(b))
        };
        let mut conn = Connection {
            sink: Arc::new(TokioMutex::new(Some(sink))),
            addr,
            ws,
            binding: None,
        };
        // The reply to a message is addressed to the connection the message came from.
        self.tcp_punch
            .lock()
            .await
            .insert(try_into_v4(addr), conn.sink.clone());
        let greet_delay = if ws { None } else { Some(GREET_DELAY) };
        self.serve_connection(
            &mut conn,
            &mut reader,
            key,
            READ_TIMEOUT,
            PING_INTERVAL,
            greet_delay,
        )
        .await;
        self.unbind(&conn).await;
        let mut punch = self.tcp_punch.lock().await;
        if punch
            .get(&try_into_v4(addr))
            .map(|sink| Arc::ptr_eq(sink, &conn.sink))
            .unwrap_or(false)
        {
            punch.remove(&try_into_v4(addr));
        }
        log::debug!("Tcp connection from {:?} closed", addr);
        Ok(())
    }

    // Reads the connection until the client closes it or stays silent for `read_timeout`.
    // A client that sends nothing within `greet_delay` is sent a heartbeat; so is a peer's
    // registered connection every `ping_interval`.
    async fn serve_connection(
        &mut self,
        conn: &mut Connection,
        reader: &mut Reader,
        key: &str,
        read_timeout: Duration,
        ping_interval: Duration,
        greet_delay: Option<Duration>,
    ) {
        let mut first = None;
        if let Some(greet_delay) = greet_delay {
            tokio::select! {
                frame = reader.next_frame() => first = Some(frame),
                _ = tokio::time::sleep(greet_delay) => Self::send_ping(&conn.sink).await,
            }
        }
        let mut open = match first {
            Some(frame) => self.handle_frame(frame, conn, key).await,
            None => true,
        };
        let mut deadline = tokio::time::Instant::now() + read_timeout;
        let mut pinger = interval(ping_interval);
        pinger.tick().await; // the first tick is at once
        while open {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => break,
                frame = reader.next_frame() => {
                    deadline = tokio::time::Instant::now() + read_timeout;
                    open = self.handle_frame(frame, conn, key).await;
                }
                _ = pinger.tick() => {
                    if conn.binding.is_some() {
                        Self::send_ping(&conn.sink).await;
                    }
                }
            }
        }
    }

    // Handles one frame; `false` once the connection has to close.
    async fn handle_frame(
        &mut self,
        frame: Option<Result<BytesMut, String>>,
        conn: &mut Connection,
        key: &str,
    ) -> bool {
        match frame {
            Some(Ok(bytes)) if bytes.is_empty() => {
                // The client's answer to a heartbeat.
                self.touch(conn).await;
                true
            }
            Some(Ok(bytes)) => self.handle_tcp(&bytes, conn, key).await,
            Some(Err(err)) => {
                log::debug!("Tcp connection from {:?}: {}", conn.addr, err);
                false
            }
            None => false,
        }
    }

    // An empty frame; the client answers with an empty one.
    async fn send_ping(sink: &SharedSink) {
        let mut sink = sink.lock().await;
        match sink.as_mut() {
            Some(Sink::TcpStream(s)) => {
                allow_err!(s.send(Bytes::new()).await);
            }
            Some(Sink::Ws(ws)) => {
                allow_err!(ws.send(tungstenite::Message::Binary(Bytes::new())).await);
            }
            None => {}
        }
    }

    #[inline]
    async fn get_pk(&mut self, version: &str, id: String) -> Bytes {
        if version.is_empty() || self.inner.sk.is_none() {
            Bytes::new()
        } else {
            match self.pm.get(&id).await {
                Some(peer) => {
                    let pk = peer.read().await.pk.clone();
                    sign::sign(
                        &hbb_common::message_proto::IdPk {
                            id,
                            pk,
                            ..Default::default()
                        }
                        .write_to_bytes()
                        .unwrap_or_default(),
                        self.inner.sk.as_ref().unwrap(),
                    )
                    .into()
                }
                _ => Bytes::new(),
            }
        }
    }

    #[inline]
    fn get_server_sk(key: &str) -> ResultType<(String, Option<sign::SecretKey>)> {
        let mut out_sk = None;
        let mut key = key.to_owned();
        if let Ok(sk) = base64::decode(&key) {
            if sk.len() == sign::SECRETKEYBYTES {
                log::info!("The key is a crypto private key");
                key = base64::encode(&sk[(sign::SECRETKEYBYTES / 2)..]);
                let mut tmp = [0u8; sign::SECRETKEYBYTES];
                tmp[..].copy_from_slice(&sk);
                out_sk = Some(sign::SecretKey(tmp));
            }
        }

        if key.is_empty() || key == "-" || key == "_" {
            let (pk, sk) = crate::common::gen_sk(0)?;
            out_sk = sk;
            if !key.is_empty() {
                key = pk;
            }
        }

        if !key.is_empty() {
            log::info!("Key: {}", key);
        }
        Ok((key, out_sk))
    }

    #[inline]
    fn is_lan(&self, addr: SocketAddr) -> bool {
        if let Some(network) = &self.inner.mask {
            match addr {
                SocketAddr::V4(v4_socket_addr) => {
                    return network.contains(*v4_socket_addr.ip());
                }

                SocketAddr::V6(v6_socket_addr) => {
                    if let Some(v4_addr) = v6_socket_addr.ip().to_ipv4() {
                        return network.contains(v4_addr);
                    }
                }
            }
        }
        false
    }
}

fn transport(ws: bool) -> &'static str {
    if ws {
        "ws"
    } else {
        "tcp"
    }
}

// The next datagram; with no socket, which is the TCP only mode, it never answers.
async fn udp_next(
    socket: Option<&mut FramedSocket>,
) -> Option<ResultType<(BytesMut, hbb_common::TargetAddr<'static>)>> {
    match socket {
        Some(socket) => socket.next().await,
        None => std::future::pending().await,
    }
}

async fn check_relay_servers(rs0: Arc<RelayServers>, tx: Sender) {
    let mut futs = Vec::new();
    let rs = Arc::new(Mutex::new(Vec::new()));
    for x in rs0.iter() {
        let mut host = x.to_owned();
        if !host.contains(':') {
            host = format!("{}:{}", host, config::RELAY_PORT);
        }
        let rs = rs.clone();
        let x = x.clone();
        futs.push(tokio::spawn(async move {
            if FramedStream::new(&host, None, CHECK_RELAY_TIMEOUT)
                .await
                .is_ok()
            {
                rs.lock().await.push(x);
            }
        }));
    }
    join_all(futs).await;
    log::debug!("check_relay_servers");
    let rs = std::mem::take(&mut *rs.lock().await);
    if !rs.is_empty() {
        tx.send(Data::RelayServers(rs)).ok();
    }
}

// temp solution to solve udp socket failure
async fn test_hbbs(addr: SocketAddr) -> ResultType<()> {
    let mut addr = addr;
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        });
    }

    let mut socket = FramedSocket::new(config::Config::get_any_listen_addr(addr.is_ipv4())).await?;
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_register_peer(RegisterPeer {
        id: "(:test_hbbs:)".to_owned(),
        ..Default::default()
    });
    let mut last_time_recv = Instant::now();

    let mut timer = interval(Duration::from_secs(1));
    loop {
        tokio::select! {
          _ = timer.tick() => {
              if last_time_recv.elapsed().as_secs() > 12 {
                  bail!("Timeout of test_hbbs");
              }
              socket.send(&msg_out, addr).await?;
          }
          Some(Ok((bytes, _))) = socket.next() => {
              if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
                 log::trace!("Recv {:?} of test_hbbs", msg_in);
                 last_time_recv = Instant::now();
              }
          }
        }
    }
}

#[inline]
async fn send_rk_res(
    socket: &mut FramedSocket,
    addr: SocketAddr,
    res: register_pk_response::Result,
) -> ResultType<()> {
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_register_pk_response(RegisterPkResponse {
        result: res.into(),
        ..Default::default()
    });
    socket.send(&msg_out, addr).await
}

async fn create_udp_listener(
    bind_addr: Option<IpAddr>,
    port: i32,
    rmem: usize,
) -> ResultType<FramedSocket> {
    if let Some(bind_addr) = bind_addr {
        let addr = SocketAddr::new(bind_addr, port as _);
        return FramedSocket::new_reuse(&addr, true, rmem).await;
    }
    let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port as _);
    if let Ok(s) = FramedSocket::new_reuse(&addr, true, rmem).await {
        log::debug!("listen on udp {:?}", s.local_addr());
        return Ok(s);
    }
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port as _);
    let s = FramedSocket::new_reuse(&addr, true, rmem).await?;
    log::debug!("listen on udp {:?}", s.local_addr());
    Ok(s)
}

#[inline]
async fn create_tcp_listener(bind_addr: Option<IpAddr>, port: i32) -> ResultType<TcpListener> {
    let s = listen_tcp(bind_addr, port as _).await?;
    log::debug!("listen on tcp {:?}", s.local_addr());
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    #[test]
    fn max_message_kb_falls_back_to_default_and_is_capped() {
        assert_eq!(max_message_kb(""), DEFAULT_MAX_MESSAGE_KB);
        assert_eq!(max_message_kb("0"), DEFAULT_MAX_MESSAGE_KB);
        assert_eq!(max_message_kb("abc"), DEFAULT_MAX_MESSAGE_KB);
        assert_eq!(max_message_kb("256"), 256);
        assert_eq!(max_message_kb(&usize::MAX.to_string()), MAX_MESSAGE_KB_CAP);
    }

    #[test]
    fn default_message_bound_holds_an_online_query_for_5000_ids() {
        let mut msg = RendezvousMessage::new();
        msg.set_online_request(OnlineRequest {
            id: "1234567890".to_owned(),
            peers: (0..5000).map(|i| format!("{i:010}")).collect(),
            ..Default::default()
        });
        let len = msg.write_to_bytes().unwrap().len();
        assert!(len <= DEFAULT_MAX_MESSAGE_KB << 10, "{len}");
    }

    #[test]
    fn forwarded_relay_request_omits_token_permissions_and_audit_context() {
        const KEYBOARD_ENABLED: u64 = 2;
        let addr = (Ipv4Addr::LOCALHOST, 12345).into();
        let mut request = RequestRelay::new();
        request.uuid = "relay-session".into();
        request.token = "test-token".into();
        let policy = request.control_permissions.mut_or_insert_default();
        policy.permissions = KEYBOARD_ENABLED;
        let context = request.controlled_context.mut_or_insert_default();
        context.conn_audit_ref = "audit-ref".into();

        let forwarded = relay_request_for_peer(request, addr);
        assert!(forwarded.token.is_empty());
        assert!(forwarded.control_permissions.is_none());
        assert!(forwarded.controlled_context.is_none());
        assert_eq!(forwarded.uuid, "relay-session");
        assert_eq!(AddrMangle::decode(&forwarded.socket_addr), addr);
    }

    #[test]
    fn relay_uuid_validation() {
        let uuid = "e4c181d0-41c7-4ae6-8ef0-36581b6b2b12";
        assert_eq!(validate_relay_response(uuid, "relay.example"), Ok(()));
        assert_eq!(validate_relay_response("", ""), Ok(()));
        let max_len = "a".repeat(128);
        for value in [
            uuid,
            "E4C181D0-41C7-4AE6-8EF0-36581B6B2B12",
            "e4c181d041c74ae68ef036581b6b2b12",
            "01890a5d-ac96-774b-bcce-b302099a8057",
            "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "a_b-c",
            max_len.as_str(),
        ] {
            assert_eq!(validate_relay_uuid(value), Ok(()), "rejected {value:?}");
        }
        let too_long = "a".repeat(129);
        for value in [
            "",
            "\r\nPING\r\n",
            "e4c181d0-41c7-4ae6-8ef0-36581b6b2b12\n",
            "e4c181d0 41c7",
            "{e4c181d0-41c7-4ae6-8ef0-36581b6b2b12}",
            "e4c181d0\0",
            "é",
            too_long.as_str(),
        ] {
            assert!(validate_relay_uuid(value).is_err(), "accepted {value:?}");
            assert!(validate_relay_response(value, "relay.example").is_err());
        }
    }

    #[hbb_common::tokio::test]
    async fn udp_listener_uses_bind_address() {
        let bind_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let socket = create_udp_listener(Some(bind_addr), 0, 0).await.unwrap();
        assert_eq!(socket.local_addr().unwrap().ip(), bind_addr);
    }

    #[hbb_common::tokio::test]
    async fn punch_reqs_bounded() {
        let max = *PUNCH_REQ_MAX;
        // 31 ids keep every request just outside the 30-entry dedupe window;
        // one request at least, so MAX_PUNCH_REQUESTS=0 is exercised too
        for i in 0..(max * 2).max(1) {
            record_punch_req(
                "1.2.3.4".to_owned(),
                "5.6.7.8".to_owned(),
                format!("peer{}", i % 31),
            )
            .await;
        }
        let lock = PUNCH_REQS.lock().await;
        assert_eq!(lock.len(), max);
        if max > 0 {
            // the oldest half is evicted and the newest kept
            assert_eq!(lock.front().unwrap().to_id, format!("peer{}", max % 31));
            assert_eq!(lock.back().unwrap().to_id, format!("peer{}", (max * 2 - 1) % 31));
        }
    }

    // ---- clients registered over TCP or WebSocket ------------------------

    const TEST_KEY: &str = "mega-test-key";

    struct TestServer {
        rs: RendezvousServer,
        key: String,
        listener: TcpListener,
        _dir: tempfile::TempDir,
    }

    // A server without UDP and with a private database; the rendezvous connections are
    // the ones made to `listener`. X-Real-IP is believed from the server itself, as by
    // default.
    async fn test_server() -> TestServer {
        test_server_trusting(parse_trusted_proxies("")).await
    }

    async fn test_server_trusting(trusted: Vec<IpNetwork>) -> TestServer {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db.sqlite3");
        let pm = PeerMap::open(db.to_str().unwrap()).await.unwrap();
        let bind_addr = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let (rs, _rx, key, socket) =
            RendezvousServer::create(pm, bind_addr, 21116, 0, TEST_KEY, 0, false, trusted)
                .await
                .unwrap();
        assert!(socket.is_none(), "TCP only opens no UDP socket");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        TestServer {
            rs,
            key,
            listener,
            _dir: dir,
        }
    }

    fn register_pk(id: &str, uuid: &str, pk: &[u8]) -> RendezvousMessage {
        let mut msg = RendezvousMessage::new();
        msg.set_register_pk(RegisterPk {
            id: id.to_owned(),
            uuid: uuid.as_bytes().to_vec().into(),
            pk: pk.to_vec().into(),
            ..Default::default()
        });
        msg
    }

    fn punch_hole_request(id: &str, key: &str) -> RendezvousMessage {
        let mut msg = RendezvousMessage::new();
        msg.set_punch_hole_request(PunchHoleRequest {
            id: id.to_owned(),
            licence_key: key.to_owned(),
            ..Default::default()
        });
        msg
    }

    fn failure(failure: punch_hole_response::Failure) -> rendezvous_message::Union {
        rendezvous_message::Union::PunchHoleResponse(PunchHoleResponse {
            failure: failure.into(),
            ..Default::default()
        })
    }

    fn software_update() -> RendezvousMessage {
        let mut msg = RendezvousMessage::new();
        msg.set_software_update(SoftwareUpdate {
            url: "https://example.invalid/rustdesk".to_owned(),
            ..Default::default()
        });
        msg
    }

    async fn recv(stream: &mut FramedStream) -> rendezvous_message::Union {
        let bytes = timeout(5_000, stream.next())
            .await
            .expect("nothing arrived")
            .expect("the connection was closed")
            .unwrap();
        RendezvousMessage::parse_from_bytes(&bytes)
            .unwrap()
            .union
            .expect("an empty message")
    }

    // Serves the next connection like the rendezvous listener does.
    async fn accept(server: &TestServer, ws: bool) {
        let (stream, addr) = server.listener.accept().await.unwrap();
        server.rs.handle_listener(stream, addr, &server.key, ws).await;
    }

    async fn connect(server: &TestServer) -> FramedStream {
        let client = FramedStream::new(server.listener.local_addr().unwrap(), None, 5_000)
            .await
            .unwrap();
        accept(server, false).await;
        client
    }

    // Registers `id` on a new connection and waits until it is the peer's channel.
    async fn register(server: &TestServer, id: &str) -> FramedStream {
        let mut peer = connect(server).await;
        peer.send(&register_pk(id, &format!("uuid-{id}"), id.as_bytes()))
            .await
            .unwrap();
        assert_eq!(recv(&mut peer).await, registered());
        wait_bound(server, id, true).await;
        peer
    }

    fn registered() -> rendezvous_message::Union {
        rendezvous_message::Union::RegisterPkResponse(RegisterPkResponse {
            result: register_pk_response::Result::OK.into(),
            ..Default::default()
        })
    }

    type Poll<'a> = Pin<Box<dyn std::future::Future<Output = bool> + 'a>>;

    // The connection tasks run on their own: this gives them time to catch up with what
    // their client did.
    async fn wait_until<'a>(what: &str, mut done: impl FnMut() -> Poll<'a>) {
        timeout(5_000, async {
            while !done().await {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("the server never {what}"));
    }

    async fn wait_bound(server: &TestServer, id: &str, bound: bool) {
        wait_until("bound or released the peer", || {
            Box::pin(async { server.rs.peer_channels.lock().await.contains_key(id) == bound })
        })
        .await;
    }

    async fn wait_no_peers(server: &TestServer) {
        wait_until("released the peers", || {
            Box::pin(async { server.rs.peer_channels.lock().await.is_empty() })
        })
        .await;
    }

    async fn wait_channel_of(server: &TestServer, id: &str, addr: SocketAddr) {
        wait_until("moved the peer to its new connection", || {
            Box::pin(async {
                server
                    .rs
                    .peer_channels
                    .lock()
                    .await
                    .get(id)
                    .map(|channel| channel.addr)
                    == Some(addr)
            })
        })
        .await;
    }

    async fn wait_connection_closed(server: &TestServer, addr: SocketAddr) {
        let key = try_into_v4(addr);
        wait_until("noticed the closed connection", || {
            Box::pin(async { !server.rs.tcp_punch.lock().await.contains_key(&key) })
        })
        .await;
    }

    async fn wait_heard(server: &TestServer, id: &str, before: Instant) {
        wait_until("heard from the peer", || {
            Box::pin(async {
                server.rs.pm.get_in_memory(id).await.unwrap().read().await.last_reg_time != before
            })
        })
        .await;
    }

    async fn is_online(server: &TestServer, id: &str) -> bool {
        let peer = server.rs.pm.get_in_memory(id).await.unwrap();
        server.rs.is_online(id, &peer).await
    }

    async fn online_peers(server: &TestServer) -> usize {
        server
            .rs
            .check_cmd("peers")
            .await
            .lines()
            .next()
            .unwrap()
            .parse()
            .unwrap()
    }

    async fn closed(
        frame: impl std::future::Future<Output = Option<Result<BytesMut, std::io::Error>>>,
    ) -> bool {
        matches!(
            timeout(3_000, frame).await,
            Ok(None | Some(Err(_)))
        )
    }

    #[hbb_common::tokio::test]
    async fn a_peer_registered_over_tcp_stays_online_and_reachable_on_its_connection() {
        let mut server = test_server().await;
        let peer_id = "100000001";
        let mut peer = register(&server, peer_id).await;

        // The peer is kept online by the answers it gives to the server's heartbeats.
        let stale = get_expired_time();
        server
            .rs
            .pm
            .get_in_memory(peer_id)
            .await
            .unwrap()
            .write()
            .await
            .last_reg_time = stale;
        peer.send_bytes(Bytes::new()).await.unwrap();
        wait_heard(&server, peer_id, stale).await;
        assert!(is_online(&server, peer_id).await);

        // What the server has to say to the peer goes on the same connection.
        server
            .rs
            .send_to_peer(peer_id, "127.0.0.1:1".parse().unwrap(), software_update())
            .await;
        assert_eq!(recv(&mut peer).await, software_update().union.unwrap());

        let peers = server.rs.check_cmd("peers").await;
        let mut lines = peers.lines();
        assert_eq!(lines.next(), Some("1"));
        let entry = lines.next().unwrap();
        assert!(
            entry.starts_with(&format!("{peer_id} 127.0.0.1 tcp ")),
            "{entry}"
        );
        assert_eq!(lines.next(), None);
        let status = server.rs.check_cmd("status").await;
        for line in [
            "edition=mega",
            "udp_enabled=0",
            "key_enforced=1",
            "online_peers=1",
            "tcp_peers=1",
            "ws_peers=0",
        ] {
            assert!(status.lines().any(|found| found == line), "{line} not in {status}");
        }

        // Gone with the connection, at once.
        drop(peer);
        wait_no_peers(&server).await;
        assert!(!is_online(&server, peer_id).await);
        assert_eq!(online_peers(&server).await, 0);
    }

    #[hbb_common::tokio::test]
    async fn punch_hole_requests_follow_the_peer_over_tcp() {
        let server = test_server().await;
        let peer_id = "100000002";
        let mut controller = connect(&server).await;

        drop(register(&server, peer_id).await);
        wait_no_peers(&server).await;
        controller
            .send(&punch_hole_request(peer_id, "wrong-key"))
            .await
            .unwrap();
        assert_eq!(
            recv(&mut controller).await,
            failure(punch_hole_response::Failure::LICENSE_MISMATCH)
        );
        controller
            .send(&punch_hole_request(peer_id, &server.key))
            .await
            .unwrap();
        assert_eq!(
            recv(&mut controller).await,
            failure(punch_hole_response::Failure::OFFLINE)
        );

        // Once the peer is back, the request reaches it on its connection. Both
        // sides are on 127.0.0.1, so what is forwarded asks for a local address.
        let mut peer = register(&server, peer_id).await;
        let controller_addr = controller.local_addr();
        controller
            .send(&punch_hole_request(peer_id, &server.key))
            .await
            .unwrap();
        let rendezvous_message::Union::FetchLocalAddr(fl) = recv(&mut peer).await else {
            panic!("the peer was not asked for its local address");
        };
        assert_eq!(AddrMangle::decode(&fl.socket_addr), controller_addr);

        // With the relay forced, which is the TCP only default, peers on one network are
        // not asked for a local address either: both are sent to the relay.
        struct Release;
        impl Drop for Release {
            fn drop(&mut self) {
                ALWAYS_USE_RELAY.store(false, Ordering::SeqCst);
            }
        }
        let _release = Release;
        ALWAYS_USE_RELAY.store(true, Ordering::SeqCst);
        controller
            .send(&punch_hole_request(peer_id, &server.key))
            .await
            .unwrap();
        let rendezvous_message::Union::PunchHole(ph) = recv(&mut peer).await else {
            panic!("the peer was not sent to the relay");
        };
        assert_eq!(ph.nat_type, NatType::SYMMETRIC.into());
        assert_eq!(AddrMangle::decode(&ph.socket_addr), controller_addr);
    }

    // A connected client, with the server side of its connection.
    async fn paired(server: &TestServer) -> (FramedStream, Connection, Reader) {
        let client = FramedStream::new(server.listener.local_addr().unwrap(), None, 5_000)
            .await
            .unwrap();
        let (stream, addr) = server.listener.accept().await.unwrap();
        stream.set_nodelay(true).unwrap();
        let framed = Framed::new(stream, BytesCodec::new());
        let (a, b) = framed.split();
        (
            client,
            Connection {
                sink: Arc::new(TokioMutex::new(Some(Sink::TcpStream(a)))),
                addr,
                ws: false,
                binding: None,
            },
            Reader::Tcp(b),
        )
    }

    // Serves the connection with a 50 ms greeting delay, as `handle_listener_inner` does.
    fn serve(
        server: &TestServer,
        mut conn: Connection,
        mut reader: Reader,
        read_timeout: Duration,
        ping_interval: Duration,
    ) -> tokio::task::JoinHandle<()> {
        let mut rs = server.rs.clone();
        let key = server.key.clone();
        tokio::spawn(async move {
            rs.serve_connection(
                &mut conn,
                &mut reader,
                &key,
                read_timeout,
                ping_interval,
                Some(Duration::from_millis(50)),
            )
            .await;
            rs.unbind(&conn).await;
        })
    }

    #[hbb_common::tokio::test]
    async fn a_silent_client_is_greeted_and_a_registered_one_is_kept_by_heartbeats() {
        // A client that waits for the server to speak first gets a heartbeat, nothing
        // more, and is let go once it has stayed silent for the read timeout.
        let server = test_server().await;
        let (mut client, conn, reader) = paired(&server).await;
        let serving = serve(
            &server,
            conn,
            reader,
            Duration::from_millis(300),
            Duration::from_millis(100),
        );
        let greeting = client.next_timeout(2_000).await.unwrap().unwrap();
        assert!(greeting.is_empty(), "the greeting is an empty frame");
        assert!(closed(client.next()).await);
        serving.await.unwrap();

        // A registered client is sent a heartbeat every ping interval, and answering
        // them keeps its connection open for longer than the read timeout.
        let server = test_server().await;
        let (mut client, conn, reader) = paired(&server).await;
        let serving = serve(
            &server,
            conn,
            reader,
            Duration::from_millis(300),
            Duration::from_millis(100),
        );
        client
            .send(&register_pk("100000003", "uuid-3", b"pk-3"))
            .await
            .unwrap();
        assert_eq!(recv(&mut client).await, registered());
        let started = Instant::now();
        let mut answered = 0;
        while started.elapsed() < Duration::from_millis(900) {
            let frame = client
                .next_timeout(1_000)
                .await
                .unwrap_or_else(|| panic!("no heartbeat after {answered}"))
                .unwrap();
            assert!(frame.is_empty(), "only heartbeats are expected");
            client.send_bytes(Bytes::new()).await.unwrap();
            answered += 1;
        }
        assert!(answered >= 5, "a heartbeat every 100ms: {answered}");
        assert!(
            !serving.is_finished(),
            "closed while its heartbeats were answered"
        );
        // No answer any more: closed after the read timeout, whatever heartbeats are
        // still sent before it runs out.
        let quiet = Instant::now();
        loop {
            match timeout(3_000, client.next()).await.unwrap() {
                Some(Ok(bytes)) => assert!(bytes.is_empty(), "only heartbeats are expected"),
                None | Some(Err(_)) => break,
            }
        }
        assert!(
            quiet.elapsed() < Duration::from_millis(1_500),
            "not closed after the read timeout"
        );
        serving.await.unwrap();
        assert!(server.rs.peer_channels.lock().await.is_empty());
    }

    // The next binary frame that carries a rendezvous message.
    async fn ws_recv(ws: &mut tokio_tungstenite::WebSocketStream<TcpStream>) -> Bytes {
        loop {
            match ws.next().await.unwrap().unwrap() {
                tungstenite::Message::Binary(bytes) => return bytes,
                tungstenite::Message::Close(_) => panic!("closed before the message"),
                _ => continue,
            }
        }
    }

    // Registers over a websocket that names its client with X-Real-IP, and returns what
    // the `peers` console command then says.
    async fn register_over_ws(server: &TestServer, id: &str) -> String {
        let stream = TcpStream::connect(server.listener.local_addr().unwrap())
            .await
            .unwrap();
        accept(server, true).await;
        let mut request = format!("ws://{}", server.listener.local_addr().unwrap())
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert("X-Real-IP", "203.0.113.9".parse().unwrap());
        let (mut ws, _response) = tokio_tungstenite::client_async(request, stream)
            .await
            .unwrap();
        ws.send(tungstenite::Message::Binary(
            register_pk(id, "uuid-proxy", b"pk")
                .write_to_bytes()
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();
        assert_eq!(
            RendezvousMessage::parse_from_bytes(&ws_recv(&mut ws).await)
                .unwrap()
                .union,
            Some(registered())
        );
        wait_bound(server, id, true).await;
        server.rs.check_cmd("peers").await
    }

    #[hbb_common::tokio::test]
    async fn a_websocket_client_is_taken_for_what_a_trusted_proxy_says() {
        // a proxy on the server itself: its word is believed
        let peers = register_over_ws(&test_server().await, "100000006").await;
        assert!(peers.contains("100000006 203.0.113.9 ws "), "{peers}");
        // anyone else sending the same header is taken for where it connected from
        let server = test_server_trusting(parse_trusted_proxies("10.9.0.0/16")).await;
        let peers = register_over_ws(&server, "100000007").await;
        assert!(peers.contains("100000007 127.0.0.1 ws "), "{peers}");
    }

    #[hbb_common::tokio::test]
    async fn a_peer_registers_the_same_way_over_websocket() {
        let mut server = test_server().await;
        let peer_id = "100000004";
        let stream = TcpStream::connect(server.listener.local_addr().unwrap())
            .await
            .unwrap();
        accept(&server, true).await;
        let (mut ws, _response) = tokio_tungstenite::client_async(
            format!("ws://{}", server.listener.local_addr().unwrap()),
            stream,
        )
        .await
        .unwrap();
        // A control frame is no rendezvous message; this one is answered with a pong.
        ws.send(tungstenite::Message::Ping(b"ping".to_vec().into()))
            .await
            .unwrap();
        ws.send(tungstenite::Message::Binary(
            register_pk(peer_id, "uuid-4", b"pk-4")
                .write_to_bytes()
                .unwrap()
                .into(),
        ))
        .await
        .unwrap();
        let reply = timeout(5_000, ws_recv(&mut ws)).await.unwrap();
        assert_eq!(
            RendezvousMessage::parse_from_bytes(&reply).unwrap().union,
            Some(registered())
        );
        wait_bound(&server, peer_id, true).await;
        server
            .rs
            .send_to_peer(peer_id, "127.0.0.1:1".parse().unwrap(), software_update())
            .await;
        let frame = timeout(5_000, ws_recv(&mut ws)).await.unwrap();
        assert_eq!(&frame[..], &software_update().write_to_bytes().unwrap()[..]);
        assert!(server.rs.check_cmd("peers").await.contains(" ws "));
        assert_eq!(online_peers(&server).await, 1);

        ws.close(None).await.unwrap();
        wait_no_peers(&server).await;
    }

    #[hbb_common::tokio::test]
    async fn a_new_connection_of_the_same_peer_replaces_the_old_one() {
        let mut server = test_server().await;
        let peer_id = "100000005";
        let mut first = register(&server, peer_id).await;
        let first_addr = first.local_addr();
        let mut second = register(&server, peer_id).await;
        let second_addr = second.local_addr();
        wait_channel_of(&server, peer_id, second_addr).await;
        assert_eq!(online_peers(&server).await, 1);

        // The old connection going away leaves the peer online on the new one.
        drop(first);
        wait_connection_closed(&server, first_addr).await;
        assert!(is_online(&server, peer_id).await);
        assert_eq!(online_peers(&server).await, 1);
        server
            .rs
            .send_to_peer(peer_id, second_addr, software_update())
            .await;
        assert_eq!(recv(&mut second).await, software_update().union.unwrap());
    }
}
