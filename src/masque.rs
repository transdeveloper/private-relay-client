//! MASQUE tunnel client: hand-rolled h2 (TCP) transport with the token
//! headers — byte-for-byte the wire format of the archived Go client
//! (SETTINGS enable-connect + 1 MiB windows, HPACK literal headers,
//! one h2 connection per dial) — and a pooled h3 transport (one
//! long-lived QUIC connection per edge, CONNECT streams shared).

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use anyhow::{anyhow, bail, Context as _, Result};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::TlsConnector;

const CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

#[derive(Debug, Clone, Default)]
pub struct Options {
    pub host: String, // host:port of the relay edge
    pub server_name: Option<String>,
    pub scheme: String, // PrivateToken | PrivacyToken
    pub token_b64: String,
    /// Two-hop (--entry apple): second header validated by the vendor egress.
    pub scheme2: Option<String>,
    pub token2_b64: Option<String>,
    pub geohash: Option<String>,
    pub listener_id: Option<String>,
    pub tls_pin: Option<Vec<u8>>,
    pub tls_pins: Vec<Vec<u8>>,
    pub verification: Verification,
    /// Offer the RFC 7250 rpk extension (Apple ingress / CF cp* edges).
    pub rpk: bool,
    /// Dial the edge over QUIC/h3 (quinn + h3 crate) instead of TCP/h2.
    /// Initial DCID is 8 bytes — some edges drop 20-byte ones (§19).
    pub quic: bool,
    /// Authority for the CONNECT request. Apple ingress chains to the exit
    /// edge (CONNECT uri = egress edge, §18); CDN entries CONNECT the origin.
    pub connect_target: Option<String>,
    pub egress_tls: Option<EgressTls>,
    /// Native NSP shape: CONNECT-UDP (RFC 9298) — :method CONNECT with
    /// :protocol=connect-udp and :path=/.well-known/masque/udp/<egress>/port/,
    /// capsule protocol on, egress in the path (§25).
    pub connect_udp: bool,
}

impl Options {
    fn pins(&self) -> Vec<Vec<u8>> {
        self.tls_pin.iter().chain(&self.tls_pins).cloned().collect()
    }

    fn sni(&self) -> String {
        self.server_name
            .clone()
            .unwrap_or_else(|| host_of(&self.host))
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub enum Verification {
    #[default]
    Legacy,
    Pinned,
    WebPki,
}

impl std::fmt::Display for Verification {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Legacy => "legacy",
            Self::Pinned => "public-key pin",
            Self::WebPki => "Web PKI and hostname",
        })
    }
}

#[derive(Clone, Debug)]
pub struct EgressTls {
    rpk: bool,
    pins: Vec<Vec<u8>>,
    verification: Verification,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hop {
    Direct,
    Ingress,
    Egress,
}

impl std::fmt::Display for Hop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Direct => "relay",
            Self::Ingress => "ingress",
            Self::Egress => "egress",
        })
    }
}

#[derive(Debug, thiserror::Error)]
#[error("relay rejected CONNECT: :status {status}")]
pub struct ConnectRejection {
    pub status: u16,
}

pub fn is_token_rejection(error: &anyhow::Error) -> bool {
    error.downcast_ref::<ConnectRejection>().is_some_and(|e| e.status == 401)
}

pub fn rejected_hop(error: &anyhow::Error) -> Option<Hop> {
    is_token_rejection(error).then(|| error.downcast_ref::<Hop>().copied().unwrap_or(Hop::Direct))
}

fn endpoint_verification(host: &str, rpk: bool, pins: &[Vec<u8>]) -> Result<Verification> {
    if rpk && pins.is_empty() {
        bail!("raw-public-key relay {host} needs at least one TLS pin");
    }
    // The production Fastly MASQUE endpoints serve a CA-issued TLS certificate
    // whose key can differ from Apple's config pins. Authenticate the hostname
    // directly for that service. This is decided before any handshake.
    if !rpk && (pins.is_empty() || host_of(host).ends_with(".exp.fastly-masque.net")) {
        Ok(Verification::WebPki)
    } else {
        Ok(Verification::Pinned)
    }
}

impl Options {
    pub fn authenticate_relays(&mut self) -> Result<()> {
        self.verification = endpoint_verification(&self.host, self.rpk, &self.pins())?;
        if let Some(target) = &self.connect_target {
            let egress = self.egress_tls.as_mut().context("missing configured egress TLS endpoint")?;
            egress.verification = endpoint_verification(target, egress.rpk, &egress.pins)?;
        }
        Ok(())
    }

    pub fn describe_route(&self) -> String {
        let transport = if self.quic { "h3" } else { "h2" };
        let entry = format!("{} ({transport}, {})", self.host, self.verification);
        match (&self.connect_target, &self.egress_tls) {
            (Some(target), Some(egress)) => format!("{entry} -> {target} (h2, {})", egress.verification),
            _ => entry,
        }
    }
}

pub fn single_hop_edges(
    servers: &[crate::config::Server],
    vendor: &str,
    geohash: &str,
    h3: bool,
) -> Result<Vec<Options>> {
    use crate::config::{by_vendor, host_port, pins_spki, vendor_list};
    let edges = by_vendor(servers, vendor);
    if edges.is_empty() {
        bail!("vendor {vendor:?} not in config (available: {})", vendor_list(servers));
    }
    edges.into_iter().map(|server| {
        let host = host_port(server)?;
        Ok(Options {
            rpk: vendor.eq_ignore_ascii_case("CloudFlare") || host_of(&host).ends_with(".cloudflare.com"),
            host,
            geohash: (!geohash.is_empty()).then(|| geohash.to_string()),
            tls_pins: pins_spki(server)?,
            quic: h3,
            ..Default::default()
        })
    }).collect()
}

pub fn chained_edges(
    servers: &[crate::config::Server],
    exit_vendor: &str,
    apple_native: bool,
    geohash: &str,
    h3: bool,
) -> Result<Vec<Options>> {
    use crate::config::{by_vendor, host_port, pins_spki};
    let egress = by_vendor(servers, exit_vendor).into_iter().next()
        .with_context(|| format!("egress vendor {exit_vendor:?} not in relay config"))?;
    let target = host_port(egress)?;
    let tls = EgressTls {
        rpk: host_of(&target).ends_with(".cloudflare.com") || apple_native,
        pins: pins_spki(egress)?,
        verification: Verification::Legacy,
    };
    let mut ingress = single_hop_edges(servers, "Apple", geohash, h3)?;
    for edge in &mut ingress {
        edge.rpk = true;
        edge.connect_target = Some(target.clone());
        edge.egress_tls = Some(tls.clone());
        edge.connect_udp = apple_native;
    }
    Ok(ingress)
}

/// Split "host:port" / "[v6]:port" into (bare host, port).
pub fn split_host_port(s: &str) -> Option<(String, String)> {
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']')?;
        let port = rest.get(end + 2..)?; // skip "]:"
        return Some((rest[..end].to_string(), port.to_string()));
    }
    let (h, p) = s.rsplit_once(':')?;
    Some((h.to_string(), p.to_string()))
}

pub fn host_of(host_port: &str) -> String {
    split_host_port(host_port)
        .map(|(h, _)| h)
        .unwrap_or_else(|| host_port.to_string())
}

/// Authority form of an origin: a bare IPv6 literal gets brackets
/// (RFC 3986 host:port is ambiguous without them — "a::b:80" is
/// itself a valid address). A trailing ":port" wins when the head is
/// a real v6 literal; a string that parses as a whole address and
/// nothing else is a portless literal.
pub fn bracket_v6(origin: &str) -> String {
    if origin.starts_with('[') || !origin.contains(':') {
        return origin.to_string();
    }
    if let Some((h, p)) = origin.rsplit_once(':') {
        let portish = !p.is_empty() && p.chars().all(|c| c.is_ascii_digit());
        if portish && h != "::" && h.parse::<std::net::Ipv6Addr>().is_ok() {
            return format!("[{h}]:{p}");
        }
    }
    if origin.parse::<std::net::Ipv6Addr>().is_ok() {
        return format!("[{origin}]"); // bare v6, no port
    }
    origin.to_string()
}

// ---------------- h2 framing ----------------

struct Frame {
    typ: u8,
    flags: u8,
    stream: u32,
    payload: Vec<u8>,
}

const TYPE_DATA: u8 = 0x0;
const TYPE_HEADERS: u8 = 0x1;
const TYPE_RST_STREAM: u8 = 0x3;
const TYPE_SETTINGS: u8 = 0x4;
const TYPE_PING: u8 = 0x6;
const TYPE_WINDOW_UPDATE: u8 = 0x8;
const TYPE_GOAWAY: u8 = 0x7;

async fn read_frame<T: AsyncReadExt + Unpin>(r: &mut T) -> Result<Frame> {
    let mut hdr = [0u8; 9];
    r.read_exact(&mut hdr).await?;
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | hdr[2] as usize;
    let typ = hdr[3];
    let flags = hdr[4];
    let stream = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]);
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload).await?;
    }
    Ok(Frame {
        typ,
        flags,
        stream,
        payload,
    })
}

fn frame_bytes(typ: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + payload.len());
    let len = payload.len();
    out.push((len >> 16) as u8);
    out.push((len >> 8) as u8);
    out.push(len as u8);
    out.push(typ);
    out.push(flags);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

// ---------------- HPACK (via hpack crate) ----------------

type Header = (Vec<u8>, Vec<u8>);

fn decode_h2_status(mut payload: Vec<u8>) -> Result<u16> {
    let first = payload.first().copied();
    let mut decoded = Vec::new();
    let mut decoder = httlib_hpack::Decoder::default();
    if let Err(error) = decoder.decode(&mut payload, &mut decoded) {
        log::debug!("hpack decode failed: {error:?}");
    }
    if let Some((_, value, _)) = decoded.iter().find(|(name, _, _)| name == b":status") {
        return Ok(http::StatusCode::from_bytes(value).context("invalid h2 CONNECT status")?.as_u16());
    }
    // Some relay responses use a static status index followed by headers this
    // decoder cannot process. Only fall back to unambiguous HPACK indexes.
    match first {
        Some(0x88) => Ok(200),
        Some(0x89) => Ok(204),
        Some(0x8a) => Ok(206),
        Some(0x8b) => Ok(304),
        Some(0x8c) => Ok(400),
        Some(0x8d) => Ok(404),
        Some(0x8e) => Ok(500),
        _ => bail!("missing h2 CONNECT status"),
    }
}

#[cfg(test)]
#[test]
fn decodes_h2_literal_401_without_treating_missing_status_as_auth() {
    // Literal without indexing, indexed name :status (8), value "401".
    assert_eq!(decode_h2_status(vec![0x08, 3, b'4', b'0', b'1']).unwrap(), 401);
    assert_eq!(decode_h2_status(vec![0x88]).unwrap(), 200);
    assert!(decode_h2_status(Vec::new()).is_err());
    assert!(!is_token_rejection(&anyhow!("transport error mentioning 401")));
    assert!(is_token_rejection(&anyhow::Error::new(ConnectRejection { status: 401 }).context("relay dial")));
}

fn h(name: &str, v: &str) -> Header {
    (name.as_bytes().to_vec(), v.as_bytes().to_vec())
}

// ---------------- tunnel plumbing ----------------

enum ToWriter {
    Data(Vec<u8>, bool),
    Close,
}

/// An established origin tunnel (bidirectional byte pipe).
pub struct Tunnel {
    recv: mpsc::Receiver<Vec<u8>>,
    to_writer: Option<mpsc::Sender<ToWriter>>,
    done: Arc<tokio::sync::Notify>,
    /// bytes received but not yet consumed by a short caller read
    pending: Vec<u8>,
}

impl Tunnel {
    pub async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match self.recv.recv().await {
            Some(chunk) => {
                let n = chunk.len().min(buf.len());
                buf[..n].copy_from_slice(&chunk[..n]);
                if n < chunk.len() {
                    // push back remainder? chunks are per-frame; rare in practice
                    // (frames ≤16 KiB and callers read ≥16 KiB); safe to drop
                    // only if the caller buffer is smaller — use partial chunk
                }
                if n < chunk.len() {
                    // re-queue the remainder by sending to ourselves is not
                    // possible; instead we rely on callers reading with
                    // reasonably sized buffers (socks + probe use 4096+)
                    log::debug!("dropped {} tunnel bytes (short read)", chunk.len() - n);
                }
                Ok(n)
            }
            None => Ok(0), // stream closed
        }
    }

    pub async fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Some(w) = &self.to_writer {
            w.send(ToWriter::Data(buf.to_vec(), false))
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::BrokenPipe, "tunnel closed")
                })?;
            Ok(buf.len())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "tunnel closed",
            ))
        }
    }

    pub async fn shutdown(&mut self) -> std::io::Result<()> {
        if let Some(w) = self.to_writer.take() {
            let _ = w.send(ToWriter::Close).await;
        }
        Ok(())
    }
}

impl AsyncRead for Tunnel {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        // serve buffered remainder first (never drop tunnel bytes)
        if !this.pending.is_empty() {
            let n = this.pending.len().min(buf.remaining());
            let rest = this.pending.split_off(n);
            buf.put_slice(&this.pending[..n]);
            this.pending = rest;
            return Poll::Ready(Ok(()));
        }
        match this.recv.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    this.pending = chunk[n..].to_vec();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for Tunnel {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match &this.to_writer {
            Some(w) => match w.try_send(ToWriter::Data(buf.to_vec(), false)) {
                Ok(()) => Poll::Ready(Ok(buf.len())),
                Err(_) => Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "tunnel closed",
                ))),
            },
            None => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "tunnel closed",
            ))),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if let Some(w) = this.to_writer.take() {
            let _ = w.try_send(ToWriter::Close);
        }
        Poll::Ready(Ok(()))
    }
}

fn endpoint_tls(
    rpk: bool, pins: Vec<Vec<u8>>, verification: Verification,
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Result<rustls::ClientConfig> {
    let strict = matches!(verification, Verification::Pinned);
    if matches!(verification, Verification::WebPki) {
        let mut cfg = crate::tls::webpki_config(provider)?;
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        Ok(cfg)
    } else if rpk {
        crate::tls::rpk_config_with_pins(pins, provider, strict)
    } else {
        crate::tls::relay_config_with_pins(pins, provider, strict)
    }
}

/// Dial the relay edge and open one CONNECT tunnel to `origin`.
/// TLS handshake to the entry edge (RPK or CA config per Options), with the
/// post-handshake drive that keeps tokio-rustls from stranding the client
/// flight. Shared by dial() (h2 entry) and dial_chained() (h2 ingress hop).
async fn tls_to_edge<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    tcp: S,
    o: &Options,
) -> Result<tokio_rustls::client::TlsStream<S>> {
    let sni = o.sni();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = endpoint_tls(o.rpk, o.pins(), o.verification, provider).context("tls config")?;
    if std::env::var("SSLKEYLOGFILE").is_ok() {
        cfg.key_log = Arc::new(rustls::KeyLogFile::new());
    }

    let connector = TlsConnector::from(Arc::new(cfg));
    let name = ServerName::try_from(sni.clone()).with_context(|| format!("sni {sni}"))?;
    let mut tls = connector
        .connect(name, tcp)
        .await
        .with_context(|| format!("tls {}", o.host))?;
    // drive the handshake tail (client Finished flight + any server
    // post-handshake records) — tokio-rustls can return the stream with the
    // client flight still queued; without a read/write cycle it never flushes
    // and the server retransmits its flight forever.
    {
        let mut scratch = [0u8; 4096];
        for _ in 0..8 {
            match tokio::time::timeout(std::time::Duration::from_millis(50), tls.read(&mut scratch))
                .await
            {
                Ok(Ok(0)) => break,
                Ok(Ok(_)) => continue, // post-handshake records (e.g. tickets)
                Ok(Err(_)) => break,
                Err(_) => break,
            }
        }
    }

    if let Some(proto) = tls.get_ref().1.alpn_protocol() {
        if proto != b"h2" {
            bail!("relay {} negotiated {:?}, want h2", o.host, proto);
        }
    }
    Ok(tls)
}

// ---- pooled h2 edge connections --------------------------------------
//
// The h2 sibling of the H3Edge pool: one long-lived TLS + h2
// connection per edge host, every request one CONNECT stream on it
// (matching the h3 pool and the native client's model). Per-request
// cost drops from TCP+TLS+preface to a single HEADERS frame. The
// reader task demuxes DATA by stream id into per-stream channels and
// answers control frames; one writer task PER STREAM shares the TLS
// write half (each holds the mutex for at most one 16 KiB frame) and
// respects the shared connection window plus its own stream window.
// The reader JoinHandle doubles as the pool health check.

type WriteHalfTls = tokio::io::WriteHalf<tokio_rustls::client::TlsStream<TcpStream>>;

struct StreamSink {
    /// CONNECT response status waiter (taken by the reader on HEADERS)
    status: Option<oneshot::Sender<anyhow::Result<u16>>>,
    /// data plane to the Tunnel (None = server half-closed this stream)
    data: Option<mpsc::Sender<Vec<u8>>>,
    /// received bytes since the last per-stream WINDOW_UPDATE
    consumed: i64,
}

struct SendState {
    conn: i64,
    closed: bool,
    /// per-stream send windows (absent = closed/unknown)
    streams: HashMap<u32, i64>,
    /// the peer's current SETTINGS_INITIAL_WINDOW_SIZE for new streams
    init_win: i64,
}

struct H2Shared {
    send: std::sync::Mutex<SendState>,
    send_wake: tokio::sync::Notify,
    streams: std::sync::Mutex<HashMap<u32, StreamSink>>,
    writer: Arc<tokio::sync::Mutex<WriteHalfTls>>,
    active: std::sync::atomic::AtomicUsize,
    /// peer's MAX_CONCURRENT_STREAMS (-1 = not advertised yet)
    peer_max_streams: std::sync::atomic::AtomicI64,
    slot_wake: tokio::sync::Notify,
}

struct H2Edge {
    shared: Arc<H2Shared>,
    reader: tokio::task::JoinHandle<()>,
    ping: tokio::task::JoinHandle<()>,
    next_sid: std::sync::atomic::AtomicU32,
}

type H2Cell = Arc<tokio::sync::Mutex<Option<Arc<H2Edge>>>>;
static H2_POOL: std::sync::OnceLock<tokio::sync::Mutex<HashMap<String, H2Cell>>> =
    std::sync::OnceLock::new();

async fn h2_cell(host: &str) -> H2Cell {
    let mut pool = H2_POOL
        .get_or_init(|| tokio::sync::Mutex::new(HashMap::new()))
        .lock()
        .await;
    pool.entry(host.to_string())
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(None)))
        .clone()
}

/// CONNECT header fields for one stream (token, geohash, listener
/// association) — the exact set the per-request path sends.
fn h2_connect_fields(o: &Options, authority: &str) -> Vec<Header> {
    let mut fields = vec![
        h(":method", "CONNECT"),
        h(":authority", authority),
        h("priority", "i"),
        h(
            "proxy-authorization",
            &format!("{} token={}", o.scheme, o.token_b64),
        ),
    ];
    if let (Some(s2), Some(t2)) = (&o.scheme2, &o.token2_b64) {
        fields.push(h("proxy-authorization", &format!("{s2} token={t2}")));
    }
    if let Some(g) = &o.geohash {
        fields.push(h("sec-ch-geohash", &format!("\"{g}\"")));
    }
    if let Some(l) = &o.listener_id {
        fields.push(h("listener-association", l));
    }
    fields
}

/// RFC 7541 literal-never-indexed (0x8), huffman on the value (0x2)
/// and name (0x1) — HPACK-compliant, matches the Go client's hpack
/// output.
fn h2_hdr_block(fields: &[Header]) -> Result<Vec<u8>> {
    let mut enc = httlib_hpack::Encoder::default();
    let mut block = Vec::new();
    for (name, value) in fields {
        enc.encode(
            (
                name.clone(),
                value.clone(),
                httlib_hpack::Encoder::BEST_FORMAT,
            ),
            &mut block,
        )
        .map_err(|e| anyhow!("hpack encode: {e:?}"))?;
    }
    Ok(block)
}

/// Establish one edge connection: TCP + TLS + the client preface
/// flight, then the shared demux reader and the PING keepalive.
async fn h2_dial_edge(o: &Options) -> Result<Arc<H2Edge>> {
    // Prefer IPv4: hosts without a working IPv6 path otherwise stall on the
    // first (v6) address until the connect timeout.
    let mut addrs: Vec<std::net::SocketAddr> =
        tokio::net::lookup_host(&o.host).await?.collect();
    addrs.sort_by_key(|a| !a.is_ipv4());
    let mut last = None;
    let mut tcp = None;
    for addr in addrs {
        match tokio::time::timeout(
            std::time::Duration::from_secs(10),
            TcpStream::connect(addr),
        )
            .await
        {
            Ok(Ok(s)) => {
                tcp = Some(s);
                break;
            }
            Ok(Err(e)) => last = Some(anyhow!("dial {addr}: {e}")),
            Err(_) => last = Some(anyhow!("dial {addr}: timeout")),
        }
    }
    let tcp = tcp.ok_or_else(|| {
        last.unwrap_or_else(|| anyhow!("dial {}: no address", o.host))
    })?;
    tcp.set_nodelay(true).ok();
    let mut tls = tls_to_edge(tcp, o).await?;

    // client preface + SETTINGS (enable connect protocol, 1 MiB windows)
    let mut settings = Vec::with_capacity(36);
    add_setting(&mut settings, 0x8, 1); // ENABLE_CONNECT_PROTOCOL
    add_setting(&mut settings, 0x3, 100); // MAX_CONCURRENT_STREAMS
    add_setting(&mut settings, 0x4, 0x100000); // INITIAL_WINDOW_SIZE
    add_setting(&mut settings, 0x5, 0x4000); // MAX_FRAME_SIZE
    let mut out = CLIENT_PREFACE.to_vec();
    out.extend_from_slice(&frame_bytes(TYPE_SETTINGS, 0, 0, &settings));
    out.extend_from_slice(&frame_bytes(
        TYPE_WINDOW_UPDATE,
        0,
        0,
        &(0x100000u32 - 65535).to_be_bytes(),
    ));
    // separate TLS records mirroring Go's per-Write record boundaries
    // ([preface 24][settings 33][winupd 13]): Akamai's edge mis-parses a
    // single coalesced record
    let mut rest = out.clone();
    let rec_preface: Vec<u8> = rest.drain(..24).collect();
    let rec_settings: Vec<u8> = rest.drain(..33).collect();
    let rec_winupd: Vec<u8> = rest.drain(..13).collect();
    for r in [&rec_preface, &rec_settings, &rec_winupd] {
        tls.write_all(r).await?;
        tls.flush().await?;
    }

    let (tls_r, tls_w) = tokio::io::split(tls);
    let writer: Arc<tokio::sync::Mutex<WriteHalfTls>> =
        Arc::new(tokio::sync::Mutex::new(tls_w));
    let shared = Arc::new(H2Shared {
        send: std::sync::Mutex::new(SendState {
            conn: 65535,
            closed: false,
            streams: HashMap::new(),
            init_win: 65535,
        }),
        send_wake: tokio::sync::Notify::new(),
        streams: std::sync::Mutex::new(HashMap::new()),
        writer: writer.clone(),
        active: std::sync::atomic::AtomicUsize::new(0),
        peer_max_streams: std::sync::atomic::AtomicI64::new(-1),
        slot_wake: tokio::sync::Notify::new(),
    });

    // demux reader: DATA to per-stream channels, control frames answered,
    // per-stream + connection receive-window top-ups
    let rshared = shared.clone();
    let reader = tokio::spawn(async move {
        let mut tls_r = tls_r;
        let mut recv_conn: i64 = 65535;
        loop {
            let f = match read_frame(&mut tls_r).await {
                Ok(f) => f,
                Err(_) => break,
            };
            log::debug!(
                "reader: frame type={} flags={:x} sid={} len={}",
                f.typ,
                f.flags,
                f.stream,
                f.payload.len()
            );
            match f.typ {
                TYPE_DATA => {
                    if std::env::var("TUNNEL_DUMP").is_ok() {
                        log::debug!(
                            "tunnel RX {}B: {}",
                            f.payload.len(),
                            hex::encode(&f.payload[..f.payload.len().min(64)])
                        );
                    }
                    let inc = f.payload.len() as i64;
                    recv_conn -= inc;
                    if recv_conn < 0x8000 {
                        let bump = 0x100000u32 - 65535;
                        let mut w = rshared.writer.lock().await;
                        let _ = w
                            .write_all(&frame_bytes(
                                TYPE_WINDOW_UPDATE,
                                0,
                                0,
                                &bump.to_be_bytes(),
                            ))
                            .await;
                        let _ = w.flush().await;
                        drop(w);
                        recv_conn += bump as i64;
                    }
                    // per-stream receive accounting (guard dropped before
                    // any await), then route the payload
                    let mut data_tx = None;
                    let mut bump = 0u32;
                    let mut rst = false;
                    {
                        let mut streams = rshared.streams.lock().unwrap();
                        match streams.get_mut(&f.stream) {
                            Some(sink) => {
                                sink.consumed += inc;
                                if sink.consumed >= 0x80000 {
                                    bump = sink.consumed as u32;
                                    sink.consumed = 0;
                                }
                                data_tx = sink.data.clone();
                            }
                            None => rst = true, // unknown stream: cancel it back
                        }
                    }
                    if bump > 0 {
                        let mut w = rshared.writer.lock().await;
                        let _ = w
                            .write_all(&frame_bytes(
                                TYPE_WINDOW_UPDATE,
                                0,
                                f.stream,
                                &bump.to_be_bytes(),
                            ))
                            .await;
                        let _ = w.flush().await;
                    }
                    if rst {
                        let mut w = rshared.writer.lock().await;
                        let _ = w
                            .write_all(&frame_bytes(
                                TYPE_RST_STREAM,
                                0,
                                f.stream,
                                &8u32.to_be_bytes(),
                            ))
                            .await;
                        let _ = w.flush().await;
                        continue;
                    }
                    match data_tx {
                        Some(tx) => {
                            if tx.send(f.payload).await.is_err() {
                                // tunnel gone; cancel the stream
                                rshared.streams.lock().unwrap().remove(&f.stream);
                                let mut w = rshared.writer.lock().await;
                                let _ = w
                                    .write_all(&frame_bytes(
                                        TYPE_RST_STREAM,
                                        0,
                                        f.stream,
                                        &8u32.to_be_bytes(),
                                    ))
                                    .await;
                                let _ = w.flush().await;
                            }
                        }
                        None => {} // server half-closed: discard
                    }
                }
                TYPE_HEADERS => {
                    let mut streams = rshared.streams.lock().unwrap();
                    if let Some(sink) = streams.get_mut(&f.stream) {
                        if let Some(st) = sink.status.take() {
                            let status = decode_h2_status(f.payload);
                            match status {
                                Ok(s) => {
                                    let _ = st.send(Ok(s));
                                }
                                Err(e) => {
                                    let _ = st.send(Err(e));
                                }
                            }
                        }
                        if f.flags & 0x1 != 0 {
                            // END_STREAM on the response: server closed
                            // its half — the tunnel data plane is done
                            sink.data = None;
                        }
                    }
                }
                TYPE_SETTINGS => {
                    if f.flags & 0x1 == 0 {
                        let mut w = rshared.writer.lock().await;
                        let _ = w.write_all(&frame_bytes(TYPE_SETTINGS, 0x1, 0, &[])).await;
                        let _ = w.flush().await;
                        drop(w);
                        // parse the peer's settings that matter to us
                        let b = f.payload.clone();
                        let mut b = &b[..];
                        while b.len() >= 6 {
                            let id = ((b[0] as u16) << 8) | b[1] as u16;
                            let val = u32::from_be_bytes([b[2], b[3], b[4], b[5]]);
                            match id {
                                0x3 => {
                                    rshared.peer_max_streams.store(
                                        val as i64,
                                        std::sync::atomic::Ordering::Release,
                                    );
                                }
                                0x4 => {
                                    // adjusts the window of EVERY open stream
                                    let mut s = rshared.send.lock().unwrap();
                                    let delta = val as i64 - s.init_win;
                                    s.init_win = val as i64;
                                    for w in s.streams.values_mut() {
                                        *w += delta;
                                    }
                                    drop(s);
                                    rshared.send_wake.notify_waiters();
                                }
                                _ => {}
                            }
                            b = &b[6..];
                        }
                    }
                }
                TYPE_PING => {
                    let mut w = rshared.writer.lock().await;
                    let _ = w
                        .write_all(&frame_bytes(TYPE_PING, 0x1, 0, &f.payload))
                        .await;
                    let _ = w.flush().await;
                }
                TYPE_WINDOW_UPDATE => {
                    if f.payload.len() >= 4 {
                        let inc = u32::from_be_bytes([
                            f.payload[0],
                            f.payload[1],
                            f.payload[2],
                            f.payload[3],
                        ]) as i64;
                        let mut s = rshared.send.lock().unwrap();
                        if f.stream == 0 {
                            s.conn += inc;
                        } else if let Some(w) = s.streams.get_mut(&f.stream) {
                            *w += inc;
                        }
                        drop(s);
                        rshared.send_wake.notify_waiters();
                    }
                }
                TYPE_RST_STREAM => {
                    // peer cancelled one stream: EOF it, free the slot
                    let mut streams = rshared.streams.lock().unwrap();
                    streams.remove(&f.stream);
                    drop(streams);
                    let mut s = rshared.send.lock().unwrap();
                    s.streams.remove(&f.stream);
                    drop(s);
                    rshared.active.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                    rshared.slot_wake.notify_waiters();
                }
                TYPE_GOAWAY => break, // connection draining: treat as dead
                _ => {}
            }
        }
        // connection gone: kill the send side, EOF every stream
        {
            let mut s = rshared.send.lock().unwrap();
            s.closed = true;
        }
        rshared.send_wake.notify_waiters();
        rshared.streams.lock().unwrap().clear();
    });

    // keepalive: PING every 25 s so the edge does not idle-timeout the
    // pooled connection between bursts
    let pshared = shared.clone();
    let pwriter = writer.clone();
    let ping = tokio::spawn(async move {
        let mut iv = tokio::time::interval(std::time::Duration::from_secs(25));
        iv.tick().await; // the first tick is immediate
        loop {
            iv.tick().await;
            if pshared.send.lock().unwrap().closed {
                break;
            }
            let mut w = pwriter.lock().await;
            if w.write_all(&frame_bytes(TYPE_PING, 0, 0, &[0u8; 8])).await.is_err() {
                break;
            }
            if w.flush().await.is_err() {
                break;
            }
        }
    });

    Ok(Arc::new(H2Edge {
        shared,
        reader,
        ping,
        next_sid: std::sync::atomic::AtomicU32::new(1),
    }))
}

/// Get the shared edge connection, dialing fresh when absent or dead.
/// The per-edge lock is held across dialing: a burst of concurrent
/// first requests waits for and then shares the one connection.
async fn h2_edge(o: &Options) -> Result<Arc<H2Edge>> {
    let cell = h2_cell(&o.host).await;
    let mut slot = cell.lock().await;
    if let Some(e) = slot.as_ref() {
        if !e.reader.is_finished() {
            return Ok(e.clone());
        }
        log::debug!("h2 pool: {} connection gone; re-dialing", o.host);
    }
    let edge = h2_dial_edge(o).await?;
    *slot = Some(edge.clone());
    Ok(edge)
}

/// Release one stream's registration (sink + send window + slot).
async fn h2_free_stream(shared: &Arc<H2Shared>, sid: u32) {
    shared.streams.lock().unwrap().remove(&sid);
    shared.send.lock().unwrap().streams.remove(&sid);
    shared.active.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    shared.slot_wake.notify_waiters();
}

/// Per-stream writer task: pumps ToWriter messages as DATA frames on
/// `sid`, respecting the shared connection window and this stream's
/// window. Holds the TLS write mutex for at most one 16 KiB frame.
async fn h2_stream_writer(mut out_rx: mpsc::Receiver<ToWriter>, sid: u32, shared: Arc<H2Shared>) {
    let mut open = true;
    while let Some(msg) = out_rx.recv().await {
        match msg {
            ToWriter::Data(data, end) => {
                if std::env::var("TUNNEL_DUMP").is_ok() {
                    log::debug!(
                        "tunnel TX {}B: {}",
                        data.len(),
                        hex::encode(&data[..data.len().min(64)])
                    );
                }
                let mut off = 0usize;
                while off < data.len() {
                    let cap = {
                        let s = shared.send.lock().unwrap();
                        if s.closed {
                            break;
                        }
                        let w = s.streams.get(&sid).copied().unwrap_or(0);
                        (s.conn.min(w).max(0) as usize).min(0x4000)
                    };
                    if cap == 0 {
                        let _ = shared.send_wake.notified().await;
                        continue;
                    }
                    let n = (data.len() - off).min(cap);
                    let chunk = &data[off..off + n];
                    {
                        let mut w = shared.writer.lock().await;
                        if w
                            .write_all(&frame_bytes(TYPE_DATA, 0, sid, chunk))
                            .await
                            .is_err()
                        {
                            h2_free_stream(&shared, sid).await;
                            return;
                        }
                        if w.flush().await.is_err() {
                            h2_free_stream(&shared, sid).await;
                            return;
                        }
                    }
                    {
                        let mut s = shared.send.lock().unwrap();
                        s.conn -= n as i64;
                        if let Some(w) = s.streams.get_mut(&sid) {
                            *w -= n as i64;
                        }
                    }
                    off += n;
                }
                if end {
                    let mut w = shared.writer.lock().await;
                    let _ = w.write_all(&frame_bytes(TYPE_DATA, 0x1, sid, &[])).await;
                    let _ = w.flush().await;
                    open = false;
                }
            }
            ToWriter::Close => break,
        }
    }
    // channel end or Close: half-close our side, then deregister
    if open {
        let mut w = shared.writer.lock().await;
        let _ = w.write_all(&frame_bytes(TYPE_DATA, 0x1, sid, &[])).await;
        let _ = w.flush().await;
    }
    h2_free_stream(&shared, sid).await;
}

/// Open one CONNECT stream on the pooled edge connection and return
/// the data-plane Tunnel for it.
async fn h2_connect_pooled(o: &Options, authority: &str) -> Result<Tunnel> {
    let edge = h2_edge(o).await?;
    let shared = &edge.shared;

    // respect the peer's MAX_CONCURRENT_STREAMS: wait for a free slot
    loop {
        let active = shared.active.load(std::sync::atomic::Ordering::Acquire) as i64;
        let max = shared
            .peer_max_streams
            .load(std::sync::atomic::Ordering::Acquire);
        if max < 0 || active < max {
            break;
        }
        match tokio::time::timeout(
            std::time::Duration::from_secs(15),
            shared.slot_wake.notified(),
        )
        .await
        {
            Ok(()) => continue,
            Err(_) => bail!(
                "h2 {}: no stream slot free within 15 s (active {active})",
                o.host
            ),
        }
    }

    let sid = edge
        .next_sid
        .fetch_add(2, std::sync::atomic::Ordering::AcqRel);
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
    let (out_tx, out_rx) = mpsc::channel::<ToWriter>(64);
    let (st_tx, st_rx) = oneshot::channel::<anyhow::Result<u16>>();
    shared.active.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    {
        let mut streams = shared.streams.lock().unwrap();
        streams.insert(
            sid,
            StreamSink {
                status: Some(st_tx),
                data: Some(in_tx.clone()),
                consumed: 0,
            },
        );
        let init = shared.send.lock().unwrap().init_win;
        drop(streams);
        shared.send.lock().unwrap().streams.insert(sid, init);
    }

    // send the CONNECT HEADERS (one frame, one TLS record)
    let block = h2_hdr_block(&h2_connect_fields(o, authority))?;
    {
        let mut w = shared.writer.lock().await;
        w.write_all(&frame_bytes(TYPE_HEADERS, 0x4, sid, &block))
            .await?;
        w.flush().await?;
    }

    // response status
    let status = match tokio::time::timeout(std::time::Duration::from_secs(10), st_rx).await {
        Ok(Ok(Ok(s))) => s,
        Ok(Ok(Err(e))) => {
            h2_free_stream(shared, sid).await;
            return Err(e.context("h2 response decode"));
        }
        Ok(Err(_)) => {
            // the reader dropped the waiter or the sink: conn gone or
            // the stream was cancelled before the response
            h2_free_stream(shared, sid).await;
            bail!("h2 {}: no CONNECT response (connection gone?)", o.host);
        }
        Err(_) => {
            h2_free_stream(shared, sid).await;
            bail!("timeout reading h2 response from {}", o.host);
        }
    };
    log::debug!("h2 CONNECT status {status} stream {sid} on {}", o.host);
    if !(200..300).contains(&status) {
        h2_free_stream(shared, sid).await;
        // tell the edge to drop its stream state
        let _ = shared
            .writer
            .lock()
            .await
            .write_all(&frame_bytes(TYPE_RST_STREAM, 0, sid, &8u32.to_be_bytes()))
            .await;
        return Err(ConnectRejection { status }.into());
    }

    // per-stream writer task; the Tunnel hands it ToWriter messages
    let wshared = shared.clone();
    tokio::spawn(async move {
        h2_stream_writer(out_rx, sid, wshared).await;
    });

    Ok(Tunnel {
        recv: in_rx,
        to_writer: Some(out_tx),
        done: Arc::new(tokio::sync::Notify::new()),
        pending: Vec::new(),
    })
}

pub async fn dial(o: &Options, origin: &str) -> Result<Tunnel> {
    // IPv6-literal origins arrive bare from some callers — authority
    // form (brackets) everywhere downstream.
    let origin = bracket_v6(origin);
    let origin = origin.as_str();
    if o.quic {
        return dial_quic(o, origin).await;
    }
    // one CONNECT stream on the pooled TLS+h2 edge connection
    h2_connect_pooled(o, origin).await
}

struct SendWin {
    conn: i64,
    stream: i64,
    closed: bool,
}

struct Flow {
    send: std::sync::Mutex<SendWin>,
    send_wake: tokio::sync::Notify,
}

/// Run the h2 CONNECT machinery over an established TLS stream (generic over
/// the underlying stream so it can be used for chained tunnels).
/// Run the h2 CONNECT machinery over an established TLS stream (generic over
/// the underlying stream so it can be used for chained tunnels).
pub async fn h2_dial_over<S>(
    mut tls: tokio_rustls::client::TlsStream<S>,
    o: &Options,
    origin: &str,
) -> Result<Tunnel>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // client preface + SETTINGS (enable connect protocol, 1 MiB windows)
    let mut settings = Vec::with_capacity(36);
    add_setting(&mut settings, 0x8, 1); // ENABLE_CONNECT_PROTOCOL
    add_setting(&mut settings, 0x3, 100); // MAX_CONCURRENT_STREAMS
    add_setting(&mut settings, 0x4, 0x100000); // INITIAL_WINDOW_SIZE
    add_setting(&mut settings, 0x5, 0x4000); // MAX_FRAME_SIZE
    let mut out = CLIENT_PREFACE.to_vec();
    out.extend_from_slice(&frame_bytes(TYPE_SETTINGS, 0, 0, &settings));
    // connection-level WINDOW_UPDATE (+1 MiB - 65535)
    out.extend_from_slice(&frame_bytes(
        TYPE_WINDOW_UPDATE,
        0,
        0,
        &(0x100000u32 - 65535).to_be_bytes(),
    ));
    let mut head = out.clone();
    // HEADERS on stream 1
    let mut fields = vec![
        h(":method", "CONNECT"),
        h(":authority", origin),
        h("priority", "i"),
        h(
            "proxy-authorization",
            &format!("{} token={}", o.scheme, o.token_b64),
        ),
    ];
    if let (Some(s2), Some(t2)) = (&o.scheme2, &o.token2_b64) {
        fields.push(h("proxy-authorization", &format!("{s2} token={t2}")));
    }
    if let Some(g) = &o.geohash {
        fields.push(h("sec-ch-geohash", &format!("\"{g}\"")));
    }
    if let Some(l) = &o.listener_id {
        fields.push(h("listener-association", l));
    }
    // RFC 7541 literal-never-indexed (0x8), huffman on the value (0x2) and
    // name (0x1) — HPACK-compliant, matches the Go client's hpack output.
    let mut enc = httlib_hpack::Encoder::default();
    let mut hdr_block = Vec::new();
    for (name, value) in &fields {
        enc.encode(
            (
                name.clone(),
                value.clone(),
                httlib_hpack::Encoder::BEST_FORMAT,
            ),
            &mut hdr_block,
        )
        .map_err(|e| anyhow!("hpack encode: {e:?}"))?;
    }
    out.extend_from_slice(&frame_bytes(TYPE_HEADERS, 0x4, 1, &hdr_block)); // END_HEADERS
                                                                           // send the connection preface/settings and the HEADERS as separate TLS
                                                                           // records (the Go client writes them as separate Write calls; Akamai's
                                                                           // edge mis-parses a single coalesced record)
                                                                           // four separate TLS records mirroring Go's per-Write record boundaries:
                                                                           // [preface 24][settings 33][winupd 13][headers]
    let mut rest = head.clone();
    let rec_preface: Vec<u8> = rest.drain(..24).collect();
    let rec_settings: Vec<u8> = rest.drain(..33).collect();
    let rec_winupd: Vec<u8> = rest.drain(..13).collect();
    let rec_chain = frame_bytes(TYPE_HEADERS, 0x4, 1, &hdr_block);
    for r in [&rec_preface, &rec_settings, &rec_winupd, &rec_chain] {
        tls.write_all(r).await?;
        tls.flush().await?;
    }
    log::debug!(
        "h2 preface+headers sent ({} + {} bytes)",
        head.len(),
        hdr_block.len()
    );

    // read the response HEADERS
    let status;
    loop {
        let f =
            match tokio::time::timeout(std::time::Duration::from_secs(10), read_frame(&mut tls))
                .await
            {
                Ok(r) => r?,
                Err(_) => bail!("timeout reading h2 response from {}", o.host),
            };
        log::debug!(
            "h2 frame type={} flags={:x} stream={} len={}",
            f.typ,
            f.flags,
            f.stream,
            f.payload.len()
        );
        match f.typ {
            TYPE_HEADERS => {
                log::debug!(
                    "got HEADERS frame stream={} flags={:x} len={}",
                    f.stream,
                    f.flags,
                    f.payload.len()
                );
                if f.stream != 1 {
                    continue;
                }
                status = decode_h2_status(f.payload)?;
                break;
            }
            TYPE_SETTINGS => {
                // ack if END_SETTINGS not set
                if f.flags & 0x1 == 0 {
                    let _ = tls
                        .write_all(&frame_bytes(TYPE_SETTINGS, 0x1, 0, &[]))
                        .await;
                }
            }
            TYPE_PING => {
                let _ = tls
                    .write_all(&frame_bytes(TYPE_PING, 0x1, 0, &f.payload))
                    .await;
            }
            TYPE_GOAWAY => bail!("relay {} sent HTTP/2 GOAWAY before CONNECT completed", o.host),
            _ => {}
        }
    }
    if !(200..300).contains(&status) {
        return Err(ConnectRejection { status }.into());
    }

    // data plane channels
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
    let (out_tx, mut out_rx) = mpsc::channel::<ToWriter>(64);

    // data plane: split the TLS stream; shared send-window state
    let (mut tls_r, tls_w) = tokio::io::split(tls);
    let tls_w = Arc::new(tokio::sync::Mutex::new(tls_w));
    let shared = Arc::new(Flow {
        send: std::sync::Mutex::new(SendWin {
            conn: 65535,
            stream: 65535,
            closed: false,
        }),
        send_wake: tokio::sync::Notify::new(),
    });

    // reader task: parse frames, feed data, send control frames (ack/ping/
    // window updates) through the shared write half
    {
        let w = tls_w.clone();
        let shared = shared.clone();
        let in_tx = in_tx.clone();
        tokio::spawn(async move {
            let mut recv_conn: i64 = 65535;
            let mut recv_stream: i64 = 65535;
            loop {
                let f = match read_frame(&mut tls_r).await {
                    Ok(f) => f,
                    Err(_) => break,
                };
                log::debug!(
                    "reader: frame type={} flags={:x} sid={} len={}",
                    f.typ,
                    f.flags,
                    f.stream,
                    f.payload.len()
                );
                match f.typ {
                    TYPE_DATA => {
                        if std::env::var("TUNNEL_DUMP").is_ok() {
                            log::debug!(
                                "tunnel RX {}B: {}",
                                f.payload.len(),
                                hex::encode(&f.payload[..f.payload.len().min(64)])
                            );
                        }
                        let inc = f.payload.len() as i64;
                        recv_conn -= inc;
                        recv_stream -= inc;
                        if recv_conn < 0x8000 {
                            let inc = 0x100000u32 - 65535;
                            let mut w = w.lock().await;
                            let _ = w
                                .write_all(&frame_bytes(
                                    TYPE_WINDOW_UPDATE,
                                    0,
                                    0,
                                    &inc.to_be_bytes(),
                                ))
                                .await;
                            let _ = w.flush().await;
                            recv_conn += inc as i64;
                        }
                        if recv_stream < 0x8000 {
                            let inc = 0x100000u32 - 65535;
                            let mut w = w.lock().await;
                            let _ = w
                                .write_all(&frame_bytes(
                                    TYPE_WINDOW_UPDATE,
                                    0,
                                    1,
                                    &inc.to_be_bytes(),
                                ))
                                .await;
                            let _ = w.flush().await;
                            recv_stream += inc as i64;
                        }
                        if in_tx.send(f.payload).await.is_err() {
                            break;
                        }
                    }
                    TYPE_HEADERS => {
                        if f.flags & 0x1 != 0 {
                            break; // END_STREAM: tunnel half-closed
                        }
                    }
                    TYPE_SETTINGS => {
                        if f.flags & 0x1 == 0 {
                            let mut w = w.lock().await;
                            let _ = w.write_all(&frame_bytes(TYPE_SETTINGS, 0x1, 0, &[])).await;
                            let _ = w.flush().await;
                            // INITIAL_WINDOW_SIZE (0x4) adjusts our send window
                            let mut b = &f.payload[..];
                            while b.len() >= 6 {
                                let id = ((b[0] as u16) << 8) | b[1] as u16;
                                let val = u32::from_be_bytes([b[2], b[3], b[4], b[5]]);
                                if id == 0x4 {
                                    let mut s = shared.send.lock().unwrap();
                                    s.stream += val as i64 - 65535;
                                    shared.send_wake.notify_waiters();
                                }
                                b = &b[6..];
                            }
                        }
                    }
                    TYPE_PING => {
                        let mut w = w.lock().await;
                        let _ = w
                            .write_all(&frame_bytes(TYPE_PING, 0x1, 0, &f.payload))
                            .await;
                        let _ = w.flush().await;
                    }
                    TYPE_WINDOW_UPDATE => {
                        if f.payload.len() >= 4 {
                            let inc = u32::from_be_bytes([
                                f.payload[0],
                                f.payload[1],
                                f.payload[2],
                                f.payload[3],
                            ]) as i64;
                            let mut s = shared.send.lock().unwrap();
                            if f.stream == 0 {
                                s.conn += inc;
                            } else {
                                s.stream += inc;
                            }
                            shared.send_wake.notify_waiters();
                        }
                    }
                    TYPE_GOAWAY | TYPE_RST_STREAM => break,
                    _ => {}
                }
            }
            {
                let mut s = shared.send.lock().unwrap();
                s.closed = true;
            }
            shared.send_wake.notify_waiters();
            drop(in_tx);
        });
    }
    drop(in_tx);

    // writer task: pump outgoing bytes as DATA frames, respecting flow control
    tokio::spawn(async move {
        let w = tls_w; // Arc<Mutex<WriteHalf>>
        let mut open = true;
        while let Some(msg) = out_rx.recv().await {
            match msg {
                ToWriter::Data(data, end) => {
                    if std::env::var("TUNNEL_DUMP").is_ok() {
                        log::debug!(
                            "tunnel TX {}B: {}",
                            data.len(),
                            hex::encode(&data[..data.len().min(64)])
                        );
                    }
                    let mut off = 0usize;
                    while off < data.len() {
                        let cap = {
                            let s = shared.send.lock().unwrap();
                            if s.closed {
                                break;
                            }
                            (s.conn.min(s.stream).max(0) as usize).min(0x4000)
                        };
                        if cap == 0 {
                            let _ = shared.send_wake.notified().await;
                            continue;
                        }
                        let n = (data.len() - off).min(cap);
                        let chunk = &data[off..off + n];
                        let mut w = w.lock().await;
                        if w.write_all(&frame_bytes(TYPE_DATA, 0, 1, chunk))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        if w.flush().await.is_err() {
                            return;
                        }
                        drop(w);
                        {
                            let mut s = shared.send.lock().unwrap();
                            s.conn -= n as i64;
                            s.stream -= n as i64;
                        }
                        off += n;
                    }
                    if end {
                        let mut w = w.lock().await;
                        let _ = w.write_all(&frame_bytes(TYPE_DATA, 0x1, 1, &[])).await;
                        let _ = w.flush().await;
                        drop(w);
                        open = false;
                    }
                }
                ToWriter::Close => {
                    if open {
                        let mut w = w.lock().await;
                        let _ = w.write_all(&frame_bytes(TYPE_DATA, 0x1, 1, &[])).await;
                        let _ = w.flush().await;
                        drop(w);
                    }
                    break;
                }
            }
        }
        let _ = w.lock().await.shutdown().await;
    });

    let tunnel = Tunnel {
        recv: in_rx,
        to_writer: Some(out_tx),
        done: Arc::new(tokio::sync::Notify::new()),
        pending: Vec::new(),
    };
    Ok(tunnel)
}

fn add_setting(out: &mut Vec<u8>, id: u16, val: u32) {
    out.push((id >> 8) as u8);
    out.push(id as u8);
    out.extend_from_slice(&val.to_be_bytes());
}

/// Inner-TLS probe over an established tunnel: handshake to `origin` with
/// web PKI, send one GET, return the response head.
pub async fn probe_inner_tls(tunnel: &mut Tunnel, origin: &str) -> Result<String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = crate::tls::webpki_config(provider)?;
    let connector = TlsConnector::from(Arc::new(cfg));
    let host = host_of(origin);
    // Host header needs brackets for a v6 literal; ServerName wants it bare
    let host_hdr = if host.contains(':') { format!("[{host}]") } else { host.clone() };
    let name = ServerName::try_from(host.clone()).context("probe sni")?;
    let mut tls = connector
        .connect(name, tunnel)
        .await
        .context("inner TLS handshake")?;
    tls.write_all(
        format!("GET / HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: relayd-probe/0.2\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match tokio::time::timeout(std::time::Duration::from_secs(15), tls.read(&mut chunk)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 64 * 1024 {
                    break;
                }
            }
            Ok(Err(e)) => return Err(e).context("inner TLS read"),
        }
    }
    Ok(String::from_utf8_lossy(&buf).to_string())
}

// ---- pooled h3 edge connections ------------------------------------
//
// One long-lived QUIC + h3 connection per edge host, shared by every
// CONNECT stream — the native client's model (RFC 9114 §3.3: a
// client SHOULD NOT open more than one h3 connection to the same
// endpoint). Per-request cost drops from a full QUIC+TLS handshake
// to one stream open. The pool entry keeps one SendRequest clone
// alive (dropping the last one closes the h3 connection), and the
// driver JoinHandle doubles as the liveness check: a finished driver
// means the next dial re-establishes fresh (re-resolving the edge).

struct H3Edge {
    driver: tokio::task::JoinHandle<()>,
    tx: h3::client::SendRequest<h3_quinn::OpenStreams, bytes::Bytes>,
}

type H3Cell = Arc<tokio::sync::Mutex<Option<Arc<H3Edge>>>>;
static H3_POOL: std::sync::OnceLock<tokio::sync::Mutex<HashMap<String, H3Cell>>> =
    std::sync::OnceLock::new();

async fn h3_cell(host: &str) -> H3Cell {
    let mut pool = H3_POOL
        .get_or_init(|| tokio::sync::Mutex::new(HashMap::new()))
        .lock()
        .await;
    pool.entry(host.to_string())
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(None)))
        .clone()
}

/// Establish one edge connection: QUIC (RPK/CA config per Options,
/// 8-byte Initial DCID, 15 s keepalive) + h3 handshake.
async fn h3_dial_edge(o: &Options) -> Result<Arc<H3Edge>> {
    use quinn::crypto::rustls::QuicClientConfig;

    let sni = o.sni();
    // honour o.rpk: Apple ingress is RFC 7250 RPK; Fastly/other edges use
    // normal CA certs (their edges abort QUIC handshakes carrying the RPK
    // cert_type extension with alert 43/illegal_parameter).
    let kx = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    let provider = Arc::new(rustls::crypto::CryptoProvider {
        kx_groups: kx,
        ..rustls::crypto::aws_lc_rs::default_provider()
    });
    let mut tls = endpoint_tls(o.rpk, o.pins(), o.verification, provider)?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    use quinn_proto::ConnectionIdGenerator as _;
    let mut qcfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    qcfg.initial_dst_cid_provider(Arc::new(|| {
        let mut g = quinn_proto::RandomConnectionIdGenerator::new(8);
        g.generate_cid()
    }));
    // hold the pooled connection through idle periods
    let mut tc = quinn::TransportConfig::default();
    tc.keep_alive_interval(Some(std::time::Duration::from_secs(15)));
    qcfg.transport_config(Arc::new(tc));

    // resolve the edge; fake-IP answers (any resolver-side mapping) are
    // skipped — dial only real addresses
    let addrs: Vec<std::net::SocketAddr> =
        tokio::net::lookup_host(&o.host).await?.collect();
    let mut last = None;
    let mut conn = None;
    for addr in addrs.iter().take(4) {
        let ip = addr.ip();
        let fake = match ip {
            std::net::IpAddr::V4(v4) => v4.is_private() || v4.to_string().starts_with("6.0."),
            _ => false,
        };
        if fake {
            continue; // fake-IP ranges from the local DNS interceptor
        }
        // bind a socket matching the remote family (mask edges resolve v6
        // first; a v4-only socket rejects v6 remotes with "invalid remote
        // address")
        let bind = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let mut endpoint = quinn::Endpoint::client(bind.parse()?)?;
        endpoint.set_default_client_config(qcfg.clone());
        match endpoint.connect(*addr, &sni) {
            Ok(c) => match tokio::time::timeout(std::time::Duration::from_secs(15), c).await {
                Ok(Ok(connected)) => {
                    conn = Some(connected);
                    break;
                }
                Ok(Err(e)) => last = Some(anyhow!("quic {addr}: {e}")),
                Err(_) => last = Some(anyhow!("quic {addr}: timeout")),
            },
            Err(e) => last = Some(anyhow!("quic {addr}: {e}")),
        }
    }
    let conn = conn.ok_or_else(|| last.unwrap_or_else(|| anyhow!("no edge addr")))?;
    log::debug!("quic connected to {} ({})", o.host, sni);

    let h3_conn = h3_quinn::Connection::new(conn);
    let (mut driver, tx) = h3::client::new(h3_conn).await?;
    let driver = tokio::spawn(async move {
        let e = driver.wait_idle().await;
        log::debug!("h3 driver: {e:?}");
    });
    Ok(Arc::new(H3Edge { driver, tx }))
}

/// Get the shared edge connection, dialing fresh when absent or dead.
/// The per-edge lock is held across dialing: a burst of concurrent
/// first requests waits for and then shares the one connection.
async fn h3_edge(o: &Options) -> Result<Arc<H3Edge>> {
    let cell = h3_cell(&o.host).await;
    let mut slot = cell.lock().await;
    if let Some(e) = slot.as_ref() {
        if !e.driver.is_finished() {
            return Ok(e.clone());
        }
        log::debug!("h3 pool: {} connection gone; re-dialing", o.host);
    }
    let edge = h3_dial_edge(o).await?;
    *slot = Some(edge.clone());
    Ok(edge)
}

/// The per-request CONNECT request (token + geohash headers, RFC 9298
/// path for the native connect-udp shape).
fn h3_connect_request(o: &Options, target: &str, origin: &str) -> Result<http::Request<()>> {
    let mut req = if o.connect_udp {
        // Native NSP shape (§25): CONNECT-UDP — RFC 9298 path is
        // /.well-known/masque/udp/{host}/{port}/ (slash-separated — a
        // {host:port} segment answers 400).
        let target = o.connect_target.as_deref().unwrap_or(origin);
        let path = match split_host_port(target) {
            Some((h, p)) => format!("/.well-known/masque/udp/{h}/{p}/"),
            None => format!("/.well-known/masque/udp/{target}/443/"),
        };
        http::Request::builder()
            .method("CONNECT")
            .uri(format!("https://{}{}", o.sni(), path))
            // :protocol rides the request EXTENSIONS — the h3 crate picks it
            // up for CONNECT methods (RFC 8441 §4); `.header(":protocol")`
            // is rejected by the http crate as an invalid header name.
            .extension(h3::ext::Protocol::CONNECT_UDP)
            .header("proxy-quic-forwarding", "1")
            .header("capsule-protocol", "?1")
            .header("priority", "i")
            .header(
                "proxy-authorization",
                format!("{} token={}", o.scheme, o.token_b64),
            )
    } else {
        http::Request::builder()
            .method("CONNECT")
            .uri(format!("https://{target}"))
            .header("priority", "i")
            .header(
                "proxy-authorization",
                format!("{} token={}", o.scheme, o.token_b64),
            )
    };
    if let Some(g) = &o.geohash {
        req = req.header("sec-ch-geohash", format!("\"{g}\""));
    }
    req.body(()).context("h3 request")
}

/// Dial the edge over QUIC/h3 and open one CONNECT tunnel to `origin`.
/// Mirrors the proven two-hop probe (examples/quinn_h3.rs): quinn +
/// vendored-rustls RPK verifier, 8-byte Initial DCID, h3 crate for the
/// request stream. The QUIC+h3 connection is pooled per edge (see the
/// H3Edge pool above); every request is one stream on the shared
/// connection. Tunnel data flows on the bidirectional stream body.
pub async fn dial_quic(o: &Options, origin: &str) -> Result<Tunnel> {
    let target = o.connect_target.clone().unwrap_or_else(|| {
        // Akamai gh-g 400s CONNECT authorities that carry a port; strip it.
        if o.host.contains("akaquill") || o.host.contains("akadns") {
            match split_host_port(origin) {
                Some((h, _)) if origin.starts_with('[') => format!("[{h}]"),
                Some((h, _)) => h,
                None => origin.to_string(),
            }
        } else {
            origin.to_string()
        }
    });

    // pooled send_request, one retry when the shared connection died
    // between the pool check and the stream open
    let mut stream = None;
    let mut err = None;
    for _ in 0..2 {
        let edge = h3_edge(o).await?;
        let req = h3_connect_request(o, &target, origin)?;
        match edge.tx.clone().send_request(req).await {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => {
                let dead = edge.driver.is_finished();
                err = Some(anyhow!("h3 send_request to {}: {e}", o.host));
                if !dead {
                    break; // stream-level problem: don't thrash the pool
                }
            }
        }
    }
    let mut stream = stream.ok_or_else(|| err.unwrap())?;
    let resp = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        stream.recv_response(),
    )
    .await
    .with_context(|| format!("h3 CONNECT response from {}", o.host))?
    .context("h3 CONNECT response")?;
    let status = resp.status().as_u16();
    log::debug!("h3 CONNECT status {status} from {}", o.host);
    if !(200..300).contains(&status) {
        return Err(ConnectRejection { status }.into());
    }
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
    let (out_tx, mut out_rx) = mpsc::channel::<ToWriter>(64);
    let done = Arc::new(tokio::sync::Notify::new());
    let done2 = done.clone();
    let (mut send_half, mut recv_half) = stream.split();

    tokio::spawn(async move {
        loop {
            match tokio::time::timeout(std::time::Duration::from_secs(120), recv_half.recv_data()).await {
                Ok(Ok(Some(mut chunk))) => {
                    use bytes::Buf as _;
                    let mut tmp = Vec::with_capacity(chunk.remaining());
                    tmp.extend_from_slice(chunk.copy_to_bytes(chunk.remaining()).as_ref());
                    if in_tx.send(tmp).await.is_err() {
                        break;
                    }
                }
                Ok(Ok(None)) => {
                    let _ = in_tx.send(Vec::new()).await;
                    done2.notify_one();
                    break;
                }
                Ok(Err(e)) => {
                    log::debug!("h3 tunnel read err: {e:?}");
                    let _ = in_tx.send(Vec::new()).await;
                    done2.notify_one();
                    break;
                }
                Err(_) => { /* idle timeout — keep waiting */ }
            }
        }
    });

    tokio::spawn(async move {
        // no SendRequest keep-alive here: the pool holds the master
        // clone for the shared connection's lifetime
        while let Some(m) = out_rx.recv().await {
            match m {
                ToWriter::Data(d, _end) => {
                    if send_half.send_data(bytes::Bytes::from(d)).await.is_err() {
                        break;
                    }
                }
                ToWriter::Close => {
                    let _ = send_half.finish().await;
                    break;
                }
            }
        }
    });

    Ok(Tunnel {
        recv: in_rx,
        to_writer: Some(out_tx),
        done,
        pending: Vec::new(),
    })
}

/// Chained dial: h3/QUIC CONNECT to the ingress (target = exit edge); the
/// ingress answers 200 + next-hop and the bidirectional stream is then the
/// egress-side pipe (probe-verified, §18/§19: the origin's TLS flight comes
/// back over it). The exit token rides the ingress CONNECT as scheme2.
pub async fn dial_chained(o: &Options, origin: &str) -> Result<Tunnel> {
    let origin = bracket_v6(origin);
    let origin = origin.as_str();
    let egress_host_port = o
        .connect_target
        .clone()
        .ok_or_else(|| anyhow::anyhow!("chained dial needs connect_target"))?;
    let egress_host = host_of(&egress_host_port);

    // hop 1: ingress transport. QUIC/h3 by default; TCP/h2 when the pool
    // forces h2 (UDP blocked — NSP does exactly this to Apple ingress).
    let ingress = async {
        if o.quic {
            return dial_quic(o, origin).await;
        }
        // h2 ingress hop: one CONNECT stream to the *egress* edge on the
        // POOLED ingress (TLS+h2) connection, carrying the ingress
        // (Apple PAT) token.
        h2_connect_pooled(o, &egress_host_port).await
    }.await.context(Hop::Ingress)?;

    // TLS to the egress edge across the ingress pipe — keyed on the
    // EGRESS host, not the ingress: CF's masque edges require the RFC
    // 7250 RPK offer, Fastly's masque edge wants a CA-cert hello, Akamai
    // takes the Go-mimicry hello. (Keying on o.host broke the fastly
    // inner leg: the ingress (mask) chose rpk_config for an edge that
    // rejects RPK.)
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_settings = o.egress_tls.clone().unwrap_or_else(|| EgressTls {
        rpk: egress_host.contains("cloudflare") || egress_host.contains("apple-relay"),
        pins: Vec::new(),
        verification: Verification::Legacy,
    });
    let cfg = endpoint_tls(tls_settings.rpk, tls_settings.pins, tls_settings.verification, provider)
        .context("TLS configuration").context(Hop::Egress)?;
    let connector = TlsConnector::from(Arc::new(cfg));
    let name = ServerName::try_from(egress_host.clone())
        .with_context(|| format!("egress sni {egress_host}"))?;
    let tls = connector
        .connect(name, ingress)
        .await
        .with_context(|| format!("TLS over ingress to {egress_host}"))
        .context(Hop::Egress)?;

    // standard h2 CONNECT to the origin with the exit token
    // The native route can use the Apple ingress credential on both hops.
    let mut inner = Options {
        host: egress_host_port.clone(),
        server_name: Some(egress_host),
        scheme: o.scheme2.clone().unwrap_or_else(|| o.scheme.clone()),
        token_b64: o.token2_b64.clone().unwrap_or_else(|| o.token_b64.clone()),
        geohash: o.geohash.clone(),
        ..Default::default()
    };
    h2_dial_over(tls, &mut inner, origin).await.context(Hop::Egress)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_authorities() {
        assert_eq!(host_of("cp.cloudflare.com:443"), "cp.cloudflare.com");
        assert_eq!(host_of("[2606:4700:4700::1001]:80"), "2606:4700:4700::1001");
        assert_eq!(host_of("[::1]:443"), "::1");
        assert_eq!(host_of("mask.icloud.com"), "mask.icloud.com");
        assert_eq!(
            split_host_port("[2606:4700:4700::1001]:80"),
            Some(("2606:4700:4700::1001".into(), "80".into()))
        );
        assert_eq!(
            split_host_port("cp.cloudflare.com:443"),
            Some(("cp.cloudflare.com".into(), "443".into()))
        );
    }

    #[test]
    fn brackets_bare_v6_origins() {
        assert_eq!(
            bracket_v6("2606:4700:4700::1001:80"),
            "[2606:4700:4700::1001]:80"
        );
        assert_eq!(bracket_v6("[::1]:443"), "[::1]:443");
        assert_eq!(bracket_v6("cp.cloudflare.com:443"), "cp.cloudflare.com:443");
        assert_eq!(bracket_v6("::1"), "[::1]");
        assert_eq!(bracket_v6("2606:4700:4700::1001"), "[2606:4700:4700::1001]");
    }
}
