mod doh_bridge;
mod dot_bridge;
mod mini_batch;
mod tcp_dns_bridge;

use doh_bridge::{
    maybe_trim_malloc, start_yandex_doh_aggregator, start_yandex_doh_bridges, DohAggregatorHandle,
    DohBridgeHandle, DohEndpoint,
};
use dot_bridge::{
    probe_secondary_domain_dot, start_yandex_dot_aggregator, start_yandex_dot_bridges,
    DotAggregatorHandle, DotBridgeHandle, DotEndpoint,
};
use serde::{Deserialize, Serialize};
use slipstream_client::{run_client_with_health, PoolHealth, PriorityResolverMeta};
use slipstream_core::{normalize_domain, parse_host_port, AddressKind};
use slipstream_dns::{
    build_probe64_qname, build_probe_9r8_labels, decode_response, encode_query, encode_query_raw,
    encode_query_with_edns, QueryParams, CLASS_IN, EDNS_UDP_PAYLOAD_LARGE, RR_TXT,
};
use slipstream_ffi::{ClientConfig, ResolverMode, ResolverSpec};
use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::fs::OpenOptions;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::os::raw::c_char;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tcp_dns_bridge::{
    probe_secondary_domain_tcp1253, probe_tcp53_parallelism, start_yandex_tcp_aggregator,
    start_yandex_tcp_bridges, TcpDnsAggregatorHandle, TcpDnsEndpoint, YANDEX_TCP1253_ENDPOINTS,
    YANDEX_TCP53_ENDPOINTS,
};
use tokio::net::UdpSocket;
use tokio::runtime::Builder;
use tokio::sync::Notify;
use tokio::task::LocalSet;

const FALLBACK_YANDEX_IPV4: &[&str] = &[
    "77.88.8.8:53",
    "77.88.8.7:53",
    "77.88.8.2:53",
    "77.88.8.3:53",
    "77.88.8.1:53",
    "77.88.8.88:53",
];

const FALLBACK_YANDEX_IPV6: &[&str] = &[
    "[2a02:6b8::feed:0ff]:53",
    "[2a02:6b8:0:1::feed:0ff]:53",
    "[2a02:6b8::feed:bad]:53",
    "[2a02:6b8:0:1::feed:bad]:53",
    "[2a02:6b8::feed:a11]:53",
    "[2a02:6b8:0:1::feed:a11]:53",
];

const FALLBACK_YANDEX_UDP1253: &[&str] = &[
    "77.88.8.8:1253",
    "77.88.8.7:1253",
    "77.88.8.2:1253",
    "77.88.8.3:1253",
    "77.88.8.1:1253",
    "77.88.8.88:1253",
];

const PROBE9_TIMEOUT_MS: u64 = 1200;
const PROBE9_RETRY_MS: u64 = 500;
const PROBE64_TIMEOUT_MS: u64 = 2200;
const PROBE64_RETRY_MS: u64 = 900;
const GENTLE_RTT_THRESHOLD_MS: u64 = 160;
const SLOW_PRIORITY_YANDEX_PROBE_MS: u64 = 170;
const FAST_BATCH_PRIORITY_RTT_MS: u64 = 240;
const YANDEX_PROMOTE_ADVANTAGE_MS: u64 = 25;
const SYS_BURST_PROBE_COUNT: usize = 12;
const YANDEX_BURST_PROBE_COUNT: usize = 8;
const BURST_PROBE_TIMEOUT_MS: u64 = 750;
const SYS_BURST_BAD_LOSS: usize = 2;
const SYS_BURST_BAD_P90_MS: u64 = 300;
const YANDEX_BURST_P90_ADVANTAGE_MS: u64 = 30;
const GENTLE_YANDEX_MIN_SESSIONS: usize = 6;
const GENTLE_YANDEX_MAX_SESSIONS: usize = 12;
const GENTLE_SLOW_DNS_MAX_SESSIONS: usize = 4;
const TURBO_RAW_UDP_MAX_SESSIONS: usize = 4;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StartRequest {
    domain: String,
    #[serde(default)]
    domains: Vec<String>,
    resolvers: Vec<ResolverInput>,
    #[serde(default = "default_listen_host")]
    listen_host: String,
    #[serde(default)]
    listen_port: u16,
    #[serde(default = "default_pool_size")]
    pool_size: usize,
    #[serde(default)]
    congestion_control: Option<String>,
    #[serde(default)]
    cert_pem: Option<String>,
    #[serde(default = "default_keep_alive_ms")]
    keep_alive_ms: u16,
    #[serde(default)]
    multipath: bool,
    #[serde(default)]
    doh: bool,
    #[serde(default)]
    battery_saver: bool,
    #[serde(default)]
    standby_idle_secs: u64,
    #[serde(default)]
    log_path: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResolverInput {
    address: String,
    #[serde(default)]
    authoritative: bool,
    #[serde(default)]
    priority: bool,
}

#[derive(Serialize)]
struct StartResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    handle: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ports: Option<Vec<u16>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Clone)]
struct ResolverCandidate {
    label: String,
    spec: ResolverSpec,
    priority: bool,
    cc_profile_override: Option<u8>,
}

#[derive(Clone)]
struct ProbedResolver {
    spec: ResolverSpec,
    priority: bool,
    use_cobs255: bool,
    use_base64ci: bool,
    use_batch: bool,
    use_tcp_batch: bool,
    cc_profile: u8,
    rtt_ms: u64,
}

fn cc_profile_name(profile: u8) -> &'static str {
    match profile {
        0 => "turbo",
        1 => "udp-gentle",
        2 => "doh-balanced",
        3 => "dot-fast",
        4 => "tcp-fast",
        _ => "udp-gentle",
    }
}

fn is_yandex_resolver(spec: &ResolverSpec) -> bool {
    let host = spec.resolver.host.trim_matches(|c| c == '[' || c == ']');
    host.starts_with("77.88.8.")
        || host
            .get(..9)
            .map(|p| p.eq_ignore_ascii_case("2a02:6b8:"))
            .unwrap_or(false)
}

fn is_ipv6_resolver(spec: &ResolverSpec) -> bool {
    spec.resolver.host.contains(':')
}

fn resolver_spec_key(spec: &ResolverSpec) -> String {
    format!("{}:{}", spec.resolver.host, spec.resolver.port)
}

fn build_yandex_candidates_from(
    list: &[&str],
    seen_addrs: &HashSet<String>,
) -> Vec<ResolverCandidate> {
    let mut fallback_candidates = Vec::new();
    for addr in list {
        if let Ok(hp) = parse_host_port(addr, 53, AddressKind::Resolver) {
            let key = format!("{}:{}", hp.host, hp.port);
            if !seen_addrs.contains(&key) {
                fallback_candidates.push(ResolverCandidate {
                    label: key,
                    spec: ResolverSpec {
                        resolver: hp,
                        mode: ResolverMode::Recursive,
                    },
                    priority: false,
                    cc_profile_override: Some(1),
                });
            }
        }
    }
    fallback_candidates
}

fn build_yandex_fallback_candidates(seen_addrs: &HashSet<String>) -> Vec<ResolverCandidate> {
    let mut out = build_yandex_candidates_from(FALLBACK_YANDEX_IPV4, seen_addrs);
    out.extend(build_yandex_candidates_from(
        FALLBACK_YANDEX_IPV6,
        seen_addrs,
    ));
    out
}

fn default_listen_host() -> String {
    "127.0.0.1".to_string()
}

fn default_pool_size() -> usize {
    12
}

fn default_keep_alive_ms() -> u16 {
    400
}

struct Instance {
    shutdown_flag: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    running: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);
static PROBE_SEQ: AtomicU64 = AtomicU64::new(1);
static INSTANCES: OnceLock<Mutex<HashMap<u64, Instance>>> = OnceLock::new();
static LOG_PATH: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
static LOG_INIT: OnceLock<()> = OnceLock::new();

fn instances() -> &'static Mutex<HashMap<u64, Instance>> {
    INSTANCES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn log_path_cell() -> &'static Mutex<Option<PathBuf>> {
    LOG_PATH.get_or_init(|| Mutex::new(None))
}

struct FileLogWriter;

impl Write for FileLogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let guard = log_path_cell().lock().ok();
        if let Some(Some(path)) = guard.as_deref() {
            if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
                let _ = file.write_all(b"[slipstream] ");
                let _ = file.write_all(buf);
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn ensure_logging(log_path: Option<String>) {
    if let Ok(mut slot) = log_path_cell().lock() {
        *slot = log_path.filter(|p| !p.is_empty()).map(PathBuf::from);
    }
    LOG_INIT.get_or_init(|| {
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .with_writer(|| FileLogWriter)
            .try_init();
    });
}

fn to_c_json(response: StartResponse) -> *mut c_char {
    let text = serde_json::to_string(&response)
        .unwrap_or_else(|_| "{\"ok\":false,\"error\":\"encode\"}".to_string());
    CString::new(text)
        .unwrap_or_else(|_| CString::new("{\"ok\":false,\"error\":\"nul\"}").unwrap())
        .into_raw()
}

fn next_nonce() -> (u16, String) {
    let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    let mixed = nanos ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let dns_id = ((mixed >> 16) as u16) ^ (seq as u16) ^ 0x4242;
    let label = format!("{:08x}", (mixed & 0xFFFF_FFFF) as u32);
    (if dns_id == 0 { 1 } else { dns_id }, label)
}

async fn resolve_candidate_addr(spec: &ResolverSpec) -> Option<SocketAddr> {
    let host = spec.resolver.host.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, spec.resolver.port));
    }
    tokio::net::lookup_host((host, spec.resolver.port))
        .await
        .ok()?
        .next()
}

enum ProbeReply {
    Payload(Vec<u8>, u64),
    Truncated,
    Rcode(u8),
    Timeout,
    Error(String),
}

#[allow(clippy::too_many_arguments)]
async fn send_probe_packet(
    socket: &UdpSocket,
    target: SocketAddr,
    packet: &[u8],
    dns_id: u16,
    timeout_ms: u64,
    retry_ms: u64,
    shutdown_flag: &Arc<AtomicBool>,
    shutdown_notify: &Arc<Notify>,
) -> ProbeReply {
    let started = Instant::now();
    if let Err(err) = socket.send_to(packet, target).await {
        return ProbeReply::Error(err.to_string());
    }

    let deadline = started + Duration::from_millis(timeout_ms);
    let mut retry_at = Some(started + Duration::from_millis(retry_ms));
    let mut buf = vec![0u8; 8192];

    loop {
        if shutdown_flag.load(Ordering::SeqCst) {
            return ProbeReply::Error("shutdown".to_string());
        }
        let now = Instant::now();
        if now >= deadline {
            return ProbeReply::Timeout;
        }
        let next_tick = match retry_at {
            Some(r) if r < deadline => r,
            _ => deadline,
        };
        let wait = next_tick.saturating_duration_since(now);

        tokio::select! {
            _ = shutdown_notify.notified() => {
                if shutdown_flag.load(Ordering::SeqCst) {
                    return ProbeReply::Error("shutdown".to_string());
                }
            }
            recv = socket.recv_from(&mut buf) => {
                match recv {
                    Ok((len, _peer)) if len >= 12 => {
                        let resp_id = u16::from_be_bytes([buf[0], buf[1]]);
                        let is_resp = (buf[2] & 0x80) != 0;
                        if resp_id != dns_id || !is_resp {
                            continue;
                        }
                        let tc = (buf[2] & 0x02) != 0;
                        let rcode = buf[3] & 0x0F;
                        if tc {
                            return ProbeReply::Truncated;
                        }
                        if rcode != 0 {
                            return ProbeReply::Rcode(rcode);
                        }
                        let rtt = started.elapsed().as_millis() as u64;
                        if let Some(payload) = decode_response(&buf[..len]) {
                            return ProbeReply::Payload(payload, rtt);
                        }
                        return ProbeReply::Error("invalid txt reply".to_string());
                    }
                    Ok(_) => continue,
                    Err(err) => return ProbeReply::Error(err.to_string()),
                }
            }
            _ = tokio::time::sleep(wait) => {
                if let Some(r) = retry_at {
                    if Instant::now() >= r {
                        retry_at = None;
                        let _ = socket.send_to(packet, target).await;
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_probe_query(
    socket: &UdpSocket,
    target: SocketAddr,
    qname: &str,
    dns_id: u16,
    timeout_ms: u64,
    retry_ms: u64,
    shutdown_flag: &Arc<AtomicBool>,
    shutdown_notify: &Arc<Notify>,
) -> ProbeReply {
    let packet = match encode_query(&QueryParams {
        id: dns_id,
        qname,
        qtype: RR_TXT,
        qclass: CLASS_IN,
        rd: true,
        cd: false,
        qdcount: 1,
        is_query: true,
    }) {
        Ok(p) => p,
        Err(err) => return ProbeReply::Error(err.to_string()),
    };
    send_probe_packet(
        socket,
        target,
        &packet,
        dns_id,
        timeout_ms,
        retry_ms,
        shutdown_flag,
        shutdown_notify,
    )
    .await
}

async fn probe_single_candidate(
    domain: String,
    candidate: ResolverCandidate,
    shutdown_flag: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
) -> Option<ProbedResolver> {
    let target = match resolve_candidate_addr(&candidate.spec).await {
        Some(addr) => addr,
        None => {
            tracing::info!("Probe {} -> SKIP unresolved", candidate.label);
            return None;
        }
    };
    let bind_addr = match target {
        SocketAddr::V4(_) => "0.0.0.0:0",
        SocketAddr::V6(_) => "[::]:0",
    };
    let socket = match UdpSocket::bind(bind_addr).await {
        Ok(s) => s,
        Err(err) => {
            tracing::info!("Probe {} -> SKIP socket {}", candidate.label, err);
            return None;
        }
    };

    // Stage 1: 9probe (checks server reachability + >900-byte UDP TXT response without TC=1)
    let (id9, nonce9) = next_nonce();
    let qname9 = format!("9probe.{}.{}.", nonce9, domain);
    let rtt_ms = match send_probe_query(
        &socket,
        target,
        &qname9,
        id9,
        PROBE9_TIMEOUT_MS,
        PROBE9_RETRY_MS,
        &shutdown_flag,
        &shutdown_notify,
    )
    .await
    {
        ProbeReply::Payload(payload, rtt)
            if payload.len() >= 850 && payload.starts_with(b"SLIPOK9:") =>
        {
            rtt
        }
        ProbeReply::Payload(payload, _) => {
            tracing::info!(
                "Probe {} -> SKIP short/unexpected payload ({}B)",
                candidate.label,
                payload.len()
            );
            return None;
        }
        ProbeReply::Truncated => {
            tracing::info!(
                "Probe {} -> SKIP truncated (TC=1, 512B DNS)",
                candidate.label
            );
            return None;
        }
        ProbeReply::Rcode(code) => {
            tracing::info!("Probe {} -> SKIP rcode={}", candidate.label, code);
            return None;
        }
        ProbeReply::Timeout => {
            tracing::info!("Probe {} -> SKIP timeout", candidate.label);
            return None;
        }
        ProbeReply::Error(err) => {
            tracing::info!("Probe {} -> SKIP {}", candidate.label, err);
            return None;
        }
    };

    // Stage 2: Parallel 1-RTT capability probes (9r8 COBS-255, 9big3850 Batch-3850, 9tcp38000 Big-Batch, 9c64 Base64-CI).
    let (id64, nonce64) = next_nonce();
    let (id8, nonce8) = next_nonce();
    let (idbig, noncebig) = next_nonce();
    let (idtcp, noncetcp) = next_nonce();

    let b64_pkt = build_probe64_qname(&domain, &nonce64).ok().and_then(|q| {
        encode_query(&QueryParams {
            id: id64,
            qname: &q,
            qtype: RR_TXT,
            qclass: CLASS_IN,
            rd: true,
            cd: false,
            qdcount: 1,
            is_query: true,
        })
        .ok()
    });
    let r8_probe = build_probe_9r8_labels(&domain, &nonce8)
        .ok()
        .and_then(|(labels, expected)| {
            encode_query_raw(
                id8,
                &labels,
                RR_TXT,
                CLASS_IN,
                true,
                false,
                EDNS_UDP_PAYLOAD_LARGE,
            )
            .ok()
            .map(|pkt| (pkt, expected))
        });
    let big_qname = format!("9big3850.{}.{}.", noncebig, domain);
    let big_pkt = encode_query_with_edns(
        &QueryParams {
            id: idbig,
            qname: &big_qname,
            qtype: RR_TXT,
            qclass: CLASS_IN,
            rd: true,
            cd: false,
            qdcount: 1,
            is_query: true,
        },
        EDNS_UDP_PAYLOAD_LARGE,
    )
    .ok();
    let tcp_qname = format!("9tcp38000.{}.{}.", noncetcp, domain);
    let tcp_pkt = encode_query_with_edns(
        &QueryParams {
            id: idtcp,
            qname: &tcp_qname,
            qtype: RR_TXT,
            qclass: CLASS_IN,
            rd: true,
            cd: false,
            qdcount: 1,
            is_query: true,
        },
        EDNS_UDP_PAYLOAD_LARGE,
    )
    .ok();

    let (use_base64ci, use_cobs255_raw, use_batch, use_tcp_batch_raw) = {
        let mut got_b64: Option<bool> = if b64_pkt.is_some() { None } else { Some(false) };
        let mut got_r8: Option<bool> = if r8_probe.is_some() {
            None
        } else {
            Some(false)
        };
        let mut got_big: Option<bool> = if big_pkt.is_some() { None } else { Some(false) };
        let mut got_tcp: Option<bool> = if tcp_pkt.is_some() { None } else { Some(false) };

        if let Some(ref p) = b64_pkt {
            let _ = socket.send_to(p, target).await;
        }
        if let Some((ref p, _)) = r8_probe {
            let _ = socket.send_to(p, target).await;
        }
        if let Some(ref p) = big_pkt {
            let _ = socket.send_to(p, target).await;
        }
        if let Some(ref p) = tcp_pkt {
            let _ = socket.send_to(p, target).await;
        }

        let started = Instant::now();
        let deadline = started + Duration::from_millis(PROBE64_TIMEOUT_MS);
        let mut retry_at = Some(started + Duration::from_millis(PROBE64_RETRY_MS));
        let mut buf = vec![0u8; 9216];

        while got_b64.is_none() || got_r8.is_none() || got_big.is_none() || got_tcp.is_none() {
            if shutdown_flag.load(Ordering::SeqCst) {
                break;
            }
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let next_tick = match retry_at {
                Some(r) if r < deadline => r,
                _ => deadline,
            };
            let wait = next_tick.saturating_duration_since(now);
            tokio::select! {
                _ = shutdown_notify.notified() => {
                    if shutdown_flag.load(Ordering::SeqCst) {
                        break;
                    }
                }
                recv = socket.recv_from(&mut buf) => {
                    if let Ok((len, _)) = recv {
                        if len < 12 { continue; }
                        let resp_id = u16::from_be_bytes([buf[0], buf[1]]);
                        if (buf[2] & 0x80) == 0 { continue; }
                        let tc = (buf[2] & 0x02) != 0;
                        let rcode = buf[3] & 0x0F;
                        let payload = if !tc && rcode == 0 {
                            decode_response(&buf[..len])
                        } else {
                            None
                        };
                        if resp_id == id64 && got_b64.is_none() {
                            got_b64 = Some(payload.as_deref() == Some(b"SLIP64OK"));
                        } else if resp_id == id8 && got_r8.is_none() {
                            let ok = match (&payload, &r8_probe) {
                                (Some(pl), Some((_, expected))) => {
                                    pl.len() == 8 + expected.len()
                                        && pl.starts_with(b"SLIP8OK:")
                                        && &pl[8..] == expected.as_slice()
                                }
                                _ => false,
                            };
                            got_r8 = Some(ok);
                        } else if resp_id == idbig && got_big.is_none() {
                            let ok = payload
                                .as_ref()
                                .map(|pl| pl.len() == 3850 && pl.starts_with(b"SLIPBIG:"))
                                .unwrap_or(false);
                            got_big = Some(ok);
                        } else if resp_id == idtcp && got_tcp.is_none() {
                            let ok = payload
                                .as_ref()
                                .map(|pl| {
                                    if let Some(rest) = pl.strip_prefix(b"SLIPTCPOK:") {
                                        std::str::from_utf8(rest)
                                            .ok()
                                            .and_then(|s| s.parse::<usize>().ok())
                                            .map(|n| n >= 30_000)
                                            .unwrap_or(false)
                                    } else {
                                        pl.len() >= 30_000 && pl.starts_with(b"SLIPTCP:")
                                    }
                                })
                                .unwrap_or(false);
                            got_tcp = Some(ok);
                            if ok && got_big != Some(true) {
                                // Passing a 38 KB Big-Batch probe strictly proves 3.85 KB Batch works too.
                                got_big = Some(true);
                            }
                        }
                    }
                }
                _ = tokio::time::sleep(wait) => {
                    if let Some(r) = retry_at {
                        if Instant::now() >= r {
                            retry_at = None;
                            if got_b64.is_none() {
                                if let Some(ref p) = b64_pkt {
                                    let _ = socket.send_to(p, target).await;
                                }
                            }
                            if got_r8.is_none() {
                                if let Some((ref p, _)) = r8_probe {
                                    let _ = socket.send_to(p, target).await;
                                }
                            }
                            if got_big.is_none() {
                                if let Some(ref p) = big_pkt {
                                    let _ = socket.send_to(p, target).await;
                                }
                            }
                            if got_tcp.is_none() {
                                if let Some(ref p) = tcp_pkt {
                                    let _ = socket.send_to(p, target).await;
                                }
                            }
                        }
                    }
                }
            }
        }
        (
            got_b64.unwrap_or(false),
            got_r8.unwrap_or(false),
            got_big.unwrap_or(false),
            got_tcp.unwrap_or(false),
        )
    };
    // COBS-255 prefix '_' activates batch_ok=true on server-v5, so only enable COBS-255 when batch is also supported.
    let use_cobs255 = use_cobs255_raw && use_batch;
    let use_tcp_batch = use_tcp_batch_raw && use_batch && (use_cobs255 || use_base64ci);

    let cc_profile = candidate.cc_profile_override.unwrap_or_else(|| {
        if is_yandex_resolver(&candidate.spec) || rtt_ms >= GENTLE_RTT_THRESHOLD_MS {
            1
        } else {
            0
        }
    });

    tracing::info!(
        "Probe {} -> OK rtt={}ms cobs255={} batch={} tcp_batch={} base64ci={} cc={}",
        candidate.label,
        rtt_ms,
        if use_cobs255 { "yes" } else { "no" },
        if use_batch { "yes" } else { "no" },
        if use_tcp_batch { "yes" } else { "no" },
        if use_base64ci { "yes" } else { "no" },
        cc_profile_name(cc_profile)
    );

    Some(ProbedResolver {
        spec: candidate.spec,
        priority: candidate.priority,
        use_cobs255,
        use_base64ci,
        use_batch,
        use_tcp_batch,
        cc_profile,
        rtt_ms,
    })
}

#[derive(Clone, Copy, Debug)]
struct BurstStats {
    p90_ms: u64,
    loss: usize,
    total: usize,
}

/// Fires `count` parallel 4-label `9probe` queries (`9probe.<50c>.<50c>.<nonce+idx>.<domain>.`)
/// across `specs` round-robin with `timeout_ms` timeout (no retry).
/// Exposes QPS ceilings (e.g. MegaFon 100 QPS) and 4-step QNAME minimization within ~0.35-0.75s.
async fn burst_probe_4label(
    domain: String,
    specs: &[ResolverSpec],
    count: usize,
    timeout_ms: u64,
    shutdown_flag: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
) -> BurstStats {
    if specs.is_empty() || count == 0 {
        return BurstStats {
            p90_ms: timeout_ms,
            loss: count,
            total: count,
        };
    }

    let mut targets = Vec::with_capacity(specs.len());
    for spec in specs {
        if let Some(addr) = resolve_candidate_addr(spec).await {
            targets.push(addr);
        }
    }
    if targets.is_empty() {
        return BurstStats {
            p90_ms: timeout_ms,
            loss: count,
            total: count,
        };
    }

    const PAD50_A: &str = "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklm0";
    const PAD50_B: &str = "0123456789abcdefghijklmnopqrstuvwxyz0123456789abcd";

    let mut handles = Vec::with_capacity(count);
    for idx in 0..count {
        let target = targets[idx % targets.len()];
        let bind_addr = match target {
            SocketAddr::V4(_) => "0.0.0.0:0",
            SocketAddr::V6(_) => "[::]:0",
        };
        let domain = domain.clone();
        let flag = Arc::clone(&shutdown_flag);
        let notify = Arc::clone(&shutdown_notify);
        handles.push(tokio::task::spawn_local(async move {
            let socket = UdpSocket::bind(bind_addr).await.ok()?;
            let (id9, nonce9) = next_nonce();
            let qname9 = format!(
                "9probe.{}.{}.{}{:02x}.{}.",
                PAD50_A, PAD50_B, nonce9, idx, domain
            );
            match send_probe_query(
                &socket, target, &qname9, id9, timeout_ms, timeout_ms, &flag, &notify,
            )
            .await
            {
                ProbeReply::Payload(payload, rtt)
                    if payload.len() >= 850 && payload.starts_with(b"SLIPOK9:") =>
                {
                    Some(rtt)
                }
                _ => None,
            }
        }));
    }

    let mut rtts = Vec::with_capacity(count);
    let mut loss = 0usize;
    for handle in handles {
        match handle.await {
            Ok(Some(rtt)) => rtts.push(rtt),
            _ => loss += 1,
        }
    }
    rtts.sort_unstable();
    let p90_ms = if rtts.is_empty() {
        timeout_ms
    } else {
        // Treat lost packets as timeout_ms samples when computing 90th percentile.
        let p90_rank = (count * 9).div_ceil(10).saturating_sub(1);
        if p90_rank < rtts.len() {
            rtts[p90_rank]
        } else {
            timeout_ms
        }
    };
    BurstStats {
        p90_ms,
        loss,
        total: count,
    }
}

struct TriBucketProbe {
    tcp1253_ok: Vec<ProbedResolver>,
    tcp53_ok: Vec<ProbedResolver>,
    dot_ok: Vec<ProbedResolver>,
    doh_ok: Vec<ProbedResolver>,
    tcp1253_ip_count: usize,
    tcp53_ip_count: usize,
    dot_ip_count: usize,
    doh_ip_count: usize,
    pooled: bool,
    udp53_ok: Vec<ProbedResolver>,
    udp1253_ok: Vec<ProbedResolver>,
    dot_bridges: Vec<DotBridgeHandle>,
    doh_bridges: Vec<DohBridgeHandle>,
    tcp1253_agg: Option<TcpDnsAggregatorHandle>,
    tcp53_agg: Option<TcpDnsAggregatorHandle>,
    dot_agg: Option<DotAggregatorHandle>,
    doh_agg: Option<DohAggregatorHandle>,
}

impl TriBucketProbe {
    fn total_working(&self) -> usize {
        self.tcp1253_ip_count
            + self.tcp53_ip_count
            + self.dot_ip_count
            + self.doh_ip_count
            + self.udp53_ok.len()
            + self.udp1253_ok.len()
    }

    fn best_rtt(&self) -> Option<u64> {
        self.tcp1253_ok
            .iter()
            .chain(self.tcp53_ok.iter())
            .chain(self.dot_ok.iter())
            .chain(self.doh_ok.iter())
            .chain(self.udp53_ok.iter())
            .chain(self.udp1253_ok.iter())
            .map(|r| r.rtt_ms)
            .min()
    }

    fn stop_all_bridges(&mut self) {
        for b in self.dot_bridges.iter_mut() {
            b.stop();
        }
        self.dot_bridges.clear();
        for b in self.doh_bridges.iter_mut() {
            b.stop();
        }
        self.doh_bridges.clear();
        if let Some(mut agg) = self.tcp1253_agg.take() {
            agg.stop();
        }
        if let Some(mut agg) = self.tcp53_agg.take() {
            agg.stop();
        }
        if let Some(mut agg) = self.dot_agg.take() {
            agg.stop();
        }
        if let Some(mut agg) = self.doh_agg.take() {
            agg.stop();
        }
    }
}

fn select_effective_probed(list: &[ProbedResolver]) -> Vec<&ProbedResolver> {
    let full_tcp: Vec<&ProbedResolver> = list
        .iter()
        .filter(|r| r.use_cobs255 && r.use_batch && r.use_tcp_batch)
        .collect();
    if !full_tcp.is_empty() {
        return full_tcp;
    }
    let full: Vec<&ProbedResolver> = list
        .iter()
        .filter(|r| r.use_cobs255 && r.use_batch)
        .collect();
    if !full.is_empty() {
        return full;
    }
    list.iter().collect()
}

fn pooled_dot_doh_counts(pool_size: usize) -> (usize, usize) {
    let dot_n = 4usize.min(pool_size).max(1);
    let rem = pool_size.saturating_sub(dot_n);
    let doh_n = 4usize.min(rem);
    (dot_n, doh_n)
}

/// Auto-derives a companion IPv6 Multi-NS domain (`t.example.com` -> `t2.example.com`) so
/// `tcp_batch` sessions can split load across two independent NS records & server CPU cores.
fn derive_secondary_t2_domain(primary: &str) -> Option<String> {
    let (first, rest) = primary.split_once('.')?;
    if first.eq_ignore_ascii_case("t") && rest.contains('.') {
        Some(format!("t2.{}", rest))
    } else {
        None
    }
}

async fn probe_yandex_tri_bucket(
    domain: &str,
    pure_tls: bool,
    udp_authoritative: bool,
    shutdown_flag: &Arc<AtomicBool>,
    shutdown_notify: &Arc<Notify>,
) -> TriBucketProbe {
    // Phase 1 (v17.3 Pure DoT:853): Probe ONLY DoT:853 (6 IPs) — zero TCP:1253/TCP:53/DoH/UDP traffic
    // so we never trip Yandex's shared per-IP rate-limiter on port 1253.
    // If >= 3/6 DoT IPs respond cleanly, start the 2-slot/IP DoT aggregator and return immediately (`tier1-dot-pure`).
    // Otherwise (e.g. carrier blocked port 853), seamlessly run Phase 2 auto-fallback (TCP:1253 + TCP:53 + lazy UDP/DoH).
    let mut dot_bridges =
        start_yandex_dot_bridges(Arc::clone(shutdown_flag), Arc::clone(shutdown_notify), 1).await;
    let mut dot_candidates = Vec::with_capacity(dot_bridges.len());
    for bridge in &dot_bridges {
        let addr_str = bridge.local_addr.to_string();
        if let Ok(hp) = parse_host_port(&addr_str, bridge.local_addr.port(), AddressKind::Resolver)
        {
            dot_candidates.push(ResolverCandidate {
                label: bridge.label(),
                spec: ResolverSpec {
                    resolver: hp,
                    mode: ResolverMode::Authoritative,
                },
                priority: false,
                cc_profile_override: Some(3),
            });
        }
    }

    let dot_ok = probe_candidates(domain, &dot_candidates, shutdown_flag, shutdown_notify).await;
    let dot_ip_count = dot_ok.len();
    let dot_effective = select_effective_probed(&dot_ok);
    let dot_addr_to_ep: HashMap<String, &'static DotEndpoint> = dot_bridges
        .iter()
        .map(|b| (b.local_addr.to_string(), b.endpoint))
        .collect();
    let working_dot_eps: Vec<&'static DotEndpoint> = dot_effective
        .iter()
        .filter_map(|r| dot_addr_to_ep.get(&resolver_spec_key(&r.spec)).copied())
        .collect();
    for mut bridge in dot_bridges.drain(..) {
        bridge.stop();
    }

    if working_dot_eps.len() >= 3
        && dot_effective.iter().all(|r| r.use_tcp_batch)
        && !shutdown_flag.load(Ordering::SeqCst)
    {
        let mut pooled_dot_ok = Vec::new();
        let dot_agg = if let Some(agg) = start_yandex_dot_aggregator(
            working_dot_eps.clone(),
            Arc::clone(shutdown_flag),
            Arc::clone(shutdown_notify),
            2,
        )
        .await
        {
            let addr_str = agg.local_addr.to_string();
            if let Ok(hp) = parse_host_port(&addr_str, agg.local_addr.port(), AddressKind::Resolver)
            {
                pooled_dot_ok.push(ProbedResolver {
                    spec: ResolverSpec {
                        resolver: hp,
                        mode: ResolverMode::Authoritative,
                    },
                    priority: false,
                    use_cobs255: dot_effective.iter().all(|r| r.use_cobs255),
                    use_base64ci: dot_effective.iter().all(|r| r.use_base64ci),
                    use_batch: dot_effective.iter().all(|r| r.use_batch),
                    use_tcp_batch: dot_effective.iter().all(|r| r.use_tcp_batch),
                    cc_profile: 3,
                    rtt_ms: dot_effective.iter().map(|r| r.rtt_ms).min().unwrap_or(0),
                });
            }
            Some(agg)
        } else {
            None
        };
        if !pooled_dot_ok.is_empty() {
            tracing::info!(
                "Phase 1 Pure DoT:853 succeeded ({}/6 IPs, best_rtt={}ms, tcp_batch={}); skipping TCP:1253/TCP:53/DoH/UDP",
                working_dot_eps.len(),
                pooled_dot_ok[0].rtt_ms,
                pooled_dot_ok[0].use_tcp_batch
            );
            maybe_trim_malloc();
            return TriBucketProbe {
                tcp1253_ok: Vec::new(),
                tcp53_ok: Vec::new(),
                dot_ok: pooled_dot_ok,
                doh_ok: Vec::new(),
                tcp1253_ip_count: 0,
                tcp53_ip_count: 0,
                dot_ip_count,
                doh_ip_count: 0,
                pooled: true,
                udp53_ok: Vec::new(),
                udp1253_ok: Vec::new(),
                dot_bridges: Vec::new(),
                doh_bridges: Vec::new(),
                tcp1253_agg: None,
                tcp53_agg: None,
                dot_agg,
                doh_agg: None,
            };
        }
    }

    if shutdown_flag.load(Ordering::SeqCst) {
        return TriBucketProbe {
            tcp1253_ok: Vec::new(),
            tcp53_ok: Vec::new(),
            dot_ok: Vec::new(),
            doh_ok: Vec::new(),
            tcp1253_ip_count: 0,
            tcp53_ip_count: 0,
            dot_ip_count,
            doh_ip_count: 0,
            pooled: true,
            udp53_ok: Vec::new(),
            udp1253_ok: Vec::new(),
            dot_bridges: Vec::new(),
            doh_bridges: Vec::new(),
            tcp1253_agg: None,
            tcp53_agg: None,
            dot_agg: None,
            doh_agg: None,
        };
    }

    // Phase 2 Auto-Fallback: DoT:853 had < 3 working IPs (e.g. blocked port 853).
    // Probe TCP:1253 + smart TCP:53 parallelism in parallel, with lazy UDP/DoH/TCP:53 fallback.
    tracing::info!(
        "Phase 1 Pure DoT:853 returned {}/6 IPs (< 3); running Phase 2 fallback (TCP:1253 + TCP:53 + lazy UDP/DoH)",
        working_dot_eps.len()
    );
    let mut tcp1253_bridges = start_yandex_tcp_bridges(
        YANDEX_TCP1253_ENDPOINTS,
        Arc::clone(shutdown_flag),
        Arc::clone(shutdown_notify),
        1,
    )
    .await;

    let mut tcp1253_candidates = Vec::with_capacity(tcp1253_bridges.len());
    for bridge in &tcp1253_bridges {
        let addr_str = bridge.local_addr.to_string();
        if let Ok(hp) = parse_host_port(&addr_str, bridge.local_addr.port(), AddressKind::Resolver)
        {
            tcp1253_candidates.push(ResolverCandidate {
                label: bridge.label(),
                spec: ResolverSpec {
                    resolver: hp,
                    mode: ResolverMode::Authoritative,
                },
                priority: false,
                cc_profile_override: Some(4),
            });
        }
    }

    let dt1 = domain.to_string();
    let dt53_par = domain.to_string();
    let ft1 = Arc::clone(shutdown_flag);
    let nt1 = Arc::clone(shutdown_notify);
    let ft53_par = Arc::clone(shutdown_flag);
    let nt53_par = Arc::clone(shutdown_notify);

    let t_tcp1253 = tokio::task::spawn_local(async move {
        probe_candidates(&dt1, &tcp1253_candidates, &ft1, &nt1).await
    });
    let t_tcp53_par = tokio::task::spawn_local(async move {
        probe_tcp53_parallelism(&dt53_par, &ft53_par, &nt53_par).await
    });

    let mut tcp1253_ok = t_tcp1253.await.unwrap_or_default();
    let tcp53_parallel_rtt = t_tcp53_par.await.ok().flatten();
    let mut tcp1253_ip_count = tcp1253_ok.len();

    let tcp1253_addr_to_ep: HashMap<String, &'static TcpDnsEndpoint> = tcp1253_bridges
        .iter()
        .map(|b| (b.local_addr.to_string(), b.endpoint))
        .collect();
    let mut working_tcp1253_eps: Vec<&'static TcpDnsEndpoint> =
        select_effective_probed(&tcp1253_ok)
            .iter()
            .filter_map(|r| tcp1253_addr_to_ep.get(&resolver_spec_key(&r.spec)).copied())
            .collect();

    for mut bridge in tcp1253_bridges.drain(..) {
        bridge.stop();
    }

    // Anti-storm retry on MegaFon CGNAT: if Phase 1 burst (TCP:1253 + DoT + TCP:53 simultaneously)
    // returned 0 IPs, wait 300ms and retry ONLY TCP:1253 (6 IPs) before falling back to UDP/DoH/TCP:53.
    if working_tcp1253_eps.is_empty()
        && working_dot_eps.is_empty()
        && !shutdown_flag.load(Ordering::SeqCst)
    {
        tracing::warn!(
            "Phase 1 TCP:1253 + DoT returned 0 IPs (possible CGNAT burst drop); retrying TCP:1253 alone after 300ms"
        );
        tokio::select! {
            _ = shutdown_notify.notified() => {}
            _ = tokio::time::sleep(Duration::from_millis(300)) => {}
        }
        if !shutdown_flag.load(Ordering::SeqCst) {
            let mut retry_bridges = start_yandex_tcp_bridges(
                YANDEX_TCP1253_ENDPOINTS,
                Arc::clone(shutdown_flag),
                Arc::clone(shutdown_notify),
                1,
            )
            .await;
            let mut retry_candidates = Vec::with_capacity(retry_bridges.len());
            for bridge in &retry_bridges {
                let addr_str = bridge.local_addr.to_string();
                if let Ok(hp) =
                    parse_host_port(&addr_str, bridge.local_addr.port(), AddressKind::Resolver)
                {
                    retry_candidates.push(ResolverCandidate {
                        label: bridge.label(),
                        spec: ResolverSpec {
                            resolver: hp,
                            mode: ResolverMode::Authoritative,
                        },
                        priority: false,
                        cc_profile_override: Some(4),
                    });
                }
            }
            let retry_ok =
                probe_candidates(domain, &retry_candidates, shutdown_flag, shutdown_notify).await;
            let retry_addr_to_ep: HashMap<String, &'static TcpDnsEndpoint> = retry_bridges
                .iter()
                .map(|b| (b.local_addr.to_string(), b.endpoint))
                .collect();
            let retry_eff = select_effective_probed(&retry_ok);
            let retry_eps: Vec<&'static TcpDnsEndpoint> = retry_eff
                .iter()
                .filter_map(|r| retry_addr_to_ep.get(&resolver_spec_key(&r.spec)).copied())
                .collect();
            for mut bridge in retry_bridges.drain(..) {
                bridge.stop();
            }
            if !retry_eps.is_empty() {
                tracing::info!(
                    "Phase 1 TCP:1253 retry recovered {}/6 IPs (best_rtt={}ms)",
                    retry_eps.len(),
                    retry_eff.iter().map(|r| r.rtt_ms).min().unwrap_or(0)
                );
                tcp1253_ip_count = retry_ok.len();
                tcp1253_ok = retry_ok;
                working_tcp1253_eps = retry_eps;
            }
        }
    }

    let tcp1253_effective = select_effective_probed(&tcp1253_ok);
    let tcp1253_best_rtt = tcp1253_effective
        .iter()
        .map(|r| r.rtt_ms)
        .min()
        .unwrap_or(0);

    let tier1_tcp_dot = working_tcp1253_eps.len() >= 2 && working_dot_eps.len() >= 2;
    let mut udp53_ok: Vec<ProbedResolver> = Vec::new();
    let mut udp1253_ok: Vec<ProbedResolver> = Vec::new();
    if !tier1_tcp_dot && !pure_tls && !shutdown_flag.load(Ordering::SeqCst) {
        let empty_seen = HashSet::new();
        let mut udp53_candidates = build_yandex_fallback_candidates(&empty_seen);
        let mut udp1253_candidates =
            build_yandex_candidates_from(FALLBACK_YANDEX_UDP1253, &empty_seen);
        if udp_authoritative {
            for c in udp53_candidates
                .iter_mut()
                .chain(udp1253_candidates.iter_mut())
            {
                c.spec.mode = ResolverMode::Authoritative;
            }
        }
        let d2 = domain.to_string();
        let d3 = domain.to_string();
        let f2 = Arc::clone(shutdown_flag);
        let n2 = Arc::clone(shutdown_notify);
        let f3 = Arc::clone(shutdown_flag);
        let n3 = Arc::clone(shutdown_notify);
        let t_53 = tokio::task::spawn_local(async move {
            probe_candidates(&d2, &udp53_candidates, &f2, &n2).await
        });
        let t_1253 = tokio::task::spawn_local(async move {
            probe_candidates(&d3, &udp1253_candidates, &f3, &n3).await
        });
        udp53_ok = t_53.await.unwrap_or_default();
        udp1253_ok = t_1253.await.unwrap_or_default();
    }

    // Phase 2 (Lazy DoH fallback): Only probe DoH:443 (h2 + rustls) when Tier 1 (TCP:1253 + DoT:853)
    // is NOT available. Saves ~2.5 MB permanent Malloc Small fragmentation at startup.
    let skip_doh = tier1_tcp_dot;
    let mut doh_ip_count = 0usize;
    let mut doh_ok: Vec<ProbedResolver> = Vec::new();
    let mut working_doh_eps: Vec<&'static DohEndpoint> = Vec::new();
    if !skip_doh && !shutdown_flag.load(Ordering::SeqCst) {
        let mut doh_bridges =
            start_yandex_doh_bridges(Arc::clone(shutdown_flag), Arc::clone(shutdown_notify), 1)
                .await;
        let mut doh_candidates = Vec::with_capacity(doh_bridges.len());
        for bridge in &doh_bridges {
            let addr_str = bridge.local_addr.to_string();
            if let Ok(hp) =
                parse_host_port(&addr_str, bridge.local_addr.port(), AddressKind::Resolver)
            {
                doh_candidates.push(ResolverCandidate {
                    label: bridge.label(),
                    spec: ResolverSpec {
                        resolver: hp,
                        mode: ResolverMode::Authoritative,
                    },
                    priority: false,
                    cc_profile_override: Some(2),
                });
            }
        }
        doh_ok = probe_candidates(domain, &doh_candidates, shutdown_flag, shutdown_notify).await;
        doh_ip_count = doh_ok.len();
        let doh_eff = select_effective_probed(&doh_ok);
        let doh_addr_to_ep: HashMap<String, &'static DohEndpoint> = doh_bridges
            .iter()
            .map(|b| (b.local_addr.to_string(), b.endpoint))
            .collect();
        working_doh_eps = doh_eff
            .iter()
            .filter_map(|r| doh_addr_to_ep.get(&resolver_spec_key(&r.spec)).copied())
            .collect();
        for mut bridge in doh_bridges.drain(..) {
            bridge.stop();
        }
    }
    let doh_effective = select_effective_probed(&doh_ok);
    let start_doh = !working_doh_eps.is_empty() && !skip_doh;
    maybe_trim_malloc();

    // Probe plain TCP:53 when either:
    // (a) `probe_tcp53_parallelism` detected true parallel mobile LTE port 53 AND its RTT passes
    //     the Tier-1 RTT gate (<= 185ms and <= 1.35×tcp1253_best_rtt + 25ms) — avoids slow MegaFon
    //     port 53 (267-611ms) while unlocking fast T2 (97ms) and T-Mobile (71ms), OR
    // (b) TCP:1253, DoT:853, AND DoH:443 are all completely blocked (emergency fallback, cc_profile=2, 3 slots/IP).
    let mut tcp53_ip_count = 0usize;
    let mut pooled_tcp53_ok = Vec::new();
    let want_parallel_tcp53 = !shutdown_flag.load(Ordering::SeqCst)
        && match tcp53_parallel_rtt {
            Some(p53_rtt) => {
                let rtt_ok = p53_rtt <= 185
                    && (tcp1253_best_rtt == 0
                        || p53_rtt <= tcp1253_best_rtt.saturating_mul(135) / 100 + 25);
                if !rtt_ok {
                    tracing::info!(
                        "Skipping parallel TCP:53 for Tier 1 (probe_rtt={}ms > gate vs tcp1253_rtt={}ms)",
                        p53_rtt,
                        tcp1253_best_rtt
                    );
                }
                rtt_ok
            }
            None => false,
        };
    let all_higher_tiers_empty =
        working_tcp1253_eps.is_empty() && working_dot_eps.is_empty() && working_doh_eps.is_empty();
    let want_fallback_tcp53 =
        !want_parallel_tcp53 && all_higher_tiers_empty && !shutdown_flag.load(Ordering::SeqCst);
    let tcp53_agg = if want_parallel_tcp53 || want_fallback_tcp53 {
        let probe_cc_profile: u8 = if want_parallel_tcp53 { 4 } else { 2 };
        let mut tcp53_bridges = start_yandex_tcp_bridges(
            YANDEX_TCP53_ENDPOINTS,
            Arc::clone(shutdown_flag),
            Arc::clone(shutdown_notify),
            1,
        )
        .await;
        let mut tcp53_candidates = Vec::with_capacity(tcp53_bridges.len());
        for bridge in &tcp53_bridges {
            let addr_str = bridge.local_addr.to_string();
            if let Ok(hp) =
                parse_host_port(&addr_str, bridge.local_addr.port(), AddressKind::Resolver)
            {
                tcp53_candidates.push(ResolverCandidate {
                    label: bridge.label(),
                    spec: ResolverSpec {
                        resolver: hp,
                        mode: ResolverMode::Authoritative,
                    },
                    priority: false,
                    cc_profile_override: Some(probe_cc_profile),
                });
            }
        }
        let tcp53_ok =
            probe_candidates(domain, &tcp53_candidates, shutdown_flag, shutdown_notify).await;
        tcp53_ip_count = tcp53_ok.len();
        let tcp53_effective = select_effective_probed(&tcp53_ok);
        let tcp53_addr_to_ep: HashMap<String, &'static TcpDnsEndpoint> = tcp53_bridges
            .iter()
            .map(|b| (b.local_addr.to_string(), b.endpoint))
            .collect();
        let working_tcp53_eps: Vec<&'static TcpDnsEndpoint> = tcp53_effective
            .iter()
            .filter_map(|r| tcp53_addr_to_ep.get(&resolver_spec_key(&r.spec)).copied())
            .collect();
        for mut bridge in tcp53_bridges.drain(..) {
            bridge.stop();
        }
        let tcp53_best_rtt = tcp53_effective.iter().map(|r| r.rtt_ms).min().unwrap_or(0);
        let tcp53_use_tcp_batch =
            !tcp53_effective.is_empty() && tcp53_effective.iter().all(|r| r.use_tcp_batch);
        let tier1_tcp53_allowed = want_parallel_tcp53
            && working_tcp53_eps.len() >= 3
            && tcp53_best_rtt <= 185
            && (tcp1253_best_rtt == 0
                || tcp53_best_rtt <= tcp1253_best_rtt.saturating_mul(135) / 100 + 25)
            && tcp53_use_tcp_batch;
        if want_parallel_tcp53 && !tier1_tcp53_allowed {
            tracing::info!(
                "Rejecting parallel TCP:53 from Tier 1 (working={}/6, rtt={}ms vs tcp1253={}ms, tcp_batch={})",
                working_tcp53_eps.len(),
                tcp53_best_rtt,
                tcp1253_best_rtt,
                tcp53_use_tcp_batch
            );
        }
        let use_tcp53_agg = !working_tcp53_eps.is_empty()
            && !shutdown_flag.load(Ordering::SeqCst)
            && (tier1_tcp53_allowed || all_higher_tiers_empty);
        if use_tcp53_agg {
            let tcp53_cc_profile: u8 = if tier1_tcp53_allowed { 4 } else { 2 };
            let tcp53_slots_per_ip: usize = if tier1_tcp53_allowed { 4 } else { 3 };
            if let Some(agg) = start_yandex_tcp_aggregator(
                working_tcp53_eps,
                Arc::clone(shutdown_flag),
                Arc::clone(shutdown_notify),
                tcp53_slots_per_ip,
            )
            .await
            {
                let addr_str = agg.local_addr.to_string();
                if let Ok(hp) =
                    parse_host_port(&addr_str, agg.local_addr.port(), AddressKind::Resolver)
                {
                    pooled_tcp53_ok.push(ProbedResolver {
                        spec: ResolverSpec {
                            resolver: hp,
                            mode: ResolverMode::Authoritative,
                        },
                        priority: false,
                        use_cobs255: tcp53_effective.iter().all(|r| r.use_cobs255),
                        use_base64ci: tcp53_effective.iter().all(|r| r.use_base64ci),
                        use_batch: tcp53_effective.iter().all(|r| r.use_batch),
                        use_tcp_batch: tcp53_use_tcp_batch,
                        cc_profile: tcp53_cc_profile,
                        rtt_ms: tcp53_best_rtt,
                    });
                }
                Some(agg)
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let mut pooled_tcp1253_ok = Vec::new();
    let tcp1253_agg = if !working_tcp1253_eps.is_empty() && !shutdown_flag.load(Ordering::SeqCst) {
        if let Some(agg) = start_yandex_tcp_aggregator(
            working_tcp1253_eps,
            Arc::clone(shutdown_flag),
            Arc::clone(shutdown_notify),
            4,
        )
        .await
        {
            let addr_str = agg.local_addr.to_string();
            if let Ok(hp) = parse_host_port(&addr_str, agg.local_addr.port(), AddressKind::Resolver)
            {
                pooled_tcp1253_ok.push(ProbedResolver {
                    spec: ResolverSpec {
                        resolver: hp,
                        mode: ResolverMode::Authoritative,
                    },
                    priority: false,
                    use_cobs255: tcp1253_effective.iter().all(|r| r.use_cobs255),
                    use_base64ci: tcp1253_effective.iter().all(|r| r.use_base64ci),
                    use_batch: tcp1253_effective.iter().all(|r| r.use_batch),
                    use_tcp_batch: tcp1253_effective.iter().all(|r| r.use_tcp_batch),
                    cc_profile: 4,
                    rtt_ms: tcp1253_effective
                        .iter()
                        .map(|r| r.rtt_ms)
                        .min()
                        .unwrap_or(0),
                });
            }
            Some(agg)
        } else {
            None
        }
    } else {
        None
    };

    let mut pooled_dot_ok = Vec::new();
    let dot_agg = if !working_dot_eps.is_empty() && !shutdown_flag.load(Ordering::SeqCst) {
        if let Some(agg) = start_yandex_dot_aggregator(
            working_dot_eps,
            Arc::clone(shutdown_flag),
            Arc::clone(shutdown_notify),
            2,
        )
        .await
        {
            let addr_str = agg.local_addr.to_string();
            if let Ok(hp) = parse_host_port(&addr_str, agg.local_addr.port(), AddressKind::Resolver)
            {
                pooled_dot_ok.push(ProbedResolver {
                    spec: ResolverSpec {
                        resolver: hp,
                        mode: ResolverMode::Authoritative,
                    },
                    priority: false,
                    use_cobs255: dot_effective.iter().all(|r| r.use_cobs255),
                    use_base64ci: dot_effective.iter().all(|r| r.use_base64ci),
                    use_batch: dot_effective.iter().all(|r| r.use_batch),
                    use_tcp_batch: dot_effective.iter().all(|r| r.use_tcp_batch),
                    cc_profile: 3,
                    rtt_ms: dot_effective.iter().map(|r| r.rtt_ms).min().unwrap_or(0),
                });
            }
            Some(agg)
        } else {
            None
        }
    } else {
        None
    };

    let mut pooled_doh_ok = Vec::new();
    let doh_agg = if start_doh && !shutdown_flag.load(Ordering::SeqCst) {
        if let Some(agg) = start_yandex_doh_aggregator(
            working_doh_eps,
            Arc::clone(shutdown_flag),
            Arc::clone(shutdown_notify),
            4,
        )
        .await
        {
            let addr_str = agg.local_addr.to_string();
            if let Ok(hp) = parse_host_port(&addr_str, agg.local_addr.port(), AddressKind::Resolver)
            {
                pooled_doh_ok.push(ProbedResolver {
                    spec: ResolverSpec {
                        resolver: hp,
                        mode: ResolverMode::Authoritative,
                    },
                    priority: false,
                    use_cobs255: doh_effective.iter().all(|r| r.use_cobs255),
                    use_base64ci: doh_effective.iter().all(|r| r.use_base64ci),
                    use_batch: doh_effective.iter().all(|r| r.use_batch),
                    use_tcp_batch: doh_effective.iter().all(|r| r.use_tcp_batch),
                    cc_profile: 2,
                    rtt_ms: doh_effective.iter().map(|r| r.rtt_ms).min().unwrap_or(0),
                });
            }
            Some(agg)
        } else {
            None
        }
    } else {
        None
    };

    TriBucketProbe {
        tcp1253_ok: pooled_tcp1253_ok,
        tcp53_ok: pooled_tcp53_ok,
        dot_ok: pooled_dot_ok,
        doh_ok: pooled_doh_ok,
        tcp1253_ip_count,
        tcp53_ip_count,
        dot_ip_count,
        doh_ip_count,
        pooled: true,
        udp53_ok,
        udp1253_ok,
        dot_bridges: Vec::new(),
        doh_bridges: Vec::new(),
        tcp1253_agg,
        tcp53_agg,
        dot_agg,
        doh_agg,
    }
}

/// Builds Smart-Tier Yandex session plans:
/// - Tier 1 (TCP:1253 + DoT:853 work): 4×TCP:1253 + 4×DoT:853 (8 sessions, 0 DoH -> saves ~8-10MB RAM!).
/// - Tier 2 (TCP:1253 + DoH:443, DoT blocked): 4×TCP:1253 + 4×DoH:443 (or 6×TCP:1253 alone).
/// - Tier 3 (plain TCP:1253 blocked — strict Wi-Fi): 4×DoT + 4×DoH (v15 fallback + 42KB Big-Batch).
/// - Tier 4a (TCP:1253/DoT/DoH blocked, TCP:53 works): up to 6×TCP:53.
/// - Tier 4b (all TCP/TLS blocked): UDP:53 + UDP:1253 fallback (6..12 sessions).
fn build_tri_bucket_session_plans(
    tri: &TriBucketProbe,
    pool_size: usize,
) -> Vec<Vec<ProbedResolver>> {
    let tcp1253_ok = &tri.tcp1253_ok;
    let tcp53_ok = &tri.tcp53_ok;
    let dot_ok = &tri.dot_ok;
    let doh_ok = &tri.doh_ok;
    let udp53_ok = &tri.udp53_ok;
    let udp1253_ok = &tri.udp1253_ok;

    let mut tcp1253_sessions: Vec<ProbedResolver> = Vec::new();
    let mut tcp53_sessions: Vec<ProbedResolver> = Vec::new();
    let mut dot_sessions: Vec<ProbedResolver> = Vec::new();
    let mut doh_sessions: Vec<ProbedResolver> = Vec::new();
    let mut udp53_sessions: Vec<ProbedResolver> = Vec::new();
    let mut udp1253_sessions: Vec<ProbedResolver> = Vec::new();

    let tier_label: &'static str;
    let mut plans: Vec<Vec<ProbedResolver>> = Vec::new();
    let tcp53_is_parallel = !tcp53_ok.is_empty() && tcp53_ok[0].cc_profile == 4;

    if !dot_ok.is_empty() && tcp1253_ok.is_empty() && doh_ok.is_empty() && tri.dot_ip_count >= 3 {
        // Tier 1 (Pure DoT:853, v17.3): 2 always-active non-standby DoT sessions (1×t IPv4 + 1×t2 IPv6)
        // over 6-IP × 2-slot aggregator (zero TCP:1253 -> 48.7 Mbps DL, 0 drop_full, 10–12.6 MB PEAK RAM).
        tier_label = "tier1-dot-pure";
        let target = pool_size.clamp(1, 2);
        for _ in 0..target {
            dot_sessions.push(dot_ok[0].clone());
            plans.push(vec![dot_ok[0].clone()]);
        }
    } else if !tcp1253_ok.is_empty() && tcp53_is_parallel && !dot_ok.is_empty() {
        // Tier 1 (fast parallel mobile LTE port 53): 3×TCP:1253 + 3×TCP:53 + 2×DoT:853 = 8 sessions.
        // Put the lower-RTT TCP channel on BOTH always-active slots idx 0..1 (1×IPv4 t + 1×IPv6 t2),
        // then emit paired chunks so every transport stays balanced 50/50 across IPv4/IPv6 NS.
        tier_label = "tier1-tcp1253+tcp53+dot";
        let target = pool_size.clamp(3, 8);
        let dot_n = if target >= 5 { 2 } else { 1 };
        let rem = target.saturating_sub(dot_n);
        let t1253_n = rem.div_ceil(2);
        let t53_n = rem.saturating_sub(t1253_n);
        for _ in 0..t1253_n {
            tcp1253_sessions.push(tcp1253_ok[0].clone());
        }
        for _ in 0..t53_n {
            tcp53_sessions.push(tcp53_ok[0].clone());
        }
        for _ in 0..dot_n {
            dot_sessions.push(dot_ok[0].clone());
        }
        let tcp53_faster = tcp53_ok[0].rtt_ms > 0
            && (tcp1253_ok[0].rtt_ms == 0 || tcp53_ok[0].rtt_ms < tcp1253_ok[0].rtt_ms);
        let (mut it_fast, mut it_slow) = if tcp53_faster {
            (
                tcp53_sessions.iter().cloned(),
                tcp1253_sessions.iter().cloned(),
            )
        } else {
            (
                tcp1253_sessions.iter().cloned(),
                tcp53_sessions.iter().cloned(),
            )
        };
        let mut it_dot = dot_sessions.iter().cloned();
        // Always-active slots idx 0..1: fastest channel (idx 0 = t IPv4, idx 1 = t2 IPv6).
        for _ in 0..2 {
            if let Some(r) = it_fast.next() {
                plans.push(vec![r]);
            }
        }
        // Remaining slots in pairs (slow×2, dot×2, then interleave remainder) for 50/50 t/t2 balance.
        for _ in 0..2 {
            if let Some(r) = it_slow.next() {
                plans.push(vec![r]);
            }
        }
        for _ in 0..2 {
            if let Some(r) = it_dot.next() {
                plans.push(vec![r]);
            }
        }
        loop {
            let a = it_fast.next();
            let b = it_slow.next();
            let c = it_dot.next();
            if a.is_none() && b.is_none() && c.is_none() {
                break;
            }
            if let Some(r) = a {
                plans.push(vec![r]);
            }
            if let Some(r) = b {
                plans.push(vec![r]);
            }
            if let Some(r) = c {
                plans.push(vec![r]);
            }
        }
    } else if !tcp1253_ok.is_empty() && tcp53_is_parallel {
        // Tier 1 (fast parallel mobile LTE port 53, DoT blocked): 4×TCP:1253 + 4×TCP:53 = 8 sessions (zero TLS).
        // Put the lower-RTT channel on idx 0..1 (1×IPv4 t + 1×IPv6 t2), then alternate pairs.
        tier_label = "tier1-tcp1253+tcp53";
        let target = pool_size.clamp(2, 8);
        let t1253_n = target.div_ceil(2);
        let t53_n = target.saturating_sub(t1253_n);
        for _ in 0..t1253_n {
            tcp1253_sessions.push(tcp1253_ok[0].clone());
        }
        for _ in 0..t53_n {
            tcp53_sessions.push(tcp53_ok[0].clone());
        }
        let tcp53_faster = tcp53_ok[0].rtt_ms > 0
            && (tcp1253_ok[0].rtt_ms == 0 || tcp53_ok[0].rtt_ms < tcp1253_ok[0].rtt_ms);
        let (mut it_fast, mut it_slow) = if tcp53_faster {
            (
                tcp53_sessions.iter().cloned(),
                tcp1253_sessions.iter().cloned(),
            )
        } else {
            (
                tcp1253_sessions.iter().cloned(),
                tcp53_sessions.iter().cloned(),
            )
        };
        loop {
            let mut pushed = false;
            for _ in 0..2 {
                if let Some(r) = it_fast.next() {
                    plans.push(vec![r]);
                    pushed = true;
                }
            }
            for _ in 0..2 {
                if let Some(r) = it_slow.next() {
                    plans.push(vec![r]);
                    pushed = true;
                }
            }
            if !pushed {
                break;
            }
        }
    } else if !tcp1253_ok.is_empty() && !dot_ok.is_empty() {
        // Tier 1: 4×TCP:1253 (4 slots/IP) + 2×DoT:853 (2 slots/IP) = 6 sessions, 0 DoH.
        // Order: [TCP1253 (0:t), TCP1253 (1:t2), DoT (2:t), DoT (3:t2), TCP1253 (4:t), TCP1253 (5:t2)]
        // so BOTH always-active non-standby slots idx 0..1 run on fastest TCP:1253 (1×IPv4 + 1×IPv6),
        // 4-stream Upload splits across BOTH independent ports (TCP:1253 + DoT:853), and both transports
        // stay evenly balanced 50/50 across IPv4/IPv6 NS.
        tier_label = "tier1-tcp1253+dot";
        let target = pool_size.clamp(2, 6);
        let dot_n = if target >= 4 { 2 } else { 1 };
        let t1253_n = target.saturating_sub(dot_n);
        for _ in 0..t1253_n {
            tcp1253_sessions.push(tcp1253_ok[0].clone());
        }
        for _ in 0..dot_n {
            dot_sessions.push(dot_ok[0].clone());
        }
        let mut it_a = tcp1253_sessions.iter().cloned();
        let mut it_b = dot_sessions.iter().cloned();
        for _ in 0..2 {
            if let Some(r) = it_a.next() {
                plans.push(vec![r]);
            }
        }
        for _ in 0..2 {
            if let Some(r) = it_b.next() {
                plans.push(vec![r]);
            }
        }
        loop {
            let a = it_a.next();
            let b = it_b.next();
            if a.is_none() && b.is_none() {
                break;
            }
            if let Some(r) = a {
                plans.push(vec![r]);
            }
            if let Some(r) = b {
                plans.push(vec![r]);
            }
        }
    } else if !tcp1253_ok.is_empty() {
        // Tier 1 pure TCP:1253 (zero TLS/rustls -> lowest RAM & fastest RTT),
        // or Tier 2 TCP:1253 + DoH:443 if <3 TCP:1253 IPs and DoT blocked.
        tier_label = if !doh_ok.is_empty() {
            "tier2-tcp1253+doh"
        } else {
            "tier1-tcp1253"
        };
        if !doh_ok.is_empty() {
            let target = pool_size.clamp(2, 8);
            let t1253_n = target.div_ceil(2);
            let doh_n = target.saturating_sub(t1253_n);
            for _ in 0..t1253_n {
                tcp1253_sessions.push(tcp1253_ok[0].clone());
            }
            for _ in 0..doh_n {
                doh_sessions.push(doh_ok[0].clone());
            }
            let mut it_a = tcp1253_sessions.iter().cloned();
            let mut it_b = doh_sessions.iter().cloned();
            loop {
                let a = it_a.next();
                let b = it_b.next();
                if a.is_none() && b.is_none() {
                    break;
                }
                if let Some(r) = a {
                    plans.push(vec![r]);
                }
                if let Some(r) = b {
                    plans.push(vec![r]);
                }
            }
        } else {
            let t1253_n = pool_size.clamp(1, 8);
            for _ in 0..t1253_n {
                tcp1253_sessions.push(tcp1253_ok[0].clone());
                plans.push(vec![tcp1253_ok[0].clone()]);
            }
        }
    } else if !dot_ok.is_empty() || !doh_ok.is_empty() {
        // Tier 3: Plain TCP:1253 blocked -> pooled DoT + DoH (with 42KB Big-Batch if probed).
        tier_label = "tier3-dot+doh";
        if !dot_ok.is_empty() && !doh_ok.is_empty() {
            let (dot_count, doh_count) = pooled_dot_doh_counts(pool_size);
            for _ in 0..dot_count {
                dot_sessions.push(dot_ok[0].clone());
            }
            for _ in 0..doh_count {
                doh_sessions.push(doh_ok[0].clone());
            }
        } else if !dot_ok.is_empty() {
            let dot_count = pool_size.clamp(1, 4);
            for _ in 0..dot_count {
                dot_sessions.push(dot_ok[0].clone());
            }
            if tri.dot_ip_count < 4 {
                let rem = pool_size.saturating_sub(dot_sessions.len());
                let u53 = (rem / 2).min(udp53_ok.len()).min(4);
                let u1253 = rem.saturating_sub(u53).min(udp1253_ok.len()).min(4);
                for r in udp53_ok.iter().take(u53) {
                    udp53_sessions.push(r.clone());
                }
                for r in udp1253_ok.iter().take(u1253) {
                    udp1253_sessions.push(r.clone());
                }
            }
        } else {
            let doh_count = pool_size.clamp(1, 4);
            for _ in 0..doh_count {
                doh_sessions.push(doh_ok[0].clone());
            }
            if tri.doh_ip_count < 4 {
                let rem = pool_size.saturating_sub(doh_sessions.len());
                let u53 = (rem / 2).min(udp53_ok.len()).min(4);
                let u1253 = rem.saturating_sub(u53).min(udp1253_ok.len()).min(4);
                for r in udp53_ok.iter().take(u53) {
                    udp53_sessions.push(r.clone());
                }
                for r in udp1253_ok.iter().take(u1253) {
                    udp1253_sessions.push(r.clone());
                }
            }
        }
        let mut dot_iter = dot_sessions.iter().cloned();
        let mut doh_iter = doh_sessions.iter().cloned();
        loop {
            let a = dot_iter.next();
            let b = doh_iter.next();
            if a.is_none() && b.is_none() {
                break;
            }
            if let Some(r) = a {
                plans.push(vec![r]);
            }
            if let Some(r) = b {
                plans.push(vec![r]);
            }
        }
        for r in &udp53_sessions {
            plans.push(vec![r.clone()]);
        }
        for r in &udp1253_sessions {
            plans.push(vec![r.clone()]);
        }
    } else if !tcp53_ok.is_empty() {
        // Tier 4a: TCP:1253, DoT:853, DoH:443 all blocked -> plain TCP:53 fallback.
        tier_label = "tier4a-tcp53";
        let t53_n = pool_size.clamp(1, 6);
        for _ in 0..t53_n {
            tcp53_sessions.push(tcp53_ok[0].clone());
            plans.push(vec![tcp53_ok[0].clone()]);
        }
    } else {
        // Tier 4b: All TCP/TLS blocked -> UDP:53 + UDP:1253 fallback (6..12 sessions).
        tier_label = "tier4b-udp";
        let total_udp = udp53_ok.len() + udp1253_ok.len();
        let cap = total_udp.clamp(GENTLE_YANDEX_MIN_SESSIONS, GENTLE_YANDEX_MAX_SESSIONS);
        let target = pool_size.min(cap);
        let mut u53_i = 0usize;
        let mut u1253_i = 0usize;
        while udp53_sessions.len() + udp1253_sessions.len() < target {
            let mut added = false;
            if !udp53_ok.is_empty() && udp53_sessions.len() + udp1253_sessions.len() < target {
                udp53_sessions.push(udp53_ok[u53_i % udp53_ok.len()].clone());
                u53_i += 1;
                added = true;
            }
            if !udp1253_ok.is_empty() && udp53_sessions.len() + udp1253_sessions.len() < target {
                udp1253_sessions.push(udp1253_ok[u1253_i % udp1253_ok.len()].clone());
                u1253_i += 1;
                added = true;
            }
            if !added {
                break;
            }
        }
        for r in &udp53_sessions {
            plans.push(vec![r.clone()]);
        }
        for r in &udp1253_sessions {
            plans.push(vec![r.clone()]);
        }
    }

    let best_tcp1253_rtt = tcp1253_ok.first().map(|r| r.rtt_ms).unwrap_or(0);
    let best_tcp53_rtt = tcp53_ok.first().map(|r| r.rtt_ms).unwrap_or(0);
    let best_dot_rtt = dot_ok.first().map(|r| r.rtt_ms).unwrap_or(0);
    let best_doh_rtt = doh_ok.first().map(|r| r.rtt_ms).unwrap_or(0);
    tracing::info!(
        "Hybrid Yandex ready (tier={}, mode={}): tcp1253={}/6 ({}ms), tcp53={}/6 ({}ms), dot={}/6 ({}ms), doh={}/6 ({}ms), udp53={}/6, udp1253={}/6 -> sessions: tcp1253={}, tcp53={}, dot={}, doh={}, udp53={}, udp1253={} (total={})",
        tier_label,
        if tri.pooled { "pooled" } else { "per-ip" },
        tri.tcp1253_ip_count,
        best_tcp1253_rtt,
        tri.tcp53_ip_count,
        best_tcp53_rtt,
        tri.dot_ip_count,
        best_dot_rtt,
        tri.doh_ip_count,
        best_doh_rtt,
        udp53_ok.len(),
        udp1253_ok.len(),
        tcp1253_sessions.len(),
        tcp53_sessions.len(),
        dot_sessions.len(),
        doh_sessions.len(),
        udp53_sessions.len(),
        udp1253_sessions.len(),
        plans.len()
    );
    plans
}

async fn probe_candidates(
    domain: &str,
    candidates: &[ResolverCandidate],
    shutdown_flag: &Arc<AtomicBool>,
    shutdown_notify: &Arc<Notify>,
) -> Vec<ProbedResolver> {
    let mut handles = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let domain = domain.to_string();
        let candidate = candidate.clone();
        let flag = Arc::clone(shutdown_flag);
        let notify = Arc::clone(shutdown_notify);
        handles.push(tokio::task::spawn_local(async move {
            probe_single_candidate(domain, candidate, flag, notify).await
        }));
    }
    let mut healthy = Vec::new();
    for handle in handles {
        if let Ok(Some(res)) = handle.await {
            healthy.push(res);
        }
    }
    healthy.sort_by_key(|r| r.rtt_ms);
    healthy
}

/// Assigns resolvers per session:
/// - Default (`multipath == false`): 1 clean resolver per session (~75% priority carrier DNS,
///   ~25% fallback resolvers) to avoid anycast multipath `stateless_reset`.
/// - Experimental (`multipath == true`): up to 2 distinct resolvers per session (preferring
///   2 unicast carrier DNS servers when `priority.len() >= 2`).
fn resolvers_for_session(
    priority: &[ProbedResolver],
    regular: &[ProbedResolver],
    session_index: usize,
    multipath: bool,
) -> Vec<ProbedResolver> {
    if multipath {
        if priority.len() >= 2 {
            let n = priority.len();
            return vec![
                priority[session_index % n].clone(),
                priority[(session_index + 1) % n].clone(),
            ];
        }
        if !priority.is_empty() && !regular.is_empty() {
            return vec![
                priority[session_index % priority.len()].clone(),
                regular[session_index % regular.len()].clone(),
            ];
        }
        if regular.len() >= 2 {
            let n = regular.len();
            return vec![
                regular[session_index % n].clone(),
                regular[(session_index + 1) % n].clone(),
            ];
        }
    }

    if !priority.is_empty() && !regular.is_empty() {
        if session_index % 4 == 3 {
            return vec![regular[(session_index / 4) % regular.len()].clone()];
        } else {
            let p_idx = session_index - (session_index / 4);
            return vec![priority[p_idx % priority.len()].clone()];
        }
    }

    let pool = if !priority.is_empty() {
        priority
    } else {
        regular
    };
    vec![pool[session_index % pool.len()].clone()]
}

fn start_inner(request: StartRequest) -> Result<(u64, Vec<u16>), String> {
    let domain =
        normalize_domain(&request.domain).map_err(|err| format!("Invalid domain: {}", err))?;

    let mut secondary_candidate: Option<String> = None;
    for raw_extra in &request.domains {
        let trimmed = raw_extra.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(norm) = normalize_domain(trimmed) {
            if !norm.eq_ignore_ascii_case(&domain) {
                secondary_candidate = Some(norm);
                break;
            }
        }
    }
    if secondary_candidate.is_none() {
        secondary_candidate = derive_secondary_t2_domain(&domain);
    }

    let mut candidates = Vec::new();
    let mut seen_addrs = HashSet::new();
    let mut any_authoritative = false;
    for item in &request.resolvers {
        let trimmed = item.address.trim();
        if trimmed.is_empty() {
            continue;
        }
        let hp = parse_host_port(trimmed, 53, AddressKind::Resolver)
            .map_err(|err| format!("Invalid resolver '{}': {}", trimmed, err))?;
        let key = format!("{}:{}", hp.host, hp.port);
        if !seen_addrs.insert(key.clone()) {
            continue;
        }
        if item.authoritative {
            any_authoritative = true;
        }
        let spec = ResolverSpec {
            resolver: hp,
            mode: if item.authoritative {
                ResolverMode::Authoritative
            } else {
                ResolverMode::Recursive
            },
        };
        candidates.push(ResolverCandidate {
            label: key,
            spec,
            priority: item.priority,
            cc_profile_override: None,
        });
    }
    let force_doh = request.doh;
    if candidates.is_empty() && !force_doh {
        return Err("At least one DNS resolver is required".to_string());
    }

    let pool_size = request.pool_size.clamp(1, 24);
    let multipath = request.multipath;
    let battery_saver = request.battery_saver;
    let standby_idle_secs = request.standby_idle_secs;
    let cc = request
        .congestion_control
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s == "bbr" || s == "dcubic" || s == "cubic");

    let cert = request
        .cert_pem
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let listen_host = if request.listen_host.trim().is_empty() {
        "127.0.0.1".to_string()
    } else {
        request.listen_host.trim().to_string()
    };
    let listen_port = if pool_size > 1 {
        0
    } else {
        request.listen_port
    };
    let keep_alive_ms = request.keep_alive_ms as usize;

    ensure_logging(request.log_path);

    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let shutdown_notify = Arc::new(Notify::new());
    let running = Arc::new(AtomicBool::new(true));

    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<u16, String>>();

    let thread_flag = Arc::clone(&shutdown_flag);
    let thread_notify = Arc::clone(&shutdown_notify);
    let thread_running = Arc::clone(&running);

    let join = std::thread::Builder::new()
        .name("vitrum-slipstream".to_string())
        .stack_size(1024 * 1024)
        .spawn(move || {
            let runtime = match Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    let _ = ready_tx.send(Err(format!("Tokio runtime error: {}", err)));
                    thread_running.store(false, Ordering::SeqCst);
                    return;
                }
            };

            let local = LocalSet::new();
            runtime.block_on(local.run_until(async move {
                let mut active_dot_bridges: Vec<DotBridgeHandle> = Vec::new();
                let mut active_doh_bridges: Vec<DohBridgeHandle> = Vec::new();
                let mut active_tcp1253_agg: Option<TcpDnsAggregatorHandle> = None;
                let mut active_tcp53_agg: Option<TcpDnsAggregatorHandle> = None;
                let mut active_dot_agg: Option<DotAggregatorHandle> = None;
                let mut active_doh_agg: Option<DohAggregatorHandle> = None;
                let mut custom_session_plans: Option<Vec<Vec<ProbedResolver>>> = None;
                let mut extra_fallbacks: Vec<ProbedResolver> = Vec::new();
                let mut healthy: Vec<ProbedResolver> = Vec::new();
                let force_pure_turbo =
                    std::env::var("SLIPSTREAM_FORCE_PURE_TURBO").ok().as_deref() == Some("1");

                // Boost #3: Auto-detect companion IPv6 Multi-NS (`t2.<rest>`) over DoT 77.88.8.8:853 first
                // (so Pure-DoT Tier 1 never touches port 1253), falling back to 77.88.8.8:1253 only if DoT fails.
                let t2_probe_task = if !force_pure_turbo && !any_authoritative {
                    secondary_candidate.clone().map(|sec| {
                        let f = Arc::clone(&thread_flag);
                        let n = Arc::clone(&thread_notify);
                        tokio::task::spawn_local(async move {
                            if probe_secondary_domain_dot(&sec, &f, &n).await
                                || probe_secondary_domain_tcp1253(&sec, &f, &n).await
                            {
                                Some(sec)
                            } else {
                                None
                            }
                        })
                    })
                } else {
                    None
                };

                if force_doh {
                    let pure_tls = candidates.is_empty();
                    tracing::info!(
                        "Explicit Hybrid mode enabled (pure_tls={}, udp_auth={}); probing Yandex (TCP:1253 + TCP:53 + DoT:853 + DoH:443 + UDP:53/:1253)",
                        pure_tls,
                        any_authoritative
                    );
                    let mut tri = probe_yandex_tri_bucket(
                        &domain,
                        pure_tls,
                        any_authoritative,
                        &thread_flag,
                        &thread_notify,
                    )
                    .await;
                    if thread_flag.load(Ordering::SeqCst) {
                        tri.stop_all_bridges();
                        return;
                    }
                    if tri.total_working() > 0 {
                        let plans = build_tri_bucket_session_plans(&tri, pool_size);
                        healthy.extend(tri.tcp1253_ok);
                        healthy.extend(tri.tcp53_ok);
                        healthy.extend(tri.dot_ok);
                        healthy.extend(tri.doh_ok);
                        healthy.extend(tri.udp53_ok);
                        healthy.extend(tri.udp1253_ok);
                        active_dot_bridges = tri.dot_bridges;
                        active_doh_bridges = tri.doh_bridges;
                        active_tcp1253_agg = tri.tcp1253_agg;
                        active_tcp53_agg = tri.tcp53_agg;
                        active_dot_agg = tri.dot_agg;
                        active_doh_agg = tri.doh_agg;
                        custom_session_plans = Some(plans);
                    } else {
                        tri.stop_all_bridges();
                    }
                } else {
                    // Parallel 9probe + 9r8 + 9big3850 + 9tcp38000 + 9c64 pre-probing.
                    healthy = probe_candidates(
                        &domain,
                        &candidates,
                        &thread_flag,
                        &thread_notify,
                    )
                    .await;
                }

                if thread_flag.load(Ordering::SeqCst) {
                    for b in active_dot_bridges.iter_mut() {
                        b.stop();
                    }
                    for b in active_doh_bridges.iter_mut() {
                        b.stop();
                    }
                    if let Some(mut agg) = active_tcp1253_agg.take() {
                        agg.stop();
                    }
                    if let Some(mut agg) = active_tcp53_agg.take() {
                        agg.stop();
                    }
                    if let Some(mut agg) = active_dot_agg.take() {
                        agg.stop();
                    }
                    if let Some(mut agg) = active_doh_agg.take() {
                        agg.stop();
                    }
                    return;
                }

                // If none of the configured/system resolvers passed 9probe, try Yandex Hybrid fallback.
                if custom_session_plans.is_none() && healthy.is_empty() && !any_authoritative {
                    tracing::warn!(
                        "No configured resolvers passed 9probe; probing Yandex Hybrid (TCP:1253 + TCP:53 + DoT:853 + DoH:443 + UDP:53/:1253)"
                    );
                    let mut tri = probe_yandex_tri_bucket(
                        &domain,
                        false,
                        false,
                        &thread_flag,
                        &thread_notify,
                    )
                    .await;
                    if thread_flag.load(Ordering::SeqCst) {
                        tri.stop_all_bridges();
                        return;
                    }
                    if tri.total_working() > 0 {
                        let plans = build_tri_bucket_session_plans(&tri, pool_size);
                        healthy.extend(tri.tcp1253_ok);
                        healthy.extend(tri.tcp53_ok);
                        healthy.extend(tri.dot_ok);
                        healthy.extend(tri.doh_ok);
                        healthy.extend(tri.udp53_ok);
                        healthy.extend(tri.udp1253_ok);
                        active_dot_bridges = tri.dot_bridges;
                        active_doh_bridges = tri.doh_bridges;
                        active_tcp1253_agg = tri.tcp1253_agg;
                        active_tcp53_agg = tri.tcp53_agg;
                        active_dot_agg = tri.dot_agg;
                        active_doh_agg = tri.doh_agg;
                        custom_session_plans = Some(plans);
                    } else {
                        tri.stop_all_bridges();
                    }
                } else if custom_session_plans.is_none() && !healthy.is_empty() && !any_authoritative {
                    let has_regular = healthy.iter().any(|r| !r.priority);
                    let all_configured_yandex_v4 = healthy.iter().all(|r| is_yandex_resolver(&r.spec))
                        && !healthy.iter().any(|r| is_ipv6_resolver(&r.spec));

                    if !has_regular {
                        // System DNS only (`sysdns=1`, no explicit regular resolvers):
                        // ALWAYS run a 12-packet 4-label burst (750ms) on best_priority to catch
                        // QPS-throttled / QNAME-minimizing resolvers (e.g. MegaFon 100 QPS) in ~0.35s.
                        // Fast Beeline (5000 QPS, 0 minimization) passes 12/12 in ~100-150ms -> stays full Turbo
                        // and NEVER starts DoH bridges (0 MB extra RAM)!
                        let priority_candidates_count = candidates.iter().filter(|c| c.priority).count();
                        let priority_healthy_count = healthy.iter().filter(|r| r.priority).count();
                        let any_priority_failed = priority_healthy_count < priority_candidates_count;
                        let best_priority_opt = healthy
                            .iter()
                            .filter(|r| r.priority)
                            .min_by_key(|r| (!r.use_batch, r.rtt_ms))
                            .cloned();
                        if let Some(best_p) = best_priority_opt {
                            let best_p_rtt = best_p.rtt_ms;
                            let sys_burst = burst_probe_4label(
                                domain.clone(),
                                std::slice::from_ref(&best_p.spec),
                                SYS_BURST_PROBE_COUNT,
                                BURST_PROBE_TIMEOUT_MS,
                                Arc::clone(&thread_flag),
                                Arc::clone(&thread_notify),
                            )
                            .await;
                            tracing::info!(
                                "System DNS 12x 4-label burst ({}): loss={}/{} p90={}ms (base_rtt={}ms, batch={}, cobs255={}, healthy={}/{})",
                                resolver_spec_key(&best_p.spec),
                                sys_burst.loss,
                                sys_burst.total,
                                sys_burst.p90_ms,
                                best_p_rtt,
                                best_p.use_batch,
                                best_p.use_cobs255,
                                priority_healthy_count,
                                priority_candidates_count
                            );

                            let fast_batch_carrier = best_p.use_batch
                                && best_p.use_cobs255
                                && sys_burst.loss == 0
                                && sys_burst.p90_ms < 250;
                            let rtt_limit_ms = if fast_batch_carrier {
                                FAST_BATCH_PRIORITY_RTT_MS
                            } else {
                                SLOW_PRIORITY_YANDEX_PROBE_MS
                            };
                            let secondary_fail_suspect = any_priority_failed
                                && !(fast_batch_carrier && sys_burst.p90_ms < 250);
                            let sys_legacy_only = !best_p.use_batch;
                            let strictly_throttled = sys_burst.loss >= SYS_BURST_BAD_LOSS
                                || sys_burst.p90_ms >= SYS_BURST_BAD_P90_MS
                                || best_p_rtt >= rtt_limit_ms
                                || secondary_fail_suspect;
                            let sys_throttled = strictly_throttled || sys_legacy_only;

                            if !sys_throttled {
                                if fast_batch_carrier {
                                    for r in healthy.iter_mut() {
                                        if r.priority
                                            && r.use_batch
                                            && r.use_cobs255
                                            && r.rtt_ms < FAST_BATCH_PRIORITY_RTT_MS
                                            && !is_yandex_resolver(&r.spec)
                                        {
                                            r.cc_profile = 0;
                                        }
                                    }
                                }
                                tracing::info!(
                                    "Staying in pure Turbo mode (sys_rtt={}ms sys_p90={}ms loss={}/{} batch={} cobs255={})",
                                    best_p_rtt,
                                    sys_burst.p90_ms,
                                    sys_burst.loss,
                                    sys_burst.total,
                                    best_p.use_batch,
                                    best_p.use_cobs255
                                );
                            } else {
                                if sys_legacy_only && !strictly_throttled {
                                    tracing::info!(
                                        "System DNS lacks Batch-3850 (legacy 1-pkt UDP); probing Yandex Hybrid for Big-Batch upgrade"
                                    );
                                } else {
                                    tracing::info!(
                                        "System DNS throttled/slow; probing Yandex Hybrid (DoT:853 primary + TCP/DoH/UDP fallback)"
                                    );
                                }
                                let mut tri = probe_yandex_tri_bucket(
                                    &domain,
                                    false,
                                    false,
                                    &thread_flag,
                                    &thread_notify,
                                )
                                .await;
                                if thread_flag.load(Ordering::SeqCst) {
                                    tri.stop_all_bridges();
                                    return;
                                }
                                if tri.total_working() >= 2 {
                                    let best_y_rtt = tri.best_rtt().unwrap_or(BURST_PROBE_TIMEOUT_MS);
                                    let yandex_burst_specs: Vec<ResolverSpec> =
                                        if !tri.tcp1253_ok.is_empty() || !tri.tcp53_ok.is_empty() {
                                            tri.tcp1253_ok
                                                .iter()
                                                .chain(tri.tcp53_ok.iter())
                                                .take(4)
                                                .map(|r| r.spec.clone())
                                                .collect()
                                        } else if !tri.dot_ok.is_empty() {
                                            tri.dot_ok.iter().take(4).map(|r| r.spec.clone()).collect()
                                        } else if !tri.doh_ok.is_empty() {
                                            tri.doh_ok.iter().take(4).map(|r| r.spec.clone()).collect()
                                        } else {
                                            tri.udp53_ok
                                                .iter()
                                                .chain(tri.udp1253_ok.iter())
                                                .take(4)
                                                .map(|r| r.spec.clone())
                                                .collect()
                                        };
                                    let yandex_burst = burst_probe_4label(
                                        domain.clone(),
                                        &yandex_burst_specs,
                                        YANDEX_BURST_PROBE_COUNT,
                                        BURST_PROBE_TIMEOUT_MS,
                                        Arc::clone(&thread_flag),
                                        Arc::clone(&thread_notify),
                                    )
                                    .await;

                                    let yandex_loss_better = yandex_burst.loss * sys_burst.total
                                        < sys_burst.loss * yandex_burst.total;
                                    let yandex_loss_not_worse = yandex_burst.loss * sys_burst.total
                                        <= sys_burst.loss * yandex_burst.total;
                                    let yandex_p90_better = yandex_loss_not_worse
                                        && yandex_burst
                                            .p90_ms
                                            .saturating_add(YANDEX_BURST_P90_ADVANTAGE_MS)
                                            < sys_burst.p90_ms;
                                    let yandex_rtt_better = yandex_burst.loss <= 1
                                        && best_y_rtt
                                            .saturating_add(YANDEX_PROMOTE_ADVANTAGE_MS)
                                            < best_p_rtt;
                                    let yandex_fast_beats_throttled = (!tri.tcp1253_ok.is_empty()
                                        || !tri.tcp53_ok.is_empty()
                                        || !tri.dot_ok.is_empty()
                                        || !tri.doh_ok.is_empty())
                                        && yandex_burst.loss <= 1;
                                    let yandex_tcp_batch_ready =
                                        tri.dot_ok.iter().any(|r| r.use_tcp_batch)
                                            || tri.tcp1253_ok.iter().any(|r| r.use_tcp_batch)
                                            || tri.tcp53_ok.iter().any(|r| r.use_tcp_batch)
                                            || tri.doh_ok.iter().any(|r| r.use_tcp_batch);
                                    let should_promote = if !strictly_throttled && sys_legacy_only {
                                        yandex_tcp_batch_ready
                                            && yandex_burst.loss <= 1
                                            && best_y_rtt <= 450
                                    } else {
                                        yandex_loss_better
                                            || yandex_p90_better
                                            || yandex_rtt_better
                                            || yandex_fast_beats_throttled
                                    };

                                    if should_promote {
                                        tracing::info!(
                                            "Promoted Yandex Hybrid to primary (tcp1253={}, tcp53={}, dot={}, doh={}, udp53={}, udp1253={}, yandex_rtt={}ms vs sys_rtt={}ms, sys_burst={}/{} loss p90={}ms, yandex_burst={}/{} loss p90={}ms)",
                                            tri.tcp1253_ip_count,
                                            tri.tcp53_ip_count,
                                            tri.dot_ip_count,
                                            tri.doh_ip_count,
                                            tri.udp53_ok.len(),
                                            tri.udp1253_ok.len(),
                                            best_y_rtt,
                                            best_p_rtt,
                                            sys_burst.loss,
                                            sys_burst.total,
                                            sys_burst.p90_ms,
                                            yandex_burst.loss,
                                            yandex_burst.total,
                                            yandex_burst.p90_ms
                                        );
                                        extra_fallbacks.append(&mut healthy);
                                        let plans = build_tri_bucket_session_plans(&tri, pool_size);
                                        healthy.extend(tri.tcp1253_ok);
                                        healthy.extend(tri.tcp53_ok);
                                        healthy.extend(tri.dot_ok);
                                        healthy.extend(tri.doh_ok);
                                        healthy.extend(tri.udp53_ok);
                                        healthy.extend(tri.udp1253_ok);
                                        active_dot_bridges = tri.dot_bridges;
                                        active_doh_bridges = tri.doh_bridges;
                                        active_tcp1253_agg = tri.tcp1253_agg;
                                        active_tcp53_agg = tri.tcp53_agg;
                                        active_dot_agg = tri.dot_agg;
                                        active_doh_agg = tri.doh_agg;
                                        custom_session_plans = Some(plans);
                                    } else {
                                        tracing::info!(
                                            "Keeping priority DNS (sys_rtt={}ms sys_burst={}/{} loss p90={}ms; yandex_rtt={}ms yandex_burst={}/{} loss p90={}ms)",
                                            best_p_rtt,
                                            sys_burst.loss,
                                            sys_burst.total,
                                            sys_burst.p90_ms,
                                            best_y_rtt,
                                            yandex_burst.loss,
                                            yandex_burst.total,
                                            yandex_burst.p90_ms
                                        );
                                        tri.stop_all_bridges();
                                        extra_fallbacks.extend(tri.udp53_ok);
                                        extra_fallbacks.extend(tri.udp1253_ok);
                                    }
                                } else {
                                    tri.stop_all_bridges();
                                    extra_fallbacks.extend(tri.udp53_ok);
                                    extra_fallbacks.extend(tri.udp1253_ok);
                                }
                            }
                        }
                    } else if all_configured_yandex_v4 {
                        // User explicitly configured Yandex IPv4: opportunistically probe Yandex IPv6 in parallel.
                        let yandex_v6_candidates =
                            build_yandex_candidates_from(FALLBACK_YANDEX_IPV6, &seen_addrs);
                        if !yandex_v6_candidates.is_empty() {
                            let v6_healthy = probe_candidates(
                                &domain,
                                &yandex_v6_candidates,
                                &thread_flag,
                                &thread_notify,
                            )
                            .await;
                            if !v6_healthy.is_empty() {
                                tracing::info!(
                                    "Added {} working Yandex IPv6 resolvers to Yandex IPv4 pool",
                                    v6_healthy.len()
                                );
                                healthy.extend(v6_healthy);
                                healthy.sort_by_key(|r| r.rtt_ms);
                            }
                        }
                    }
                }

                if thread_flag.load(Ordering::SeqCst) {
                    for b in active_dot_bridges.iter_mut() {
                        b.stop();
                    }
                    for b in active_doh_bridges.iter_mut() {
                        b.stop();
                    }
                    if let Some(mut agg) = active_tcp1253_agg.take() {
                        agg.stop();
                    }
                    if let Some(mut agg) = active_tcp53_agg.take() {
                        agg.stop();
                    }
                    if let Some(mut agg) = active_dot_agg.take() {
                        agg.stop();
                    }
                    if let Some(mut agg) = active_doh_agg.take() {
                        agg.stop();
                    }
                    return;
                }

                // Final safety fallback: if server doesn't support v4 9probe (or probe timed out),
                // start with all original resolvers in safe Base32 mode.
                if healthy.is_empty() {
                    if candidates.is_empty() {
                        tracing::error!("No working TCP, DoT, DoH, or UDP resolvers available");
                        let _ = ready_tx.send(Err("No working DNS/TCP/DoT/DoH resolvers available".to_string()));
                        return;
                    }
                    tracing::warn!(
                        "No resolvers answered 9probe; falling back to all {} configured resolvers (Base32)",
                        candidates.len()
                    );
                    healthy = candidates
                        .iter()
                        .map(|c| ProbedResolver {
                            spec: c.spec.clone(),
                            priority: c.priority,
                            use_cobs255: false,
                            use_base64ci: false,
                            use_batch: false,
                            use_tcp_batch: false,
                            cc_profile: if is_yandex_resolver(&c.spec) { 1 } else { 0 },
                            rtt_ms: 0,
                        })
                        .collect();
                }

                let mut priority_resolvers: Vec<ProbedResolver> =
                    healthy.iter().filter(|r| r.priority).cloned().collect();
                let regular_resolvers: Vec<ProbedResolver> =
                    healthy.iter().filter(|r| !r.priority).cloned().collect();

                if priority_resolvers.len() >= 2 {
                    let best_p_rtt = priority_resolvers
                        .iter()
                        .map(|r| r.rtt_ms)
                        .min()
                        .unwrap_or(0);
                    let any_batch = priority_resolvers.iter().any(|r| r.use_batch);
                    let max_rtt =
                        (best_p_rtt.saturating_mul(2)).max(best_p_rtt.saturating_add(150));
                    let (good, slow): (Vec<ProbedResolver>, Vec<ProbedResolver>) =
                        priority_resolvers
                            .into_iter()
                            .partition(|r| (!any_batch || r.use_batch) && r.rtt_ms <= max_rtt);
                    if !good.is_empty() && !slow.is_empty() {
                        tracing::info!(
                            "Filtered {} slow/non-batch priority resolver(s) to fallback (kept {}, best_rtt={}ms)",
                            slow.len(),
                            good.len(),
                            best_p_rtt
                        );
                        extra_fallbacks.extend(slow);
                        priority_resolvers = good;
                    } else if !good.is_empty() {
                        priority_resolvers = good;
                    } else {
                        priority_resolvers = slow;
                    }
                }

                let started_on_sysdns_only = custom_session_plans.is_none()
                    && !priority_resolvers.is_empty()
                    && regular_resolvers.is_empty()
                    && !any_authoritative;

                // Build deduplicated fallback pool for dead-session self-healing.
                let mut all_healthy_specs: Vec<ResolverSpec> = Vec::new();
                let mut fb_seen: HashSet<String> = HashSet::new();
                if started_on_sysdns_only {
                    let priority_keys: HashSet<String> = priority_resolvers
                        .iter()
                        .map(|r| resolver_spec_key(&r.spec))
                        .collect();
                    for r in extra_fallbacks.iter() {
                        let key = resolver_spec_key(&r.spec);
                        if !priority_keys.contains(&key) && fb_seen.insert(key) {
                            all_healthy_specs.push(r.spec.clone());
                        }
                    }
                    for addr in FALLBACK_YANDEX_IPV4.iter().chain(FALLBACK_YANDEX_IPV6.iter()) {
                        if let Ok(hp) = parse_host_port(addr, 53, AddressKind::Resolver) {
                            let spec = ResolverSpec {
                                resolver: hp,
                                mode: ResolverMode::Recursive,
                            };
                            let key = resolver_spec_key(&spec);
                            if !priority_keys.contains(&key) && fb_seen.insert(key) {
                                all_healthy_specs.push(spec);
                            }
                        }
                    }
                } else {
                    for r in priority_resolvers
                        .iter()
                        .chain(regular_resolvers.iter())
                        .chain(extra_fallbacks.iter())
                    {
                        if fb_seen.insert(resolver_spec_key(&r.spec)) {
                            all_healthy_specs.push(r.spec.clone());
                        }
                    }
                }

                let session_plans: Vec<Vec<ProbedResolver>> = if let Some(plans) = custom_session_plans {
                    plans
                } else {
                    // Auto-cap active session count on raw UDP to avoid carrier UDP/53 RRL/policer
                    // meltdown and minimize iOS RAM/standby battery. 4 Turbo COBS-255 sessions sustain
                    // 7,200+ QPS upload (5.4+ Mbps) and clean download without overshooting carrier policers.
                    let active_count = priority_resolvers.len() + regular_resolvers.len();
                    let active_all_gentle = active_count > 0
                        && priority_resolvers
                            .iter()
                            .chain(regular_resolvers.iter())
                            .all(|r| r.cc_profile != 0);
                    let active_all_yandex = active_count > 0
                        && priority_resolvers
                            .iter()
                            .chain(regular_resolvers.iter())
                            .all(|r| is_yandex_resolver(&r.spec));
                    let (effective_pool, cap_reason): (usize, Option<&'static str>) =
                        if !any_authoritative && active_all_yandex {
                            let cap = active_count
                                .clamp(GENTLE_YANDEX_MIN_SESSIONS, GENTLE_YANDEX_MAX_SESSIONS);
                            if pool_size > cap {
                                (cap, Some("gentle/yandex"))
                            } else {
                                (pool_size, None)
                            }
                        } else if !any_authoritative && active_all_gentle {
                            if pool_size > GENTLE_SLOW_DNS_MAX_SESSIONS {
                                (GENTLE_SLOW_DNS_MAX_SESSIONS, Some("gentle/slow-dns"))
                            } else {
                                (pool_size, None)
                            }
                        } else if !any_authoritative && started_on_sysdns_only {
                            if pool_size > TURBO_RAW_UDP_MAX_SESSIONS {
                                (TURBO_RAW_UDP_MAX_SESSIONS, Some("turbo/sysdns-udp"))
                            } else {
                                (pool_size, None)
                            }
                        } else {
                            (pool_size, None)
                        };

                    if let Some(reason) = cap_reason {
                        tracing::info!(
                            "effective_sessions={} (capped from {} for {})",
                            effective_pool,
                            pool_size,
                            reason
                        );
                    }

                    (0..effective_pool)
                        .map(|idx| {
                            resolvers_for_session(&priority_resolvers, &regular_resolvers, idx, multipath)
                        })
                        .collect()
                };

                let cobs_sessions = session_plans
                    .iter()
                    .filter(|plan| !plan.is_empty() && plan.iter().all(|r| r.use_cobs255))
                    .count();
                let batch_sessions = session_plans
                    .iter()
                    .filter(|plan| !plan.is_empty() && plan.iter().all(|r| r.use_batch))
                    .count();
                let tcp_batch_sessions = session_plans
                    .iter()
                    .filter(|plan| !plan.is_empty() && plan.iter().all(|r| r.use_tcp_batch))
                    .count();
                let b64_sessions = session_plans
                    .iter()
                    .filter(|plan| !plan.is_empty() && plan.iter().all(|r| r.use_base64ci))
                    .count();
                let turbo_sessions = session_plans
                    .iter()
                    .filter(|plan| plan.iter().all(|r| r.cc_profile == 0))
                    .count();
                let udp_gentle_sessions = session_plans
                    .iter()
                    .filter(|plan| plan.iter().any(|r| r.cc_profile == 1))
                    .count();
                let doh_sessions_cnt = session_plans
                    .iter()
                    .filter(|plan| plan.iter().any(|r| r.cc_profile == 2))
                    .count();
                let dot_sessions_cnt = session_plans
                    .iter()
                    .filter(|plan| plan.iter().any(|r| r.cc_profile == 3))
                    .count();
                let tcp_fast_sessions_cnt = session_plans
                    .iter()
                    .filter(|plan| plan.iter().any(|r| r.cc_profile == 4))
                    .count();
                let cc_mode = if turbo_sessions == session_plans.len() {
                    "turbo"
                } else if turbo_sessions > 0 && tcp_fast_sessions_cnt > 0 {
                    "turbo-plus"
                } else if tcp_fast_sessions_cnt == session_plans.len() {
                    "tcp-fast"
                } else if tcp_fast_sessions_cnt > 0 && dot_sessions_cnt > 0 && doh_sessions_cnt == 0 {
                    "hybrid-tcp-dot"
                } else if tcp_fast_sessions_cnt > 0 {
                    "hybrid-tcp-tls"
                } else if dot_sessions_cnt == session_plans.len() {
                    "dot-fast"
                } else if doh_sessions_cnt == session_plans.len() {
                    "doh-balanced"
                } else if dot_sessions_cnt > 0 && doh_sessions_cnt > 0 {
                    "hybrid-dot-doh"
                } else if udp_gentle_sessions == session_plans.len() {
                    "udp-gentle"
                } else {
                    "tri-bucket"
                };
                tracing::info!(
                    "Starting {} sessions (requested={}, priority={}, fallback={}, cobs255={}/{}, batch={}/{}, tcp_batch={}/{}, base64ci={}/{}, cc_mode={}, turbo={}, tcp_fast={}, udp_gentle={}, doh={}, dot={}, multipath={})",
                    session_plans.len(),
                    pool_size,
                    priority_resolvers.len(),
                    regular_resolvers.len(),
                    cobs_sessions,
                    session_plans.len(),
                    batch_sessions,
                    session_plans.len(),
                    tcp_batch_sessions,
                    session_plans.len(),
                    b64_sessions,
                    session_plans.len(),
                    cc_mode,
                    turbo_sessions,
                    tcp_fast_sessions_cnt,
                    udp_gentle_sessions,
                    doh_sessions_cnt,
                    dot_sessions_cnt,
                    multipath
                );

                let pool_health = if started_on_sysdns_only {
                    let priority_meta: Vec<PriorityResolverMeta> = priority_resolvers
                        .iter()
                        .map(|r| PriorityResolverMeta {
                            key: resolver_spec_key(&r.spec),
                            spec: r.spec.clone(),
                            cc_profile: r.cc_profile,
                            use_base64ci: r.use_base64ci,
                        })
                        .collect();
                    Some(Arc::new(PoolHealth::new(session_plans.len(), priority_meta)))
                } else {
                    None
                };

                let verified_secondary_domain: Option<String> = if let Some(task) = t2_probe_task {
                    if tcp_batch_sessions > 0 && !thread_flag.load(Ordering::SeqCst) {
                        match tokio::time::timeout(Duration::from_millis(600), task).await {
                            Ok(Ok(Some(sec))) => Some(sec),
                            _ => None,
                        }
                    } else {
                        task.abort();
                        None
                    }
                } else {
                    None
                };
                if let Some(ref sec) = verified_secondary_domain {
                    tracing::info!(
                        "Multi-NS IPv6 boost active: primary={} secondary={} (splitting {} tcp_batch sessions across IPv4/IPv6 NS)",
                        domain,
                        sec,
                        tcp_batch_sessions
                    );
                }

                let mut handles = Vec::with_capacity(session_plans.len());
                let mut tcp_batch_split_idx = 0usize;
                for (idx, assigned) in session_plans.into_iter().enumerate() {
                    let listen_host = listen_host.clone();
                    let cc = cc.clone();
                    let cert = cert.clone();
                    let flag = Arc::clone(&thread_flag);
                    let notify = Arc::clone(&thread_notify);
                    let health = pool_health.clone();
                    let tx = ready_tx.clone();
                    let port = if idx == 0 { listen_port } else { 0 };
                    let use_cobs255 = !assigned.is_empty() && assigned.iter().all(|r| r.use_cobs255);
                    let use_base64ci = !assigned.is_empty() && assigned.iter().all(|r| r.use_base64ci);
                    let use_batch = !assigned.is_empty() && assigned.iter().all(|r| r.use_batch);
                    let use_tcp_batch =
                        !assigned.is_empty() && assigned.iter().all(|r| r.use_tcp_batch);
                    let domain = if use_tcp_batch {
                        let pick_secondary = tcp_batch_split_idx % 2 == 1;
                        tcp_batch_split_idx += 1;
                        if pick_secondary {
                            verified_secondary_domain
                                .clone()
                                .unwrap_or_else(|| domain.clone())
                        } else {
                            domain.clone()
                        }
                    } else {
                        domain.clone()
                    };
                    let cc_profile = assigned.first().map(|r| r.cc_profile).unwrap_or(0);
                    let allow_standby = idx >= 2;
                    let assigned_keys: HashSet<String> =
                        assigned.iter().map(|r| resolver_spec_key(&r.spec)).collect();
                    let mut session_fallbacks: Vec<ResolverSpec> = all_healthy_specs
                        .iter()
                        .filter(|spec| !assigned_keys.contains(&resolver_spec_key(spec)))
                        .cloned()
                        .collect();
                    if !session_fallbacks.is_empty() {
                        let shift = idx % session_fallbacks.len();
                        session_fallbacks.rotate_left(shift);
                    }
                    let resolvers: Vec<ResolverSpec> =
                        assigned.into_iter().map(|r| r.spec).collect();
                    handles.push(tokio::task::spawn_local(async move {
                        let config = ClientConfig {
                            tcp_listen_host: &listen_host,
                            tcp_listen_port: port,
                            resolvers: &resolvers,
                            congestion_control: cc.as_deref(),
                            gso: false,
                            domain: &domain,
                            cert: cert.as_deref(),
                            keep_alive_interval: keep_alive_ms,
                            use_base64ci,
                            use_cobs255,
                            use_batch,
                            use_tcp_batch,
                            allow_standby,
                            battery_saver,
                            standby_idle_secs,
                            cc_profile,
                            fallback_resolvers: &session_fallbacks,
                            debug_poll: false,
                            debug_streams: false,
                        };
                        let startup_delay_ms = (idx as u64) * 25;
                        if let Err(err) = run_client_with_health(
                            &config,
                            flag,
                            notify,
                            Some(tx),
                            startup_delay_ms,
                            health,
                        )
                        .await
                        {
                            tracing::error!("Session {} exited with error: {}", idx, err);
                        }
                    }));
                }
                drop(ready_tx);
                for h in handles {
                    let _ = h.await;
                }
                for b in active_dot_bridges.iter_mut() {
                    b.stop();
                }
                for b in active_doh_bridges.iter_mut() {
                    b.stop();
                }
                if let Some(mut agg) = active_tcp1253_agg.take() {
                    agg.stop();
                }
                if let Some(mut agg) = active_tcp53_agg.take() {
                    agg.stop();
                }
                if let Some(mut agg) = active_dot_agg.take() {
                    agg.stop();
                }
                if let Some(mut agg) = active_doh_agg.take() {
                    agg.stop();
                }
            }));
            drop(runtime);
            thread_running.store(false, Ordering::SeqCst);
        })
        .map_err(|err| format!("Failed to spawn slipstream thread: {}", err))?;

    let mut ports = Vec::with_capacity(pool_size);
    let deadline = Instant::now() + Duration::from_secs(14);
    while ports.len() < pool_size {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match ready_rx.recv_timeout(remaining) {
            Ok(Ok(port)) => ports.push(port),
            Ok(Err(err)) => {
                shutdown_flag.store(true, Ordering::SeqCst);
                shutdown_notify.notify_waiters();
                let _ = join.join();
                return Err(err);
            }
            Err(_) => break,
        }
    }

    if ports.is_empty() {
        shutdown_flag.store(true, Ordering::SeqCst);
        shutdown_notify.notify_waiters();
        let _ = join.join();
        return Err("Timed out starting slipstream pool".to_string());
    }

    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut map) = instances().lock() {
        map.insert(
            handle,
            Instance {
                shutdown_flag,
                shutdown_notify,
                running,
                join: Some(join),
            },
        );
    }
    Ok((handle, ports))
}

#[no_mangle]
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "C" fn vitrum_slipstream_start(config_json: *const c_char) -> *mut c_char {
    if config_json.is_null() {
        return to_c_json(StartResponse {
            ok: false,
            handle: None,
            port: None,
            ports: None,
            error: Some("Null config_json".to_string()),
        });
    }
    let text = match unsafe { CStr::from_ptr(config_json) }.to_str() {
        Ok(s) => s,
        Err(_) => {
            return to_c_json(StartResponse {
                ok: false,
                handle: None,
                port: None,
                ports: None,
                error: Some("Invalid UTF-8 in config_json".to_string()),
            });
        }
    };
    let request: StartRequest = match serde_json::from_str(text) {
        Ok(r) => r,
        Err(err) => {
            return to_c_json(StartResponse {
                ok: false,
                handle: None,
                port: None,
                ports: None,
                error: Some(format!("Invalid config JSON: {}", err)),
            });
        }
    };
    match start_inner(request) {
        Ok((handle, ports)) => to_c_json(StartResponse {
            ok: true,
            handle: Some(handle),
            port: ports.first().copied(),
            ports: Some(ports),
            error: None,
        }),
        Err(err) => to_c_json(StartResponse {
            ok: false,
            handle: None,
            port: None,
            ports: None,
            error: Some(err),
        }),
    }
}

#[no_mangle]
pub extern "C" fn vitrum_slipstream_stop(handle: u64) {
    let instance = instances()
        .lock()
        .ok()
        .and_then(|mut map| map.remove(&handle));
    if let Some(mut inst) = instance {
        inst.shutdown_flag.store(true, Ordering::SeqCst);
        inst.shutdown_notify.notify_waiters();
        if let Some(join) = inst.join.take() {
            let _ = join.join();
        }
    }
}

#[no_mangle]
pub extern "C" fn vitrum_slipstream_is_running(handle: u64) -> i32 {
    let running = instances()
        .lock()
        .ok()
        .and_then(|map| map.get(&handle).map(|i| i.running.load(Ordering::SeqCst)))
        .unwrap_or(false);
    if running {
        1
    } else {
        0
    }
}

extern "C" {
    fn vitrum_c_system_dns(out_buf: *mut c_char, out_len: usize) -> i32;
}

#[no_mangle]
pub extern "C" fn vitrum_slipstream_system_dns() -> *mut c_char {
    let mut buf = vec![0u8; 2048];
    let rc = unsafe { vitrum_c_system_dns(buf.as_mut_ptr() as *mut c_char, buf.len()) };
    if rc < 0 {
        return CString::new("[]").unwrap().into_raw();
    }
    let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(0);
    let text = String::from_utf8_lossy(&buf[..nul_pos]).into_owned();
    CString::new(text)
        .unwrap_or_else(|_| CString::new("[]").unwrap())
        .into_raw()
}

#[no_mangle]
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "C" fn vitrum_slipstream_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }
}
