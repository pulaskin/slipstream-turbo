mod doh_bridge;
mod dot_bridge;

use doh_bridge::{
    start_yandex_doh_aggregator, start_yandex_doh_bridges, DohAggregatorHandle, DohBridgeHandle,
    DohEndpoint,
};
use dot_bridge::{
    start_yandex_dot_aggregator, start_yandex_dot_bridges, DotAggregatorHandle, DotBridgeHandle,
    DotEndpoint,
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
const PROBE64_TIMEOUT_MS: u64 = 1500;
const PROBE64_RETRY_MS: u64 = 650;
const GENTLE_RTT_THRESHOLD_MS: u64 = 160;
const SLOW_PRIORITY_YANDEX_PROBE_MS: u64 = 170;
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StartRequest {
    domain: String,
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
    cc_profile: u8,
    rtt_ms: u64,
}

fn cc_profile_name(profile: u8) -> &'static str {
    match profile {
        0 => "turbo",
        1 => "udp-gentle",
        2 => "doh-balanced",
        3 => "dot-fast",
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
            tracing::info!("Probe {} -> SKIP truncated (TC=1, 512B DNS)", candidate.label);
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

    // Stage 2: Parallel 1-RTT capability probes (9r8 COBS-255, 9big3850 Batch-3850, 9c64 Base64-CI).
    let (id64, nonce64) = next_nonce();
    let (id8, nonce8) = next_nonce();
    let (idbig, noncebig) = next_nonce();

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
    let r8_probe = build_probe_9r8_labels(&domain, &nonce8).ok().and_then(|(labels, expected)| {
        encode_query_raw(id8, &labels, RR_TXT, CLASS_IN, true, false, EDNS_UDP_PAYLOAD_LARGE)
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

    let (use_base64ci, use_cobs255_raw, use_batch) = {
        let mut got_b64: Option<bool> = if b64_pkt.is_some() { None } else { Some(false) };
        let mut got_r8: Option<bool> = if r8_probe.is_some() { None } else { Some(false) };
        let mut got_big: Option<bool> = if big_pkt.is_some() { None } else { Some(false) };

        if let Some(ref p) = b64_pkt {
            let _ = socket.send_to(p, target).await;
        }
        if let Some((ref p, _)) = r8_probe {
            let _ = socket.send_to(p, target).await;
        }
        if let Some(ref p) = big_pkt {
            let _ = socket.send_to(p, target).await;
        }

        let started = Instant::now();
        let deadline = started + Duration::from_millis(PROBE64_TIMEOUT_MS);
        let mut retry_at = Some(started + Duration::from_millis(PROBE64_RETRY_MS));
        let mut buf = vec![0u8; 8192];

        while got_b64.is_none() || got_r8.is_none() || got_big.is_none() {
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
                        }
                    }
                }
            }
        }
        (
            got_b64.unwrap_or(false),
            got_r8.unwrap_or(false),
            got_big.unwrap_or(false),
        )
    };
    // COBS-255 prefix '_' activates batch_ok=true on server-v5, so only enable COBS-255 when batch is also supported.
    let use_cobs255 = use_cobs255_raw && use_batch;

    let cc_profile = candidate.cc_profile_override.unwrap_or_else(|| {
        if is_yandex_resolver(&candidate.spec) || rtt_ms >= GENTLE_RTT_THRESHOLD_MS {
            1
        } else {
            0
        }
    });

    tracing::info!(
        "Probe {} -> OK rtt={}ms cobs255={} batch={} base64ci={} cc={}",
        candidate.label,
        rtt_ms,
        if use_cobs255 { "yes" } else { "no" },
        if use_batch { "yes" } else { "no" },
        if use_base64ci { "yes" } else { "no" },
        cc_profile_name(cc_profile)
    );

    Some(ProbedResolver {
        spec: candidate.spec,
        priority: candidate.priority,
        use_cobs255,
        use_base64ci,
        use_batch,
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
                &socket,
                target,
                &qname9,
                id9,
                timeout_ms,
                timeout_ms,
                &flag,
                &notify,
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
        let p90_rank = ((count * 9 + 9) / 10).saturating_sub(1);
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
    dot_ok: Vec<ProbedResolver>,
    doh_ok: Vec<ProbedResolver>,
    dot_ip_count: usize,
    doh_ip_count: usize,
    pooled: bool,
    udp53_ok: Vec<ProbedResolver>,
    udp1253_ok: Vec<ProbedResolver>,
    dot_bridges: Vec<DotBridgeHandle>,
    doh_bridges: Vec<DohBridgeHandle>,
    dot_agg: Option<DotAggregatorHandle>,
    doh_agg: Option<DohAggregatorHandle>,
}

impl TriBucketProbe {
    fn total_working(&self) -> usize {
        self.dot_ip_count + self.doh_ip_count + self.udp53_ok.len() + self.udp1253_ok.len()
    }

    fn best_rtt(&self) -> Option<u64> {
        self.dot_ok
            .iter()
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
        if let Some(mut agg) = self.dot_agg.take() {
            agg.stop();
        }
        if let Some(mut agg) = self.doh_agg.take() {
            agg.stop();
        }
    }
}

fn pooled_dot_doh_counts(pool_size: usize) -> (usize, usize) {
    let dot_n = 4usize.min(pool_size).max(1);
    let rem = pool_size.saturating_sub(dot_n);
    let doh_n = 4usize.min(rem);
    (dot_n, doh_n)
}

async fn probe_yandex_tri_bucket(
    domain: &str,
    pure_tls: bool,
    udp_authoritative: bool,
    shutdown_flag: &Arc<AtomicBool>,
    shutdown_notify: &Arc<Notify>,
) -> TriBucketProbe {
    let mut dot_bridges =
        start_yandex_dot_bridges(Arc::clone(shutdown_flag), Arc::clone(shutdown_notify), 1).await;
    let mut doh_bridges =
        start_yandex_doh_bridges(Arc::clone(shutdown_flag), Arc::clone(shutdown_notify), 1).await;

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

    let mut doh_candidates = Vec::with_capacity(doh_bridges.len());
    for bridge in &doh_bridges {
        let addr_str = bridge.local_addr.to_string();
        if let Ok(hp) = parse_host_port(&addr_str, bridge.local_addr.port(), AddressKind::Resolver)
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

    let empty_seen = HashSet::new();
    let mut udp53_candidates = if pure_tls {
        Vec::new()
    } else {
        build_yandex_fallback_candidates(&empty_seen)
    };
    let mut udp1253_candidates = if pure_tls {
        Vec::new()
    } else {
        build_yandex_candidates_from(FALLBACK_YANDEX_UDP1253, &empty_seen)
    };
    if udp_authoritative {
        for c in udp53_candidates.iter_mut().chain(udp1253_candidates.iter_mut()) {
            c.spec.mode = ResolverMode::Authoritative;
        }
    }

    let d0 = domain.to_string();
    let d1 = domain.to_string();
    let d2 = domain.to_string();
    let d3 = domain.to_string();
    let f0 = Arc::clone(shutdown_flag);
    let n0 = Arc::clone(shutdown_notify);
    let f1 = Arc::clone(shutdown_flag);
    let n1 = Arc::clone(shutdown_notify);
    let f2 = Arc::clone(shutdown_flag);
    let n2 = Arc::clone(shutdown_notify);
    let f3 = Arc::clone(shutdown_flag);
    let n3 = Arc::clone(shutdown_notify);

    let t_dot = tokio::task::spawn_local(async move {
        probe_candidates(&d0, &dot_candidates, &f0, &n0).await
    });
    let t_doh = tokio::task::spawn_local(async move {
        probe_candidates(&d1, &doh_candidates, &f1, &n1).await
    });
    let t_53 = tokio::task::spawn_local(async move {
        probe_candidates(&d2, &udp53_candidates, &f2, &n2).await
    });
    let t_1253 = tokio::task::spawn_local(async move {
        probe_candidates(&d3, &udp1253_candidates, &f3, &n3).await
    });

    let dot_ok = t_dot.await.unwrap_or_default();
    let doh_ok = t_doh.await.unwrap_or_default();
    let udp53_ok = t_53.await.unwrap_or_default();
    let udp1253_ok = t_1253.await.unwrap_or_default();
    let dot_ip_count = dot_ok.len();
    let doh_ip_count = doh_ok.len();

    // Prefer endpoints that passed both COBS-255 and Batch-3850 so one flaky probe never
    // downgrades the entire pooled aggregator.
    let dot_effective: Vec<&ProbedResolver> = {
        let full: Vec<&ProbedResolver> =
            dot_ok.iter().filter(|r| r.use_cobs255 && r.use_batch).collect();
        if full.is_empty() {
            dot_ok.iter().collect()
        } else {
            full
        }
    };
    let doh_effective: Vec<&ProbedResolver> = {
        let full: Vec<&ProbedResolver> =
            doh_ok.iter().filter(|r| r.use_cobs255 && r.use_batch).collect();
        if full.is_empty() {
            doh_ok.iter().collect()
        } else {
            full
        }
    };

    // Order working endpoints by probe RTT so fastest Yandex IPs get picked first.
    let dot_addr_to_ep: HashMap<String, &'static DotEndpoint> = dot_bridges
        .iter()
        .map(|b| (b.local_addr.to_string(), b.endpoint))
        .collect();
    let working_dot_eps: Vec<&'static DotEndpoint> = dot_effective
        .iter()
        .filter_map(|r| dot_addr_to_ep.get(&resolver_spec_key(&r.spec)).copied())
        .collect();

    let doh_addr_to_ep: HashMap<String, &'static DohEndpoint> = doh_bridges
        .iter()
        .map(|b| (b.local_addr.to_string(), b.endpoint))
        .collect();
    let working_doh_eps: Vec<&'static DohEndpoint> = doh_effective
        .iter()
        .filter_map(|r| doh_addr_to_ep.get(&resolver_spec_key(&r.spec)).copied())
        .collect();

    // Tear down temporary per-IP probe bridges before starting the pooled aggregators.
    for mut bridge in dot_bridges.drain(..) {
        bridge.stop();
    }
    for mut bridge in doh_bridges.drain(..) {
        bridge.stop();
    }

    let mut pooled_dot_ok = Vec::new();
    let dot_agg = if !working_dot_eps.is_empty() && !shutdown_flag.load(Ordering::SeqCst) {
        if let Some(agg) = start_yandex_dot_aggregator(
            working_dot_eps,
            Arc::clone(shutdown_flag),
            Arc::clone(shutdown_notify),
            4,
        )
        .await
        {
            let addr_str = agg.local_addr.to_string();
            if let Ok(hp) =
                parse_host_port(&addr_str, agg.local_addr.port(), AddressKind::Resolver)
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
    let doh_agg = if !working_doh_eps.is_empty() && !shutdown_flag.load(Ordering::SeqCst) {
        if let Some(agg) = start_yandex_doh_aggregator(
            working_doh_eps,
            Arc::clone(shutdown_flag),
            Arc::clone(shutdown_notify),
            4,
        )
        .await
        {
            let addr_str = agg.local_addr.to_string();
            if let Ok(hp) =
                parse_host_port(&addr_str, agg.local_addr.port(), AddressKind::Resolver)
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
        dot_ok: pooled_dot_ok,
        doh_ok: pooled_doh_ok,
        dot_ip_count,
        doh_ip_count,
        pooled: true,
        udp53_ok,
        udp1253_ok,
        dot_bridges: Vec::new(),
        doh_bridges: Vec::new(),
        dot_agg,
        doh_agg,
    }
}

/// Builds Hybrid Yandex session plans (DoT:853 + DoH:443 + UDP:53/:1253 fallback):
/// - Pooled aggregator mode (default): 4 DoT + 2 DoH QUIC sessions backed by 6-IP DoT/DoH
///   least-inflight aggregators so even 1-4 streams utilize all 6 Yandex IPs.
/// - Per-IP mode (`SLIPSTREAM_TEST_MODE=per_ip`): 1 session per distinct working IP (up to 12).
/// - TLS blocked (0 DoT & 0 DoH): UDP:53 + UDP:1253 fallback (6..12 sessions).
fn build_tri_bucket_session_plans(
    tri: &TriBucketProbe,
    pool_size: usize,
) -> Vec<Vec<ProbedResolver>> {
    let dot_ok = &tri.dot_ok;
    let doh_ok = &tri.doh_ok;
    let udp53_ok = &tri.udp53_ok;
    let udp1253_ok = &tri.udp1253_ok;

    let mut dot_sessions: Vec<ProbedResolver> = Vec::new();
    let mut doh_sessions: Vec<ProbedResolver> = Vec::new();
    let mut udp53_sessions: Vec<ProbedResolver> = Vec::new();
    let mut udp1253_sessions: Vec<ProbedResolver> = Vec::new();

    let total_tls = dot_ok.len() + doh_ok.len();
    if total_tls > 0 && tri.pooled {
        if !dot_ok.is_empty() && !doh_ok.is_empty() {
            let (dot_count, doh_count) = pooled_dot_doh_counts(pool_size);
            for _ in 0..dot_count {
                dot_sessions.push(dot_ok[0].clone());
            }
            for _ in 0..doh_count {
                doh_sessions.push(doh_ok[0].clone());
            }
        } else if !dot_ok.is_empty() {
            let dot_count = pool_size.min(4).max(1);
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
            let doh_count = pool_size.min(4).max(1);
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
    } else if total_tls > 0 {
        if !dot_ok.is_empty() && !doh_ok.is_empty() {
            // Hybrid DoT + DoH: 1 QUIC session per distinct DoT IP + 1 per distinct DoH IP (up to 12).
            let dot_count = pool_size.min(dot_ok.len());
            let rem = pool_size.saturating_sub(dot_count);
            let doh_count = rem.min(doh_ok.len());
            for r in dot_ok.iter().take(dot_count) {
                dot_sessions.push(r.clone());
            }
            for r in doh_ok.iter().take(doh_count) {
                doh_sessions.push(r.clone());
            }
        } else if !dot_ok.is_empty() {
            let dot_count = pool_size.min(dot_ok.len()).max(1);
            for i in 0..dot_count {
                dot_sessions.push(dot_ok[i % dot_ok.len()].clone());
            }
            if dot_ok.len() < 4 {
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
            // DoT blocked, DoH working
            let doh_count = if doh_ok.len() >= 4 {
                pool_size.min(doh_ok.len()).max(1)
            } else {
                (doh_ok.len() * 2).min(pool_size).max(1)
            };
            for i in 0..doh_count {
                doh_sessions.push(doh_ok[i % doh_ok.len()].clone());
            }
            if doh_ok.len() < 4 {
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
    } else {
        // Both DoT and DoH unavailable: combine UDP:53 and UDP:1253 (1 session per endpoint, 6..12)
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
    }

    let best_dot_rtt = dot_ok.first().map(|r| r.rtt_ms).unwrap_or(0);
    let best_doh_rtt = doh_ok.first().map(|r| r.rtt_ms).unwrap_or(0);
    let total_sessions =
        dot_sessions.len() + doh_sessions.len() + udp53_sessions.len() + udp1253_sessions.len();
    tracing::info!(
        "Hybrid Yandex ready (mode={}): dot={}/6 (best_rtt={}ms), doh={}/6 (best_rtt={}ms), udp53={}/6, udp1253={}/6 -> sessions: dot={}, doh={}, udp53={}, udp1253={} (total={})",
        if tri.pooled { "pooled" } else { "per-ip" },
        tri.dot_ip_count,
        best_dot_rtt,
        tri.doh_ip_count,
        best_doh_rtt,
        udp53_ok.len(),
        udp1253_ok.len(),
        dot_sessions.len(),
        doh_sessions.len(),
        udp53_sessions.len(),
        udp1253_sessions.len(),
        total_sessions
    );

    // Strictly interleave [DoT, DoH, DoT, DoH, DoT, DoH, DoT, DoH] when both are healthy so:
    // - 1-stream traffic (Telegram UL) uses low-error 6-IP DoT:853;
    // - 4-stream Speedtest UL balances 2 streams on 6-IP DoT + 2 streams on 6-IP DoH without collision;
    // - 8/12-stream Speedtest DL saturates all 4 DoT + 4 DoH sessions (28-33+ Mbps on Mac, 17-20+ Mbps LTE).
    let mut plans = Vec::with_capacity(total_sessions);
    let mut dot_iter = dot_sessions.into_iter();
    let mut doh_iter = doh_sessions.into_iter();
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
    for r in udp53_sessions {
        plans.push(vec![r]);
    }
    for r in udp1253_sessions {
        plans.push(vec![r]);
    }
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

    let pool = if !priority.is_empty() { priority } else { regular };
    vec![pool[session_index % pool.len()].clone()]
}

fn start_inner(request: StartRequest) -> Result<(u64, Vec<u16>), String> {
    let domain = normalize_domain(&request.domain)
        .map_err(|err| format!("Invalid domain: {}", err))?;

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
    let listen_port = if pool_size > 1 { 0 } else { request.listen_port };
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
                let mut active_dot_agg: Option<DotAggregatorHandle> = None;
                let mut active_doh_agg: Option<DohAggregatorHandle> = None;
                let mut custom_session_plans: Option<Vec<Vec<ProbedResolver>>> = None;
                let mut extra_fallbacks: Vec<ProbedResolver> = Vec::new();
                let mut healthy: Vec<ProbedResolver> = Vec::new();

                if force_doh {
                    let pure_tls = candidates.is_empty();
                    tracing::info!(
                        "Explicit DoT+DoH mode enabled (pure_tls={}, udp_auth={}); probing Yandex Hybrid (DoT:853 + DoH:443 + UDP:53/:1253)",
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
                        healthy.extend(tri.dot_ok);
                        healthy.extend(tri.doh_ok);
                        healthy.extend(tri.udp53_ok);
                        healthy.extend(tri.udp1253_ok);
                        active_dot_bridges = tri.dot_bridges;
                        active_doh_bridges = tri.doh_bridges;
                        active_dot_agg = tri.dot_agg;
                        active_doh_agg = tri.doh_agg;
                        custom_session_plans = Some(plans);
                    } else {
                        tri.stop_all_bridges();
                    }
                } else {
                    // Parallel 9probe + 9r8 + 9big3850 + 9c64 pre-probing.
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
                        "No configured resolvers passed 9probe; probing Yandex Hybrid (DoT:853 + DoH:443 + UDP:53/:1253)"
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
                        healthy.extend(tri.dot_ok);
                        healthy.extend(tri.doh_ok);
                        healthy.extend(tri.udp53_ok);
                        healthy.extend(tri.udp1253_ok);
                        active_dot_bridges = tri.dot_bridges;
                        active_doh_bridges = tri.doh_bridges;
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
                            .min_by_key(|r| r.rtt_ms)
                            .cloned();
                        if let Some(best_p) = best_priority_opt {
                            let best_p_rtt = best_p.rtt_ms;
                            let sys_burst = burst_probe_4label(
                                domain.clone(),
                                &[best_p.spec.clone()],
                                SYS_BURST_PROBE_COUNT,
                                BURST_PROBE_TIMEOUT_MS,
                                Arc::clone(&thread_flag),
                                Arc::clone(&thread_notify),
                            )
                            .await;
                            tracing::info!(
                                "System DNS 12x 4-label burst ({}): loss={}/{} p90={}ms (base_rtt={}ms, healthy={}/{})",
                                resolver_spec_key(&best_p.spec),
                                sys_burst.loss,
                                sys_burst.total,
                                sys_burst.p90_ms,
                                best_p_rtt,
                                priority_healthy_count,
                                priority_candidates_count
                            );

                            let sys_throttled = sys_burst.loss >= SYS_BURST_BAD_LOSS
                                || sys_burst.p90_ms >= SYS_BURST_BAD_P90_MS
                                || best_p_rtt >= SLOW_PRIORITY_YANDEX_PROBE_MS
                                || any_priority_failed;

                            if sys_throttled {
                                tracing::info!(
                                    "System DNS throttled/slow; probing Yandex Hybrid (DoT:853 + DoH:443 + UDP:53/:1253)"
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
                                if tri.total_working() >= 2 {
                                    let best_y_rtt = tri.best_rtt().unwrap_or(BURST_PROBE_TIMEOUT_MS);
                                    let yandex_burst_specs: Vec<ResolverSpec> = if !tri.dot_ok.is_empty() {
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
                                    let yandex_tls_beats_throttled =
                                        (!tri.dot_ok.is_empty() || !tri.doh_ok.is_empty())
                                            && yandex_burst.loss <= 1;

                                    if yandex_loss_better
                                        || yandex_p90_better
                                        || yandex_rtt_better
                                        || yandex_tls_beats_throttled
                                    {
                                        tracing::info!(
                                            "Promoted Yandex Hybrid to primary (dot={}, doh={}, udp53={}, udp1253={}, yandex_rtt={}ms vs sys_rtt={}ms, sys_burst={}/{} loss p90={}ms, yandex_burst={}/{} loss p90={}ms)",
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
                                        extra_fallbacks.extend(healthy.drain(..));
                                        let plans = build_tri_bucket_session_plans(&tri, pool_size);
                                        healthy.extend(tri.dot_ok);
                                        healthy.extend(tri.doh_ok);
                                        healthy.extend(tri.udp53_ok);
                                        healthy.extend(tri.udp1253_ok);
                                        active_dot_bridges = tri.dot_bridges;
                                        active_doh_bridges = tri.doh_bridges;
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
                        tracing::error!("No working DoT, DoH, or UDP resolvers available");
                        let _ = ready_tx.send(Err("No working DNS/DoT/DoH resolvers available".to_string()));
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
                            cc_profile: if is_yandex_resolver(&c.spec) { 1 } else { 0 },
                            rtt_ms: 0,
                        })
                        .collect();
                }

                let priority_resolvers: Vec<ProbedResolver> =
                    healthy.iter().filter(|r| r.priority).cloned().collect();
                let regular_resolvers: Vec<ProbedResolver> =
                    healthy.iter().filter(|r| !r.priority).cloned().collect();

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
                    for r in healthy.iter().chain(extra_fallbacks.iter()) {
                        if fb_seen.insert(resolver_spec_key(&r.spec)) {
                            all_healthy_specs.push(r.spec.clone());
                        }
                    }
                }

                let session_plans: Vec<Vec<ProbedResolver>> = if let Some(plans) = custom_session_plans {
                    plans
                } else {
                    // Auto-cap active session count in Gentle mode to avoid QPS rate-limit meltdown.
                    // Turbo mode (fast non-Yandex DNS < 160ms, e.g. Beeline LTE) keeps the full requested pool untouched.
                    let active_all_gentle = !healthy.is_empty() && healthy.iter().all(|r| r.cc_profile != 0);
                    let active_all_yandex =
                        !healthy.is_empty() && healthy.iter().all(|r| is_yandex_resolver(&r.spec));
                    let (effective_pool, cap_reason): (usize, Option<&'static str>) =
                        if !any_authoritative && active_all_yandex {
                            let cap = healthy
                                .len()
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
                let cc_mode = if turbo_sessions == session_plans.len() {
                    "turbo"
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
                    "Starting {} sessions (requested={}, priority={}, fallback={}, cobs255={}/{}, batch={}/{}, base64ci={}/{}, cc_mode={}, turbo={}, udp_gentle={}, doh={}, dot={}, multipath={})",
                    session_plans.len(),
                    pool_size,
                    priority_resolvers.len(),
                    regular_resolvers.len(),
                    cobs_sessions,
                    session_plans.len(),
                    batch_sessions,
                    session_plans.len(),
                    b64_sessions,
                    session_plans.len(),
                    cc_mode,
                    turbo_sessions,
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

                let mut handles = Vec::with_capacity(session_plans.len());
                for (idx, assigned) in session_plans.into_iter().enumerate() {
                    let domain = domain.clone();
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
    let deadline = Instant::now() + Duration::from_secs(9);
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
    let instance = instances().lock().ok().and_then(|mut map| map.remove(&handle));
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
    if running { 1 } else { 0 }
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
pub extern "C" fn vitrum_slipstream_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }
}
