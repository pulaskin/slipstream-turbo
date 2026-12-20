use crate::config::{ensure_cert_key, load_or_create_reset_seed, ResetSeed};
use crate::udp_fallback::{
    handle_packet_dedup, handle_tcp_packet, FallbackManager, PacketContext, MAX_UDP_PACKET_SIZE,
};
use slipstream_core::{
    net::{bind_first_resolved_with_ipv4_fallback, bind_udp_socket_addr, is_transient_udp_error},
    normalize_dual_stack_addr, resolve_host_port, HostPort,
};
use slipstream_dns::{
    encode_response, raw_labels_wire_len, Question, Rcode, ResponseParams, BATCH_RESPONSE_MAGIC,
    EDNS_UDP_PAYLOAD, EDNS_UDP_PAYLOAD_LARGE,
};
use slipstream_ffi::picoquic::{
    picoquic_cnx_t, picoquic_create, picoquic_current_time, picoquic_delete_cnx,
    picoquic_get_first_cnx, picoquic_get_next_cnx, picoquic_prepare_packet_ex, picoquic_quic_t,
    slipstream_cnx_data_received, slipstream_has_bulk_data, slipstream_has_ready_stream,
    slipstream_is_flow_blocked, slipstream_mark_ack_needed, slipstream_server_cc_algorithm,
    slipstream_set_tcp_batch_mode, PICOQUIC_MAX_PACKET_SIZE,
};
use slipstream_ffi::{
    configure_quic_with_custom, socket_addr_to_storage, take_crypto_errors, QuicGuard,
};
use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::fmt;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener as TokioTcpListener, UdpSocket as TokioUdpSocket};
use tokio::sync::{mpsc, Semaphore};
use tokio::time::{interval, timeout, MissedTickBehavior};

use crate::streams::{
    drain_commands, handle_command, handle_shutdown, maybe_report_command_stats,
    remove_connection_streams, server_callback, ServerState,
};

// Protocol defaults; see docs/config.md for details.
const SLIPSTREAM_ALPN: &str = "picoquic_sample";
const DNS_MAX_QUERY_SIZE: usize = 512;
const IDLE_TICK_MS: u64 = 250;
const IDLE_GC_INTERVAL: Duration = Duration::from_secs(1);
const MAX_UDP_RECV_PER_TICK: usize = 64;
const MAX_TCP_RECV_PER_TICK: usize = 24;
// QUIC MTU for server packets: 19 x 1360 B = 25,840 B fills 99.4% of a 26 KB TCP/53 Big-Batch,
// while UDP slots cap per-packet send_buffer_max to <=1224 B (0 IP fragmentation on LTE).
const QUIC_MTU: u32 = 1360;
const MAX_BATCH_PACKETS: usize = 3;
// Adaptive TC=1 -> TCP/53 Big-Batch defaults (overrideable via SLIPSTREAM_TC_ENABLE /
// SLIPSTREAM_MAX_TCP_PKTS / SLIPSTREAM_TCP_BUDGET env vars for live A/B tuning).
const DEFAULT_MAX_TCP_BATCH_PACKETS: usize = 20;
const DEFAULT_TCP_RESPONSE_BUDGET: usize = 26_000;
const DEFAULT_MAX_TC_INFLIGHT_PER_CNX: usize = 0;
const BIG_DL_HOLD_DURATION: Duration = Duration::from_millis(1500);
const UPLOAD_ACTIVE_HOLD_DURATION: Duration = Duration::from_millis(600);
const UPLOAD_DETECT_WINDOW: Duration = Duration::from_millis(250);
const UPLOAD_DETECT_MIN_BYTES: u64 = 1024;
const TCP_DNS_MAX_CONNS: usize = 4096;
const TCP_DNS_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
const TCP_DNS_CONN_MAX_INFLIGHT: usize = 64;
const DEDUP_CACHE_TTL: Duration = Duration::from_millis(2000);
const DEDUP_CACHE_MAX_ENTRIES: usize = 2048;
const DEDUP_CACHE_MAX_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const STREAM_READ_CHUNK_BYTES: usize = 16384;
pub(crate) const DEFAULT_TCP_RCVBUF_BYTES: usize = 256 * 1024;
pub(crate) const TARGET_WRITE_COALESCE_DEFAULT_BYTES: usize = 256 * 1024;
const FLOW_BLOCKED_LOG_INTERVAL_US: u64 = 1_000_000;

static SHOULD_SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_sigterm(_signum: libc::c_int) {
    SHOULD_SHUTDOWN.store(true, Ordering::Relaxed);
}

#[derive(Debug)]
pub struct ServerError {
    message: String,
}

impl ServerError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ServerError {}

pub struct ServerConfig {
    pub dns_listen_host: String,
    pub dns_listen_port: u16,
    pub target_address: HostPort,
    pub fallback_address: Option<HostPort>,
    pub cert: String,
    pub key: String,
    pub reset_seed_path: Option<String>,
    pub domains: Vec<String>,
    pub max_connections: u32,
    pub idle_timeout_seconds: u64,
    pub debug_streams: bool,
    pub debug_commands: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct StreamKey {
    pub(crate) cnx: usize,
    pub(crate) stream_id: u64,
}

pub(crate) enum StreamWrite {
    Data(Vec<u8>),
    Fin,
}

#[allow(clippy::enum_variant_names)]
pub(crate) enum Command {
    StreamConnected {
        cnx_id: usize,
        stream_id: u64,
        write_tx: mpsc::UnboundedSender<StreamWrite>,
        data_rx: mpsc::Receiver<Vec<u8>>,
        send_pending: Arc<AtomicBool>,
    },
    StreamConnectError {
        cnx_id: usize,
        stream_id: u64,
    },
    StreamClosed {
        cnx_id: usize,
        stream_id: u64,
    },
    StreamReadable {
        cnx_id: usize,
        stream_id: u64,
    },
    StreamReadError {
        cnx_id: usize,
        stream_id: u64,
    },
    StreamWriteError {
        cnx_id: usize,
        stream_id: u64,
    },
    StreamWriteDrained {
        cnx_id: usize,
        stream_id: u64,
        bytes: usize,
    },
}

struct TcpDnsRequest {
    packet: Vec<u8>,
    peer: SocketAddr,
    reply_permit: mpsc::OwnedPermit<Vec<u8>>,
}

pub(crate) struct CachedReply {
    pub(crate) payload: Option<Vec<u8>>,
    pub(crate) rcode: Option<Rcode>,
    pub(crate) tc: bool,
    pub(crate) created_at: Instant,
}

/// Short-lived bounded deduplication cache keyed by (payload_hash128, is_tcp).
/// Prevents parallel upstream DNS forwarders (e.g. router `all-servers`) and recursive
/// resolver UDP retries from consuming the next QUIC packet and discarding the first reply.
pub(crate) struct DedupCache {
    entries: HashMap<(u128, bool), CachedReply>,
    order: VecDeque<(u128, bool)>,
    total_bytes: usize,
}

impl DedupCache {
    pub(crate) fn new() -> Self {
        Self {
            entries: HashMap::with_capacity(512),
            order: VecDeque::with_capacity(512),
            total_bytes: 0,
        }
    }

    pub(crate) fn get(&self, key: (u128, bool), now: Instant) -> Option<&CachedReply> {
        let entry = self.entries.get(&key)?;
        if now.duration_since(entry.created_at) < DEDUP_CACHE_TTL {
            Some(entry)
        } else {
            None
        }
    }

    pub(crate) fn insert(&mut self, key: (u128, bool), reply: CachedReply, now: Instant) {
        let new_bytes = reply.payload.as_ref().map_or(0, Vec::len);
        if let Some(old) = self.entries.remove(&key) {
            self.total_bytes = self
                .total_bytes
                .saturating_sub(old.payload.as_ref().map_or(0, Vec::len));
        }
        if self.entries.len() >= DEDUP_CACHE_MAX_ENTRIES
            || self.total_bytes + new_bytes > DEDUP_CACHE_MAX_BYTES
        {
            self.gc(now);
        }
        while !self.entries.is_empty()
            && (self.entries.len() >= DEDUP_CACHE_MAX_ENTRIES
                || self.total_bytes + new_bytes > DEDUP_CACHE_MAX_BYTES)
        {
            let Some(oldest_key) = self.order.pop_front() else {
                break;
            };
            if let Some(removed) = self.entries.remove(&oldest_key) {
                self.total_bytes = self
                    .total_bytes
                    .saturating_sub(removed.payload.as_ref().map_or(0, Vec::len));
            }
        }
        self.total_bytes += new_bytes;
        self.entries.insert(key, reply);
        self.order.push_back(key);
        // Prevent order queue from growing unbounded if keys were overwritten.
        if self.order.len() > DEDUP_CACHE_MAX_ENTRIES * 2 {
            self.order.retain(|k| self.entries.contains_key(k));
        }
    }

    pub(crate) fn gc(&mut self, now: Instant) {
        while let Some(&front_key) = self.order.front() {
            match self.entries.get(&front_key) {
                Some(entry) if now.duration_since(entry.created_at) < DEDUP_CACHE_TTL => break,
                Some(_) => {
                    self.order.pop_front();
                    if let Some(removed) = self.entries.remove(&front_key) {
                        self.total_bytes = self
                            .total_bytes
                            .saturating_sub(removed.payload.as_ref().map_or(0, Vec::len));
                    }
                }
                None => {
                    self.order.pop_front();
                }
            }
        }
    }
}

pub(crate) struct Slot {
    pub(crate) peer: SocketAddr,
    pub(crate) id: u16,
    pub(crate) rd: bool,
    pub(crate) cd: bool,
    pub(crate) question: Question,
    pub(crate) rcode: Option<Rcode>,
    pub(crate) cnx: *mut picoquic_cnx_t,
    pub(crate) path_id: libc::c_int,
    pub(crate) payload_override: Option<Vec<u8>>,
    pub(crate) batch_ok: bool,
    pub(crate) tcp_batch_ok: bool,
    pub(crate) client_edns_size: u16,
    pub(crate) query_payload_len: usize,
    pub(crate) qname_hash: u64,
    pub(crate) qname_hash128: u128,
    pub(crate) tc_only: bool,
    pub(crate) from_dedup_cache: bool,
    pub(crate) tcp_reply: Option<mpsc::OwnedPermit<Vec<u8>>>,
}

pub async fn run_server(config: &ServerConfig) -> Result<i32, ServerError> {
    let cert_path = Path::new(&config.cert);
    let key_path = Path::new(&config.key);
    let generated = ensure_cert_key(cert_path, key_path).map_err(ServerError::new)?;
    if generated {
        tracing::warn!(
            "Generated self-signed TLS cert/key at {} and {} (ECDSA P-256, 1000y validity); replace for production use",
            cert_path.display(),
            key_path.display()
        );
    }

    let reset_seed: Option<ResetSeed> = if let Some(path) = &config.reset_seed_path {
        let seed = load_or_create_reset_seed(Path::new(path)).map_err(ServerError::new)?;
        if seed.created {
            tracing::warn!(
                "Reset seed created at {}; stateless resets will now survive restarts",
                path
            );
        } else {
            tracing::debug!("Loaded reset seed from {}", path);
        }
        Some(seed)
    } else {
        tracing::warn!(
            "Reset seed not configured; stateless resets will not survive server restarts"
        );
        None
    };

    let target_addr = resolve_host_port(&config.target_address)
        .map_err(|err| ServerError::new(err.to_string()))?;
    let fallback_addr = match &config.fallback_address {
        Some(address) => {
            Some(resolve_host_port(address).map_err(|err| ServerError::new(err.to_string()))?)
        }
        None => None,
    };

    let alpn = CString::new(SLIPSTREAM_ALPN)
        .map_err(|_| ServerError::new("ALPN contains an unexpected null byte"))?;
    let cert = CString::new(config.cert.clone())
        .map_err(|_| ServerError::new("Cert path contains an unexpected null byte"))?;
    let key = CString::new(config.key.clone())
        .map_err(|_| ServerError::new("Key path contains an unexpected null byte"))?;
    let (command_tx, mut command_rx) = mpsc::unbounded_channel();
    let debug_streams = config.debug_streams;
    let debug_commands = config.debug_commands;
    let idle_timeout = Duration::from_secs(config.idle_timeout_seconds);
    let mut state = Box::new(ServerState::new(
        target_addr,
        command_tx,
        debug_streams,
        debug_commands,
    ));
    let state_ptr: *mut ServerState = &mut *state;
    let _state = state;

    let current_time = unsafe { picoquic_current_time() };
    let reset_seed_ptr = reset_seed
        .as_ref()
        .map(|seed| seed.bytes.as_ptr())
        .unwrap_or(std::ptr::null());
    let quic = unsafe {
        picoquic_create(
            config.max_connections,
            cert.as_ptr(),
            key.as_ptr(),
            std::ptr::null(),
            alpn.as_ptr(),
            Some(server_callback),
            state_ptr as *mut _,
            None,
            std::ptr::null_mut(),
            reset_seed_ptr,
            current_time,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            0,
        )
    };
    if quic.is_null() {
        let crypto_errors = take_crypto_errors();
        if crypto_errors.is_empty() {
            return Err(ServerError::new("Could not create QUIC context"));
        }
        return Err(ServerError::new(format!(
            "Could not create QUIC context (TLS errors: {})",
            crypto_errors.join("; ")
        )));
    }
    let _quic_guard = QuicGuard::new(quic);
    unsafe {
        if slipstream_server_cc_algorithm.is_null() {
            return Err(ServerError::new(
                "Slipstream server congestion algorithm is unavailable",
            ));
        }
        configure_quic_with_custom(quic, slipstream_server_cc_algorithm, QUIC_MTU);
    }

    let udp = Arc::new(bind_udp_socket(&config.dns_listen_host, config.dns_listen_port).await?);
    let udp_local_addr = udp.local_addr().map_err(map_io)?;
    let (tcp_req_tx, mut tcp_req_rx) = mpsc::channel::<TcpDnsRequest>(4096);
    let tcp_enabled = match TokioTcpListener::bind(udp_local_addr).await {
        Ok(listener) => {
            tracing::info!("TCP/53 DNS Big-Batch listener bound on {}", udp_local_addr);
            spawn_tcp_dns_listener(listener, tcp_req_tx);
            true
        }
        Err(err) => {
            tracing::warn!(
                "Could not bind TCP DNS listener on {} ({}); TC=1 Big-Batch disabled",
                udp_local_addr,
                err
            );
            false
        }
    };
    let map_ipv4_peers = matches!(udp_local_addr, SocketAddr::V6(_));
    let local_addr_storage = socket_addr_to_storage(udp_local_addr);
    if let Some(addr) = fallback_addr {
        if addr == udp_local_addr {
            tracing::warn!(
                "Fallback address matches DNS listen address ({}); non-DNS packets will loop. \
                 Configure a different fallback address.",
                addr
            );
        }
    }
    let mut fallback_mgr =
        fallback_addr.map(|addr| FallbackManager::new(udp.clone(), addr, map_ipv4_peers));
    warn_overlapping_domains(&config.domains);
    let domains: Vec<&str> = config.domains.iter().map(String::as_str).collect();
    if domains.is_empty() {
        return Err(ServerError::new("At least one domain must be configured"));
    }

    unsafe {
        let handler = handle_sigterm as *const () as libc::sighandler_t;
        libc::signal(libc::SIGTERM, handler);
    }

    let recv_buf_len = if fallback_mgr.is_some() {
        MAX_UDP_PACKET_SIZE
    } else {
        DNS_MAX_QUERY_SIZE
    };
    let tc_enable = std::env::var("SLIPSTREAM_TC_ENABLE")
        .ok()
        .map(|v| v != "0" && !v.eq_ignore_ascii_case("false"))
        .unwrap_or(true);
    let max_tcp_batch_packets: usize = std::env::var("SLIPSTREAM_MAX_TCP_PKTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|v| (1..=40).contains(v))
        .unwrap_or(DEFAULT_MAX_TCP_BATCH_PACKETS);
    let tcp_response_budget: usize = std::env::var("SLIPSTREAM_TCP_BUDGET")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|v| (2000..=60_000).contains(v))
        .unwrap_or(DEFAULT_TCP_RESPONSE_BUDGET);
    let max_tc_inflight_per_cnx: usize = std::env::var("SLIPSTREAM_MAX_TC_INFLIGHT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_MAX_TC_INFLIGHT_PER_CNX);
    tracing::info!(
        "Big-Batch config: tc_enable={} max_tcp_pkts={} tcp_budget={} max_tc_inflight={} tcp_max_conns={}",
        tc_enable,
        max_tcp_batch_packets,
        tcp_response_budget,
        max_tc_inflight_per_cnx,
        TCP_DNS_MAX_CONNS
    );

    let mut recv_buf = vec![0u8; recv_buf_len];
    let mut send_buf = vec![0u8; PICOQUIC_MAX_PACKET_SIZE];
    let mut batch_buf: Vec<u8> = Vec::with_capacity(tcp_response_budget + 256);
    let mut last_seen = HashMap::new();
    let mut recent_tc_queries: HashMap<u64, (usize, libc::c_int, Instant)> = HashMap::new();
    let mut dedup_cache = DedupCache::new();
    let mut cnx_big_dl_until: HashMap<usize, Instant> = HashMap::new();
    let mut cnx_rx_window: HashMap<usize, (u64, u64, Instant)> = HashMap::new();
    let mut cnx_upload_active_until: HashMap<usize, Instant> = HashMap::new();
    let mut last_tc_gc = Instant::now();
    let mut last_idle_gc = Instant::now();
    let mut last_flow_block_log_at: u64 = 0;
    let mut last_stats_log = Instant::now();
    let mut idle_tick = interval(Duration::from_millis(IDLE_TICK_MS));
    idle_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut st_udp_rx: u64 = 0;
    let mut st_tc_sent: u64 = 0;
    let mut st_tcp_rx: u64 = 0;
    let mut st_udp_pkts: u64 = 0;
    let mut st_tcp_pkts: u64 = 0;
    let mut st_udp_bytes: u64 = 0;
    let mut st_tcp_bytes: u64 = 0;
    let mut st_empty_tcp: u64 = 0;
    let mut st_leg_pkts: u64 = 0;
    let mut st_leg_bytes: u64 = 0;
    let mut st_dedup_hits: u64 = 0;

    loop {
        drain_commands(state_ptr, &mut command_rx);

        if SHOULD_SHUTDOWN.load(Ordering::Relaxed) {
            let state = unsafe { &mut *state_ptr };
            if handle_shutdown(quic, state) {
                break;
            }
        }

        let mut slots = Vec::new();
        if let Some(manager) = fallback_mgr.as_mut() {
            manager.cleanup();
        }

        let mut udp_count = 0usize;
        let mut tcp_count = 0usize;
        tokio::select! {
            command = command_rx.recv() => {
                if let Some(command) = command {
                    handle_command(state_ptr, command);
                }
            }
            tcp_req = tcp_req_rx.recv() => {
                if let Some(first_req) = tcp_req {
                    let loop_time = unsafe { picoquic_current_time() };
                    let recv_now = Instant::now();
                    let context = PacketContext {
                        domains: &domains,
                        quic,
                        current_time: loop_time,
                        local_addr_storage: &local_addr_storage,
                    };
                    let _ = handle_tcp_packet(
                        &mut slots,
                        &first_req.packet,
                        first_req.peer,
                        first_req.reply_permit,
                        &context,
                        &mut recent_tc_queries,
                        &dedup_cache,
                        recv_now,
                        &mut st_dedup_hits,
                    );
                    tcp_count = 1;
                }
            }
            recv = udp.recv_from(&mut recv_buf) => {
                match recv {
                    Ok((size, peer)) => {
                        let loop_time = unsafe { picoquic_current_time() };
                        let recv_now = Instant::now();
                        let context = PacketContext {
                            domains: &domains,
                            quic,
                            current_time: loop_time,
                            local_addr_storage: &local_addr_storage,
                        };
                        handle_packet_dedup(
                            &mut slots,
                            &recv_buf[..size],
                            peer,
                            &context,
                            &mut fallback_mgr,
                            Some(&dedup_cache),
                            recv_now,
                            &mut st_dedup_hits,
                        )
                        .await?;
                        udp_count = 1;
                    }
                    Err(err) => {
                        if !is_transient_udp_error(&err) {
                            return Err(map_io(err));
                        }
                    }
                }
            }
            _ = idle_tick.tick() => {}
        }

        // Dual-drain ready UDP and TCP packets non-blockingly so neither transport starves the other.
        {
            let drain_time = unsafe { picoquic_current_time() };
            let drain_now = Instant::now();
            let drain_context = PacketContext {
                domains: &domains,
                quic,
                current_time: drain_time,
                local_addr_storage: &local_addr_storage,
            };
            while udp_count < MAX_UDP_RECV_PER_TICK {
                match udp.try_recv_from(&mut recv_buf) {
                    Ok((size, peer)) => {
                        handle_packet_dedup(
                            &mut slots,
                            &recv_buf[..size],
                            peer,
                            &drain_context,
                            &mut fallback_mgr,
                            Some(&dedup_cache),
                            drain_now,
                            &mut st_dedup_hits,
                        )
                        .await?;
                        udp_count += 1;
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => {
                        if is_transient_udp_error(&err) {
                            break;
                        }
                        return Err(map_io(err));
                    }
                }
            }
            while tcp_count < MAX_TCP_RECV_PER_TICK {
                match tcp_req_rx.try_recv() {
                    Ok(req) => {
                        let _ = handle_tcp_packet(
                            &mut slots,
                            &req.packet,
                            req.peer,
                            req.reply_permit,
                            &drain_context,
                            &mut recent_tc_queries,
                            &dedup_cache,
                            drain_now,
                            &mut st_dedup_hits,
                        );
                        tcp_count += 1;
                    }
                    Err(_) => break,
                }
            }
        }

        let now = Instant::now();
        if now.duration_since(last_tc_gc) >= Duration::from_secs(1) {
            recent_tc_queries
                .retain(|_, (_, _, ts)| now.duration_since(*ts) < Duration::from_secs(3));
            dedup_cache.gc(now);
            cnx_big_dl_until.retain(|_, until| *until > now);
            cnx_upload_active_until.retain(|_, until| *until > now);
            cnx_rx_window.retain(|_, (_, _, ts)| now.duration_since(*ts) < Duration::from_secs(60));
            last_tc_gc = now;
        }
        if idle_timeout != Duration::ZERO {
            note_active_connections(&mut last_seen, &slots, now);
            maybe_gc_idle_connections(
                quic,
                state_ptr,
                &mut last_seen,
                idle_timeout,
                &mut last_idle_gc,
                now,
            );
        }

        drain_commands(state_ptr, &mut command_rx);
        maybe_report_command_stats(state_ptr);

        if now.duration_since(last_stats_log) >= Duration::from_secs(5) {
            if st_udp_rx > 0 || st_tcp_rx > 0 || st_dedup_hits > 0 {
                tracing::info!(
                    "STATS_5S udp_rx={} tc_sent={} tcp_rx={} empty_tcp={} dedup={} udp_pkts={} tcp_pkts={} leg_pkts={} udp_kb={} tcp_kb={} leg_kb={}",
                    st_udp_rx,
                    st_tc_sent,
                    st_tcp_rx,
                    st_empty_tcp,
                    st_dedup_hits,
                    st_udp_pkts,
                    st_tcp_pkts,
                    st_leg_pkts,
                    st_udp_bytes / 1024,
                    st_tcp_bytes / 1024,
                    st_leg_bytes / 1024
                );
                st_udp_rx = 0;
                st_tc_sent = 0;
                st_tcp_rx = 0;
                st_empty_tcp = 0;
                st_dedup_hits = 0;
                st_udp_pkts = 0;
                st_tcp_pkts = 0;
                st_leg_pkts = 0;
                st_udp_bytes = 0;
                st_tcp_bytes = 0;
                st_leg_bytes = 0;
            }
            last_stats_log = now;
        }
        if slots.is_empty() {
            continue;
        }

        let loop_time = unsafe { picoquic_current_time() };

        // Track per-connection UDP burst counts so an upload burst >= 4 slots can emit
        // a redundant ACK on the last otherwise-empty slot (halves ACK-loss PTO stalls).
        let mut udp_burst_info: HashMap<usize, (usize, usize)> = HashMap::new();
        for (idx, s) in slots.iter().enumerate() {
            if s.tcp_reply.is_none()
                && !s.tc_only
                && s.payload_override.is_none()
                && s.rcode.is_none()
                && !s.cnx.is_null()
            {
                let entry = udp_burst_info.entry(s.cnx as usize).or_insert((0, idx));
                entry.0 += 1;
                entry.1 = idx;
            }
        }

        for (slot_idx, slot) in slots.iter_mut().enumerate() {
            let mut send_length = 0usize;
            let mut use_batch_buf = false;
            let mut reply_tc = slot.tc_only;
            let is_tcp = slot.tcp_reply.is_some();
            let mut addr_to: slipstream_ffi::SockaddrStorage = unsafe { std::mem::zeroed() };
            let mut addr_from: slipstream_ffi::SockaddrStorage = unsafe { std::mem::zeroed() };
            let mut if_index: libc::c_int = 0;

            if !reply_tc
                && !slot.from_dedup_cache
                && slot.payload_override.is_none()
                && slot.rcode.is_none()
                && !slot.cnx.is_null()
            {
                // Same-tick dedup check: if an earlier slot in this same batch already answered
                // the identical QUIC query (e.g. parallel DNS forwarders arriving <0.2ms apart),
                // replay that exact response instead of pulling the next QUIC packet.
                let mut same_tick_dedup = false;
                if slot.qname_hash128 != 0 {
                    if let Some(cached) = dedup_cache.get((slot.qname_hash128, is_tcp), now) {
                        let fits = if is_tcp {
                            true
                        } else {
                            match &cached.payload {
                                Some(p) => {
                                    let is_v6_udp = match slot.peer {
                                        SocketAddr::V6(v6) => v6.ip().to_ipv4_mapped().is_none(),
                                        SocketAddr::V4(_) => false,
                                    };
                                    let resp_budget = if is_v6_udp || !slot.tcp_batch_ok {
                                        1224usize
                                    } else if slot.client_edns_size >= 3950 {
                                        3920usize
                                    } else if slot.client_edns_size >= 1450 {
                                        1440usize
                                    } else {
                                        1224usize
                                    };
                                    let qname_wire_len = raw_labels_wire_len(
                                        &slot.question.raw_labels,
                                        &slot.question.name,
                                    );
                                    let dns_overhead =
                                        12 + qname_wire_len + 4 + 12 + 11 + (resp_budget / 255 + 2);
                                    let max_txt = resp_budget.saturating_sub(dns_overhead).max(256);
                                    p.len() <= max_txt
                                }
                                None => true,
                            }
                        };
                        if fits {
                            st_dedup_hits += 1;
                            slot.payload_override = cached.payload.clone();
                            slot.rcode = cached.rcode;
                            reply_tc = cached.tc;
                            slot.from_dedup_cache = true;
                            same_tick_dedup = true;
                        }
                    }
                }
                if !same_tick_dedup {
                    let cnx_id = slot.cnx as usize;
                    let big_dl_active = cnx_big_dl_until
                        .get(&cnx_id)
                        .map(|until| now < *until)
                        .unwrap_or(false);
                    // Only engage wide TCP Big-Batch RACK/no-preemptive-repeat while Big-Batch DL
                    // is actually active; pure upload and interactive ping keep fast RACK recovery.
                    unsafe {
                        slipstream_set_tcp_batch_mode(
                            slot.cnx,
                            if is_tcp || big_dl_active { 1 } else { 0 },
                        );
                    }
                    let qname_wire_len =
                        raw_labels_wire_len(&slot.question.raw_labels, &slot.question.name);

                    // Adaptive TC=1 trigger on UDP: ONLY fire when client opted in ('~'/'!'),
                    // TCP/53 listener is active, query is not part of active upload,
                    // connection has ready stream data OR queued retransmits right now,
                    // and this connection is in an active bulk download!
                    let can_send_now = unsafe { slipstream_has_bulk_data(slot.cnx) != 0 };
                    let tc_under_cap = if max_tc_inflight_per_cnx == 0 {
                        true
                    } else {
                        recent_tc_queries
                            .values()
                            .filter(|&&(cid, _, ts)| {
                                cid == cnx_id && now.duration_since(ts) < Duration::from_millis(80)
                            })
                            .count()
                            < max_tc_inflight_per_cnx
                    };
                    let cur_rx = unsafe { slipstream_cnx_data_received(slot.cnx) };
                    let win_bytes = {
                        let entry = cnx_rx_window.entry(cnx_id).or_insert((cur_rx, 0, now));
                        let delta = cur_rx.saturating_sub(entry.0);
                        entry.0 = cur_rx;
                        if now.duration_since(entry.2) >= UPLOAD_DETECT_WINDOW {
                            entry.1 = delta;
                            entry.2 = now;
                        } else {
                            entry.1 = entry.1.saturating_add(delta);
                        }
                        entry.1
                    };
                    if win_bytes >= UPLOAD_DETECT_MIN_BYTES {
                        cnx_upload_active_until.insert(cnx_id, now + UPLOAD_ACTIVE_HOLD_DURATION);
                    }
                    let upload_active = cnx_upload_active_until
                        .get(&cnx_id)
                        .map(|until| now < *until)
                        .unwrap_or(false);
                    // During pure downloads, multi-range SACK/ACK packets over reordered 6-IP DoT
                    // can reach 181-235B; allow them to trigger TC=1 unless active upload data is arriving.
                    let query_ok_for_tc = !upload_active || slot.query_payload_len <= 120;
                    let trigger_tc = tc_enable
                        && !is_tcp
                        && tcp_enabled
                        && slot.tcp_batch_ok
                        && query_ok_for_tc
                        && can_send_now
                        && tc_under_cap
                        && big_dl_active;

                    if is_tcp {
                        st_tcp_rx += 1;
                    } else {
                        st_udp_rx += 1;
                    }

                    if trigger_tc {
                        if recent_tc_queries.len() < 16_384 {
                            recent_tc_queries.insert(slot.qname_hash, (cnx_id, slot.path_id, now));
                        }
                        st_tc_sent += 1;
                        reply_tc = true;
                    } else if slot.batch_ok || is_tcp {
                        let is_v6_udp = !is_tcp
                            && match slot.peer {
                                SocketAddr::V6(v6) => v6.ip().to_ipv4_mapped().is_none(),
                                SocketAddr::V4(_) => false,
                            };
                        let (resp_budget, max_pkts) = if is_tcp {
                            (tcp_response_budget, max_tcp_batch_packets)
                        } else if is_v6_udp {
                            // IPv6 paths drop UDP fragments > 1280B; keep UDP unfragmented and
                            // trigger TC=1 -> TCP/53 immediately for bulk downloads.
                            (1224usize, 1usize)
                        } else if !slot.tcp_batch_ok {
                            // Raw UDP paths without TC=1->TCP/53 (e.g. mobile LTE carrier DNS like Beeline,
                            // home/CGNAT routers) drop IPv4-fragmented >1232B responses under load.
                            // Strictly cap UDP response budget to 1224B (0 IP fragments on any LTE/NAT MTU)
                            // while preserving COBS-255 (235B/query) upload and small-packet coalescing.
                            (1224usize, 2usize)
                        } else if slot.client_edns_size >= 3950 {
                            (3920usize, MAX_BATCH_PACKETS)
                        } else if slot.client_edns_size >= 1450 {
                            (1440usize, MAX_BATCH_PACKETS)
                        } else {
                            (1224usize, MAX_BATCH_PACKETS)
                        };
                        let dns_overhead =
                            12 + qname_wire_len + 4 + 12 + 11 + (resp_budget / 255 + 2);
                        let max_txt_payload = resp_budget.saturating_sub(dns_overhead).max(256);

                        batch_buf.clear();
                        batch_buf.push(BATCH_RESPONSE_MAGIC[0]);
                        batch_buf.push(BATCH_RESPONSE_MAGIC[1]);
                        batch_buf.push(0); // count placeholder
                        let mut batch_count: u8 = 0;

                        for _ in 0..max_pkts {
                            let avail = max_txt_payload.saturating_sub(batch_buf.len() + 2);
                            if batch_count > 0 && avail < 256 {
                                break;
                            }
                            let cap = avail.min(send_buf.len()).min(QUIC_MTU as usize);
                            if cap < 256 {
                                break;
                            }
                            let mut pkt_len = 0usize;
                            let ret = unsafe {
                                picoquic_prepare_packet_ex(
                                    slot.cnx,
                                    slot.path_id,
                                    loop_time,
                                    send_buf.as_mut_ptr(),
                                    cap,
                                    &mut pkt_len,
                                    &mut addr_to,
                                    &mut addr_from,
                                    &mut if_index,
                                    std::ptr::null_mut(),
                                )
                            };
                            if ret < 0 {
                                tracing::warn!(
                                "batch picoquic_prepare_packet_ex returned {} (cap={}, count={}, tcp={}, cnx={:?})",
                                ret,
                                cap,
                                batch_count,
                                is_tcp,
                                slot.cnx
                            );
                                break;
                            }
                            if pkt_len == 0 {
                                break;
                            }
                            batch_buf.extend_from_slice(&(pkt_len as u16).to_be_bytes());
                            batch_buf.extend_from_slice(&send_buf[..pkt_len]);
                            batch_count += 1;
                        }
                        if batch_count > 0 {
                            batch_buf[2] = batch_count;
                            send_length = batch_buf.len();
                            use_batch_buf = true;
                            if is_tcp {
                                st_tcp_pkts += batch_count as u64;
                                st_tcp_bytes += send_length as u64;
                            } else {
                                st_udp_pkts += batch_count as u64;
                                st_udp_bytes += send_length as u64;
                            }
                        } else if is_tcp {
                            st_empty_tcp += 1;
                        }

                        // Update bulk-download hysteresis state for adaptive TC=1 -> TCP/53.
                        // Never wipe cnx_big_dl_until on a transient empty TCP batch; let the
                        // 1500ms hold window expire naturally when the download actually ends.
                        if tc_enable && tcp_enabled && slot.tcp_batch_ok {
                            let still_ready = unsafe { slipstream_has_bulk_data(slot.cnx) != 0 };
                            if is_tcp {
                                if batch_count >= 2 || still_ready {
                                    cnx_big_dl_until.insert(cnx_id, now + BIG_DL_HOLD_DURATION);
                                }
                            } else if batch_count >= 1 && still_ready {
                                cnx_big_dl_until.insert(cnx_id, now + BIG_DL_HOLD_DURATION);
                            }
                        }
                    } else {
                        // Legacy client: keep final UDP DNS response <= 1224 bytes (fits EDNS=1232).
                        let max_quic_for_slot = 1224usize
                            .saturating_sub(qname_wire_len + 45)
                            .min(send_buf.len())
                            .clamp(256, 1080);
                        let ret = unsafe {
                            picoquic_prepare_packet_ex(
                                slot.cnx,
                                slot.path_id,
                                loop_time,
                                send_buf.as_mut_ptr(),
                                max_quic_for_slot,
                                &mut send_length,
                                &mut addr_to,
                                &mut addr_from,
                                &mut if_index,
                                std::ptr::null_mut(),
                            )
                        };
                        if ret < 0 {
                            tracing::warn!(
                                "legacy picoquic_prepare_packet_ex returned {} (cap={}, cnx={:?})",
                                ret,
                                max_quic_for_slot,
                                slot.cnx
                            );
                            send_length = 0;
                        } else if send_length > 0 {
                            st_leg_pkts += 1;
                            st_leg_bytes += send_length as u64;
                        }
                    }

                    // Redundant upload-burst ACK on raw UDP (non-TCP-batch carriers like Beeline):
                    // on the last otherwise-empty UDP reply of a >=4-slot upload burst, re-arm ACK so
                    // a single dropped DNS response cannot stall upload CWND.
                    if send_length == 0
                        && !reply_tc
                        && !is_tcp
                        && !slot.tcp_batch_ok
                        && (upload_active || slot.query_payload_len >= 100)
                        && udp_burst_info
                            .get(&cnx_id)
                            .is_some_and(|&(cnt, last_idx)| cnt >= 4 && last_idx == slot_idx)
                    {
                        unsafe {
                            slipstream_mark_ack_needed(slot.cnx, loop_time);
                        }
                        let mut ack_len = 0usize;
                        let ack_cap = send_buf.len().min(512);
                        let ack_ret = unsafe {
                            picoquic_prepare_packet_ex(
                                slot.cnx,
                                slot.path_id,
                                loop_time,
                                send_buf.as_mut_ptr(),
                                ack_cap,
                                &mut ack_len,
                                &mut addr_to,
                                &mut addr_from,
                                &mut if_index,
                                std::ptr::null_mut(),
                            )
                        };
                        if ack_ret >= 0 && ack_len > 0 {
                            if slot.batch_ok {
                                batch_buf.clear();
                                batch_buf.push(BATCH_RESPONSE_MAGIC[0]);
                                batch_buf.push(BATCH_RESPONSE_MAGIC[1]);
                                batch_buf.push(1);
                                batch_buf.extend_from_slice(&(ack_len as u16).to_be_bytes());
                                batch_buf.extend_from_slice(&send_buf[..ack_len]);
                                send_length = batch_buf.len();
                                use_batch_buf = true;
                                st_udp_pkts += 1;
                                st_udp_bytes += send_length as u64;
                            } else {
                                send_length = ack_len;
                                st_leg_pkts += 1;
                                st_leg_bytes += send_length as u64;
                            }
                        }
                    }

                    if send_length == 0
                        && !reply_tc
                        && loop_time.saturating_sub(last_flow_block_log_at)
                            >= FLOW_BLOCKED_LOG_INTERVAL_US
                    {
                        let metrics = unsafe { (&*state_ptr).stream_debug_metrics(cnx_id) };
                        if metrics.streams_total > 0 && metrics.has_send_backlog() {
                            let flow_blocked = unsafe { slipstream_is_flow_blocked(slot.cnx) != 0 };
                            let has_ready_stream =
                                unsafe { slipstream_has_ready_stream(slot.cnx) != 0 };
                            let send_backlog =
                                unsafe { (&*state_ptr).stream_send_backlog_summaries(cnx_id, 8) };
                            tracing::warn!(
                            "server connection stalled: cnx={} streams={} streams_with_write_tx={} streams_with_data_rx={} queued_bytes_total={} streams_with_pending_data={} pending_chunks_total={} pending_bytes_total={} streams_with_pending_fin={} streams_with_fin_enqueued={} streams_with_target_fin_pending={} streams_with_send_pending={} streams_with_send_stash={} send_stash_bytes_total={} streams_discarding={} streams_close_after_flush={} multi_stream={} flow_blocked={} has_ready_stream={} send_backlog={:?}",
                            cnx_id,
                            metrics.streams_total,
                            metrics.streams_with_write_tx,
                            metrics.streams_with_data_rx,
                            metrics.queued_bytes_total,
                            metrics.streams_with_pending_data,
                            metrics.pending_chunks_total,
                            metrics.pending_bytes_total,
                            metrics.streams_with_pending_fin,
                            metrics.streams_with_fin_enqueued,
                            metrics.streams_with_target_fin_pending,
                            metrics.streams_with_send_pending,
                            metrics.streams_with_send_stash,
                            metrics.send_stash_bytes_total,
                            metrics.streams_discarding,
                            metrics.streams_close_after_flush,
                            metrics.multi_stream,
                            flow_blocked,
                            has_ready_stream,
                            send_backlog
                        );
                            last_flow_block_log_at = loop_time;
                        }
                    }

                    if slot.qname_hash128 != 0 {
                        let cached_payload = if reply_tc {
                            None
                        } else if send_length > 0 {
                            let slice = if use_batch_buf {
                                &batch_buf[..send_length]
                            } else {
                                &send_buf[..send_length]
                            };
                            Some(slice.to_vec())
                        } else {
                            None
                        };
                        let cached_rcode = if reply_tc {
                            Some(Rcode::Ok)
                        } else if send_length > 0 {
                            slot.rcode
                        } else if slot.rcode.is_none() {
                            Some(Rcode::Ok)
                        } else {
                            slot.rcode
                        };
                        dedup_cache.insert(
                            (slot.qname_hash128, is_tcp),
                            CachedReply {
                                payload: cached_payload,
                                rcode: cached_rcode,
                                tc: reply_tc,
                                created_at: now,
                            },
                            now,
                        );
                    }
                } // !same_tick_dedup
            }

            let payload_override = slot.payload_override.as_deref();
            let (payload, rcode) = if reply_tc {
                (None, Some(slipstream_dns::Rcode::Ok))
            } else if let Some(payload) = payload_override {
                (Some(payload), slot.rcode)
            } else if send_length > 0 {
                let slice = if use_batch_buf {
                    &batch_buf[..send_length]
                } else {
                    &send_buf[..send_length]
                };
                (Some(slice), slot.rcode)
            } else if slot.rcode.is_none() {
                // No QUIC payload ready; still answer the poll with NOERROR and empty payload to clear it.
                (None, Some(slipstream_dns::Rcode::Ok))
            } else {
                (None, slot.rcode)
            };
            let edns_udp_size = if is_tcp || reply_tc || slot.client_edns_size >= 1450 {
                EDNS_UDP_PAYLOAD_LARGE
            } else {
                EDNS_UDP_PAYLOAD
            };
            let response = encode_response(&ResponseParams {
                id: slot.id,
                rd: slot.rd,
                cd: slot.cd,
                question: &slot.question,
                payload,
                rcode,
                edns_udp_size,
                tc: reply_tc,
            })
            .map_err(|err| ServerError::new(err.to_string()))?;
            if let Some(reply_permit) = slot.tcp_reply.take() {
                reply_permit.send(response);
            } else {
                let peer = if map_ipv4_peers {
                    normalize_dual_stack_addr(slot.peer)
                } else {
                    slot.peer
                };
                match udp.try_send_to(&response, peer) {
                    Ok(_) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        if let Err(err) = udp.send_to(&response, peer).await {
                            if !is_transient_udp_error(&err) {
                                return Err(map_io(err));
                            }
                        }
                    }
                    Err(err) => {
                        if !is_transient_udp_error(&err) {
                            return Err(map_io(err));
                        }
                    }
                }
            }
        }
    }

    Ok(0)
}

fn spawn_tcp_dns_listener(listener: TokioTcpListener, req_tx: mpsc::Sender<TcpDnsRequest>) {
    let sem = Arc::new(Semaphore::new(TCP_DNS_MAX_CONNS));
    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                continue;
            };
            let Ok(permit) = sem.clone().try_acquire_owned() else {
                continue;
            };
            let _ = stream.set_nodelay(true);
            let tx = req_tx.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::with_capacity(8192, read_half);
                let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(TCP_DNS_CONN_MAX_INFLIGHT);

                // Dedicated writer task: flushes completed DNS responses without blocking reads
                // so persistent Yandex TCP/53 sockets can pipeline queries concurrently.
                let writer = tokio::spawn(async move {
                    let mut frame = Vec::with_capacity(DEFAULT_TCP_RESPONSE_BUDGET + 64);
                    while let Some(resp) = out_rx.recv().await {
                        if resp.len() > u16::MAX as usize {
                            break;
                        }
                        frame.clear();
                        frame.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                        frame.extend_from_slice(&resp);
                        if write_half.write_all(&frame).await.is_err() {
                            break;
                        }
                    }
                });

                let mut len_buf = [0u8; 2];
                loop {
                    let read_len =
                        timeout(TCP_DNS_IDLE_TIMEOUT, reader.read_exact(&mut len_buf)).await;
                    let Ok(Ok(_)) = read_len else {
                        break;
                    };
                    let msg_len = u16::from_be_bytes(len_buf) as usize;
                    if !(12..=2048).contains(&msg_len) {
                        break;
                    }
                    let mut pkt = vec![0u8; msg_len];
                    let read_body =
                        timeout(TCP_DNS_IDLE_TIMEOUT, reader.read_exact(&mut pkt)).await;
                    let Ok(Ok(_)) = read_body else {
                        break;
                    };
                    let Ok(reply_permit) = out_tx.clone().reserve_owned().await else {
                        break;
                    };
                    if tx
                        .send(TcpDnsRequest {
                            packet: pkt,
                            peer,
                            reply_permit,
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                drop(out_tx);
                let _ = writer.await;
            });
        }
    });
}

async fn bind_udp_socket(host: &str, port: u16) -> Result<TokioUdpSocket, ServerError> {
    bind_first_resolved_with_ipv4_fallback(
        host,
        port,
        |addr| bind_udp_socket_addr(addr, "UDP listener"),
        "UDP socket",
    )
    .await
    .map(|(socket, _)| socket)
    .map_err(map_io)
}

pub(crate) fn map_io(err: std::io::Error) -> ServerError {
    ServerError::new(err.to_string())
}

fn note_active_connections(last_seen: &mut HashMap<usize, Instant>, slots: &[Slot], now: Instant) {
    for slot in slots {
        if !slot.cnx.is_null() {
            last_seen.insert(slot.cnx as usize, now);
        }
    }
}

fn collect_active_connections(quic: *mut picoquic_quic_t) -> HashMap<usize, *mut picoquic_cnx_t> {
    let mut active = HashMap::new();
    let mut cnx = unsafe { picoquic_get_first_cnx(quic) };
    while !cnx.is_null() {
        active.insert(cnx as usize, cnx);
        cnx = unsafe { picoquic_get_next_cnx(cnx) };
    }
    active
}

fn prune_and_collect_idle<T>(
    last_seen: &mut HashMap<usize, Instant>,
    active: &HashMap<usize, T>,
    idle_timeout: Duration,
    now: Instant,
) -> Vec<usize> {
    last_seen.retain(|cnx_id, _| active.contains_key(cnx_id));
    let mut idle = Vec::new();
    for (cnx_id, last) in last_seen.iter() {
        if now.duration_since(*last) >= idle_timeout {
            idle.push(*cnx_id);
        }
    }
    idle
}

fn maybe_gc_idle_connections(
    quic: *mut picoquic_quic_t,
    state_ptr: *mut ServerState,
    last_seen: &mut HashMap<usize, Instant>,
    idle_timeout: Duration,
    last_gc: &mut Instant,
    now: Instant,
) {
    if last_seen.is_empty() {
        return;
    }
    if now.duration_since(*last_gc) < IDLE_GC_INTERVAL {
        return;
    }

    let active = collect_active_connections(quic);
    if active.is_empty() {
        last_seen.clear();
        *last_gc = now;
        return;
    }

    if last_seen.is_empty() {
        *last_gc = now;
        return;
    }

    let idle = prune_and_collect_idle(last_seen, &active, idle_timeout, now);

    if idle.is_empty() {
        *last_gc = now;
        return;
    }

    let state = unsafe { &mut *state_ptr };
    for cnx_id in idle {
        if let Some(&cnx) = active.get(&cnx_id) {
            remove_connection_streams(state, cnx_id);
            if let Some(last) = last_seen.get(&cnx_id) {
                tracing::debug!(
                    "idle gc: closing connection cnx_id={} idle_for_ms={}",
                    cnx_id,
                    now.duration_since(*last).as_millis()
                );
            }
            unsafe {
                picoquic_delete_cnx(cnx);
            }
            last_seen.remove(&cnx_id);
        }
    }
    *last_gc = now;
}

fn warn_overlapping_domains(domains: &[String]) {
    if domains.len() < 2 {
        return;
    }

    let trimmed: Vec<String> = domains
        .iter()
        .map(|domain| domain.trim_end_matches('.').to_ascii_lowercase())
        .collect();

    for i in 0..trimmed.len() {
        for j in (i + 1)..trimmed.len() {
            let left = &trimmed[i];
            let right = &trimmed[j];

            if left == right {
                tracing::warn!(
                    "Duplicate domain configured: '{}' and '{}'",
                    domains[i],
                    domains[j]
                );
                continue;
            }

            if is_label_suffix(left, right) || is_label_suffix(right, left) {
                tracing::warn!(
                    "Configured domains overlap; longest suffix wins: '{}' and '{}'",
                    domains[i],
                    domains[j]
                );
            }
        }
    }
}

fn is_label_suffix(domain: &str, suffix: &str) -> bool {
    if domain.len() <= suffix.len() {
        return false;
    }
    if !domain.ends_with(suffix) {
        return false;
    }
    domain.as_bytes()[domain.len() - suffix.len() - 1] == b'.'
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Error;

    #[test]
    fn prune_and_collect_idle_prunes_and_collects() {
        let now = Instant::now();
        let idle_timeout = Duration::from_secs(10);
        let mut last_seen = HashMap::new();
        last_seen.insert(1, now - Duration::from_secs(11));
        last_seen.insert(2, now - Duration::from_secs(5));
        last_seen.insert(3, now - Duration::from_secs(12));

        let mut active = HashMap::new();
        active.insert(1, ());
        active.insert(2, ());

        let mut idle = prune_and_collect_idle(&mut last_seen, &active, idle_timeout, now);
        idle.sort_unstable();

        assert_eq!(idle, vec![1]);
        assert!(last_seen.contains_key(&1));
        assert!(last_seen.contains_key(&2));
        assert!(!last_seen.contains_key(&3));
    }

    #[tokio::test]
    async fn bind_first_resolved_with_ipv4_fallback_uses_ipv4_for_ipv6_unsupported() {
        let (bound_addr, bound_host) = bind_first_resolved_with_ipv4_fallback(
            "::",
            5300,
            |addr| match addr {
                SocketAddr::V6(_) => Err(Error::from_raw_os_error(libc::EAFNOSUPPORT)),
                SocketAddr::V4(_) => Ok(addr),
            },
            "UDP socket",
        )
        .await
        .expect("fallback bind succeeds");

        assert_eq!(bound_host, "0.0.0.0");
        assert!(matches!(bound_addr, SocketAddr::V4(_)));
    }

    #[tokio::test]
    async fn bind_first_resolved_with_ipv4_fallback_skips_fallback_for_other_errors() {
        let err = bind_first_resolved_with_ipv4_fallback(
            "::",
            5300,
            |_addr| Err::<SocketAddr, Error>(Error::from_raw_os_error(libc::EADDRINUSE)),
            "UDP socket",
        )
        .await
        .expect_err("non-IPv6 error should not fall back");

        assert_eq!(err.raw_os_error(), Some(libc::EADDRINUSE));
    }

    #[test]
    fn dedup_cache_replays_isolates_tcp_and_bounds_bytes() {
        let mut cache = DedupCache::new();
        let t0 = Instant::now();
        let key_udp = (0x1234_u128, false);
        let key_tcp = (0x1234_u128, true);

        cache.insert(
            key_udp,
            CachedReply {
                payload: Some(vec![7u8; 600]),
                rcode: None,
                tc: false,
                created_at: t0,
            },
            t0,
        );
        assert_eq!(
            cache
                .get(key_udp, t0 + Duration::from_millis(500))
                .unwrap()
                .payload
                .as_ref()
                .unwrap()
                .len(),
            600
        );
        // TCP key is isolated from UDP key (so UDP TC=1 never shadows TCP Big-Batch).
        assert!(cache
            .get(key_tcp, t0 + Duration::from_millis(500))
            .is_none());
        // Expires after DEDUP_CACHE_TTL.
        assert!(cache
            .get(key_udp, t0 + DEDUP_CACHE_TTL + Duration::from_millis(1))
            .is_none());

        // Byte cap evicts oldest entries cleanly.
        let big_chunk = 1024 * 1024; // 1 MiB
        for i in 0..6u128 {
            cache.insert(
                (i + 100, true),
                CachedReply {
                    payload: Some(vec![i as u8; big_chunk]),
                    rcode: None,
                    tc: false,
                    created_at: t0,
                },
                t0,
            );
        }
        assert!(cache.total_bytes <= DEDUP_CACHE_MAX_BYTES);
        assert!(cache.get((100, true), t0).is_none());
        assert!(cache.get((105, true), t0).is_some());
    }
}
