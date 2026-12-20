mod path;
mod setup;

use self::path::{
    apply_path_mode, drain_path_events, fetch_path_quality, find_resolver_by_addr_mut,
    loop_burst_total, loop_send_burst_total, path_poll_burst_max,
};
use self::setup::{bind_tcp_listener, bind_udp_socket, compute_mtu, map_io};
use crate::dns::{
    add_paths, encode_slipstream_query, expire_inflight_polls, handle_dns_response,
    maybe_report_debug, refresh_resolver_path, resolve_resolvers, send_poll_queries,
    sockaddr_storage_to_socket_addr, DnsResponseContext, PeerAddrMode,
};
use crate::error::ClientError;
use crate::pacing::{cwnd_target_polls, inflight_packet_estimate};
use crate::pinning::configure_pinned_certificate;
use crate::streams::{
    acceptor::ClientAcceptor, client_callback, drain_commands_buffered, drain_stream_data,
    handle_command, ClientState, Command,
};
use slipstream_core::net::is_transient_udp_error;
use slipstream_dns::{
    max_payload_len_base32_batch, max_payload_len_base64ci, max_payload_len_cobs255,
};
use slipstream_ffi::{
    configure_quic,
    picoquic::{
        picoquic_close, picoquic_cnx_t, picoquic_connection_id_t, picoquic_create,
        picoquic_create_client_cnx, picoquic_current_time, picoquic_disable_keep_alive,
        picoquic_enable_keep_alive, picoquic_enable_path_callbacks,
        picoquic_enable_path_callbacks_default, picoquic_get_next_wake_delay,
        picoquic_prepare_next_packet_ex, picoquic_set_callback, picoquic_set_max_data_control,
        picoquic_set_preemptive_repeat_policy, slipstream_clear_poll, slipstream_cnx_send_backlog,
        slipstream_has_ready_stream, slipstream_is_flow_blocked, slipstream_set_gentle_cc,
        PICOQUIC_CONNECTION_ID_MAX_SIZE, PICOQUIC_MAX_PACKET_SIZE, PICOQUIC_PACKET_LOOP_RECV_MAX,
        PICOQUIC_PACKET_LOOP_SEND_MAX,
    },
    socket_addr_to_storage, take_crypto_errors, ClientConfig, QuicGuard, ResolverMode,
    ResolverSpec,
};
use std::collections::HashMap;
use std::ffi::CString;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender as StdSender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Notify};
use tokio::time::sleep;
use tracing::{debug, error, info, warn};

// Protocol defaults; see docs/config.md for details.
const SLIPSTREAM_ALPN: &str = "picoquic_sample";
const SLIPSTREAM_SNI: &str = "test.example.com";
const DNS_WAKE_DELAY_MAX_US: i64 = 25_000_000;
const DNS_POLL_SLICE_US: u64 = 50_000;
const ACTIVE_WORK_WINDOW_US: u64 = 2_000_000;
const ACTIVE_KA_WINDOW_US: u64 = 5_000_000;
const WARM_STREAM_KA_US: u64 = 2_000_000;
const WARM_STREAM_WINDOW_US: u64 = 15_000_000;
const EMPTY_IDLE_WINDOW_US: u64 = 8_000_000;
const QUIET_STREAM_KA_US: u64 = 8_000_000;
const QUIET_STREAM_SAVER_KA_US: u64 = 12_000_000;
const EMPTY_IDLE_KA_US: u64 = 20_000_000;
const MAX_SAFE_COALESCED_KA_US: u64 = 22_000_000;
const DEFAULT_STANDBY_IDLE_SECS: u64 = 90;
const SAVER_STANDBY_IDLE_SECS: u64 = 30;
const RECONNECT_SLEEP_MIN_MS: u64 = 250;
const RECONNECT_SLEEP_MAX_MS: u64 = 5_000;
const FLOW_BLOCKED_LOG_INTERVAL_US: u64 = 1_000_000;
const HANDSHAKE_WATCHDOG_US: u64 = 8_000_000;
const GROUP_HEALTH_MIN_ELAPSED_SECS: u64 = 12;

#[derive(Clone, Debug)]
pub struct PriorityResolverMeta {
    pub key: String,
    pub spec: ResolverSpec,
    pub cc_profile: u8,
    pub use_base64ci: bool,
}

#[derive(Default, Debug)]
struct ResolverHealth {
    ready_count: usize,
    b64_fail_count: usize,
    base64ci_broken: bool,
    failed_after_base32_count: usize,
}

struct PoolHealthInner {
    priority_meta: Vec<PriorityResolverMeta>,
    resolvers: HashMap<String, ResolverHealth>,
    failed_after_base32_sessions: usize,
    failover_triggered: bool,
}

pub struct PoolHealth {
    total_sessions: usize,
    started_at: Instant,
    inner: Mutex<PoolHealthInner>,
}

impl PoolHealth {
    #[allow(dead_code)]
    pub fn new(total_sessions: usize, priority_meta: Vec<PriorityResolverMeta>) -> Self {
        let mut resolvers = HashMap::with_capacity(priority_meta.len());
        for meta in &priority_meta {
            resolvers.insert(meta.key.clone(), ResolverHealth::default());
        }
        Self {
            total_sessions: total_sessions.max(1),
            started_at: Instant::now(),
            inner: Mutex::new(PoolHealthInner {
                priority_meta,
                resolvers,
                failed_after_base32_sessions: 0,
                failover_triggered: false,
            }),
        }
    }

    pub fn record_ready(&self, resolver_key: &str) {
        if let Ok(mut inner) = self.inner.lock() {
            inner
                .resolvers
                .entry(resolver_key.to_string())
                .or_default()
                .ready_count += 1;
        }
    }

    pub fn record_base64ci_failure(&self, resolver_key: &str) -> bool {
        if let Ok(mut inner) = self.inner.lock() {
            let entry = inner.resolvers.entry(resolver_key.to_string()).or_default();
            entry.b64_fail_count += 1;
            if entry.b64_fail_count >= 2 && !entry.base64ci_broken {
                entry.base64ci_broken = true;
                warn!(
                    "Marking resolver {} as base64ci_broken after {} failed Base64-CI handshakes",
                    resolver_key, entry.b64_fail_count
                );
            }
            return entry.base64ci_broken;
        }
        false
    }

    pub fn is_base64ci_broken(&self, resolver_key: &str) -> bool {
        self.inner
            .lock()
            .ok()
            .and_then(|inner| inner.resolvers.get(resolver_key).map(|r| r.base64ci_broken))
            .unwrap_or(false)
    }

    pub fn record_base32_failure(&self, resolver_key: &str, count_session: bool) -> bool {
        let elapsed = self.started_at.elapsed();
        if let Ok(mut inner) = self.inner.lock() {
            inner
                .resolvers
                .entry(resolver_key.to_string())
                .or_default()
                .failed_after_base32_count += 1;
            if count_session {
                inner.failed_after_base32_sessions += 1;
            }
            if elapsed >= Duration::from_secs(GROUP_HEALTH_MIN_ELAPSED_SECS)
                && inner.failed_after_base32_sessions.saturating_mul(2) >= self.total_sessions
                && !inner.failover_triggered
            {
                inner.failover_triggered = true;
                warn!(
                    "Pool runtime health check triggered ({}/{} sessions failed in Base32 after {}s)",
                    inner.failed_after_base32_sessions,
                    self.total_sessions,
                    elapsed.as_secs()
                );
            }
            return inner.failover_triggered;
        }
        false
    }

    pub fn pick_healthy_priority_sibling(
        &self,
        bad_key: &str,
        cursor: usize,
        min_ready: usize,
    ) -> Option<(PriorityResolverMeta, bool)> {
        let inner = self.inner.lock().ok()?;
        let mut healthy: Vec<&PriorityResolverMeta> = inner
            .priority_meta
            .iter()
            .filter(|m| {
                m.key != bad_key
                    && inner
                        .resolvers
                        .get(&m.key)
                        .map(|h| h.ready_count >= min_ready)
                        .unwrap_or(false)
            })
            .collect();
        if healthy.is_empty() {
            return None;
        }
        healthy.sort_by(|a, b| {
            let ra = inner
                .resolvers
                .get(&a.key)
                .map(|h| h.ready_count)
                .unwrap_or(0);
            let rb = inner
                .resolvers
                .get(&b.key)
                .map(|h| h.ready_count)
                .unwrap_or(0);
            rb.cmp(&ra)
        });
        let chosen = healthy[cursor % healthy.len()];
        let broken_b64 = inner
            .resolvers
            .get(&chosen.key)
            .map(|h| h.base64ci_broken)
            .unwrap_or(false);
        Some((chosen.clone(), chosen.use_base64ci && !broken_b64))
    }

    pub fn any_priority_healthy(&self) -> bool {
        let Ok(inner) = self.inner.lock() else {
            return false;
        };
        inner.priority_meta.iter().any(|m| {
            inner
                .resolvers
                .get(&m.key)
                .map(|h| h.ready_count > 0)
                .unwrap_or(false)
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeepAliveTier {
    Active,
    Warm,
    Quiet,
    Empty,
}

fn coalesced_ka_us(now_us: u64, last_tx_us: u64, period_us: u64) -> u64 {
    let next_grid = ((now_us / period_us) + 1).saturating_mul(period_us);
    next_grid
        .saturating_sub(last_tx_us)
        .clamp(500_000, MAX_SAFE_COALESCED_KA_US)
}

fn desired_keep_alive(
    config: &ClientConfig<'_>,
    streams_len: usize,
    idle_us: u64,
) -> (KeepAliveTier, u64) {
    let base_us = (config.keep_alive_interval as u64).saturating_mul(1000);
    if base_us == 0 {
        return (KeepAliveTier::Active, 0);
    }
    if idle_us < ACTIVE_KA_WINDOW_US {
        return (KeepAliveTier::Active, base_us);
    }
    if streams_len > 0 {
        if idle_us < WARM_STREAM_WINDOW_US {
            return (KeepAliveTier::Warm, WARM_STREAM_KA_US.max(base_us));
        }
        let quiet = if config.battery_saver {
            QUIET_STREAM_SAVER_KA_US
        } else {
            QUIET_STREAM_KA_US
        };
        return (KeepAliveTier::Quiet, quiet.max(base_us));
    }
    if idle_us >= EMPTY_IDLE_WINDOW_US {
        return (KeepAliveTier::Empty, EMPTY_IDLE_KA_US.max(base_us));
    }
    (KeepAliveTier::Warm, WARM_STREAM_KA_US.max(base_us))
}

fn is_yandex_resolver_spec(spec: &ResolverSpec) -> bool {
    let host = spec.resolver.host.trim_matches(|c| c == '[' || c == ']');
    host.starts_with("77.88.8.")
        || host
            .get(..9)
            .map(|p| p.eq_ignore_ascii_case("2a02:6b8:"))
            .unwrap_or(false)
}

fn drain_disconnected_commands(command_rx: &mut mpsc::UnboundedReceiver<Command>) -> usize {
    let mut dropped = 0usize;
    while let Ok(command) = command_rx.try_recv() {
        dropped += 1;
        if let Command::NewStream { stream, .. } = command {
            drop(stream);
        }
    }
    dropped
}

pub async fn run_client(config: &ClientConfig<'_>) -> Result<i32, ClientError> {
    run_client_with_control(
        config,
        Arc::new(AtomicBool::new(false)),
        Arc::new(Notify::new()),
        None,
        0,
    )
    .await
}

pub async fn run_client_with_control(
    config: &ClientConfig<'_>,
    shutdown_flag: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    ready_tx: Option<StdSender<Result<u16, String>>>,
    startup_delay_ms: u64,
) -> Result<i32, ClientError> {
    run_client_with_health(
        config,
        shutdown_flag,
        shutdown_notify,
        ready_tx,
        startup_delay_ms,
        None,
    )
    .await
}

pub async fn run_client_with_health(
    config: &ClientConfig<'_>,
    shutdown_flag: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    mut ready_tx: Option<StdSender<Result<u16, String>>>,
    startup_delay_ms: u64,
    pool_health: Option<Arc<PoolHealth>>,
) -> Result<i32, ClientError> {
    let result = run_client_inner(
        config,
        shutdown_flag,
        shutdown_notify,
        &mut ready_tx,
        startup_delay_ms,
        pool_health,
    )
    .await;
    if let Err(ref err) = result {
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(Err(err.to_string()));
        }
    }
    result
}

fn compute_active_mtu(
    domain: &str,
    domain_len: usize,
    use_cobs255: bool,
    use_base64ci: bool,
    use_batch: bool,
) -> Result<u32, ClientError> {
    if use_cobs255 && use_batch {
        let m = max_payload_len_cobs255(domain)
            .map_err(|err| ClientError::new(err.to_string()))?
            .min(235);
        if m == 0 {
            return Err(ClientError::new(
                "MTU computed to zero; check domain length",
            ));
        }
        return Ok(m as u32);
    }
    if use_base64ci {
        let m =
            max_payload_len_base64ci(domain).map_err(|err| ClientError::new(err.to_string()))?;
        if m == 0 {
            return Err(ClientError::new(
                "MTU computed to zero; check domain length",
            ));
        }
        return Ok(m as u32);
    }
    if use_batch {
        let m = max_payload_len_base32_batch(domain)
            .map_err(|err| ClientError::new(err.to_string()))?;
        if m == 0 {
            return Err(ClientError::new(
                "MTU computed to zero; check domain length",
            ));
        }
        return Ok(m as u32);
    }
    compute_mtu(domain_len)
}

async fn run_client_inner(
    config: &ClientConfig<'_>,
    shutdown_flag: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    ready_tx: &mut Option<StdSender<Result<u16, String>>>,
    startup_delay_ms: u64,
    pool_health: Option<Arc<PoolHealth>>,
) -> Result<i32, ClientError> {
    let domain_len = config.domain.len();
    // Validate initial MTU eagerly before binding sockets.
    let _ = compute_active_mtu(
        config.domain,
        domain_len,
        config.use_cobs255,
        config.use_base64ci,
        config.use_batch,
    )?;
    let udp = bind_udp_socket().await?;
    let udp_local_addr = udp.local_addr().map_err(map_io)?;
    let peer_addr_mode = PeerAddrMode::from_local_addr(udp_local_addr);

    let (command_tx, mut command_rx) = mpsc::unbounded_channel();
    let data_notify = Arc::new(Notify::new());
    let acceptor = ClientAcceptor::new();
    let debug_streams = config.debug_streams;
    let tcp_host = config.tcp_listen_host;
    let tcp_port = config.tcp_listen_port;
    let (listener, bound_host) = bind_tcp_listener(tcp_host, tcp_port)
        .await
        .map_err(map_io)?;
    let bound_port = listener.local_addr().map_err(map_io)?.port();
    acceptor.spawn(listener, command_tx.clone());
    info!("Listening on TCP port {} (host {})", bound_port, bound_host);

    let alpn = CString::new(SLIPSTREAM_ALPN)
        .map_err(|_| ClientError::new("ALPN contains an unexpected null byte"))?;
    let sni = CString::new(SLIPSTREAM_SNI)
        .map_err(|_| ClientError::new("SNI contains an unexpected null byte"))?;
    let cc_override = match config.congestion_control {
        Some(value) => Some(CString::new(value).map_err(|_| {
            ClientError::new("Congestion control contains an unexpected null byte")
        })?),
        None => None,
    };

    let mut state = Box::new(ClientState::new(
        command_tx,
        data_notify.clone(),
        debug_streams,
        acceptor,
    ));
    let state_ptr: *mut ClientState = &mut *state;
    let _state = state;

    let mut reconnect_delay = Duration::from_millis(RECONNECT_SLEEP_MIN_MS);
    let mut standby_commands: Vec<Command> = Vec::new();
    let mut active_use_cobs255 = config.use_cobs255;
    let mut active_use_base64ci = config.use_base64ci;
    let mut active_use_batch = config.use_batch;
    let mut active_use_tcp_batch = config.use_tcp_batch;
    let mut active_cc_profile = config.cc_profile;
    let mut active_resolvers_spec: Vec<ResolverSpec> = config.resolvers.to_vec();
    let mut current_resolver_key = active_resolvers_spec
        .first()
        .map(|s| format!("{}:{}", s.resolver.host, s.resolver.port))
        .unwrap_or_default();
    let mut consecutive_unready_failures: u32 = 0;
    let mut fallback_cursor: usize = 0;
    let mut sibling_cursor: usize = 0;
    let mut switched_to_fallback = false;
    let mut reported_base32_failure = false;
    let mut recorded_ready_key: Option<String> = None;
    let standby_idle_secs = if config.standby_idle_secs > 0 {
        config.standby_idle_secs
    } else if config.battery_saver {
        SAVER_STANDBY_IDLE_SECS
    } else {
        DEFAULT_STANDBY_IDLE_SECS
    };
    let standby_idle_us = standby_idle_secs.saturating_mul(1_000_000);

    loop {
        if active_use_base64ci {
            if let Some(ref health) = pool_health {
                if health.is_base64ci_broken(&current_resolver_key) {
                    active_use_base64ci = false;
                    info!(
                        "Skipping Base64-CI on {} (port={}; marked base64ci_broken by peer sessions)",
                        current_resolver_key, bound_port
                    );
                }
            }
        }
        let mtu = compute_active_mtu(
            config.domain,
            domain_len,
            active_use_cobs255,
            active_use_base64ci,
            active_use_batch,
        )?;
        let mut resolvers = resolve_resolvers(
            &active_resolvers_spec,
            mtu,
            config.debug_poll,
            peer_addr_mode,
        )?;
        if resolvers.is_empty() {
            return Err(ClientError::new("At least one resolver is required"));
        }

        let mut local_addr_storage = socket_addr_to_storage(udp_local_addr);

        let current_time = unsafe { picoquic_current_time() };
        let quic = unsafe {
            picoquic_create(
                8,
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                alpn.as_ptr(),
                Some(client_callback),
                state_ptr as *mut _,
                None,
                std::ptr::null_mut(),
                std::ptr::null(),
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
                return Err(ClientError::new("Could not create QUIC context"));
            }
            return Err(ClientError::new(format!(
                "Could not create QUIC context (TLS errors: {})",
                crypto_errors.join("; ")
            )));
        }
        let _quic_guard = QuicGuard::new(quic);
        let effective_cc = if active_cc_profile >= 2 {
            // DoH (2), DoT (3), and TCP:1253/53 (4) rely on slipstream_gentle_cc CWND tuning
            // inside dcubic; ignore any user `cc=bbr` override which drops CWND to 940 B on DNS MTU.
            c"dcubic".as_ptr()
        } else {
            match cc_override.as_ref() {
                Some(cstr) => cstr.as_ptr(),
                None => match resolvers[0].mode {
                    ResolverMode::Authoritative => c"bbr".as_ptr(),
                    ResolverMode::Recursive => c"dcubic".as_ptr(),
                },
            }
        };
        unsafe {
            // Configure congestion control per QUIC context (never via global slipstream_cc_override)
            // so concurrent Slipstream instances (e.g. mixed BBR/DCUBIC pings) never corrupt each other.
            configure_quic(quic, effective_cc, mtu);
            slipstream_set_gentle_cc(quic, active_cc_profile as libc::c_int);
            if active_cc_profile >= 2 {
                picoquic_set_preemptive_repeat_policy(quic, 0);
                picoquic_set_max_data_control(quic, 4096 * 1024);
            }
            picoquic_enable_path_callbacks_default(quic, 1);
        }
        if let Some(cert) = config.cert {
            configure_pinned_certificate(quic, cert).map_err(ClientError::new)?;
        }
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(Ok(bound_port));
            if startup_delay_ms > 0 {
                let mut remaining = Duration::from_millis(startup_delay_ms);
                while remaining > Duration::ZERO {
                    if shutdown_flag.load(Ordering::SeqCst) {
                        info!("Slipstream client stopped before handshake");
                        return Ok(0);
                    }
                    let chunk = remaining.min(Duration::from_millis(50));
                    tokio::select! {
                        _ = shutdown_notify.notified() => {
                            if shutdown_flag.load(Ordering::SeqCst) {
                                info!("Slipstream client stopped before handshake");
                                return Ok(0);
                            }
                        }
                        _ = sleep(chunk) => {}
                    }
                    remaining = remaining.saturating_sub(chunk);
                }
            }
        }
        let current_time = unsafe { picoquic_current_time() };
        unsafe {
            (*state_ptr).mark_activity(current_time);
        }
        let mut last_tx_us = current_time;
        let mut current_ka_tier = KeepAliveTier::Active;
        let mut current_ka_period_us = (config.keep_alive_interval as u64).saturating_mul(1000);
        let mut entered_standby = false;
        let mut server_storage = resolvers[0].storage;
        // picoquic_create_client_cnx calls picoquic_start_client_cnx internally (see picoquic/quicctx.c).
        let cnx = unsafe {
            picoquic_create_client_cnx(
                quic,
                &mut server_storage as *mut _ as *mut libc::sockaddr,
                current_time,
                0,
                sni.as_ptr(),
                alpn.as_ptr(),
                Some(client_callback),
                state_ptr as *mut _,
            )
        };
        if cnx.is_null() {
            return Err(ClientError::new("Could not create QUIC connection"));
        }

        apply_path_mode(cnx, &mut resolvers[0])?;

        unsafe {
            picoquic_set_callback(cnx, Some(client_callback), state_ptr as *mut _);
            picoquic_enable_path_callbacks(cnx, 1);
            if config.keep_alive_interval > 0 {
                picoquic_enable_keep_alive(cnx, config.keep_alive_interval as u64 * 1000);
            } else {
                picoquic_disable_keep_alive(cnx);
            }
        }

        if config.gso {
            warn!("GSO is not implemented in the Rust client loop yet.");
        }

        let mut dns_id = 1u16;
        let mut recv_buf = vec![0u8; 9216];
        let mut send_buf = vec![0u8; PICOQUIC_MAX_PACKET_SIZE];
        let send_cap = (mtu as usize).min(send_buf.len());
        let packet_loop_send_max =
            loop_send_burst_total(&resolvers, PICOQUIC_PACKET_LOOP_SEND_MAX, active_cc_profile);
        let packet_loop_recv_max =
            loop_burst_total(&resolvers, PICOQUIC_PACKET_LOOP_RECV_MAX, active_cc_profile);
        let mut ever_ready = false;
        let mut handshake_timed_out = false;
        let handshake_started_us = current_time;
        let mut zero_send_loops = 0u64;
        let mut zero_send_with_streams = 0u64;
        let mut last_flow_block_log_at = 0u64;

        loop {
            if shutdown_flag.load(Ordering::SeqCst) {
                break;
            }
            let current_time = unsafe { picoquic_current_time() };
            drain_commands_buffered(cnx, state_ptr, &mut command_rx, &mut standby_commands);
            drain_stream_data(cnx, state_ptr);
            let closing = unsafe { (*state_ptr).is_closing() };
            if closing {
                break;
            }

            let ready = unsafe { (*state_ptr).is_ready() };
            if ready {
                if !ever_ready {
                    ever_ready = true;
                    if recorded_ready_key.as_deref() != Some(current_resolver_key.as_str()) {
                        recorded_ready_key = Some(current_resolver_key.clone());
                        if let Some(ref health) = pool_health {
                            health.record_ready(&current_resolver_key);
                        }
                    }
                }
                unsafe {
                    (*state_ptr).update_acceptor_limit(cnx);
                }
                if !standby_commands.is_empty() {
                    for cmd in standby_commands.drain(..) {
                        handle_command(cnx, state_ptr, cmd);
                    }
                    drain_stream_data(cnx, state_ptr);
                }
                if reconnect_delay != Duration::from_millis(RECONNECT_SLEEP_MIN_MS) {
                    reconnect_delay = Duration::from_millis(RECONNECT_SLEEP_MIN_MS);
                }
                add_paths(cnx, &mut resolvers)?;
                for resolver in resolvers.iter_mut() {
                    if resolver.added {
                        apply_path_mode(cnx, resolver)?;
                    }
                }
            }
            drain_path_events(cnx, &mut resolvers, state_ptr, peer_addr_mode);

            for resolver in resolvers.iter_mut() {
                expire_inflight_polls(&mut resolver.inflight_poll_ids, current_time);
            }

            let streams_len_for_sleep = unsafe { (*state_ptr).streams_len() };
            let last_activity_us = unsafe { (*state_ptr).last_activity_us() };
            let idle_us = current_time.saturating_sub(last_activity_us);
            let send_backlog = unsafe { slipstream_cnx_send_backlog(cnx) };

            if ready && config.keep_alive_interval > 0 {
                let (next_tier, period_us) =
                    desired_keep_alive(config, streams_len_for_sleep, idle_us);
                if next_tier != current_ka_tier {
                    current_ka_tier = next_tier;
                    current_ka_period_us = period_us;
                    let applied_ka_us = match next_tier {
                        KeepAliveTier::Quiet | KeepAliveTier::Empty => {
                            coalesced_ka_us(current_time, last_tx_us, period_us)
                        }
                        KeepAliveTier::Active | KeepAliveTier::Warm => period_us,
                    };
                    unsafe {
                        picoquic_enable_keep_alive(cnx, applied_ka_us);
                    }
                }
            }

            // Enter 0-packet Standby for turbo sessions when empty & idle past threshold.
            if ready
                && config.allow_standby
                && streams_len_for_sleep == 0
                && standby_commands.is_empty()
                && send_backlog == 0
                && idle_us >= standby_idle_us
            {
                entered_standby = true;
                break;
            }

            if !ever_ready
                && current_time.saturating_sub(handshake_started_us) >= HANDSHAKE_WATCHDOG_US
            {
                handshake_timed_out = true;
                break;
            }

            if ready && streams_len_for_sleep == 0 && send_backlog == 0 {
                unsafe {
                    slipstream_clear_poll(cnx);
                }
            }

            let delay_us =
                unsafe { picoquic_get_next_wake_delay(quic, current_time, DNS_WAKE_DELAY_MAX_US) };
            let delay_us = if delay_us < 0 { 0 } else { delay_us as u64 };
            // Only spin at DNS_POLL_SLICE_US when there is real traffic/backlog/polls,
            // never merely because a quiet background TCP socket (APNs/Telegram) is open.
            let mut has_work =
                send_backlog > 0 || idle_us < ACTIVE_WORK_WINDOW_US || !standby_commands.is_empty();
            for resolver in resolvers.iter_mut() {
                if !refresh_resolver_path(cnx, resolver) {
                    continue;
                }
                let pending_for_sleep = match resolver.mode {
                    ResolverMode::Authoritative => {
                        if streams_len_for_sleep == 0 {
                            0
                        } else if active_cc_profile >= 2
                            && idle_us >= ACTIVE_KA_WINDOW_US
                            && send_backlog == 0
                        {
                            // Keep 1 gentle poll in flight for quiet open streams (e.g. slow HTTP POST
                            // responses, WebSockets, Telegram long-poll) so server replies arrive in 1 RTT.
                            let inflight = resolver.inflight_poll_ids.len();
                            1usize.saturating_sub(inflight)
                        } else {
                            let quality = fetch_path_quality(cnx, resolver);
                            let snapshot = resolver
                                .pacing_budget
                                .as_mut()
                                .map(|budget| budget.target_inflight(&quality, delay_us.max(1)));
                            resolver.last_pacing_snapshot = snapshot;
                            let mut target = snapshot
                                .map(|snapshot| snapshot.target_inflight)
                                .unwrap_or_else(|| cwnd_target_polls(quality.cwin, mtu));
                            let rtt_us = quality.rtt.clamp(60_000, 400_000) as usize;
                            if active_cc_profile == 2 {
                                target = if active_use_tcp_batch {
                                    let bb_cap = (rtt_us * 90 / 1_000_000).clamp(10, 20);
                                    target.clamp(4, bb_cap)
                                } else {
                                    target.clamp(10, 36)
                                };
                            } else if active_cc_profile == 3 {
                                target = if active_use_tcp_batch {
                                    let bb_cap = (rtt_us * 95 / 1_000_000).clamp(10, 22);
                                    target.clamp(4, bb_cap)
                                } else {
                                    target.clamp(12, 48)
                                };
                            } else if active_cc_profile == 4 {
                                target = if active_use_tcp_batch {
                                    let bb_cap = (rtt_us * 150 / 1_000_000).clamp(18, 36);
                                    target.clamp(6, bb_cap)
                                } else {
                                    target.clamp(16, 96)
                                };
                            }
                            let inflight_packets =
                                inflight_packet_estimate(quality.bytes_in_transit, mtu);
                            let inflight = inflight_packets.max(resolver.inflight_poll_ids.len());
                            target.saturating_sub(inflight)
                        }
                    }
                    ResolverMode::Recursive => resolver.pending_polls,
                };
                if pending_for_sleep > 0 {
                    has_work = true;
                }
                if resolver.mode == ResolverMode::Authoritative
                    && streams_len_for_sleep > 0
                    && !resolver.inflight_poll_ids.is_empty()
                    && !(active_cc_profile >= 2
                        && idle_us >= ACTIVE_KA_WINDOW_US
                        && send_backlog == 0)
                {
                    has_work = true;
                }
            }
            // Avoid a tight poll loop when idle, but keep the short slice during active transfers.
            let mut timeout_us = if has_work {
                delay_us.clamp(1, DNS_POLL_SLICE_US)
            } else {
                delay_us.max(1)
            };
            if ready
                && active_cc_profile == 0
                && streams_len_for_sleep > 0
                && idle_us < 1_000_000
                && resolvers.iter().any(|r| {
                    r.mode == ResolverMode::Recursive
                        && r.added
                        && r.pending_polls == 0
                        && r.inflight_poll_ids.is_empty()
                })
            {
                let since_tx = current_time.saturating_sub(last_tx_us);
                timeout_us = timeout_us.min(5_000u64.saturating_sub(since_tx).max(1));
            }
            if ready && config.allow_standby && streams_len_for_sleep == 0 && !has_work {
                let until_standby = standby_idle_us.saturating_sub(idle_us).max(1);
                timeout_us = timeout_us.min(until_standby);
            }
            if !ever_ready && (pool_health.is_some() || !config.fallback_resolvers.is_empty()) {
                let elapsed_hs = current_time.saturating_sub(handshake_started_us);
                let until_watchdog = HANDSHAKE_WATCHDOG_US.saturating_sub(elapsed_hs).max(1);
                timeout_us = timeout_us.min(until_watchdog);
            }
            let timeout = Duration::from_micros(timeout_us);

            tokio::select! {
                _ = shutdown_notify.notified() => {
                    if shutdown_flag.load(Ordering::SeqCst) {
                        break;
                    }
                }
                command = command_rx.recv() => {
                    if let Some(command) = command {
                        if !unsafe { (*state_ptr).is_ready() }
                            && matches!(command, Command::NewStream { .. })
                        {
                            standby_commands.push(command);
                        } else {
                            handle_command(cnx, state_ptr, command);
                        }
                    }
                }
                _ = data_notify.notified() => {}
                recv = udp.recv_from(&mut recv_buf) => {
                    match recv {
                        Ok((size, peer)) => {
                            let mut response_ctx = DnsResponseContext {
                                quic,
                                local_addr_storage: &local_addr_storage,
                                peer_addr_mode,
                                resolvers: &mut resolvers,
                                cc_profile: active_cc_profile,
                            };
                            handle_dns_response(&recv_buf[..size], peer, &mut response_ctx)?;
                            for _ in 1..packet_loop_recv_max {
                                match udp.try_recv_from(&mut recv_buf) {
                                    Ok((size, peer)) => {
                                        handle_dns_response(&recv_buf[..size], peer, &mut response_ctx)?;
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
                        }
                        Err(err) => {
                            if !is_transient_udp_error(&err) {
                                return Err(map_io(err));
                            }
                        }
                    }
                }
                _ = sleep(timeout) => {}
            }

            drain_commands_buffered(cnx, state_ptr, &mut command_rx, &mut standby_commands);
            drain_stream_data(cnx, state_ptr);
            drain_path_events(cnx, &mut resolvers, state_ptr, peer_addr_mode);

            for _ in 0..packet_loop_send_max {
                let current_time = unsafe { picoquic_current_time() };
                let mut send_length: libc::size_t = 0;
                let mut addr_to: slipstream_ffi::SockaddrStorage = unsafe { std::mem::zeroed() };
                let mut addr_from: slipstream_ffi::SockaddrStorage = unsafe { std::mem::zeroed() };
                let mut if_index: libc::c_int = 0;
                let mut log_cid = picoquic_connection_id_t {
                    id: [0; PICOQUIC_CONNECTION_ID_MAX_SIZE],
                    id_len: 0,
                };
                let mut last_cnx: *mut picoquic_cnx_t = std::ptr::null_mut();

                let ret = unsafe {
                    picoquic_prepare_next_packet_ex(
                        quic,
                        current_time,
                        send_buf.as_mut_ptr(),
                        send_cap,
                        &mut send_length,
                        &mut addr_to,
                        &mut addr_from,
                        &mut if_index,
                        &mut log_cid,
                        &mut last_cnx,
                        std::ptr::null_mut(),
                    )
                };
                if ret < 0 {
                    return Err(ClientError::new("Failed preparing outbound QUIC packet"));
                }
                if send_length == 0 {
                    zero_send_loops = zero_send_loops.saturating_add(1);
                    let streams_len = unsafe { (*state_ptr).streams_len() };
                    if streams_len > 0 {
                        zero_send_with_streams = zero_send_with_streams.saturating_add(1);
                        let flow_blocked = unsafe { slipstream_is_flow_blocked(cnx) } != 0;
                        if flow_blocked {
                            for resolver in resolvers.iter_mut() {
                                if resolver.mode == ResolverMode::Recursive && resolver.added {
                                    resolver.pending_polls = resolver.pending_polls.max(1);
                                }
                            }
                        }
                    }
                    break;
                }

                if addr_to.ss_family == 0 {
                    break;
                }
                if let Ok(dest) = sockaddr_storage_to_socket_addr(&addr_to) {
                    let dest = peer_addr_mode.canonicalize(dest);
                    if let Some(resolver) =
                        find_resolver_by_addr_mut(&mut resolvers, dest, peer_addr_mode)
                    {
                        resolver.local_addr_storage = Some(unsafe { std::ptr::read(&addr_from) });
                        resolver.debug.send_packets = resolver.debug.send_packets.saturating_add(1);
                        resolver.debug.send_bytes =
                            resolver.debug.send_bytes.saturating_add(send_length as u64);
                    }
                }

                let pkt_id = dns_id;
                dns_id = dns_id.wrapping_add(1);
                let packet = encode_slipstream_query(
                    &send_buf[..send_length],
                    config.domain,
                    pkt_id,
                    active_use_cobs255,
                    active_use_base64ci,
                    active_use_batch,
                    active_use_tcp_batch,
                )?;

                let dest = sockaddr_storage_to_socket_addr(&addr_to)?;
                let dest = peer_addr_mode.canonicalize(dest);
                local_addr_storage = addr_from;
                if let Err(err) = udp.send_to(&packet, dest).await {
                    if !is_transient_udp_error(&err) {
                        return Err(map_io(err));
                    }
                } else {
                    last_tx_us = current_time;
                    if matches!(current_ka_tier, KeepAliveTier::Quiet | KeepAliveTier::Empty)
                        && current_ka_period_us > 0
                    {
                        let aligned =
                            coalesced_ka_us(current_time, last_tx_us, current_ka_period_us);
                        unsafe {
                            picoquic_enable_keep_alive(cnx, aligned);
                        }
                    }
                }
            }

            let has_ready_stream = unsafe { slipstream_has_ready_stream(cnx) != 0 };
            let flow_blocked = unsafe { slipstream_is_flow_blocked(cnx) != 0 };
            let streams_len = unsafe { (*state_ptr).streams_len() };
            if streams_len > 0 && has_ready_stream && flow_blocked {
                let now = unsafe { picoquic_current_time() };
                if now.saturating_sub(last_flow_block_log_at) >= FLOW_BLOCKED_LOG_INTERVAL_US {
                    let metrics = unsafe { (*state_ptr).stream_debug_metrics() };
                    let backlog = unsafe { (*state_ptr).stream_backlog_summaries(8) };
                    let (enqueued_bytes, last_enqueue_at) =
                        unsafe { (*state_ptr).debug_snapshot() };
                    let last_enqueue_ms = if last_enqueue_at == 0 {
                        0
                    } else {
                        now.saturating_sub(last_enqueue_at) / 1_000
                    };
                    error!(
                        "connection flow blocked: streams={} streams_with_rx_queued={} queued_bytes_total={} streams_with_recv_fin={} streams_with_send_fin={} streams_discarding={} streams_with_unconsumed_rx={} enqueued_bytes={} last_enqueue_ms={} zero_send_with_streams={} zero_send_loops={} flow_blocked={} has_ready_stream={} backlog={:?}",
                        streams_len,
                        metrics.streams_with_rx_queued,
                        metrics.queued_bytes_total,
                        metrics.streams_with_recv_fin,
                        metrics.streams_with_send_fin,
                        metrics.streams_discarding,
                        metrics.streams_with_unconsumed_rx,
                        enqueued_bytes,
                        last_enqueue_ms,
                        zero_send_with_streams,
                        zero_send_loops,
                        flow_blocked,
                        has_ready_stream,
                        backlog
                    );
                    last_flow_block_log_at = now;
                }
            }
            for resolver in resolvers.iter_mut() {
                if !refresh_resolver_path(cnx, resolver) {
                    continue;
                }
                match resolver.mode {
                    ResolverMode::Authoritative => {
                        let now_poll = unsafe { picoquic_current_time() };
                        let poll_idle_us =
                            now_poll.saturating_sub(unsafe { (*state_ptr).last_activity_us() });
                        let poll_backlog = unsafe { slipstream_cnx_send_backlog(cnx) };
                        let quality = fetch_path_quality(cnx, resolver);
                        let snapshot = resolver.last_pacing_snapshot;
                        let mut pacing_target = snapshot
                            .map(|snapshot| snapshot.target_inflight)
                            .unwrap_or_else(|| cwnd_target_polls(quality.cwin, mtu));
                        let quiet_tls_stream = active_cc_profile >= 2
                            && poll_idle_us >= ACTIVE_KA_WINDOW_US
                            && poll_backlog == 0;
                        let rtt_us = quality.rtt.clamp(60_000, 400_000) as usize;
                        if active_cc_profile == 2 {
                            pacing_target = if quiet_tls_stream {
                                1
                            } else if active_use_tcp_batch {
                                let bb_cap = (rtt_us * 90 / 1_000_000).clamp(10, 20);
                                pacing_target.clamp(4, bb_cap)
                            } else {
                                pacing_target.clamp(10, 36)
                            };
                        } else if active_cc_profile == 3 {
                            pacing_target = if quiet_tls_stream {
                                1
                            } else if active_use_tcp_batch {
                                let bb_cap = (rtt_us * 95 / 1_000_000).clamp(10, 22);
                                pacing_target.clamp(4, bb_cap)
                            } else {
                                pacing_target.clamp(12, 40)
                            };
                        } else if active_cc_profile == 4 {
                            pacing_target = if quiet_tls_stream {
                                1
                            } else if active_use_tcp_batch {
                                let bb_cap = (rtt_us * 150 / 1_000_000).clamp(18, 36);
                                pacing_target.clamp(6, bb_cap)
                            } else {
                                pacing_target.clamp(12, 48)
                            };
                        }
                        let inflight_packets =
                            inflight_packet_estimate(quality.bytes_in_transit, mtu);
                        let inflight = inflight_packets.max(resolver.inflight_poll_ids.len());
                        let poll_deficit =
                            if streams_len == 0 || (has_ready_stream && !flow_blocked) {
                                0
                            } else {
                                pacing_target.saturating_sub(inflight)
                            };
                        if poll_deficit > 0 && resolver.debug.enabled {
                            debug!(
                                "cc_state: {} cwnd={} in_transit={} inflight_polls={} rtt_us={} flow_blocked={} deficit={}",
                                resolver.label(),
                                quality.cwin,
                                quality.bytes_in_transit,
                                resolver.inflight_poll_ids.len(),
                                quality.rtt,
                                flow_blocked,
                                poll_deficit
                            );
                        }
                        if poll_deficit > 0 {
                            let burst_max = path_poll_burst_max(resolver, active_cc_profile);
                            let mut to_send = poll_deficit.min(burst_max);
                            send_poll_queries(
                                cnx,
                                &udp,
                                config,
                                active_use_cobs255,
                                active_use_base64ci,
                                active_use_batch,
                                active_use_tcp_batch,
                                &mut local_addr_storage,
                                &mut dns_id,
                                resolver,
                                peer_addr_mode,
                                &mut to_send,
                                &mut send_buf[..send_cap],
                            )
                            .await?;
                        }
                    }
                    ResolverMode::Recursive => {
                        resolver.last_pacing_snapshot = None;
                        if active_cc_profile == 0
                            && resolver.pending_polls == 0
                            && resolver.inflight_poll_ids.is_empty()
                            && streams_len > 0
                            && !has_ready_stream
                        {
                            let now_rec = unsafe { picoquic_current_time() };
                            let rec_idle_us =
                                now_rec.saturating_sub(unsafe { (*state_ptr).last_activity_us() });
                            if rec_idle_us < 1_000_000
                                && now_rec.saturating_sub(last_tx_us) >= 5_000
                            {
                                resolver.pending_polls = 1;
                            }
                        }
                        if resolver.pending_polls > 0 {
                            let burst_max = path_poll_burst_max(resolver, active_cc_profile);
                            if resolver.pending_polls > burst_max {
                                let mut to_send = burst_max;
                                send_poll_queries(
                                    cnx,
                                    &udp,
                                    config,
                                    active_use_cobs255,
                                    active_use_base64ci,
                                    active_use_batch,
                                    active_use_tcp_batch,
                                    &mut local_addr_storage,
                                    &mut dns_id,
                                    resolver,
                                    peer_addr_mode,
                                    &mut to_send,
                                    &mut send_buf[..send_cap],
                                )
                                .await?;
                                if to_send < burst_max {
                                    last_tx_us = unsafe { picoquic_current_time() };
                                }
                                resolver.pending_polls = resolver
                                    .pending_polls
                                    .saturating_sub(burst_max)
                                    .saturating_add(to_send);
                            } else {
                                let before = resolver.pending_polls;
                                let mut pending = before;
                                send_poll_queries(
                                    cnx,
                                    &udp,
                                    config,
                                    active_use_cobs255,
                                    active_use_base64ci,
                                    active_use_batch,
                                    active_use_tcp_batch,
                                    &mut local_addr_storage,
                                    &mut dns_id,
                                    resolver,
                                    peer_addr_mode,
                                    &mut pending,
                                    &mut send_buf[..send_cap],
                                )
                                .await?;
                                if pending < before {
                                    last_tx_us = unsafe { picoquic_current_time() };
                                }
                                resolver.pending_polls = pending;
                            }
                        }
                    }
                }
            }

            let report_time = unsafe { picoquic_current_time() };
            let (enqueued_bytes, last_enqueue_at) = unsafe { (*state_ptr).debug_snapshot() };
            let streams_len = unsafe { (*state_ptr).streams_len() };
            for resolver in resolvers.iter_mut() {
                resolver.debug.enqueued_bytes = enqueued_bytes;
                resolver.debug.last_enqueue_at = last_enqueue_at;
                resolver.debug.zero_send_loops = zero_send_loops;
                resolver.debug.zero_send_with_streams = zero_send_with_streams;
                if !refresh_resolver_path(cnx, resolver) {
                    continue;
                }
                let inflight_polls = resolver.inflight_poll_ids.len();
                let pending_for_debug = match resolver.mode {
                    ResolverMode::Authoritative => {
                        let quality = fetch_path_quality(cnx, resolver);
                        let inflight_packets =
                            inflight_packet_estimate(quality.bytes_in_transit, mtu);
                        resolver
                            .last_pacing_snapshot
                            .map(|snapshot| {
                                snapshot.target_inflight.saturating_sub(inflight_packets)
                            })
                            .unwrap_or(0)
                    }
                    ResolverMode::Recursive => resolver.pending_polls,
                };
                maybe_report_debug(
                    resolver,
                    report_time,
                    streams_len,
                    pending_for_debug,
                    inflight_polls,
                    resolver.last_pacing_snapshot,
                );
            }
        }

        let session_tx_packets: u64 = resolvers.iter().map(|r| r.debug.send_packets).sum();
        unsafe {
            picoquic_close(cnx, 0);
        }
        drop(_quic_guard);

        if shutdown_flag.load(Ordering::SeqCst) {
            standby_commands.clear();
            let _ = drain_disconnected_commands(&mut command_rx);
            info!(
                "Slipstream client stopped cleanly (tx_packets={})",
                session_tx_packets
            );
            return Ok(0);
        }

        if entered_standby {
            #[cfg(target_vendor = "apple")]
            unsafe {
                extern "C" {
                    fn malloc_zone_pressure_relief(
                        zone: *mut std::ffi::c_void,
                        goal: usize,
                    ) -> usize;
                }
                malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
            }
            unsafe {
                (*state_ptr).reset_for_reconnect();
                (*state_ptr).set_standby_acceptor_limit(64);
            }
            info!(
                "Session entered standby (port={}, idle={}s, tx_packets={})",
                bound_port, standby_idle_secs, session_tx_packets
            );
            loop {
                tokio::select! {
                    _ = shutdown_notify.notified() => {
                        if shutdown_flag.load(Ordering::SeqCst) {
                            standby_commands.clear();
                            info!("Slipstream client stopped in standby (port={})", bound_port);
                            return Ok(0);
                        }
                    }
                    cmd = command_rx.recv() => {
                        match cmd {
                            Some(cmd @ Command::NewStream { .. }) => {
                                standby_commands.push(cmd);
                                info!("Session waking from standby (port={})", bound_port);
                                break;
                            }
                            Some(_) => continue,
                            None => return Ok(0),
                        }
                    }
                }
            }
            reconnect_delay = Duration::from_millis(RECONNECT_SLEEP_MIN_MS);
            continue;
        }

        standby_commands.clear();
        unsafe {
            (*state_ptr).reset_for_reconnect();
        }
        let dropped = drain_disconnected_commands(&mut command_rx);
        if dropped > 0 {
            warn!("Dropped {} queued commands while reconnecting", dropped);
        }
        let already_proven = recorded_ready_key.as_deref() == Some(current_resolver_key.as_str());
        if ever_ready {
            consecutive_unready_failures = 0;
        } else if (already_proven || active_use_tcp_batch) && consecutive_unready_failures == 0 {
            consecutive_unready_failures += 1;
            warn!(
                "Transient handshake timeout on proven resolver (port={}, resolver={}); retrying without downgrade",
                bound_port, current_resolver_key
            );
        } else if active_use_tcp_batch {
            active_use_tcp_batch = false;
            warn!(
                "Falling back from TCP Big-Batch to UDP Batch-3850 after {} (port={}, resolver={})",
                if handshake_timed_out {
                    "5s handshake timeout"
                } else {
                    "failed handshake"
                },
                bound_port,
                current_resolver_key
            );
            reconnect_delay = Duration::from_millis(RECONNECT_SLEEP_MIN_MS);
        } else if active_use_cobs255 {
            active_use_cobs255 = false;
            warn!(
                "Falling back from COBS-255 to Base64-CI/Base32 after {} (port={}, resolver={})",
                if handshake_timed_out {
                    "5s handshake timeout"
                } else {
                    "failed handshake"
                },
                bound_port,
                current_resolver_key
            );
            reconnect_delay = Duration::from_millis(RECONNECT_SLEEP_MIN_MS);
        } else if active_use_base64ci {
            // Downgrading Base64-CI -> Base32 is NOT resolver death; never count it toward
            // PoolHealth failover. Give this session a full fresh 5s window in Base32.
            active_use_base64ci = false;
            if let Some(ref health) = pool_health {
                health.record_base64ci_failure(&current_resolver_key);
            }
            warn!(
                "Falling back from Base64-CI to Base32 after {} (port={}, resolver={})",
                if handshake_timed_out {
                    "5s handshake timeout"
                } else {
                    "failed handshake"
                },
                bound_port,
                current_resolver_key
            );
            reconnect_delay = Duration::from_millis(RECONNECT_SLEEP_MIN_MS);
        } else if active_use_batch {
            active_use_batch = false;
            warn!(
                "Disabling Batch-3850 fallback to legacy single-packet mode (port={}, resolver={})",
                bound_port, current_resolver_key
            );
            reconnect_delay = Duration::from_millis(RECONNECT_SLEEP_MIN_MS);
        } else {
            // Session failed in Base32.
            consecutive_unready_failures = consecutive_unready_failures.saturating_add(1);
            if let Some(ref health) = pool_health {
                if !switched_to_fallback {
                    let group_failover = health
                        .record_base32_failure(&current_resolver_key, !reported_base32_failure);
                    reported_base32_failure = true;

                    // Step A: Prefer a healthy sibling priority resolver (ready_count > 0) before Yandex!
                    if let Some((good, good_b64)) = health.pick_healthy_priority_sibling(
                        &current_resolver_key,
                        sibling_cursor,
                        1,
                    ) {
                        sibling_cursor = sibling_cursor.wrapping_add(1);
                        warn!(
                            "Switching session (port={}) from unhealthy priority {} to healthy sibling priority {} (cc_profile={}, base64ci={})",
                            bound_port,
                            current_resolver_key,
                            good.key,
                            good.cc_profile,
                            good_b64
                        );
                        current_resolver_key = good.key;
                        active_resolvers_spec = vec![good.spec];
                        active_cc_profile = good.cc_profile;
                        active_use_base64ci = good_b64;
                        consecutive_unready_failures = 0;
                        reported_base32_failure = false;
                        reconnect_delay = Duration::from_millis(RECONNECT_SLEEP_MIN_MS);
                    } else if !health.any_priority_healthy()
                        && (group_failover || consecutive_unready_failures >= 2)
                        && !config.fallback_resolvers.is_empty()
                    {
                        // Step B: Only fall back to Yandex when ALL priority resolvers are unhealthy.
                        let next_spec = config.fallback_resolvers
                            [fallback_cursor % config.fallback_resolvers.len()]
                        .clone();
                        fallback_cursor = fallback_cursor.wrapping_add(1);
                        switched_to_fallback = true;
                        consecutive_unready_failures = 0;
                        active_use_base64ci = false;
                        if is_yandex_resolver_spec(&next_spec) {
                            active_cc_profile = 1;
                        }
                        current_resolver_key =
                            format!("{}:{}", next_spec.resolver.host, next_spec.resolver.port);
                        warn!(
                            "Runtime health failover: all priority DNS unhealthy; switching session (port={}) to fallback resolver {} (cc_profile={}, base32)",
                            bound_port, current_resolver_key, active_cc_profile
                        );
                        active_resolvers_spec = vec![next_spec];
                        reconnect_delay = Duration::from_millis(RECONNECT_SLEEP_MIN_MS);
                    }
                } else if consecutive_unready_failures >= 2 && !config.fallback_resolvers.is_empty()
                {
                    let next_spec = config.fallback_resolvers
                        [fallback_cursor % config.fallback_resolvers.len()]
                    .clone();
                    fallback_cursor = fallback_cursor.wrapping_add(1);
                    consecutive_unready_failures = 0;
                    if is_yandex_resolver_spec(&next_spec) {
                        active_cc_profile = 1;
                    }
                    current_resolver_key =
                        format!("{}:{}", next_spec.resolver.host, next_spec.resolver.port);
                    warn!(
                        "Switching dead fallback session (port={}) to next fallback resolver {} (cc_profile={})",
                        bound_port, current_resolver_key, active_cc_profile
                    );
                    active_resolvers_spec = vec![next_spec];
                    reconnect_delay = Duration::from_millis(RECONNECT_SLEEP_MIN_MS);
                }
            } else if consecutive_unready_failures >= 2 && !config.fallback_resolvers.is_empty() {
                let next_spec = config.fallback_resolvers
                    [fallback_cursor % config.fallback_resolvers.len()]
                .clone();
                fallback_cursor = fallback_cursor.wrapping_add(1);
                switched_to_fallback = true;
                consecutive_unready_failures = 0;
                if is_yandex_resolver_spec(&next_spec) {
                    active_cc_profile = 1;
                } else if next_spec.resolver.host == "127.0.0.1" {
                    active_cc_profile = 2;
                }
                current_resolver_key =
                    format!("{}:{}", next_spec.resolver.host, next_spec.resolver.port);
                warn!(
                    "Switching dead session (port={}) to fallback resolver {} (cc_profile={})",
                    bound_port, current_resolver_key, active_cc_profile
                );
                active_resolvers_spec = vec![next_spec];
                reconnect_delay = Duration::from_millis(RECONNECT_SLEEP_MIN_MS);
            }
        }
        warn!(
            "Connection closed; reconnecting in {}ms",
            reconnect_delay.as_millis()
        );
        // Sleep in small chunks and drop commands that arrive while disconnected.
        let mut remaining_sleep = reconnect_delay;
        while remaining_sleep > Duration::ZERO {
            if shutdown_flag.load(Ordering::SeqCst) {
                info!("Slipstream client stopped during reconnect");
                return Ok(0);
            }
            let chunk = remaining_sleep.min(Duration::from_millis(100));
            tokio::select! {
                _ = shutdown_notify.notified() => {
                    if shutdown_flag.load(Ordering::SeqCst) {
                        info!("Slipstream client stopped during reconnect");
                        return Ok(0);
                    }
                }
                _ = sleep(chunk) => {}
            }
            remaining_sleep -= chunk;
            let _ = drain_disconnected_commands(&mut command_rx);
        }
        reconnect_delay = (reconnect_delay * 2).min(Duration::from_millis(RECONNECT_SLEEP_MAX_MS));
    }
}
