use crate::mini_batch::{
    bind_loopback_udp, send_large_dns_chunks, send_synthetic_servfail, LOCAL_UDP_SAFE_MAX_BYTES,
};
use bytes::Bytes;
use h2::client::SendRequest;
use http::{Method, Request, StatusCode, Version};
use rustls::pki_types::ServerName;
use std::cell::RefCell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

#[derive(Clone, Copy, Debug)]
pub struct DohEndpoint {
    pub ip: &'static str,
    pub port: u16,
    pub sni: &'static str,
}

pub const YANDEX_DOH_ENDPOINTS: &[DohEndpoint] = &[
    DohEndpoint {
        ip: "77.88.8.8",
        port: 443,
        sni: "common.dot.dns.yandex.net",
    },
    DohEndpoint {
        ip: "77.88.8.1",
        port: 443,
        sni: "common.dot.dns.yandex.net",
    },
    DohEndpoint {
        ip: "77.88.8.88",
        port: 443,
        sni: "safe.dot.dns.yandex.net",
    },
    DohEndpoint {
        ip: "77.88.8.2",
        port: 443,
        sni: "safe.dot.dns.yandex.net",
    },
    DohEndpoint {
        ip: "77.88.8.7",
        port: 443,
        sni: "family.dot.dns.yandex.net",
    },
    DohEndpoint {
        ip: "77.88.8.3",
        port: 443,
        sni: "family.dot.dns.yandex.net",
    },
];

const DEFAULT_H2_POOL_SLOTS: usize = 6;
const LAZY_OPEN_INFLIGHT_THRESHOLD: usize = 2;
const H2_MAX_CONCURRENT_PER_CONN: usize = 8;
const H2_PREWARM_AT_REQ: usize = 6;
const H2_MAX_REQS_PER_CONN: usize = 22;
const EXTRA_SLOT_IDLE_TTL: Duration = Duration::from_secs(10);
const EXTRA_SLOT_SWEEP_INTERVAL: Duration = Duration::from_secs(5);
const MAX_INFLIGHT_STREAMS: usize = 32;
const AGG_MAX_INFLIGHT_STREAMS: usize = 384;
const CONNECT_TIMEOUT: Duration = Duration::from_millis(2000);
const REQUEST_TIMEOUT: Duration = Duration::from_millis(2200);
const MAX_DNS_RESPONSE_BYTES: usize = 65_535;

static SHARED_ROOT_STORE: OnceLock<Arc<rustls::RootCertStore>> = OnceLock::new();
static SHARED_TLS_CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
static TEST_DELAY_MS: OnceLock<u64> = OnceLock::new();
#[cfg(target_vendor = "apple")]
static LAST_MALLOC_TRIM_MS: AtomicU64 = AtomicU64::new(0);

#[cfg(target_vendor = "apple")]
extern "C" {
    fn malloc_zone_pressure_relief(zone: *mut std::ffi::c_void, goal: usize) -> usize;
}

pub(crate) fn maybe_trim_malloc() {
    #[cfg(target_vendor = "apple")]
    {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let prev = LAST_MALLOC_TRIM_MS.load(Ordering::Relaxed);
        if now_ms.saturating_sub(prev) >= 300
            && LAST_MALLOC_TRIM_MS
                .compare_exchange(prev, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            unsafe {
                malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
            }
        }
    }
}

pub(crate) fn test_delay_ms() -> u64 {
    *TEST_DELAY_MS.get_or_init(|| {
        std::env::var("SLIPSTREAM_TEST_DELAY_MS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0)
    })
}

pub(crate) fn shared_root_store() -> Arc<rustls::RootCertStore> {
    Arc::clone(SHARED_ROOT_STORE.get_or_init(|| {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Arc::new(root_store)
    }))
}

#[allow(deprecated)]
fn shared_tls_config() -> Arc<rustls::ClientConfig> {
    Arc::clone(SHARED_TLS_CONFIG.get_or_init(|| {
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("rustls default protocol versions")
        .with_root_certificates(shared_root_store())
        .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        Arc::new(cfg)
    }))
}

pub struct DohBridgeHandle {
    pub endpoint: &'static DohEndpoint,
    pub local_addr: SocketAddr,
    metrics: Arc<BridgeMetrics>,
    stop_flag: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
    join: Option<JoinHandle<()>>,
}

impl DohBridgeHandle {
    pub fn label(&self) -> String {
        format!("doh:{}:{}", self.endpoint.ip, self.endpoint.port)
    }

    pub fn stop(&mut self) {
        let was_stopped = self.stop_flag.swap(true, Ordering::SeqCst);
        self.stop_notify.notify_waiters();
        if let Some(join) = self.join.take() {
            join.abort();
        }
        if !was_stopped {
            let rx = self.metrics.rx_udp.load(Ordering::Relaxed);
            if rx > 0 {
                tracing::info!(
                    "DoH bridge {}: rx={} ok_data={} ok_small={} big_batch={} prewarm={} http_err={} transport_err={} timeout={} drop_sem={}",
                    self.endpoint.ip,
                    rx,
                    self.metrics.ok_data.load(Ordering::Relaxed),
                    self.metrics.ok_small.load(Ordering::Relaxed),
                    self.metrics.big_batch_rx.load(Ordering::Relaxed),
                    self.metrics.prewarm_hits.load(Ordering::Relaxed),
                    self.metrics.http_err.load(Ordering::Relaxed),
                    self.metrics.transport_err.load(Ordering::Relaxed),
                    self.metrics.timeout_err.load(Ordering::Relaxed),
                    self.metrics.drop_sem.load(Ordering::Relaxed),
                );
            }
        }
    }
}

impl Drop for DohBridgeHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct DohAggregatorHandle {
    pub local_addr: SocketAddr,
    endpoint_count: usize,
    metrics: Arc<BridgeMetrics>,
    stop_flag: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
    join: Option<JoinHandle<()>>,
}

impl DohAggregatorHandle {
    pub fn stop(&mut self) {
        let was_stopped = self.stop_flag.swap(true, Ordering::SeqCst);
        self.stop_notify.notify_waiters();
        if let Some(join) = self.join.take() {
            join.abort();
        }
        if !was_stopped {
            let rx = self.metrics.rx_udp.load(Ordering::Relaxed);
            if rx > 0 {
                tracing::info!(
                    "DoH aggregator ({} IPs): rx={} ok_data={} ok_small={} big_batch={} prewarm={} http_err={} transport_err={} timeout={} drop_sem={}",
                    self.endpoint_count,
                    rx,
                    self.metrics.ok_data.load(Ordering::Relaxed),
                    self.metrics.ok_small.load(Ordering::Relaxed),
                    self.metrics.big_batch_rx.load(Ordering::Relaxed),
                    self.metrics.prewarm_hits.load(Ordering::Relaxed),
                    self.metrics.http_err.load(Ordering::Relaxed),
                    self.metrics.transport_err.load(Ordering::Relaxed),
                    self.metrics.timeout_err.load(Ordering::Relaxed),
                    self.metrics.drop_sem.load(Ordering::Relaxed),
                );
            }
        }
    }
}

impl Drop for DohAggregatorHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

struct StandbyH2 {
    conn_id: u64,
    sender: SendRequest<Bytes>,
    driver: JoinHandle<()>,
}

struct H2Slot {
    conn_id: u64,
    sender: Option<SendRequest<Bytes>>,
    driver: Option<JoinHandle<()>>,
    standby: Option<StandbyH2>,
    connecting: bool,
    prewarming: bool,
    inflight: usize,
    reqs_sent: usize,
    last_used: Instant,
    connect_wait: Rc<Notify>,
    stream_sem: Rc<Semaphore>,
}

impl H2Slot {
    fn new() -> Self {
        Self {
            conn_id: 0,
            sender: None,
            driver: None,
            standby: None,
            connecting: false,
            prewarming: false,
            inflight: 0,
            reqs_sent: 0,
            last_used: Instant::now(),
            connect_wait: Rc::new(Notify::new()),
            stream_sem: Rc::new(Semaphore::new(H2_MAX_CONCURRENT_PER_CONN)),
        }
    }

    fn invalidate_if(&mut self, failed_conn_id: u64) {
        if self.conn_id == failed_conn_id {
            self.sender = None;
            self.reqs_sent = 0;
        }
        if self
            .standby
            .as_ref()
            .map(|st| st.conn_id == failed_conn_id)
            .unwrap_or(false)
        {
            self.standby = None;
        }
    }

    fn evict_idle(&mut self) {
        self.sender = None;
        self.reqs_sent = 0;
        if let Some(driver) = self.driver.take() {
            driver.abort();
        }
        if let Some(st) = self.standby.take() {
            st.driver.abort();
        }
    }
}

struct SlotGuard {
    slot: Rc<RefCell<H2Slot>>,
}

impl SlotGuard {
    fn acquire(slot: Rc<RefCell<H2Slot>>) -> Self {
        {
            let mut s = slot.borrow_mut();
            s.inflight += 1;
            s.last_used = Instant::now();
        }
        Self { slot }
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        let mut s = self.slot.borrow_mut();
        s.inflight = s.inflight.saturating_sub(1);
        s.last_used = Instant::now();
    }
}

struct H2Pool {
    slots: Vec<Rc<RefCell<H2Slot>>>,
    next_slot: RefCell<usize>,
    next_conn_id: RefCell<u64>,
    drivers: Rc<RefCell<Vec<JoinHandle<()>>>>,
}

impl H2Pool {
    fn new(max_slots: usize) -> Self {
        let n = max_slots.clamp(1, DEFAULT_H2_POOL_SLOTS);
        let mut slots = Vec::with_capacity(n);
        for _ in 0..n {
            slots.push(Rc::new(RefCell::new(H2Slot::new())));
        }
        Self {
            slots,
            next_slot: RefCell::new(0),
            next_conn_id: RefCell::new(1),
            drivers: Rc::new(RefCell::new(Vec::new())),
        }
    }

    fn total_inflight(&self) -> usize {
        self.slots.iter().map(|s| s.borrow().inflight).sum()
    }

    fn pick_slot(&self, avoid_idx: Option<usize>) -> (usize, Rc<RefCell<H2Slot>>) {
        let n = self.slots.len();
        let start = {
            let mut idx = self.next_slot.borrow_mut();
            let cur = *idx % n;
            *idx = idx.wrapping_add(1);
            cur
        };

        let mut best_open: Option<(usize, usize)> = None;
        let mut first_closed: Option<usize> = None;

        for offset in 0..n {
            let i = (start + offset) % n;
            if Some(i) == avoid_idx && n > 1 {
                continue;
            }
            let s = self.slots[i].borrow();
            if s.sender.is_some() || s.standby.is_some() || s.connecting {
                let replace = match best_open {
                    None => true,
                    Some((best_inf, _)) => s.inflight < best_inf,
                };
                if replace {
                    best_open = Some((s.inflight, i));
                }
            } else if first_closed.is_none() || (i == 0 && first_closed != Some(0)) {
                first_closed = Some(i);
            }
        }

        if let Some((inf, idx)) = best_open {
            if inf < LAZY_OPEN_INFLIGHT_THRESHOLD {
                return (idx, Rc::clone(&self.slots[idx]));
            }
        }

        if let Some(idx) = first_closed {
            return (idx, Rc::clone(&self.slots[idx]));
        }

        let idx = best_open.map(|(_, i)| i).unwrap_or(0);
        (idx, Rc::clone(&self.slots[idx]))
    }

    fn has_open_extra_slots(&self) -> bool {
        self.slots.iter().enumerate().any(|(idx, slot)| {
            let s = slot.borrow();
            if idx == 0 {
                s.standby.is_some()
            } else {
                s.sender.is_some() || s.driver.is_some() || s.standby.is_some()
            }
        })
    }

    fn evict_idle_extra_slots(&self, ttl: Duration) {
        let mut evicted = false;
        for (idx, slot) in self.slots.iter().enumerate() {
            let mut s = slot.borrow_mut();
            if s.inflight == 0 && !s.connecting && s.last_used.elapsed() >= ttl {
                if idx == 0 {
                    if let Some(st) = s.standby.take() {
                        st.driver.abort();
                        evicted = true;
                    }
                } else if s.sender.is_some() || s.driver.is_some() || s.standby.is_some() {
                    s.evict_idle();
                    evicted = true;
                }
            }
        }
        self.drivers.borrow_mut().retain(|h| !h.is_finished());
        if evicted {
            maybe_trim_malloc();
        }
    }

    fn alloc_conn_id(&self) -> u64 {
        let mut id = self.next_conn_id.borrow_mut();
        let current = *id;
        *id = id.wrapping_add(1);
        current
    }

    fn track_detached_driver(&self, handle: JoinHandle<()>) {
        let mut list = self.drivers.borrow_mut();
        list.retain(|h| !h.is_finished());
        if !handle.is_finished() {
            list.push(handle);
        }
        drop(list);
        maybe_trim_malloc();
    }

    fn abort_all(&self) {
        for slot in &self.slots {
            slot.borrow_mut().evict_idle();
        }
        for h in self.drivers.borrow_mut().drain(..) {
            h.abort();
        }
    }
}

async fn establish_h2(
    endpoint: &'static DohEndpoint,
    conn_id: u64,
    slot: Rc<RefCell<H2Slot>>,
    stop_flag: &Arc<AtomicBool>,
    stop_notify: &Arc<Notify>,
    shutdown_flag: &Arc<AtomicBool>,
    shutdown_notify: &Arc<Notify>,
) -> Result<(SendRequest<Bytes>, JoinHandle<()>), String> {
    if stop_flag.load(Ordering::SeqCst) || shutdown_flag.load(Ordering::SeqCst) {
        return Err("stopped".to_string());
    }
    let delay = test_delay_ms();
    if delay > 0 {
        tokio::time::sleep(Duration::from_millis(delay)).await;
        if stop_flag.load(Ordering::SeqCst) || shutdown_flag.load(Ordering::SeqCst) {
            return Err("stopped".to_string());
        }
    }
    let addr = format!("{}:{}", endpoint.ip, endpoint.port);
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr))
        .await
        .map_err(|_| "tcp connect timeout".to_string())?
        .map_err(|e| format!("tcp connect: {}", e))?;
    let _ = tcp.set_nodelay(true);

    let server_name =
        ServerName::try_from(endpoint.sni).map_err(|_| format!("invalid sni {}", endpoint.sni))?;
    let connector = TlsConnector::from(shared_tls_config());
    let mut tls = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| "tls handshake timeout".to_string())?
        .map_err(|e| format!("tls handshake: {}", e))?;
    tls.get_mut().1.set_buffer_limit(Some(6 * 1024));

    let mut builder = h2::client::Builder::new();
    builder
        .initial_window_size(64 * 1024)
        .initial_connection_window_size(128 * 1024)
        .max_send_buffer_size(8 * 1024)
        .max_concurrent_streams(MAX_INFLIGHT_STREAMS as u32);

    let (send_request, connection) = tokio::time::timeout(CONNECT_TIMEOUT, builder.handshake(tls))
        .await
        .map_err(|_| "h2 handshake timeout".to_string())?
        .map_err(|e| format!("h2 handshake: {}", e))?;

    let d_stop_flag = Arc::clone(stop_flag);
    let d_stop_notify = Arc::clone(stop_notify);
    let d_shut_flag = Arc::clone(shutdown_flag);
    let d_shut_notify = Arc::clone(shutdown_notify);
    let driver = tokio::task::spawn_local(async move {
        tokio::select! {
            _ = connection => {}
            _ = d_stop_notify.notified() => {
                if d_stop_flag.load(Ordering::SeqCst) {}
            }
            _ = d_shut_notify.notified() => {
                if d_shut_flag.load(Ordering::SeqCst) {}
            }
        }
        slot.borrow_mut().invalidate_if(conn_id);
    });

    Ok((send_request, driver))
}

#[allow(clippy::too_many_arguments)]
fn spawn_h2_prewarm(
    pool: &Rc<H2Pool>,
    slot: &Rc<RefCell<H2Slot>>,
    endpoint: &'static DohEndpoint,
    stop_flag: &Arc<AtomicBool>,
    stop_notify: &Arc<Notify>,
    shutdown_flag: &Arc<AtomicBool>,
    shutdown_notify: &Arc<Notify>,
) {
    {
        let mut s = slot.borrow_mut();
        if s.prewarming || s.standby.is_some() {
            return;
        }
        s.prewarming = true;
    }
    let conn_id = pool.alloc_conn_id();
    let p_pool = Rc::clone(pool);
    let p_slot = Rc::clone(slot);
    let p_stop_flag = Arc::clone(stop_flag);
    let p_stop_notify = Arc::clone(stop_notify);
    let p_shut_flag = Arc::clone(shutdown_flag);
    let p_shut_notify = Arc::clone(shutdown_notify);

    tokio::task::spawn_local(async move {
        let res = establish_h2(
            endpoint,
            conn_id,
            Rc::clone(&p_slot),
            &p_stop_flag,
            &p_stop_notify,
            &p_shut_flag,
            &p_shut_notify,
        )
        .await;
        let mut s = p_slot.borrow_mut();
        s.prewarming = false;
        if p_stop_flag.load(Ordering::SeqCst) || p_shut_flag.load(Ordering::SeqCst) {
            if let Ok((_, driver)) = res {
                driver.abort();
            }
            return;
        }
        if let Ok((sender, driver)) = res {
            if s.sender.is_none() {
                s.conn_id = conn_id;
                s.sender = Some(sender);
                s.reqs_sent = 0;
                s.last_used = Instant::now();
                if let Some(prev) = s.driver.replace(driver) {
                    p_pool.track_detached_driver(prev);
                }
                s.connect_wait.notify_waiters();
            } else {
                if let Some(old_st) = s.standby.replace(StandbyH2 {
                    conn_id,
                    sender,
                    driver,
                }) {
                    old_st.driver.abort();
                }
            }
        } else {
            s.connect_wait.notify_waiters();
        }
    });
}

#[allow(clippy::too_many_arguments)]
async fn get_h2_sender(
    pool: &Rc<H2Pool>,
    slot: &Rc<RefCell<H2Slot>>,
    endpoint: &'static DohEndpoint,
    metrics: &Arc<BridgeMetrics>,
    stop_flag: &Arc<AtomicBool>,
    stop_notify: &Arc<Notify>,
    shutdown_flag: &Arc<AtomicBool>,
    shutdown_notify: &Arc<Notify>,
) -> Result<(u64, SendRequest<Bytes>), String> {
    loop {
        if stop_flag.load(Ordering::SeqCst) || shutdown_flag.load(Ordering::SeqCst) {
            return Err("stopped".to_string());
        }
        let mut trigger_prewarm = false;
        let wait_notify = {
            let mut s = slot.borrow_mut();
            if s.sender.is_none() {
                if let Some(st) = s.standby.take() {
                    metrics.prewarm_hits.fetch_add(1, Ordering::Relaxed);
                    s.conn_id = st.conn_id;
                    s.sender = Some(st.sender);
                    s.reqs_sent = 0;
                    s.last_used = Instant::now();
                    if let Some(prev) = s.driver.replace(st.driver) {
                        pool.track_detached_driver(prev);
                    }
                }
            }
            if let Some(ref sender) = s.sender {
                let conn_id = s.conn_id;
                let cloned = sender.clone();
                s.reqs_sent += 1;
                if s.reqs_sent == H2_PREWARM_AT_REQ && !s.prewarming && s.standby.is_none() {
                    trigger_prewarm = true;
                }
                if s.reqs_sent >= H2_MAX_REQS_PER_CONN {
                    if let Some(st) = s.standby.take() {
                        metrics.prewarm_hits.fetch_add(1, Ordering::Relaxed);
                        s.conn_id = st.conn_id;
                        s.sender = Some(st.sender);
                        s.reqs_sent = 0;
                        s.last_used = Instant::now();
                        if let Some(prev) = s.driver.replace(st.driver) {
                            pool.track_detached_driver(prev);
                        }
                    } else {
                        s.sender = None;
                        s.reqs_sent = 0;
                    }
                }
                drop(s);
                if trigger_prewarm {
                    spawn_h2_prewarm(
                        pool,
                        slot,
                        endpoint,
                        stop_flag,
                        stop_notify,
                        shutdown_flag,
                        shutdown_notify,
                    );
                }
                return Ok((conn_id, cloned));
            }
            if s.connecting || s.prewarming {
                Some(Rc::clone(&s.connect_wait))
            } else {
                None
            }
        };

        if let Some(notify) = wait_notify {
            let _ = tokio::time::timeout(CONNECT_TIMEOUT, notify.notified()).await;
            continue;
        }

        slot.borrow_mut().connecting = true;
        let conn_id = pool.alloc_conn_id();
        let res = establish_h2(
            endpoint,
            conn_id,
            Rc::clone(slot),
            stop_flag,
            stop_notify,
            shutdown_flag,
            shutdown_notify,
        )
        .await;
        let mut s = slot.borrow_mut();
        s.connecting = false;
        let n = Rc::clone(&s.connect_wait);
        match res {
            Ok((sender, driver)) => {
                s.conn_id = conn_id;
                s.sender = Some(sender.clone());
                s.reqs_sent = 1;
                s.last_used = Instant::now();
                if let Some(prev_driver) = s.driver.replace(driver) {
                    pool.track_detached_driver(prev_driver);
                }
                n.notify_waiters();
                return Ok((conn_id, sender));
            }
            Err(err) => {
                n.notify_waiters();
                return Err(err);
            }
        }
    }
}

enum DohSendError {
    Transport(String),
    HttpStatus,
}

fn base64url_encode_nopad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
    }
    out
}

async fn send_doh_once(
    sender: SendRequest<Bytes>,
    sni: &'static str,
    dns_param: &str,
) -> Result<Vec<u8>, DohSendError> {
    let mut ready_sender = sender
        .ready()
        .await
        .map_err(|e| DohSendError::Transport(format!("ready: {}", e)))?;

    let req = Request::builder()
        .method(Method::GET)
        .version(Version::HTTP_2)
        .uri(format!("https://{}/dns-query?dns={}", sni, dns_param))
        .header("accept", "application/dns-message")
        .body(())
        .map_err(|e| DohSendError::Transport(format!("req: {}", e)))?;

    let (response_fut, _) = ready_sender
        .send_request(req, true)
        .map_err(|e| DohSendError::Transport(format!("send: {}", e)))?;

    let response = response_fut
        .await
        .map_err(|e| DohSendError::Transport(format!("resp: {}", e)))?;

    if response.status() != StatusCode::OK {
        return Err(DohSendError::HttpStatus);
    }

    let mut recv_body = response.into_body();
    let mut out = Vec::with_capacity(4096);
    while let Some(chunk_res) = recv_body.data().await {
        let chunk = chunk_res.map_err(|e| DohSendError::Transport(format!("body: {}", e)))?;
        let _ = recv_body.flow_control().release_capacity(chunk.len());
        if out.len() + chunk.len() > MAX_DNS_RESPONSE_BYTES {
            return Err(DohSendError::Transport("oversize".to_string()));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

struct BridgeMetrics {
    rx_udp: AtomicU64,
    drop_sem: AtomicU64,
    ok_data: AtomicU64,
    ok_small: AtomicU64,
    big_batch_rx: AtomicU64,
    prewarm_hits: AtomicU64,
    http_err: AtomicU64,
    transport_err: AtomicU64,
    timeout_err: AtomicU64,
}

impl BridgeMetrics {
    fn new() -> Self {
        Self {
            rx_udp: AtomicU64::new(0),
            drop_sem: AtomicU64::new(0),
            ok_data: AtomicU64::new(0),
            ok_small: AtomicU64::new(0),
            big_batch_rx: AtomicU64::new(0),
            prewarm_hits: AtomicU64::new(0),
            http_err: AtomicU64::new(0),
            transport_err: AtomicU64::new(0),
            timeout_err: AtomicU64::new(0),
        }
    }
}

async fn send_udp_maybe_delayed(
    udp: &UdpSocket,
    resp: &[u8],
    txid: [u8; 2],
    src_addr: SocketAddr,
    metrics: &BridgeMetrics,
) {
    let delay = test_delay_ms();
    if delay > 0 {
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
    if resp.len() > LOCAL_UDP_SAFE_MAX_BYTES {
        metrics.big_batch_rx.fetch_add(1, Ordering::Relaxed);
        send_large_dns_chunks(udp, resp, txid, src_addr).await;
    } else {
        let _ = udp.send_to(resp, src_addr).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_udp_query_pools(
    udp: Rc<UdpSocket>,
    src_addr: SocketAddr,
    txid: [u8; 2],
    dns_param: String,
    backends: Rc<Vec<(&'static DohEndpoint, Rc<H2Pool>)>>,
    next_backend: Rc<RefCell<usize>>,
    metrics: Arc<BridgeMetrics>,
    stop_flag: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
    shutdown_flag: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
) {
    let mut replied = false;
    let work = async {
        let mut last_backend_idx: Option<usize> = None;
        let mut last_slot_idx: Option<usize> = None;
        for attempt in 0..2 {
            let n = backends.len();
            let b_idx = if n == 1 {
                0
            } else {
                let start = {
                    let mut cur = next_backend.borrow_mut();
                    let s = *cur % n;
                    *cur = cur.wrapping_add(1);
                    s
                };
                let mut best_i = start;
                let mut best_inf = usize::MAX;
                for offset in 0..n {
                    let i = (start + offset) % n;
                    if Some(i) == last_backend_idx {
                        continue;
                    }
                    let inf = backends[i].1.total_inflight();
                    if inf < best_inf {
                        best_inf = inf;
                        best_i = i;
                        if inf == 0 {
                            break;
                        }
                    }
                }
                best_i
            };
            let (endpoint, ref pool) = backends[b_idx];
            let avoid_slot = if Some(b_idx) == last_backend_idx {
                last_slot_idx
            } else {
                None
            };
            let (slot_idx, slot) = pool.pick_slot(avoid_slot);
            last_backend_idx = Some(b_idx);
            last_slot_idx = Some(slot_idx);
            let _slot_guard = SlotGuard::acquire(Rc::clone(&slot));
            let slot_sem = Rc::clone(&slot.borrow().stream_sem);
            let Ok(_stream_permit) = slot_sem.acquire().await else {
                continue;
            };

            let (conn_id, sender) = match get_h2_sender(
                pool,
                &slot,
                endpoint,
                &metrics,
                &stop_flag,
                &stop_notify,
                &shutdown_flag,
                &shutdown_notify,
            )
            .await
            {
                Ok(pair) => pair,
                Err(_) => {
                    metrics.transport_err.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            };

            match send_doh_once(sender, endpoint.sni, &dns_param).await {
                Ok(mut resp) => {
                    if resp.len() >= 12 {
                        if resp.len() >= 250 {
                            metrics.ok_data.fetch_add(1, Ordering::Relaxed);
                        } else {
                            metrics.ok_small.fetch_add(1, Ordering::Relaxed);
                        }
                        resp[0] = txid[0];
                        resp[1] = txid[1];
                        send_udp_maybe_delayed(&udp, &resp, txid, src_addr, &metrics).await;
                        replied = true;
                    }
                    return;
                }
                Err(DohSendError::HttpStatus) => {
                    metrics.http_err.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                Err(DohSendError::Transport(e)) => {
                    let n = metrics.transport_err.fetch_add(1, Ordering::Relaxed);
                    if n < 5 {
                        tracing::debug!("DoH send_err #{} ({}): {}", n, endpoint.ip, e);
                    }
                    if !e.contains("refused stream") {
                        slot.borrow_mut().invalidate_if(conn_id);
                    }
                    if attempt == 1 {
                        return;
                    }
                }
            }
        }
    };

    if tokio::time::timeout(REQUEST_TIMEOUT, work).await.is_err() {
        metrics.timeout_err.fetch_add(1, Ordering::Relaxed);
    }
    if !replied && !stop_flag.load(Ordering::SeqCst) && !shutdown_flag.load(Ordering::SeqCst) {
        send_synthetic_servfail(&udp, txid, src_addr);
    }
}

pub async fn start_yandex_doh_bridges(
    shutdown_flag: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    max_slots: usize,
) -> Vec<DohBridgeHandle> {
    let mut handles = Vec::with_capacity(YANDEX_DOH_ENDPOINTS.len());

    for endpoint in YANDEX_DOH_ENDPOINTS {
        let udp = match bind_loopback_udp() {
            Ok(sock) => Rc::new(sock),
            Err(_) => continue,
        };
        let local_addr = match udp.local_addr() {
            Ok(addr) => addr,
            Err(_) => continue,
        };

        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_notify = Arc::new(Notify::new());
        let metrics = Arc::new(BridgeMetrics::new());
        let b_stop_flag = Arc::clone(&stop_flag);
        let b_stop_notify = Arc::clone(&stop_notify);
        let b_shut_flag = Arc::clone(&shutdown_flag);
        let b_shut_notify = Arc::clone(&shutdown_notify);
        let b_metrics = Arc::clone(&metrics);

        let join = tokio::task::spawn_local(async move {
            let pool = Rc::new(H2Pool::new(max_slots));
            let backends = Rc::new(vec![(endpoint, Rc::clone(&pool))]);
            let next_backend = Rc::new(RefCell::new(0usize));
            let sem = Arc::new(Semaphore::new(MAX_INFLIGHT_STREAMS));
            let metrics = b_metrics;
            let mut buf = vec![0u8; 8192];

            loop {
                if b_stop_flag.load(Ordering::SeqCst) || b_shut_flag.load(Ordering::SeqCst) {
                    break;
                }
                let has_extra = pool.has_open_extra_slots();
                tokio::select! {
                    _ = b_stop_notify.notified() => {
                        if b_stop_flag.load(Ordering::SeqCst) {
                            break;
                        }
                    }
                    _ = b_shut_notify.notified() => {
                        if b_shut_flag.load(Ordering::SeqCst) {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(EXTRA_SLOT_SWEEP_INTERVAL), if has_extra => {
                        pool.evict_idle_extra_slots(EXTRA_SLOT_IDLE_TTL);
                    }
                    recv = udp.recv_from(&mut buf) => {
                        let Ok((len, src_addr)) = recv else { continue; };
                        if len < 12 {
                            continue;
                        }
                        metrics.rx_udp.fetch_add(1, Ordering::Relaxed);
                        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                            metrics.drop_sem.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        let txid = [buf[0], buf[1]];
                        let mut query_bytes = buf[..len].to_vec();
                        query_bytes[0] = 0;
                        query_bytes[1] = 0;
                        let dns_param = base64url_encode_nopad(&query_bytes);

                        let q_udp = Rc::clone(&udp);
                        let q_backends = Rc::clone(&backends);
                        let q_next = Rc::clone(&next_backend);
                        let q_metrics = Arc::clone(&metrics);
                        let q_stop_flag = Arc::clone(&b_stop_flag);
                        let q_stop_notify = Arc::clone(&b_stop_notify);
                        let q_shut_flag = Arc::clone(&b_shut_flag);
                        let q_shut_notify = Arc::clone(&b_shut_notify);
                        tokio::task::spawn_local(async move {
                            let _permit = permit;
                            handle_udp_query_pools(
                                q_udp,
                                src_addr,
                                txid,
                                dns_param,
                                q_backends,
                                q_next,
                                q_metrics,
                                q_stop_flag,
                                q_stop_notify,
                                q_shut_flag,
                                q_shut_notify,
                            )
                            .await;
                        });
                    }
                }
            }
            pool.abort_all();
        });

        handles.push(DohBridgeHandle {
            endpoint,
            local_addr,
            metrics,
            stop_flag,
            stop_notify,
            join: Some(join),
        });
    }

    handles
}

/// Starts a single local UDP aggregator spreading queries least-inflight across all working
/// Yandex DoH endpoints (e.g. all 6 IPs), so even 1-2 QUIC sessions saturate all 6 IPs.
pub async fn start_yandex_doh_aggregator(
    endpoints: Vec<&'static DohEndpoint>,
    shutdown_flag: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    slots_per_ip: usize,
) -> Option<DohAggregatorHandle> {
    if endpoints.is_empty() {
        return None;
    }
    let udp = Rc::new(bind_loopback_udp().ok()?);
    let local_addr = udp.local_addr().ok()?;
    let endpoint_count = endpoints.len();

    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_notify = Arc::new(Notify::new());
    let metrics = Arc::new(BridgeMetrics::new());
    let b_stop_flag = Arc::clone(&stop_flag);
    let b_stop_notify = Arc::clone(&stop_notify);
    let b_shut_flag = Arc::clone(&shutdown_flag);
    let b_shut_notify = Arc::clone(&shutdown_notify);
    let b_metrics = Arc::clone(&metrics);

    let join = tokio::task::spawn_local(async move {
        let backends_vec: Vec<(&'static DohEndpoint, Rc<H2Pool>)> = endpoints
            .into_iter()
            .map(|ep| (ep, Rc::new(H2Pool::new(slots_per_ip))))
            .collect();
        let backends = Rc::new(backends_vec);
        let next_backend = Rc::new(RefCell::new(0usize));
        let sem = Arc::new(Semaphore::new(AGG_MAX_INFLIGHT_STREAMS));
        let metrics = b_metrics;
        let mut buf = vec![0u8; 8192];

        loop {
            if b_stop_flag.load(Ordering::SeqCst) || b_shut_flag.load(Ordering::SeqCst) {
                break;
            }
            let has_extra = backends.iter().any(|(_, p)| p.has_open_extra_slots());
            tokio::select! {
                _ = b_stop_notify.notified() => {
                    if b_stop_flag.load(Ordering::SeqCst) {
                        break;
                    }
                }
                _ = b_shut_notify.notified() => {
                    if b_shut_flag.load(Ordering::SeqCst) {
                        break;
                    }
                }
                _ = tokio::time::sleep(EXTRA_SLOT_SWEEP_INTERVAL), if has_extra => {
                    for (_, p) in backends.iter() {
                        p.evict_idle_extra_slots(EXTRA_SLOT_IDLE_TTL);
                    }
                }
                recv = udp.recv_from(&mut buf) => {
                    let Ok((len, src_addr)) = recv else { continue; };
                    if len < 12 {
                        continue;
                    }
                    metrics.rx_udp.fetch_add(1, Ordering::Relaxed);
                    let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                        metrics.drop_sem.fetch_add(1, Ordering::Relaxed);
                        send_synthetic_servfail(&udp, [buf[0], buf[1]], src_addr);
                        continue;
                    };
                    let txid = [buf[0], buf[1]];
                    let mut query_bytes = buf[..len].to_vec();
                    query_bytes[0] = 0;
                    query_bytes[1] = 0;
                    let dns_param = base64url_encode_nopad(&query_bytes);

                    let q_udp = Rc::clone(&udp);
                    let q_backends = Rc::clone(&backends);
                    let q_next = Rc::clone(&next_backend);
                    let q_metrics = Arc::clone(&metrics);
                    let q_stop_flag = Arc::clone(&b_stop_flag);
                    let q_stop_notify = Arc::clone(&b_stop_notify);
                    let q_shut_flag = Arc::clone(&b_shut_flag);
                    let q_shut_notify = Arc::clone(&b_shut_notify);
                    tokio::task::spawn_local(async move {
                        let _permit = permit;
                        handle_udp_query_pools(
                            q_udp,
                            src_addr,
                            txid,
                            dns_param,
                            q_backends,
                            q_next,
                            q_metrics,
                            q_stop_flag,
                            q_stop_notify,
                            q_shut_flag,
                            q_shut_notify,
                        )
                        .await;
                    });
                }
            }
        }
        for (_, p) in backends.iter() {
            p.abort_all();
        }
    });

    Some(DohAggregatorHandle {
        local_addr,
        endpoint_count,
        metrics,
        stop_flag,
        stop_notify,
        join: Some(join),
    })
}
