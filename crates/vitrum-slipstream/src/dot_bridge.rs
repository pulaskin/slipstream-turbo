use crate::doh_bridge::{maybe_trim_malloc, shared_root_store, test_delay_ms};
use crate::mini_batch::{
    bind_loopback_udp, clear_pooled_bufs, send_large_dns_chunks, send_synthetic_servfail,
    PooledBuf, LOCAL_UDP_SAFE_MAX_BYTES,
};
use rustls::pki_types::ServerName;
use slipstream_dns::{
    decode_response, encode_query_with_edns, QueryParams, CLASS_IN, EDNS_UDP_PAYLOAD_LARGE, RR_TXT,
};
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

#[derive(Clone, Copy, Debug)]
pub struct DotEndpoint {
    pub ip: &'static str,
    pub port: u16,
    pub sni: &'static str,
}

pub const YANDEX_DOT_ENDPOINTS: &[DotEndpoint] = &[
    DotEndpoint {
        ip: "77.88.8.8",
        port: 853,
        sni: "common.dot.dns.yandex.net",
    },
    DotEndpoint {
        ip: "77.88.8.1",
        port: 853,
        sni: "common.dot.dns.yandex.net",
    },
    DotEndpoint {
        ip: "77.88.8.88",
        port: 853,
        sni: "safe.dot.dns.yandex.net",
    },
    DotEndpoint {
        ip: "77.88.8.2",
        port: 853,
        sni: "safe.dot.dns.yandex.net",
    },
    DotEndpoint {
        ip: "77.88.8.7",
        port: 853,
        sni: "family.dot.dns.yandex.net",
    },
    DotEndpoint {
        ip: "77.88.8.3",
        port: 853,
        sni: "family.dot.dns.yandex.net",
    },
];

const DOT_POOL_SLOTS: usize = 2;
const DOT_LAZY_OPEN_INFLIGHT_THRESHOLD: usize = 2;
const DOT_MAX_INFLIGHT_PER_CONN: usize = 20;
const DOT_MAX_INFLIGHT_BRIDGE: usize = 64;
const DOT_MAX_INFLIGHT_AGG: usize = 512;
const DOT_OVERFLOW_QUEUE_MAX: usize = 384;
const DOT_OVERFLOW_MAX_AGE: Duration = Duration::from_millis(900);
const DOT_PREWARM_AT_REQ: usize = 4;
const DOT_MAX_REQS_PER_CONN: usize = 18;
const DOT_CONNECT_TIMEOUT: Duration = Duration::from_millis(2000);
const DOT_PENDING_TTL: Duration = Duration::from_millis(2500);
const DOT_EXTRA_SLOT_IDLE_TTL: Duration = Duration::from_secs(10);
const DOT_EXTRA_SLOT_SWEEP_INTERVAL: Duration = Duration::from_secs(5);
const DOT_BASE_READ_BUF_BYTES: usize = 2048;
const DOT_MAX_DNS_RESPONSE_BYTES: usize = 65_535;

static SHARED_DOT_TLS_CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();

#[allow(deprecated)]
fn shared_dot_tls_config() -> Arc<rustls::ClientConfig> {
    Arc::clone(SHARED_DOT_TLS_CONFIG.get_or_init(|| {
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("rustls default protocol versions")
        .with_root_certificates(shared_root_store())
        .with_no_client_auth();
        // Keep TLS ticket cache sized for 6-IP x 4-slot DoT pooling (~100 KB RAM) so rotated
        // connections use 1-RTT TLS session resumption instead of full 2-RTT handshakes.
        cfg.resumption = rustls::client::Resumption::in_memory_sessions(32);
        Arc::new(cfg)
    }))
}

struct DotMetrics {
    rx_udp: AtomicU64,
    ok_data: AtomicU64,
    ok_small: AtomicU64,
    big_batch_rx: AtomicU64,
    prewarm_hits: AtomicU64,
    eof_reconn: AtomicU64,
    transport_err: AtomicU64,
    drop_full: AtomicU64,
}

impl DotMetrics {
    fn new() -> Self {
        Self {
            rx_udp: AtomicU64::new(0),
            ok_data: AtomicU64::new(0),
            ok_small: AtomicU64::new(0),
            big_batch_rx: AtomicU64::new(0),
            prewarm_hits: AtomicU64::new(0),
            eof_reconn: AtomicU64::new(0),
            transport_err: AtomicU64::new(0),
            drop_full: AtomicU64::new(0),
        }
    }
}

pub struct DotBridgeHandle {
    pub endpoint: &'static DotEndpoint,
    pub local_addr: SocketAddr,
    metrics: Arc<DotMetrics>,
    stop_flag: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
    join: Option<JoinHandle<()>>,
}

impl DotBridgeHandle {
    pub fn label(&self) -> String {
        format!("dot:{}:{}", self.endpoint.ip, self.endpoint.port)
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
                    "DoT bridge {}: rx={} ok_data={} ok_small={} big_batch={} prewarm={} eof_reconn={} transport_err={} drop_full={}",
                    self.endpoint.ip,
                    rx,
                    self.metrics.ok_data.load(Ordering::Relaxed),
                    self.metrics.ok_small.load(Ordering::Relaxed),
                    self.metrics.big_batch_rx.load(Ordering::Relaxed),
                    self.metrics.prewarm_hits.load(Ordering::Relaxed),
                    self.metrics.eof_reconn.load(Ordering::Relaxed),
                    self.metrics.transport_err.load(Ordering::Relaxed),
                    self.metrics.drop_full.load(Ordering::Relaxed),
                );
            }
        }
    }
}

impl Drop for DotBridgeHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct DotAggregatorHandle {
    pub local_addr: SocketAddr,
    endpoint_count: usize,
    metrics: Arc<DotMetrics>,
    stop_flag: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
    join: Option<JoinHandle<()>>,
}

impl DotAggregatorHandle {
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
                    "DoT aggregator ({} IPs): rx={} ok_data={} ok_small={} big_batch={} prewarm={} eof_reconn={} transport_err={} drop_full={}",
                    self.endpoint_count,
                    rx,
                    self.metrics.ok_data.load(Ordering::Relaxed),
                    self.metrics.ok_small.load(Ordering::Relaxed),
                    self.metrics.big_batch_rx.load(Ordering::Relaxed),
                    self.metrics.prewarm_hits.load(Ordering::Relaxed),
                    self.metrics.eof_reconn.load(Ordering::Relaxed),
                    self.metrics.transport_err.load(Ordering::Relaxed),
                    self.metrics.drop_full.load(Ordering::Relaxed),
                );
            }
        }
    }
}

impl Drop for DotAggregatorHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

struct DotRequest {
    orig_txid: [u8; 2],
    src_addr: SocketAddr,
    query: Vec<u8>,
    retries: u8,
    enqueued_at: Instant,
    permit: OwnedSemaphorePermit,
}

struct StandbyDot {
    conn_id: u64,
    tx: mpsc::Sender<DotRequest>,
    task: JoinHandle<()>,
}

struct DotSlot {
    conn_id: u64,
    tx: Option<mpsc::Sender<DotRequest>>,
    task: Option<JoinHandle<()>>,
    standby: Option<StandbyDot>,
    connecting: bool,
    prewarming: bool,
    inflight: usize,
    queued: usize,
    reqs_dispatched: usize,
    last_used: Instant,
    connect_wait: Rc<Notify>,
}

impl DotSlot {
    fn new() -> Self {
        Self {
            conn_id: 0,
            tx: None,
            task: None,
            standby: None,
            connecting: false,
            prewarming: false,
            inflight: 0,
            queued: 0,
            reqs_dispatched: 0,
            last_used: Instant::now(),
            connect_wait: Rc::new(Notify::new()),
        }
    }

    fn load(&self) -> usize {
        self.inflight.saturating_add(self.queued)
    }

    fn is_ready(&self) -> bool {
        self.tx.as_ref().map(|t| !t.is_closed()).unwrap_or(false) || self.standby.is_some()
    }

    fn invalidate_if(&mut self, failed_conn_id: u64) {
        if self.conn_id == failed_conn_id {
            self.tx = None;
            self.inflight = 0;
            self.queued = 0;
            self.reqs_dispatched = 0;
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

    fn evict(&mut self) {
        self.tx = None;
        self.inflight = 0;
        self.queued = 0;
        self.reqs_dispatched = 0;
        if let Some(task) = self.task.take() {
            task.abort();
        }
        if let Some(st) = self.standby.take() {
            st.task.abort();
        }
    }
}

struct DotPool {
    slots: Vec<Rc<RefCell<DotSlot>>>,
    next_slot: RefCell<usize>,
    next_conn_id: RefCell<u64>,
    detached_tasks: Rc<RefCell<Vec<JoinHandle<()>>>>,
    space_notify: Rc<Notify>,
    fail_streak: RefCell<u32>,
    backoff_until: RefCell<Option<Instant>>,
}

impl DotPool {
    fn new(max_slots: usize) -> Self {
        Self::new_with_notify(max_slots, Rc::new(Notify::new()))
    }

    fn new_with_notify(max_slots: usize, space_notify: Rc<Notify>) -> Self {
        let n = max_slots.clamp(1, 4);
        let mut slots = Vec::with_capacity(n);
        for _ in 0..n {
            slots.push(Rc::new(RefCell::new(DotSlot::new())));
        }
        Self {
            slots,
            next_slot: RefCell::new(0),
            next_conn_id: RefCell::new(1),
            detached_tasks: Rc::new(RefCell::new(Vec::new())),
            space_notify,
            fail_streak: RefCell::new(0),
            backoff_until: RefCell::new(None),
        }
    }

    fn record_success(&self) {
        *self.fail_streak.borrow_mut() = 0;
        *self.backoff_until.borrow_mut() = None;
    }

    fn record_failure(&self) {
        let mut streak = self.fail_streak.borrow_mut();
        *streak = streak.saturating_add(1).min(4);
        let secs = (*streak as u64).saturating_mul(2);
        *self.backoff_until.borrow_mut() = Some(Instant::now() + Duration::from_secs(secs));
    }

    fn is_backed_off(&self) -> bool {
        let mut until = self.backoff_until.borrow_mut();
        match *until {
            Some(ts) if Instant::now() < ts => true,
            Some(_) => {
                *until = None;
                false
            }
            None => false,
        }
    }

    fn notify_space(&self) {
        self.space_notify.notify_one();
    }

    fn total_inflight(&self) -> usize {
        self.slots.iter().map(|s| s.borrow().load()).sum()
    }

    fn min_ready_slot_load(&self) -> usize {
        self.slots
            .iter()
            .filter_map(|slot| {
                let s = slot.borrow();
                if s.is_ready() && s.load() < DOT_MAX_INFLIGHT_PER_CONN {
                    Some(s.load())
                } else {
                    None
                }
            })
            .min()
            .unwrap_or(usize::MAX)
    }

    fn has_ready_capacity(&self) -> bool {
        self.slots.iter().any(|slot| {
            let s = slot.borrow();
            s.is_ready() && s.load() < DOT_MAX_INFLIGHT_PER_CONN
        })
    }

    fn has_unopened_slot(&self) -> bool {
        self.slots.iter().any(|slot| {
            let s = slot.borrow();
            !s.is_ready() && !s.connecting && !s.prewarming
        })
    }

    fn pick_unopened_slot(&self) -> Option<Rc<RefCell<DotSlot>>> {
        for slot in &self.slots {
            let s = slot.borrow();
            if !s.is_ready() && !s.connecting && !s.prewarming {
                return Some(Rc::clone(slot));
            }
        }
        None
    }

    fn pick_slot(&self, avoid_idx: Option<usize>) -> (usize, Rc<RefCell<DotSlot>>) {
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
            if s.is_ready() {
                let load = s.load();
                let replace = match best_open {
                    None => true,
                    Some((best_load, _)) => load < best_load,
                };
                if replace {
                    best_open = Some((load, i));
                }
            } else if !s.connecting
                && (first_closed.is_none() || (i == 0 && first_closed != Some(0)))
            {
                first_closed = Some(i);
            }
        }

        if let Some((load, idx)) = best_open {
            if load < DOT_LAZY_OPEN_INFLIGHT_THRESHOLD {
                return (idx, Rc::clone(&self.slots[idx]));
            }
        }
        if let Some(idx) = first_closed {
            return (idx, Rc::clone(&self.slots[idx]));
        }
        if let Some((_, idx)) = best_open {
            return (idx, Rc::clone(&self.slots[idx]));
        }
        // Fallback: all slots connecting — pick least loaded slot.
        let mut best_any = (usize::MAX, 0usize);
        for offset in 0..n {
            let i = (start + offset) % n;
            let load = self.slots[i].borrow().load();
            if load < best_any.0 {
                best_any = (load, i);
            }
        }
        (best_any.1, Rc::clone(&self.slots[best_any.1]))
    }

    fn has_open_extra_slots(&self) -> bool {
        self.slots.iter().enumerate().any(|(idx, slot)| {
            let s = slot.borrow();
            if idx == 0 {
                s.standby.is_some()
            } else {
                s.tx.is_some() || s.task.is_some() || s.standby.is_some()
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
                        st.task.abort();
                        evicted = true;
                    }
                } else if s.tx.is_some() || s.task.is_some() || s.standby.is_some() {
                    s.evict();
                    evicted = true;
                }
            }
        }
        self.detached_tasks
            .borrow_mut()
            .retain(|h| !h.is_finished());
        if evicted {
            clear_pooled_bufs();
            maybe_trim_malloc();
        }
    }

    fn alloc_conn_id(&self) -> u64 {
        let mut id = self.next_conn_id.borrow_mut();
        let current = *id;
        *id = id.wrapping_add(1);
        current
    }

    fn track_detached(&self, handle: JoinHandle<()>) {
        let mut list = self.detached_tasks.borrow_mut();
        list.retain(|h| !h.is_finished());
        if !handle.is_finished() {
            list.push(handle);
        }
        drop(list);
        maybe_trim_malloc();
    }

    fn abort_all(&self) {
        for slot in &self.slots {
            slot.borrow_mut().evict();
        }
        for h in self.detached_tasks.borrow_mut().drain(..) {
            h.abort();
        }
    }
}

struct PendingEntry {
    orig_txid: [u8; 2],
    src_addr: SocketAddr,
    query: Vec<u8>,
    retries: u8,
    sent_at: Instant,
    permit: OwnedSemaphorePermit,
}

fn prune_stale_pending(
    pending: &mut HashMap<u16, PendingEntry>,
    slot: &Rc<RefCell<DotSlot>>,
    conn_id: u64,
    udp: &UdpSocket,
) {
    let now = Instant::now();
    let before = pending.len();
    pending.retain(|_, v| {
        if now.duration_since(v.sent_at) < DOT_PENDING_TTL {
            true
        } else {
            send_synthetic_servfail(udp, v.orig_txid, v.src_addr);
            false
        }
    });
    let removed = before.saturating_sub(pending.len());
    if removed > 0 {
        let mut s = slot.borrow_mut();
        if s.conn_id == conn_id {
            s.inflight = pending.len();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_dot_prewarm(
    pool: &Rc<DotPool>,
    slot: &Rc<RefCell<DotSlot>>,
    endpoint: &'static DotEndpoint,
    retry_tx: &mpsc::UnboundedSender<DotRequest>,
    udp: &Rc<UdpSocket>,
    metrics: &Arc<DotMetrics>,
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
    let p_retry = retry_tx.clone();
    let p_udp = Rc::clone(udp);
    let p_metrics = Arc::clone(metrics);
    let p_stop_flag = Arc::clone(stop_flag);
    let p_stop_notify = Arc::clone(stop_notify);
    let p_shut_flag = Arc::clone(shutdown_flag);
    let p_shut_notify = Arc::clone(shutdown_notify);

    tokio::task::spawn_local(async move {
        let res = establish_dot(
            endpoint,
            conn_id,
            Rc::clone(&p_pool),
            Rc::clone(&p_slot),
            p_retry,
            p_udp,
            p_metrics,
            &p_stop_flag,
            &p_stop_notify,
            &p_shut_flag,
            &p_shut_notify,
        )
        .await;
        let mut s = p_slot.borrow_mut();
        s.prewarming = false;
        if p_stop_flag.load(Ordering::SeqCst) || p_shut_flag.load(Ordering::SeqCst) {
            if let Ok((_, task)) = res {
                task.abort();
            }
            return;
        }
        if let Ok((tx, task)) = res {
            if s.tx.is_none() {
                s.conn_id = conn_id;
                s.tx = Some(tx);
                s.inflight = 0;
                s.queued = 0;
                s.reqs_dispatched = 0;
                s.last_used = Instant::now();
                if let Some(prev) = s.task.replace(task) {
                    p_pool.track_detached(prev);
                }
                s.connect_wait.notify_waiters();
                p_pool.notify_space();
            } else {
                if let Some(old_st) = s.standby.replace(StandbyDot { conn_id, tx, task }) {
                    old_st.task.abort();
                }
                p_pool.notify_space();
            }
        } else {
            p_pool.record_failure();
            s.connect_wait.notify_waiters();
        }
    });
}

#[allow(clippy::too_many_arguments)]
async fn establish_dot(
    endpoint: &'static DotEndpoint,
    conn_id: u64,
    pool: Rc<DotPool>,
    slot: Rc<RefCell<DotSlot>>,
    retry_tx: mpsc::UnboundedSender<DotRequest>,
    udp: Rc<UdpSocket>,
    metrics: Arc<DotMetrics>,
    stop_flag: &Arc<AtomicBool>,
    stop_notify: &Arc<Notify>,
    shutdown_flag: &Arc<AtomicBool>,
    shutdown_notify: &Arc<Notify>,
) -> Result<(mpsc::Sender<DotRequest>, JoinHandle<()>), String> {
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
    let tcp = tokio::time::timeout(DOT_CONNECT_TIMEOUT, TcpStream::connect(&addr))
        .await
        .map_err(|_| "tcp connect timeout".to_string())?
        .map_err(|e| format!("tcp connect: {}", e))?;
    let _ = tcp.set_nodelay(true);

    let server_name =
        ServerName::try_from(endpoint.sni).map_err(|_| format!("invalid sni {}", endpoint.sni))?;
    let connector = TlsConnector::from(shared_dot_tls_config());
    let mut tls = tokio::time::timeout(DOT_CONNECT_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| "tls handshake timeout".to_string())?
        .map_err(|e| format!("tls handshake: {}", e))?;
    tls.get_mut().1.set_buffer_limit(Some(6 * 1024));

    let (tx, mut rx) = mpsc::channel::<DotRequest>(24);
    let (mut reader, mut writer) = tokio::io::split(tls);
    let pending: Rc<RefCell<HashMap<u16, PendingEntry>>> = Rc::new(RefCell::new(
        HashMap::with_capacity(DOT_MAX_INFLIGHT_PER_CONN),
    ));
    let drain_notify = Rc::new(Notify::new());
    let writer_done = Rc::new(RefCell::new(false));

    let d_stop_flag = Arc::clone(stop_flag);
    let d_stop_notify = Arc::clone(stop_notify);
    let d_shut_flag = Arc::clone(shutdown_flag);
    let d_shut_notify = Arc::clone(shutdown_notify);

    let w_pending = Rc::clone(&pending);
    let w_pool = Rc::clone(&pool);
    let w_slot = Rc::clone(&slot);
    let w_metrics = Arc::clone(&metrics);
    let w_retry = retry_tx.clone();
    let w_udp = Rc::clone(&udp);
    let w_drain = Rc::clone(&drain_notify);
    let w_done = Rc::clone(&writer_done);
    let w_stop_flag = Arc::clone(stop_flag);
    let w_stop_notify = Arc::clone(stop_notify);
    let w_shut_flag = Arc::clone(shutdown_flag);
    let w_shut_notify = Arc::clone(shutdown_notify);

    let writer_fut = async move {
        let mut next_wire_id: u16 = 1;
        let mut total_sent: usize = 0;
        let mut prewarm_triggered = false;
        let mut write_buf = PooledBuf::take_write(1024);
        while let Some(first_req) = rx.recv().await {
            write_buf.clear();
            let mut batch = Vec::with_capacity(16);
            batch.push(first_req);
            while batch.len() < 16 {
                match rx.try_recv() {
                    Ok(more) => batch.push(more),
                    Err(_) => break,
                }
            }

            let mut overflow: Vec<DotRequest> = Vec::new();
            let mut rotated = false;
            let mut need_prewarm = false;
            {
                let mut p = w_pending.borrow_mut();
                prune_stale_pending(&mut p, &w_slot, conn_id, &w_udp);
                let now = Instant::now();
                let mut popped = 0usize;
                for req in batch {
                    popped += 1;
                    if req.query.len() < 12 || req.query.len() > u16::MAX as usize {
                        continue;
                    }
                    if total_sent >= DOT_MAX_REQS_PER_CONN {
                        overflow.push(req);
                        rotated = true;
                        continue;
                    }
                    if p.len() >= DOT_MAX_INFLIGHT_PER_CONN {
                        overflow.push(req);
                        continue;
                    }
                    let mut wire_id = next_wire_id;
                    let mut attempts = 0usize;
                    while p.contains_key(&wire_id) && attempts < 64 {
                        wire_id = wire_id.wrapping_add(1);
                        if wire_id == 0 {
                            wire_id = 1;
                        }
                        attempts += 1;
                    }
                    next_wire_id = wire_id.wrapping_add(1);
                    if next_wire_id == 0 {
                        next_wire_id = 1;
                    }
                    let id_bytes = wire_id.to_be_bytes();
                    let len_be = (req.query.len() as u16).to_be_bytes();
                    write_buf.extend_from_slice(&len_be);
                    write_buf.extend_from_slice(&id_bytes);
                    write_buf.extend_from_slice(&req.query[2..]);
                    p.insert(
                        wire_id,
                        PendingEntry {
                            orig_txid: req.orig_txid,
                            src_addr: req.src_addr,
                            query: req.query,
                            retries: req.retries,
                            sent_at: now,
                            permit: req.permit,
                        },
                    );
                    total_sent += 1;
                    if !prewarm_triggered && total_sent >= DOT_PREWARM_AT_REQ {
                        prewarm_triggered = true;
                        need_prewarm = true;
                    }
                    if total_sent >= DOT_MAX_REQS_PER_CONN {
                        rotated = true;
                    }
                }
                let mut s = w_slot.borrow_mut();
                if s.conn_id == conn_id {
                    s.queued = s.queued.saturating_sub(popped);
                    s.inflight = p.len();
                    s.last_used = now;
                    if rotated {
                        if let Some(st) = s.standby.take() {
                            w_metrics.prewarm_hits.fetch_add(1, Ordering::Relaxed);
                            s.conn_id = st.conn_id;
                            s.tx = Some(st.tx);
                            s.inflight = 0;
                            s.queued = 0;
                            s.reqs_dispatched = 0;
                            s.last_used = now;
                            if let Some(prev) = s.task.replace(st.task) {
                                w_pool.track_detached(prev);
                            }
                        } else {
                            s.tx = None;
                            s.inflight = 0;
                            s.queued = 0;
                            s.reqs_dispatched = 0;
                            if !s.prewarming && s.standby.is_none() {
                                need_prewarm = true;
                            }
                        }
                        w_pool.notify_space();
                    }
                }
            }

            if need_prewarm {
                spawn_dot_prewarm(
                    &w_pool,
                    &w_slot,
                    endpoint,
                    &w_retry,
                    &w_udp,
                    &w_metrics,
                    &w_stop_flag,
                    &w_stop_notify,
                    &w_shut_flag,
                    &w_shut_notify,
                );
            }

            for req in overflow {
                let _ = w_retry.send(req);
            }

            if !write_buf.is_empty() {
                let write_ok =
                    tokio::time::timeout(Duration::from_millis(1500 + test_delay_ms()), async {
                        writer.write_all(&write_buf).await?;
                        writer.flush().await
                    })
                    .await
                    .map(|r| r.is_ok())
                        == Ok(true);
                if !write_ok {
                    w_metrics.transport_err.fetch_add(1, Ordering::Relaxed);
                    w_pool.record_failure();
                    break;
                }
            }

            if rotated {
                rx.close();
                while let Ok(rem) = rx.try_recv() {
                    let _ = w_retry.send(rem);
                }
                break;
            }
        }
        *w_done.borrow_mut() = true;
        w_drain.notify_waiters();
    };

    let r_pending = Rc::clone(&pending);
    let r_pool = Rc::clone(&pool);
    let r_slot = Rc::clone(&slot);
    let r_udp = Rc::clone(&udp);
    let r_metrics = Arc::clone(&metrics);
    let r_done = Rc::clone(&writer_done);
    let r_drain = Rc::clone(&drain_notify);
    let reader_fut = async move {
        let mut len_buf = [0u8; 2];
        let mut resp_buf = PooledBuf::take_read(DOT_BASE_READ_BUF_BYTES);
        let io_timeout = Duration::from_millis(1800 + test_delay_ms());
        loop {
            let done_now = *r_done.borrow();
            let pending_empty = r_pending.borrow().is_empty();
            if done_now && pending_empty {
                break;
            }
            let read_res = if done_now {
                match tokio::time::timeout(io_timeout, reader.read_exact(&mut len_buf)).await {
                    Ok(res) => res,
                    Err(_) => {
                        r_metrics.transport_err.fetch_add(1, Ordering::Relaxed);
                        r_pool.record_failure();
                        break;
                    }
                }
            } else if !pending_empty {
                // Active requests in flight before 20-req rotation: enforce read timeout so a
                // stalled half-open LTE TCP/TLS socket can never turn into a permanent zombie!
                tokio::select! {
                    res = tokio::time::timeout(io_timeout, reader.read_exact(&mut len_buf)) => {
                        match res {
                            Ok(r) => r,
                            Err(_) => {
                                r_metrics.transport_err.fetch_add(1, Ordering::Relaxed);
                                r_pool.record_failure();
                                break;
                            }
                        }
                    }
                    _ = r_drain.notified() => {
                        if *r_done.borrow() && r_pending.borrow().is_empty() {
                            break;
                        }
                        continue;
                    }
                }
            } else {
                tokio::select! {
                    res = reader.read_exact(&mut len_buf) => res,
                    _ = r_drain.notified() => {
                        if *r_done.borrow() && r_pending.borrow().is_empty() {
                            break;
                        }
                        continue;
                    }
                }
            };
            if read_res.is_err() {
                if !*r_done.borrow() {
                    r_metrics.eof_reconn.fetch_add(1, Ordering::Relaxed);
                }
                break;
            }
            let frame_len = u16::from_be_bytes(len_buf) as usize;
            if !(12..=DOT_MAX_DNS_RESPONSE_BYTES).contains(&frame_len) {
                r_metrics.transport_err.fetch_add(1, Ordering::Relaxed);
                r_pool.record_failure();
                break;
            }
            let mut large_buf: Vec<u8> = Vec::new();
            let is_large = frame_len > resp_buf.len();
            if !is_large {
                if tokio::time::timeout(io_timeout, reader.read_exact(&mut resp_buf[..frame_len]))
                    .await
                    .map(|r| r.is_ok())
                    != Ok(true)
                {
                    r_metrics.transport_err.fetch_add(1, Ordering::Relaxed);
                    r_pool.record_failure();
                    break;
                }
            } else {
                large_buf.reserve_exact(frame_len.max(16_384));
                large_buf.resize(frame_len, 0);
                if tokio::time::timeout(io_timeout, reader.read_exact(&mut large_buf))
                    .await
                    .map(|r| r.is_ok())
                    != Ok(true)
                {
                    r_metrics.transport_err.fetch_add(1, Ordering::Relaxed);
                    r_pool.record_failure();
                    break;
                }
            }
            let wire_id = if !is_large {
                u16::from_be_bytes([resp_buf[0], resp_buf[1]])
            } else {
                u16::from_be_bytes([large_buf[0], large_buf[1]])
            };
            let (matched, freed_active) = {
                let mut p = r_pending.borrow_mut();
                let entry = p.remove(&wire_id);
                prune_stale_pending(&mut p, &r_slot, conn_id, &r_udp);
                let mut s = r_slot.borrow_mut();
                let mut freed = false;
                if s.conn_id == conn_id {
                    s.inflight = p.len();
                    s.last_used = Instant::now();
                    freed = true;
                }
                (entry, freed)
            };
            if freed_active {
                r_pool.notify_space();
            }
            if let Some(entry) = matched {
                r_pool.record_success();
                if frame_len >= 250 {
                    r_metrics.ok_data.fetch_add(1, Ordering::Relaxed);
                } else {
                    r_metrics.ok_small.fetch_add(1, Ordering::Relaxed);
                }
                let d = test_delay_ms();
                if frame_len > LOCAL_UDP_SAFE_MAX_BYTES {
                    r_metrics.big_batch_rx.fetch_add(1, Ordering::Relaxed);
                    if d == 0 {
                        send_large_dns_chunks(&r_udp, &large_buf, entry.orig_txid, entry.src_addr)
                            .await;
                    } else {
                        let udp_c = Rc::clone(&r_udp);
                        let dst = entry.src_addr;
                        let txid = entry.orig_txid;
                        tokio::task::spawn_local(async move {
                            tokio::time::sleep(Duration::from_millis(d)).await;
                            send_large_dns_chunks(&udp_c, &large_buf, txid, dst).await;
                        });
                    }
                } else {
                    let frame: &mut [u8] = if !is_large {
                        &mut resp_buf[..frame_len]
                    } else {
                        &mut large_buf[..frame_len]
                    };
                    frame[0] = entry.orig_txid[0];
                    frame[1] = entry.orig_txid[1];
                    if d == 0 {
                        let _ = r_udp.send_to(frame, entry.src_addr).await;
                    } else {
                        let udp_c = Rc::clone(&r_udp);
                        let pkt = if is_large { large_buf } else { frame.to_vec() };
                        let dst = entry.src_addr;
                        tokio::task::spawn_local(async move {
                            tokio::time::sleep(Duration::from_millis(d)).await;
                            let _ = udp_c.send_to(&pkt, dst).await;
                        });
                    }
                }
            }
            if *r_done.borrow() && r_pending.borrow().is_empty() {
                break;
            }
        }
        maybe_trim_malloc();
    };

    let c_pending = Rc::clone(&pending);
    let c_udp = Rc::clone(&udp);
    let task = tokio::task::spawn_local(async move {
        let w_handle = tokio::task::spawn_local(writer_fut);
        tokio::select! {
            _ = reader_fut => {}
            _ = d_stop_notify.notified() => {
                if d_stop_flag.load(Ordering::SeqCst) {}
            }
            _ = d_shut_notify.notified() => {
                if d_shut_flag.load(Ordering::SeqCst) {}
            }
        }
        w_handle.abort();
        slot.borrow_mut().invalidate_if(conn_id);
        if !d_stop_flag.load(Ordering::SeqCst) && !d_shut_flag.load(Ordering::SeqCst) {
            let max_retry_age = Duration::from_millis(1500 + test_delay_ms());
            let orphaned: Vec<PendingEntry> =
                c_pending.borrow_mut().drain().map(|(_, v)| v).collect();
            for entry in orphaned {
                if entry.retries < 2 && entry.sent_at.elapsed() < max_retry_age {
                    let _ = retry_tx.send(DotRequest {
                        orig_txid: entry.orig_txid,
                        src_addr: entry.src_addr,
                        query: entry.query,
                        retries: entry.retries + 1,
                        enqueued_at: entry.sent_at,
                        permit: entry.permit,
                    });
                } else {
                    send_synthetic_servfail(&c_udp, entry.orig_txid, entry.src_addr);
                }
            }
        }
    });

    Ok((tx, task))
}

#[allow(clippy::too_many_arguments)]
async fn get_dot_sender(
    pool: &Rc<DotPool>,
    slot: &Rc<RefCell<DotSlot>>,
    endpoint: &'static DotEndpoint,
    retry_tx: &mpsc::UnboundedSender<DotRequest>,
    udp: &Rc<UdpSocket>,
    metrics: &Arc<DotMetrics>,
    stop_flag: &Arc<AtomicBool>,
    stop_notify: &Arc<Notify>,
    shutdown_flag: &Arc<AtomicBool>,
    shutdown_notify: &Arc<Notify>,
) -> Result<(u64, mpsc::Sender<DotRequest>), String> {
    loop {
        if stop_flag.load(Ordering::SeqCst) || shutdown_flag.load(Ordering::SeqCst) {
            return Err("stopped".to_string());
        }
        let wait_notify = {
            let mut s = slot.borrow_mut();
            if s.tx.is_none() {
                if let Some(st) = s.standby.take() {
                    metrics.prewarm_hits.fetch_add(1, Ordering::Relaxed);
                    s.conn_id = st.conn_id;
                    s.tx = Some(st.tx);
                    s.inflight = 0;
                    s.queued = 0;
                    s.reqs_dispatched = 0;
                    s.last_used = Instant::now();
                    if let Some(prev) = s.task.replace(st.task) {
                        pool.track_detached(prev);
                    }
                }
            }
            if let Some(ref tx) = s.tx {
                if !tx.is_closed() {
                    return Ok((s.conn_id, tx.clone()));
                }
            }
            if s.connecting || s.prewarming {
                Some(Rc::clone(&s.connect_wait))
            } else {
                None
            }
        };

        if let Some(notify) = wait_notify {
            let _ = tokio::time::timeout(DOT_CONNECT_TIMEOUT, notify.notified()).await;
            continue;
        }

        slot.borrow_mut().connecting = true;
        let conn_id = pool.alloc_conn_id();
        let res = establish_dot(
            endpoint,
            conn_id,
            Rc::clone(pool),
            Rc::clone(slot),
            retry_tx.clone(),
            Rc::clone(udp),
            Arc::clone(metrics),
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
            Ok((tx, task)) => {
                s.conn_id = conn_id;
                s.tx = Some(tx.clone());
                s.inflight = 0;
                s.queued = 0;
                s.reqs_dispatched = 0;
                s.last_used = Instant::now();
                if let Some(prev) = s.task.replace(task) {
                    pool.track_detached(prev);
                }
                n.notify_waiters();
                pool.notify_space();
                return Ok((conn_id, tx));
            }
            Err(err) => {
                s.tx = None;
                n.notify_waiters();
                return Err(err);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn try_dispatch_on_slot(
    req: DotRequest,
    pool: &Rc<DotPool>,
    slot: &Rc<RefCell<DotSlot>>,
    endpoint: &'static DotEndpoint,
    retry_tx: &mpsc::UnboundedSender<DotRequest>,
    udp: &Rc<UdpSocket>,
    metrics: &Arc<DotMetrics>,
    stop_flag: &Arc<AtomicBool>,
    stop_notify: &Arc<Notify>,
    shutdown_flag: &Arc<AtomicBool>,
    shutdown_notify: &Arc<Notify>,
) -> Result<(), DotRequest> {
    let mut need_prewarm = false;
    let fast_tx = {
        let mut s = slot.borrow_mut();
        if s.tx.is_none() {
            if let Some(st) = s.standby.take() {
                metrics.prewarm_hits.fetch_add(1, Ordering::Relaxed);
                s.conn_id = st.conn_id;
                s.tx = Some(st.tx);
                s.inflight = 0;
                s.queued = 0;
                s.reqs_dispatched = 0;
                s.last_used = Instant::now();
                if let Some(prev) = s.task.replace(st.task) {
                    pool.track_detached(prev);
                }
            }
        }
        if s.load() >= DOT_MAX_INFLIGHT_PER_CONN {
            return Err(req);
        }
        s.tx.as_ref().filter(|t| !t.is_closed()).cloned()
    };
    let Some(tx) = fast_tx else {
        return Err(req);
    };
    match tx.try_send(req) {
        Ok(()) => {
            {
                let mut s = slot.borrow_mut();
                s.queued = s.queued.saturating_add(1);
                s.reqs_dispatched = s.reqs_dispatched.saturating_add(1);
                s.last_used = Instant::now();
                if s.reqs_dispatched == DOT_PREWARM_AT_REQ && !s.prewarming && s.standby.is_none() {
                    need_prewarm = true;
                }
                if s.reqs_dispatched >= DOT_MAX_REQS_PER_CONN {
                    if let Some(st) = s.standby.take() {
                        metrics.prewarm_hits.fetch_add(1, Ordering::Relaxed);
                        s.conn_id = st.conn_id;
                        s.tx = Some(st.tx);
                        s.inflight = 0;
                        s.queued = 0;
                        s.reqs_dispatched = 0;
                        if let Some(prev) = s.task.replace(st.task) {
                            pool.track_detached(prev);
                        }
                    } else {
                        s.tx = None;
                        s.inflight = 0;
                        s.queued = 0;
                        s.reqs_dispatched = 0;
                        if !s.prewarming && s.standby.is_none() {
                            need_prewarm = true;
                        }
                    }
                    pool.notify_space();
                }
            }
            if need_prewarm {
                spawn_dot_prewarm(
                    pool,
                    slot,
                    endpoint,
                    retry_tx,
                    udp,
                    metrics,
                    stop_flag,
                    stop_notify,
                    shutdown_flag,
                    shutdown_notify,
                );
            }
            Ok(())
        }
        Err(mpsc::error::TrySendError::Full(req)) => Err(req),
        Err(mpsc::error::TrySendError::Closed(req)) => {
            let cid = slot.borrow().conn_id;
            slot.borrow_mut().invalidate_if(cid);
            Err(req)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_dot_request(
    req: DotRequest,
    pool: &Rc<DotPool>,
    endpoint: &'static DotEndpoint,
    retry_tx: &mpsc::UnboundedSender<DotRequest>,
    udp: &Rc<UdpSocket>,
    metrics: &Arc<DotMetrics>,
    stop_flag: &Arc<AtomicBool>,
    stop_notify: &Arc<Notify>,
    shutdown_flag: &Arc<AtomicBool>,
    shutdown_notify: &Arc<Notify>,
) {
    let (slot_idx, slot) = pool.pick_slot(None);
    let mut req = match try_dispatch_on_slot(
        req,
        pool,
        &slot,
        endpoint,
        retry_tx,
        udp,
        metrics,
        stop_flag,
        stop_notify,
        shutdown_flag,
        shutdown_notify,
    ) {
        Ok(()) => return,
        Err(r) => r,
    };

    // Try every other open slot on this endpoint before connecting or dropping.
    for i in 0..pool.slots.len() {
        if i == slot_idx {
            continue;
        }
        let alt = Rc::clone(&pool.slots[i]);
        match try_dispatch_on_slot(
            req,
            pool,
            &alt,
            endpoint,
            retry_tx,
            udp,
            metrics,
            stop_flag,
            stop_notify,
            shutdown_flag,
            shutdown_notify,
        ) {
            Ok(()) => return,
            Err(r) => req = r,
        }
    }

    // If chosen slot is already open & full (not missing a connection), drop instead of spawning.
    if slot.borrow().is_ready() {
        metrics.drop_full.fetch_add(1, Ordering::Relaxed);
        send_synthetic_servfail(udp, req.orig_txid, req.src_addr);
        return;
    }

    let q_udp = Rc::clone(udp);
    let q_pool = Rc::clone(pool);
    let q_retry = retry_tx.clone();
    let q_metrics = Arc::clone(metrics);
    let q_stop_flag = Arc::clone(stop_flag);
    let q_stop_notify = Arc::clone(stop_notify);
    let q_shut_flag = Arc::clone(shutdown_flag);
    let q_shut_notify = Arc::clone(shutdown_notify);
    tokio::task::spawn_local(async move {
        match get_dot_sender(
            &q_pool,
            &slot,
            endpoint,
            &q_retry,
            &q_udp,
            &q_metrics,
            &q_stop_flag,
            &q_stop_notify,
            &q_shut_flag,
            &q_shut_notify,
        )
        .await
        {
            Ok(_) => {
                if let Err(mut rem) = try_dispatch_on_slot(
                    req,
                    &q_pool,
                    &slot,
                    endpoint,
                    &q_retry,
                    &q_udp,
                    &q_metrics,
                    &q_stop_flag,
                    &q_stop_notify,
                    &q_shut_flag,
                    &q_shut_notify,
                ) {
                    if rem.retries < 4 {
                        rem.retries += 1;
                        let _ = q_retry.send(rem);
                    } else {
                        q_metrics.drop_full.fetch_add(1, Ordering::Relaxed);
                        send_synthetic_servfail(&q_udp, rem.orig_txid, rem.src_addr);
                    }
                }
            }
            Err(_) => {
                q_metrics.transport_err.fetch_add(1, Ordering::Relaxed);
                q_pool.record_failure();
                send_synthetic_servfail(&q_udp, req.orig_txid, req.src_addr);
            }
        }
    });
}

pub async fn start_yandex_dot_bridges(
    shutdown_flag: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    max_slots: usize,
) -> Vec<DotBridgeHandle> {
    let slots = if max_slots == 0 {
        DOT_POOL_SLOTS
    } else {
        max_slots
    };
    let mut handles = Vec::with_capacity(YANDEX_DOT_ENDPOINTS.len());

    for endpoint in YANDEX_DOT_ENDPOINTS {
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
        let metrics = Arc::new(DotMetrics::new());
        let b_stop_flag = Arc::clone(&stop_flag);
        let b_stop_notify = Arc::clone(&stop_notify);
        let b_shut_flag = Arc::clone(&shutdown_flag);
        let b_shut_notify = Arc::clone(&shutdown_notify);
        let b_metrics = Arc::clone(&metrics);

        let join = tokio::task::spawn_local(async move {
            let pool = Rc::new(DotPool::new(slots));
            let sem = Arc::new(Semaphore::new(DOT_MAX_INFLIGHT_BRIDGE));
            let metrics = b_metrics;
            let (retry_tx, mut retry_rx) = mpsc::unbounded_channel::<DotRequest>();
            let mut buf = vec![0u8; DOT_BASE_READ_BUF_BYTES];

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
                    _ = tokio::time::sleep(DOT_EXTRA_SLOT_SWEEP_INTERVAL), if has_extra => {
                        pool.evict_idle_extra_slots(DOT_EXTRA_SLOT_IDLE_TTL);
                    }
                    Some(retry_req) = retry_rx.recv() => {
                        dispatch_dot_request(
                            retry_req, &pool, endpoint, &retry_tx, &udp, &metrics,
                            &b_stop_flag, &b_stop_notify, &b_shut_flag, &b_shut_notify,
                        );
                    }
                    recv = udp.recv_from(&mut buf) => {
                        let Ok((len, src_addr)) = recv else { continue; };
                        if len < 12 {
                            continue;
                        }
                        metrics.rx_udp.fetch_add(1, Ordering::Relaxed);
                        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                            metrics.drop_full.fetch_add(1, Ordering::Relaxed);
                            send_synthetic_servfail(&udp, [buf[0], buf[1]], src_addr);
                            continue;
                        };
                        let orig_txid = [buf[0], buf[1]];
                        let query = buf[..len].to_vec();
                        dispatch_dot_request(
                            DotRequest { orig_txid, src_addr, query, retries: 0, enqueued_at: Instant::now(), permit },
                            &pool, endpoint, &retry_tx, &udp, &metrics,
                            &b_stop_flag, &b_stop_notify, &b_shut_flag, &b_shut_notify,
                        );
                    }
                }
            }
            pool.abort_all();
        });

        handles.push(DotBridgeHandle {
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

/// Starts a single local UDP aggregator spreading DoT queries least-inflight across all working
/// Yandex DoT endpoints (e.g. all 6 IPs), so even a single upload stream saturates all 6 IPs!
pub async fn start_yandex_dot_aggregator(
    endpoints: Vec<&'static DotEndpoint>,
    shutdown_flag: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    slots_per_ip: usize,
) -> Option<DotAggregatorHandle> {
    if endpoints.is_empty() {
        return None;
    }
    let slots = if slots_per_ip == 0 {
        DOT_POOL_SLOTS
    } else {
        slots_per_ip
    };
    let udp = Rc::new(bind_loopback_udp().ok()?);
    let local_addr = udp.local_addr().ok()?;
    let endpoint_count = endpoints.len();

    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_notify = Arc::new(Notify::new());
    let metrics = Arc::new(DotMetrics::new());
    let b_stop_flag = Arc::clone(&stop_flag);
    let b_stop_notify = Arc::clone(&stop_notify);
    let b_shut_flag = Arc::clone(&shutdown_flag);
    let b_shut_notify = Arc::clone(&shutdown_notify);
    let b_metrics = Arc::clone(&metrics);

    let join = tokio::task::spawn_local(async move {
        let space_notify = Rc::new(Notify::new());
        let overflow_q: Rc<RefCell<VecDeque<DotRequest>>> = Rc::new(RefCell::new(
            VecDeque::with_capacity(DOT_OVERFLOW_QUEUE_MAX),
        ));
        let backends: Vec<(&'static DotEndpoint, Rc<DotPool>)> = endpoints
            .into_iter()
            .map(|ep| {
                (
                    ep,
                    Rc::new(DotPool::new_with_notify(slots, Rc::clone(&space_notify))),
                )
            })
            .collect();
        let sem = Arc::new(Semaphore::new(DOT_MAX_INFLIGHT_AGG));
        let mut next_ip: usize = 0;
        let metrics = b_metrics;
        let (retry_tx, mut retry_rx) = mpsc::unbounded_channel::<DotRequest>();
        let mut buf = vec![0u8; DOT_BASE_READ_BUF_BYTES];

        let try_dispatch_agg = |mut req: DotRequest,
                                next_ip: &mut usize,
                                backends: &[(&'static DotEndpoint, Rc<DotPool>)]|
         -> Result<(), DotRequest> {
            let n = backends.len();
            let start = *next_ip % n;
            *next_ip = next_ip.wrapping_add(1);

            let spawn_unopened = |req: DotRequest,
                                  ep: &'static DotEndpoint,
                                  pool: &Rc<DotPool>,
                                  slot: Rc<RefCell<DotSlot>>| {
                slot.borrow_mut().connecting = true;
                let conn_id = pool.alloc_conn_id();
                let q_udp = Rc::clone(&udp);
                let q_pool = Rc::clone(pool);
                let q_slot = Rc::clone(&slot);
                let q_retry = retry_tx.clone();
                let q_metrics = Arc::clone(&metrics);
                let q_stop_flag = Arc::clone(&b_stop_flag);
                let q_stop_notify = Arc::clone(&b_stop_notify);
                let q_shut_flag = Arc::clone(&b_shut_flag);
                let q_shut_notify = Arc::clone(&b_shut_notify);
                tokio::task::spawn_local(async move {
                    let res = establish_dot(
                        ep,
                        conn_id,
                        Rc::clone(&q_pool),
                        Rc::clone(&q_slot),
                        q_retry.clone(),
                        Rc::clone(&q_udp),
                        Arc::clone(&q_metrics),
                        &q_stop_flag,
                        &q_stop_notify,
                        &q_shut_flag,
                        &q_shut_notify,
                    )
                    .await;
                    let (ok, n) = {
                        let mut s = q_slot.borrow_mut();
                        s.connecting = false;
                        let n = Rc::clone(&s.connect_wait);
                        match res {
                            Ok((tx, task)) => {
                                s.conn_id = conn_id;
                                s.tx = Some(tx);
                                s.inflight = 0;
                                s.queued = 0;
                                s.reqs_dispatched = 0;
                                s.last_used = Instant::now();
                                if let Some(prev) = s.task.replace(task) {
                                    q_pool.track_detached(prev);
                                }
                                (true, n)
                            }
                            Err(_) => {
                                s.tx = None;
                                (false, n)
                            }
                        }
                    };
                    n.notify_waiters();
                    if ok {
                        if let Err(mut rem) = try_dispatch_on_slot(
                            req,
                            &q_pool,
                            &q_slot,
                            ep,
                            &q_retry,
                            &q_udp,
                            &q_metrics,
                            &q_stop_flag,
                            &q_stop_notify,
                            &q_shut_flag,
                            &q_shut_notify,
                        ) {
                            if rem.retries < 4 {
                                rem.retries += 1;
                                let _ = q_retry.send(rem);
                            } else {
                                q_metrics.drop_full.fetch_add(1, Ordering::Relaxed);
                                send_synthetic_servfail(&q_udp, rem.orig_txid, rem.src_addr);
                            }
                        }
                        q_pool.notify_space();
                    } else {
                        q_metrics.transport_err.fetch_add(1, Ordering::Relaxed);
                        q_pool.record_failure();
                        let mut req = req;
                        if req.retries < 2
                            && !q_stop_flag.load(Ordering::SeqCst)
                            && !q_shut_flag.load(Ordering::SeqCst)
                        {
                            req.retries += 1;
                            let _ = q_retry.send(req);
                        } else {
                            send_synthetic_servfail(&q_udp, req.orig_txid, req.src_addr);
                        }
                    }
                });
            };

            // Fast path: inspect healthy (non-backed-off) least-loaded backends first.
            let mut order: Vec<(bool, usize, usize)> = Vec::with_capacity(n);
            let mut min_healthy_slot_load = usize::MAX;
            for offset in 0..n {
                let i = (start + offset) % n;
                if backends[i].1.has_ready_capacity() {
                    let backed = backends[i].1.is_backed_off();
                    let inf = backends[i].1.total_inflight();
                    if !backed {
                        min_healthy_slot_load =
                            min_healthy_slot_load.min(backends[i].1.min_ready_slot_load());
                    }
                    order.push((backed, inf, i));
                }
            }
            order.sort_by_key(|&(backed, inf, _)| (backed, inf));

            // Progressive lazy-open: when every currently open healthy slot already carries
            // >= DOT_LAZY_OPEN_INFLIGHT_THRESHOLD concurrent queries, open an additional slot
            // (scaling 6 -> 12 -> 18 -> 24 TLS sockets under upload/download, auto-evicting
            // back to 6 sockets after 10s idle).
            if min_healthy_slot_load >= DOT_LAZY_OPEN_INFLIGHT_THRESHOLD {
                let mut lazy_pick: Option<(usize, usize)> = None;
                for offset in 0..n {
                    let i = (start + offset) % n;
                    if !backends[i].1.is_backed_off() && backends[i].1.has_unopened_slot() {
                        let inf = backends[i].1.total_inflight();
                        if lazy_pick.map(|(bi, _)| inf < bi).unwrap_or(true) {
                            lazy_pick = Some((inf, i));
                        }
                    }
                }
                if let Some((_, b_idx)) = lazy_pick {
                    let (ep, ref pool) = backends[b_idx];
                    if let Some(slot) = pool.pick_unopened_slot() {
                        spawn_unopened(req, ep, pool, slot);
                        return Ok(());
                    }
                }
            }

            for (_, _, i) in order {
                let (ep, ref pool) = backends[i];
                let (slot_idx, slot) = pool.pick_slot(None);
                match try_dispatch_on_slot(
                    req,
                    pool,
                    &slot,
                    ep,
                    &retry_tx,
                    &udp,
                    &metrics,
                    &b_stop_flag,
                    &b_stop_notify,
                    &b_shut_flag,
                    &b_shut_notify,
                ) {
                    Ok(()) => return Ok(()),
                    Err(r) => req = r,
                }
                for si in 0..pool.slots.len() {
                    if si == slot_idx {
                        continue;
                    }
                    let alt = Rc::clone(&pool.slots[si]);
                    match try_dispatch_on_slot(
                        req,
                        pool,
                        &alt,
                        ep,
                        &retry_tx,
                        &udp,
                        &metrics,
                        &b_stop_flag,
                        &b_stop_notify,
                        &b_shut_flag,
                        &b_shut_notify,
                    ) {
                        Ok(()) => return Ok(()),
                        Err(r) => req = r,
                    }
                }
            }

            // No ready slot across any IP: claim an unopened slot on a non-backed-off IP.
            // Only fall back to a backed-off IP if EVERY backend is currently backed off
            // (prevents 1000/s connect spin-loops against a temporarily rate-limiting IP).
            let any_healthy_backend = backends.iter().any(|(_, p)| !p.is_backed_off());
            let mut best_unopened: Option<(bool, usize, usize)> = None;
            for offset in 0..n {
                let i = (start + offset) % n;
                let backed = backends[i].1.is_backed_off();
                if backed && any_healthy_backend {
                    continue;
                }
                if backends[i].1.has_unopened_slot() {
                    let key = (backed, backends[i].1.total_inflight());
                    if best_unopened
                        .map(|(bb, bi, _)| key < (bb, bi))
                        .unwrap_or(true)
                    {
                        best_unopened = Some((key.0, key.1, i));
                        if !key.0 && key.1 == 0 {
                            break;
                        }
                    }
                }
            }
            if let Some((_, _, b_idx)) = best_unopened {
                let (ep, ref pool) = backends[b_idx];
                if let Some(slot) = pool.pick_unopened_slot() {
                    spawn_unopened(req, ep, pool, slot);
                    return Ok(());
                }
            }

            Err(req)
        };

        let drain_overflow =
            |overflow_q: &Rc<RefCell<VecDeque<DotRequest>>>,
             next_ip: &mut usize,
             backends: &[(&'static DotEndpoint, Rc<DotPool>)]| {
                loop {
                    let Some(req) = overflow_q.borrow_mut().pop_front() else {
                        break;
                    };
                    if req.enqueued_at.elapsed() >= DOT_OVERFLOW_MAX_AGE {
                        send_synthetic_servfail(&udp, req.orig_txid, req.src_addr);
                        continue;
                    }
                    if let Err(req) = try_dispatch_agg(req, next_ip, backends) {
                        overflow_q.borrow_mut().push_front(req);
                        break;
                    }
                }
            };

        let enqueue_or_dispatch =
            |req: DotRequest,
             is_retry: bool,
             overflow_q: &Rc<RefCell<VecDeque<DotRequest>>>,
             next_ip: &mut usize,
             backends: &[(&'static DotEndpoint, Rc<DotPool>)]| {
                if !overflow_q.borrow().is_empty() {
                    drain_overflow(overflow_q, next_ip, backends);
                }
                if is_retry {
                    if let Err(rem) = try_dispatch_agg(req, next_ip, backends) {
                        let mut q = overflow_q.borrow_mut();
                        if q.len() < DOT_OVERFLOW_QUEUE_MAX {
                            q.push_front(rem);
                        } else {
                            metrics.drop_full.fetch_add(1, Ordering::Relaxed);
                            send_synthetic_servfail(&udp, rem.orig_txid, rem.src_addr);
                        }
                    }
                } else if !overflow_q.borrow().is_empty() {
                    // Preserve strict FIFO ordering while older packets are waiting in overflow_q.
                    let mut q = overflow_q.borrow_mut();
                    if q.len() < DOT_OVERFLOW_QUEUE_MAX {
                        q.push_back(req);
                    } else {
                        metrics.drop_full.fetch_add(1, Ordering::Relaxed);
                        send_synthetic_servfail(&udp, req.orig_txid, req.src_addr);
                    }
                } else if let Err(rem) = try_dispatch_agg(req, next_ip, backends) {
                    let mut q = overflow_q.borrow_mut();
                    if q.len() < DOT_OVERFLOW_QUEUE_MAX {
                        q.push_back(rem);
                    } else {
                        metrics.drop_full.fetch_add(1, Ordering::Relaxed);
                        send_synthetic_servfail(&udp, rem.orig_txid, rem.src_addr);
                    }
                }
            };

        loop {
            if b_stop_flag.load(Ordering::SeqCst) || b_shut_flag.load(Ordering::SeqCst) {
                break;
            }
            let has_extra = backends.iter().any(|(_, p)| p.has_open_extra_slots());
            let has_overflow = !overflow_q.borrow().is_empty();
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
                _ = space_notify.notified(), if has_overflow => {
                    drain_overflow(&overflow_q, &mut next_ip, &backends);
                }
                _ = tokio::time::sleep(Duration::from_millis(10)), if has_overflow => {
                    drain_overflow(&overflow_q, &mut next_ip, &backends);
                }
                _ = tokio::time::sleep(DOT_EXTRA_SLOT_SWEEP_INTERVAL), if has_extra => {
                    for (_, p) in backends.iter() {
                        p.evict_idle_extra_slots(DOT_EXTRA_SLOT_IDLE_TTL);
                    }
                }
                Some(retry_req) = retry_rx.recv() => {
                    enqueue_or_dispatch(retry_req, true, &overflow_q, &mut next_ip, &backends);
                }
                recv = udp.recv_from(&mut buf) => {
                    let Ok((len, src_addr)) = recv else { continue; };
                    if len < 12 {
                        continue;
                    }
                    metrics.rx_udp.fetch_add(1, Ordering::Relaxed);
                    let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                        metrics.drop_full.fetch_add(1, Ordering::Relaxed);
                        send_synthetic_servfail(&udp, [buf[0], buf[1]], src_addr);
                        continue;
                    };
                    let orig_txid = [buf[0], buf[1]];
                    let query = buf[..len].to_vec();
                    enqueue_or_dispatch(
                        DotRequest { orig_txid, src_addr, query, retries: 0, enqueued_at: Instant::now(), permit },
                        false,
                        &overflow_q,
                        &mut next_ip,
                        &backends,
                    );
                }
            }
        }
        overflow_q.borrow_mut().clear();
        for (_, p) in backends.iter() {
            p.abort_all();
        }
    });

    Some(DotAggregatorHandle {
        local_addr,
        endpoint_count,
        metrics,
        stop_flag,
        stop_notify,
        join: Some(join),
    })
}

/// Fast 1-RTT probe for a secondary IPv6 Multi-NS domain (e.g. `t2.example.com`) over DoT
/// (`77.88.8.8:853` raced with `77.88.8.2:853`), so a single IP blip never disables IPv6 Multi-NS.
/// Pipelines `9probe` (900 B) + `9tcp24000` (Big-Batch) in one TLS write + flush.
pub async fn probe_secondary_domain_dot(
    domain: &str,
    shutdown_flag: &Arc<AtomicBool>,
    shutdown_notify: &Arc<Notify>,
) -> bool {
    if shutdown_flag.load(Ordering::SeqCst) {
        return false;
    }
    let a = probe_secondary_domain_dot_ep(
        domain,
        SocketAddr::from(([77, 88, 8, 8], 853)),
        "common.dot.dns.yandex.net",
        shutdown_flag,
        shutdown_notify,
    );
    let b = probe_secondary_domain_dot_ep(
        domain,
        SocketAddr::from(([77, 88, 8, 2], 853)),
        "safe.dot.dns.yandex.net",
        shutdown_flag,
        shutdown_notify,
    );
    tokio::pin!(a);
    tokio::pin!(b);
    let mut a_done = false;
    let mut b_done = false;
    loop {
        tokio::select! {
            res = &mut a, if !a_done => {
                a_done = true;
                if res {
                    return true;
                }
                if b_done {
                    return false;
                }
            }
            res = &mut b, if !b_done => {
                b_done = true;
                if res {
                    return true;
                }
                if a_done {
                    return false;
                }
            }
        }
    }
}

async fn probe_secondary_domain_dot_ep(
    domain: &str,
    addr: SocketAddr,
    sni: &'static str,
    shutdown_flag: &Arc<AtomicBool>,
    shutdown_notify: &Arc<Notify>,
) -> bool {
    if shutdown_flag.load(Ordering::SeqCst) {
        return false;
    }
    let tcp = match tokio::select! {
        _ = shutdown_notify.notified() => return false,
        res = tokio::time::timeout(Duration::from_millis(850), TcpStream::connect(addr)) => res,
    } {
        Ok(Ok(s)) => s,
        _ => return false,
    };
    let _ = tcp.set_nodelay(true);

    let Ok(server_name) = ServerName::try_from(sni) else {
        return false;
    };
    let connector = TlsConnector::from(shared_dot_tls_config());
    let mut tls = match tokio::select! {
        _ = shutdown_notify.notified() => return false,
        res = tokio::time::timeout(Duration::from_millis(950), connector.connect(server_name, tcp)) => res,
    } {
        Ok(Ok(s)) => s,
        _ => return false,
    };

    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(42)
        ^ (addr.ip().to_string().len() as u64);
    let qname9 = format!("9probe.t2{:x}.{}.", seed & 0xfffff, domain);
    let qname_tcp = format!(
        "9tcp24000.t2{:x}.{}.",
        (seed.wrapping_add(1)) & 0xfffff,
        domain
    );

    let Ok(p9) = encode_query_with_edns(
        &QueryParams {
            id: 0x7301,
            qname: &qname9,
            qtype: RR_TXT,
            qclass: CLASS_IN,
            rd: true,
            cd: false,
            qdcount: 1,
            is_query: true,
        },
        EDNS_UDP_PAYLOAD_LARGE,
    ) else {
        return false;
    };
    let Ok(ptcp) = encode_query_with_edns(
        &QueryParams {
            id: 0x7302,
            qname: &qname_tcp,
            qtype: RR_TXT,
            qclass: CLASS_IN,
            rd: true,
            cd: false,
            qdcount: 1,
            is_query: true,
        },
        EDNS_UDP_PAYLOAD_LARGE,
    ) else {
        return false;
    };

    let mut req = Vec::with_capacity(4 + p9.len() + ptcp.len());
    req.extend_from_slice(&(p9.len() as u16).to_be_bytes());
    req.extend_from_slice(&p9);
    req.extend_from_slice(&(ptcp.len() as u16).to_be_bytes());
    req.extend_from_slice(&ptcp);

    let t0 = Instant::now();
    if tokio::time::timeout(Duration::from_millis(750), async {
        tls.write_all(&req).await?;
        tls.flush().await
    })
    .await
    .map(|r| r.is_ok())
        != Ok(true)
    {
        return false;
    }

    let mut got_ok9 = false;
    let mut got_big = false;
    let deadline = Instant::now() + Duration::from_millis(1300);
    let mut len_buf = [0u8; 2];
    for _ in 0..2 {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        if tokio::time::timeout(rem, tls.read_exact(&mut len_buf))
            .await
            .map(|r| r.is_ok())
            != Ok(true)
        {
            break;
        }
        let n = u16::from_be_bytes(len_buf) as usize;
        if !(12..=DOT_MAX_DNS_RESPONSE_BYTES).contains(&n) {
            break;
        }
        let mut buf = Vec::with_capacity(n.max(16_384));
        buf.resize(n, 0);
        let rem2 = deadline.saturating_duration_since(Instant::now());
        if rem2.is_zero()
            || tokio::time::timeout(rem2, tls.read_exact(&mut buf))
                .await
                .map(|r| r.is_ok())
                != Ok(true)
        {
            break;
        }
        if let Some(payload) = decode_response(&buf) {
            if payload.starts_with(b"SLIPOK9:") && payload.len() >= 850 {
                got_ok9 = true;
            } else if payload.starts_with(b"SLIPTCP:") && payload.len() >= 18_000 {
                got_big = true;
            }
        }
    }
    let elapsed_ms = t0.elapsed().as_millis() as u64;
    let ok = got_ok9 && got_big && elapsed_ms <= 1200;
    tracing::info!(
        "Secondary IPv6 Multi-NS probe ({} via {} DoT): ok9={} tcp24k={} ({}ms) -> use={}",
        domain,
        addr,
        got_ok9,
        got_big,
        elapsed_ms,
        ok
    );
    ok
}
