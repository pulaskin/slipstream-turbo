use crate::doh_bridge::{maybe_trim_malloc, test_delay_ms};
use crate::mini_batch::{
    bind_loopback_udp, clear_pooled_bufs, send_large_dns_chunks, send_synthetic_servfail,
    PooledBuf, LOCAL_UDP_SAFE_MAX_BYTES,
};
use slipstream_dns::{
    decode_response, encode_query_with_edns, QueryParams, CLASS_IN, EDNS_UDP_PAYLOAD_LARGE, RR_TXT,
};
use std::cell::RefCell;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;

#[derive(Clone, Copy, Debug)]
pub struct TcpDnsEndpoint {
    pub ip: &'static str,
    pub port: u16,
}

pub const YANDEX_TCP1253_ENDPOINTS: &[TcpDnsEndpoint] = &[
    TcpDnsEndpoint {
        ip: "77.88.8.8",
        port: 1253,
    },
    TcpDnsEndpoint {
        ip: "77.88.8.1",
        port: 1253,
    },
    TcpDnsEndpoint {
        ip: "77.88.8.88",
        port: 1253,
    },
    TcpDnsEndpoint {
        ip: "77.88.8.2",
        port: 1253,
    },
    TcpDnsEndpoint {
        ip: "77.88.8.7",
        port: 1253,
    },
    TcpDnsEndpoint {
        ip: "77.88.8.3",
        port: 1253,
    },
];

pub const YANDEX_TCP53_ENDPOINTS: &[TcpDnsEndpoint] = &[
    TcpDnsEndpoint {
        ip: "77.88.8.8",
        port: 53,
    },
    TcpDnsEndpoint {
        ip: "77.88.8.1",
        port: 53,
    },
    TcpDnsEndpoint {
        ip: "77.88.8.88",
        port: 53,
    },
    TcpDnsEndpoint {
        ip: "77.88.8.2",
        port: 53,
    },
    TcpDnsEndpoint {
        ip: "77.88.8.7",
        port: 53,
    },
    TcpDnsEndpoint {
        ip: "77.88.8.3",
        port: 53,
    },
];

// Yandex plain TCP:1253 allows 19-20 pipelined requests per TCP socket (EOF/RST on 21st)
// and enforces a per-IP TCP connect rate / concurrency ceiling (~4 slots/IP without ECONNREFUSED).
const TCP_POOL_SLOTS: usize = 4;
const TCP_LAZY_OPEN_INFLIGHT_THRESHOLD: usize = 2;
const TCP_MAX_INFLIGHT_PER_CONN: usize = 19;
const TCP_MAX_REQS_PER_CONN: usize = 19;
const TCP_PREWARM_AT_REQ: usize = 2;
const TCP_WRITE_BATCH_MAX: usize = 19;
const TCP_MAX_INFLIGHT_BRIDGE: usize = 64;
const TCP_MAX_INFLIGHT_AGG: usize = 512;
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_millis(1800);
const TCP_PENDING_TTL: Duration = Duration::from_millis(2500);
const TCP_EXTRA_SLOT_IDLE_TTL: Duration = Duration::from_secs(10);
const TCP_EXTRA_SLOT_SWEEP_INTERVAL: Duration = Duration::from_secs(5);
const TCP_SMALL_READ_BUF_BYTES: usize = 2048;
const TCP_MAX_DNS_RESPONSE_BYTES: usize = 65_535;

struct TcpDnsMetrics {
    rx_udp: AtomicU64,
    ok_data: AtomicU64,
    ok_small: AtomicU64,
    big_batch_rx: AtomicU64,
    prewarm_hits: AtomicU64,
    eof_reconn: AtomicU64,
    transport_err: AtomicU64,
    drop_full: AtomicU64,
}

impl TcpDnsMetrics {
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

pub struct TcpDnsBridgeHandle {
    pub endpoint: &'static TcpDnsEndpoint,
    pub local_addr: SocketAddr,
    metrics: Arc<TcpDnsMetrics>,
    stop_flag: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
    join: Option<JoinHandle<()>>,
}

impl TcpDnsBridgeHandle {
    pub fn label(&self) -> String {
        format!("tcp:{}:{}", self.endpoint.ip, self.endpoint.port)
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
                    "TCP bridge {}:{}: rx={} ok_data={} ok_small={} big_batch={} prewarm={} eof_reconn={} transport_err={} drop_full={}",
                    self.endpoint.ip,
                    self.endpoint.port,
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

impl Drop for TcpDnsBridgeHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct TcpDnsAggregatorHandle {
    pub local_addr: SocketAddr,
    pub port: u16,
    endpoint_count: usize,
    metrics: Arc<TcpDnsMetrics>,
    stop_flag: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
    join: Option<JoinHandle<()>>,
}

impl TcpDnsAggregatorHandle {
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
                    "TCP:{} aggregator ({} IPs): rx={} ok_data={} ok_small={} big_batch={} prewarm={} eof_reconn={} transport_err={} drop_full={}",
                    self.port,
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

impl Drop for TcpDnsAggregatorHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

struct TcpDnsRequest {
    orig_txid: [u8; 2],
    src_addr: SocketAddr,
    query: Vec<u8>,
    retries: u8,
    permit: OwnedSemaphorePermit,
}

struct StandbyTcp {
    conn_id: u64,
    tx: mpsc::Sender<TcpDnsRequest>,
    task: JoinHandle<()>,
}

struct TcpSlot {
    conn_id: u64,
    tx: Option<mpsc::Sender<TcpDnsRequest>>,
    task: Option<JoinHandle<()>>,
    standby: Option<StandbyTcp>,
    connecting: bool,
    prewarming: bool,
    inflight: usize,
    queued: usize,
    reqs_dispatched: usize,
    last_used: Instant,
    connect_wait: Rc<Notify>,
}

impl TcpSlot {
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

struct TcpPool {
    slots: Vec<Rc<RefCell<TcpSlot>>>,
    next_slot: RefCell<usize>,
    next_conn_id: RefCell<u64>,
    detached_tasks: Rc<RefCell<Vec<JoinHandle<()>>>>,
    fail_streak: RefCell<u32>,
    backoff_until: RefCell<Option<Instant>>,
}

impl TcpPool {
    fn new(max_slots: usize) -> Self {
        let n = max_slots.clamp(1, 12);
        let mut slots = Vec::with_capacity(n);
        for _ in 0..n {
            slots.push(Rc::new(RefCell::new(TcpSlot::new())));
        }
        Self {
            slots,
            next_slot: RefCell::new(0),
            next_conn_id: RefCell::new(1),
            detached_tasks: Rc::new(RefCell::new(Vec::new())),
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

    fn total_inflight(&self) -> usize {
        self.slots.iter().map(|s| s.borrow().load()).sum()
    }

    fn has_ready_capacity(&self) -> bool {
        self.slots.iter().any(|slot| {
            let s = slot.borrow();
            s.is_ready() && s.load() < TCP_MAX_INFLIGHT_PER_CONN
        })
    }

    fn has_unopened_slot(&self) -> bool {
        self.slots.iter().any(|slot| {
            let s = slot.borrow();
            !s.is_ready() && !s.connecting && !s.prewarming
        })
    }

    fn pick_slot(&self, avoid_idx: Option<usize>) -> (usize, Rc<RefCell<TcpSlot>>) {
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
                && !s.prewarming
                && (first_closed.is_none() || (i == 0 && first_closed != Some(0)))
            {
                first_closed = Some(i);
            }
        }

        if let Some((load, idx)) = best_open {
            if load < TCP_LAZY_OPEN_INFLIGHT_THRESHOLD {
                return (idx, Rc::clone(&self.slots[idx]));
            }
        }
        if let Some(idx) = first_closed {
            return (idx, Rc::clone(&self.slots[idx]));
        }
        if let Some((_, idx)) = best_open {
            return (idx, Rc::clone(&self.slots[idx]));
        }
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
            if s.inflight == 0 && s.queued == 0 && !s.connecting && s.last_used.elapsed() >= ttl {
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
    slot: &Rc<RefCell<TcpSlot>>,
    conn_id: u64,
    udp: &UdpSocket,
) {
    let now = Instant::now();
    let before = pending.len();
    pending.retain(|_, v| {
        if now.duration_since(v.sent_at) < TCP_PENDING_TTL {
            true
        } else {
            send_synthetic_servfail(udp, v.orig_txid, v.src_addr);
            false
        }
    });
    if pending.len() < before {
        let mut s = slot.borrow_mut();
        if s.conn_id == conn_id {
            s.inflight = pending.len();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_tcp_prewarm(
    pool: &Rc<TcpPool>,
    slot: &Rc<RefCell<TcpSlot>>,
    endpoint: &'static TcpDnsEndpoint,
    retry_tx: &mpsc::UnboundedSender<TcpDnsRequest>,
    udp: &Rc<UdpSocket>,
    metrics: &Arc<TcpDnsMetrics>,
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
        let res = establish_tcp_dns(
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
            } else if let Some(old_st) = s.standby.replace(StandbyTcp { conn_id, tx, task }) {
                old_st.task.abort();
            }
        } else {
            p_pool.record_failure();
            s.connect_wait.notify_waiters();
        }
    });
}

#[allow(clippy::too_many_arguments)]
async fn establish_tcp_dns(
    endpoint: &'static TcpDnsEndpoint,
    conn_id: u64,
    pool: Rc<TcpPool>,
    slot: Rc<RefCell<TcpSlot>>,
    retry_tx: mpsc::UnboundedSender<TcpDnsRequest>,
    udp: Rc<UdpSocket>,
    metrics: Arc<TcpDnsMetrics>,
    stop_flag: &Arc<AtomicBool>,
    stop_notify: &Arc<Notify>,
    shutdown_flag: &Arc<AtomicBool>,
    shutdown_notify: &Arc<Notify>,
) -> Result<(mpsc::Sender<TcpDnsRequest>, JoinHandle<()>), String> {
    if stop_flag.load(Ordering::SeqCst) || shutdown_flag.load(Ordering::SeqCst) {
        return Err("stopped".to_string());
    }
    let delay = test_delay_ms();
    if delay > 0 {
        // Plain TCP connect is 1 RTT (half of TLS connect latency in real mobile LTE).
        tokio::time::sleep(Duration::from_millis(delay)).await;
        if stop_flag.load(Ordering::SeqCst) || shutdown_flag.load(Ordering::SeqCst) {
            return Err("stopped".to_string());
        }
    }
    let addr = format!("{}:{}", endpoint.ip, endpoint.port);
    let tcp = tokio::time::timeout(TCP_CONNECT_TIMEOUT, TcpStream::connect(&addr))
        .await
        .map_err(|_| "tcp connect timeout".to_string())?
        .map_err(|e| format!("tcp connect: {}", e))?;
    let _ = tcp.set_nodelay(true);

    let (tx, mut rx) = mpsc::channel::<TcpDnsRequest>(24);
    let (mut reader, mut writer) = tcp.into_split();
    let pending: Rc<RefCell<HashMap<u16, PendingEntry>>> = Rc::new(RefCell::new(
        HashMap::with_capacity(TCP_MAX_INFLIGHT_PER_CONN),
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
            let mut batch = Vec::with_capacity(TCP_WRITE_BATCH_MAX);
            batch.push(first_req);
            while batch.len() < TCP_WRITE_BATCH_MAX {
                match rx.try_recv() {
                    Ok(more) => batch.push(more),
                    Err(_) => break,
                }
            }

            let mut overflow: Vec<TcpDnsRequest> = Vec::new();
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
                    if total_sent >= TCP_MAX_REQS_PER_CONN {
                        overflow.push(req);
                        rotated = true;
                        continue;
                    }
                    if p.len() >= TCP_MAX_INFLIGHT_PER_CONN {
                        w_metrics.drop_full.fetch_add(1, Ordering::Relaxed);
                        send_synthetic_servfail(&w_udp, req.orig_txid, req.src_addr);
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
                    if !prewarm_triggered && total_sent >= TCP_PREWARM_AT_REQ {
                        prewarm_triggered = true;
                        need_prewarm = true;
                    }
                    if total_sent >= TCP_MAX_REQS_PER_CONN {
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
                        }
                    }
                }
            }

            if need_prewarm && !rotated {
                spawn_tcp_prewarm(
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

            if !write_buf.is_empty()
                && tokio::time::timeout(
                    Duration::from_millis(1500 + test_delay_ms()),
                    writer.write_all(&write_buf),
                )
                .await
                .map(|r| r.is_ok())
                    != Ok(true)
            {
                w_metrics.transport_err.fetch_add(1, Ordering::Relaxed);
                w_pool.record_failure();
                break;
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
        let mut small_buf = PooledBuf::take_read(TCP_SMALL_READ_BUF_BYTES);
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
            if !(12..=TCP_MAX_DNS_RESPONSE_BYTES).contains(&frame_len) {
                r_metrics.transport_err.fetch_add(1, Ordering::Relaxed);
                r_pool.record_failure();
                break;
            }
            let mut large_buf: Vec<u8> = Vec::new();
            let is_large = frame_len > small_buf.len();
            if !is_large {
                if tokio::time::timeout(io_timeout, reader.read_exact(&mut small_buf[..frame_len]))
                    .await
                    .map(|r| r.is_ok())
                    != Ok(true)
                {
                    r_metrics.transport_err.fetch_add(1, Ordering::Relaxed);
                    r_pool.record_failure();
                    break;
                }
            } else {
                // Force >= 16 KB so Apple libmalloc routes medium/Big-Batch responses to
                // Malloc Large (vm_allocate/vm_deallocate) instead of fragmenting Malloc Small.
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
                u16::from_be_bytes([small_buf[0], small_buf[1]])
            } else {
                u16::from_be_bytes([large_buf[0], large_buf[1]])
            };
            let matched = {
                let mut p = r_pending.borrow_mut();
                let entry = p.remove(&wire_id);
                prune_stale_pending(&mut p, &r_slot, conn_id, &r_udp);
                let mut s = r_slot.borrow_mut();
                if s.conn_id == conn_id {
                    s.inflight = p.len();
                    s.last_used = Instant::now();
                }
                entry
            };
            if let Some(entry) = matched {
                r_pool.record_success();
                if frame_len > LOCAL_UDP_SAFE_MAX_BYTES {
                    r_metrics.big_batch_rx.fetch_add(1, Ordering::Relaxed);
                    r_metrics.ok_data.fetch_add(1, Ordering::Relaxed);
                    let d = test_delay_ms();
                    if d == 0 {
                        send_large_dns_chunks(&r_udp, &large_buf, entry.orig_txid, entry.src_addr)
                            .await;
                    } else {
                        let udp_c = Rc::clone(&r_udp);
                        let dst = entry.src_addr;
                        let txid = entry.orig_txid;
                        // Move the single Malloc-Large (>16KB) buffer and split AFTER sleep
                        // so 6x7KB Malloc Small buffers are NEVER pinned across test delay!
                        tokio::task::spawn_local(async move {
                            tokio::time::sleep(Duration::from_millis(d)).await;
                            send_large_dns_chunks(&udp_c, &large_buf, txid, dst).await;
                        });
                    }
                } else {
                    if frame_len >= 250 {
                        r_metrics.ok_data.fetch_add(1, Ordering::Relaxed);
                    } else {
                        r_metrics.ok_small.fetch_add(1, Ordering::Relaxed);
                    }
                    let frame_slice: &mut [u8] = if !is_large {
                        &mut small_buf[..frame_len]
                    } else {
                        &mut large_buf[..frame_len]
                    };
                    frame_slice[0] = entry.orig_txid[0];
                    frame_slice[1] = entry.orig_txid[1];
                    let d = test_delay_ms();
                    if d == 0 {
                        let _ = r_udp.send_to(frame_slice, entry.src_addr).await;
                    } else {
                        let udp_c = Rc::clone(&r_udp);
                        let pkt = if is_large {
                            large_buf
                        } else {
                            frame_slice.to_vec()
                        };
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
            let orphaned: Vec<PendingEntry> =
                c_pending.borrow_mut().drain().map(|(_, v)| v).collect();
            for entry in orphaned {
                if entry.retries < 2
                    && entry.sent_at.elapsed() < Duration::from_millis(1500 + test_delay_ms())
                {
                    let _ = retry_tx.send(TcpDnsRequest {
                        orig_txid: entry.orig_txid,
                        src_addr: entry.src_addr,
                        query: entry.query,
                        retries: entry.retries + 1,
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
async fn get_tcp_sender(
    pool: &Rc<TcpPool>,
    slot: &Rc<RefCell<TcpSlot>>,
    endpoint: &'static TcpDnsEndpoint,
    retry_tx: &mpsc::UnboundedSender<TcpDnsRequest>,
    udp: &Rc<UdpSocket>,
    metrics: &Arc<TcpDnsMetrics>,
    stop_flag: &Arc<AtomicBool>,
    stop_notify: &Arc<Notify>,
    shutdown_flag: &Arc<AtomicBool>,
    shutdown_notify: &Arc<Notify>,
) -> Result<(u64, mpsc::Sender<TcpDnsRequest>), String> {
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
            let _ = tokio::time::timeout(TCP_CONNECT_TIMEOUT, notify.notified()).await;
            continue;
        }

        slot.borrow_mut().connecting = true;
        let conn_id = pool.alloc_conn_id();
        let res = establish_tcp_dns(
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
    req: TcpDnsRequest,
    pool: &Rc<TcpPool>,
    slot: &Rc<RefCell<TcpSlot>>,
    endpoint: &'static TcpDnsEndpoint,
    retry_tx: &mpsc::UnboundedSender<TcpDnsRequest>,
    udp: &Rc<UdpSocket>,
    metrics: &Arc<TcpDnsMetrics>,
    stop_flag: &Arc<AtomicBool>,
    stop_notify: &Arc<Notify>,
    shutdown_flag: &Arc<AtomicBool>,
    shutdown_notify: &Arc<Notify>,
) -> Result<(), TcpDnsRequest> {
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
        if s.load() >= TCP_MAX_INFLIGHT_PER_CONN {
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
                if s.reqs_dispatched == TCP_PREWARM_AT_REQ && !s.prewarming && s.standby.is_none() {
                    need_prewarm = true;
                }
                if s.reqs_dispatched >= TCP_MAX_REQS_PER_CONN {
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
                    }
                }
            }
            if need_prewarm {
                spawn_tcp_prewarm(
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
fn dispatch_tcp_request(
    req: TcpDnsRequest,
    pool: &Rc<TcpPool>,
    endpoint: &'static TcpDnsEndpoint,
    retry_tx: &mpsc::UnboundedSender<TcpDnsRequest>,
    udp: &Rc<UdpSocket>,
    metrics: &Arc<TcpDnsMetrics>,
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

    if slot.borrow().is_ready() {
        if req.retries < 2
            && !stop_flag.load(Ordering::SeqCst)
            && !shutdown_flag.load(Ordering::SeqCst)
        {
            let mut rem = req;
            rem.retries += 1;
            let q_retry = retry_tx.clone();
            let q_stop_flag = Arc::clone(stop_flag);
            let q_shut_flag = Arc::clone(shutdown_flag);
            tokio::task::spawn_local(async move {
                tokio::time::sleep(Duration::from_millis(10)).await;
                if !q_stop_flag.load(Ordering::SeqCst) && !q_shut_flag.load(Ordering::SeqCst) {
                    let _ = q_retry.send(rem);
                }
            });
            return;
        }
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
        match get_tcp_sender(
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

pub async fn start_yandex_tcp_bridges(
    endpoints: &'static [TcpDnsEndpoint],
    shutdown_flag: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    max_slots: usize,
) -> Vec<TcpDnsBridgeHandle> {
    let slots = if max_slots == 0 {
        TCP_POOL_SLOTS
    } else {
        max_slots
    };
    let mut handles = Vec::with_capacity(endpoints.len());

    for endpoint in endpoints {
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
        let metrics = Arc::new(TcpDnsMetrics::new());
        let b_stop_flag = Arc::clone(&stop_flag);
        let b_stop_notify = Arc::clone(&stop_notify);
        let b_shut_flag = Arc::clone(&shutdown_flag);
        let b_shut_notify = Arc::clone(&shutdown_notify);
        let b_metrics = Arc::clone(&metrics);

        let join = tokio::task::spawn_local(async move {
            let pool = Rc::new(TcpPool::new(slots));
            let sem = Arc::new(Semaphore::new(TCP_MAX_INFLIGHT_BRIDGE));
            let metrics = b_metrics;
            let (retry_tx, mut retry_rx) = mpsc::unbounded_channel::<TcpDnsRequest>();
            let mut buf = vec![0u8; TCP_SMALL_READ_BUF_BYTES];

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
                    _ = tokio::time::sleep(TCP_EXTRA_SLOT_SWEEP_INTERVAL), if has_extra => {
                        pool.evict_idle_extra_slots(TCP_EXTRA_SLOT_IDLE_TTL);
                    }
                    Some(retry_req) = retry_rx.recv() => {
                        dispatch_tcp_request(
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
                        dispatch_tcp_request(
                            TcpDnsRequest { orig_txid, src_addr, query, retries: 0, permit },
                            &pool, endpoint, &retry_tx, &udp, &metrics,
                            &b_stop_flag, &b_stop_notify, &b_shut_flag, &b_shut_notify,
                        );
                    }
                }
            }
            pool.abort_all();
        });

        handles.push(TcpDnsBridgeHandle {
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

/// Starts a single local UDP aggregator spreading plain TCP DNS queries least-inflight
/// across all working Yandex IPs on a given port (`1253` or `53`), pipelining up to 19
/// queries per TCP socket with 1-RTT pre-warm and zero TLS/H2 memory overhead.
pub async fn start_yandex_tcp_aggregator(
    endpoints: Vec<&'static TcpDnsEndpoint>,
    shutdown_flag: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    slots_per_ip: usize,
) -> Option<TcpDnsAggregatorHandle> {
    if endpoints.is_empty() {
        return None;
    }
    let port = endpoints[0].port;
    let slots = if slots_per_ip == 0 {
        TCP_POOL_SLOTS
    } else {
        slots_per_ip
    };
    let udp = Rc::new(bind_loopback_udp().ok()?);
    let local_addr = udp.local_addr().ok()?;
    let endpoint_count = endpoints.len();

    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_notify = Arc::new(Notify::new());
    let metrics = Arc::new(TcpDnsMetrics::new());
    let b_stop_flag = Arc::clone(&stop_flag);
    let b_stop_notify = Arc::clone(&stop_notify);
    let b_shut_flag = Arc::clone(&shutdown_flag);
    let b_shut_notify = Arc::clone(&shutdown_notify);
    let b_metrics = Arc::clone(&metrics);

    let join = tokio::task::spawn_local(async move {
        let backends: Vec<(&'static TcpDnsEndpoint, Rc<TcpPool>)> = endpoints
            .into_iter()
            .map(|ep| (ep, Rc::new(TcpPool::new(slots))))
            .collect();
        let sem = Arc::new(Semaphore::new(TCP_MAX_INFLIGHT_AGG));
        let mut next_ip: usize = 0;
        let metrics = b_metrics;
        let (retry_tx, mut retry_rx) = mpsc::unbounded_channel::<TcpDnsRequest>();
        let mut buf = vec![0u8; TCP_SMALL_READ_BUF_BYTES];

        let pick_backend =
            |next_ip: &mut usize, backends: &[(&'static TcpDnsEndpoint, Rc<TcpPool>)]| -> usize {
                let n = backends.len();
                let start = *next_ip % n;
                *next_ip = next_ip.wrapping_add(1);
                let mut best_unopened: Option<(bool, usize, usize)> = None;
                let mut best_any: (bool, usize, usize) = (true, usize::MAX, start);
                for offset in 0..n {
                    let i = (start + offset) % n;
                    let key = (
                        backends[i].1.is_backed_off(),
                        backends[i].1.total_inflight(),
                    );
                    if key < (best_any.0, best_any.1) {
                        best_any = (key.0, key.1, i);
                    }
                    if backends[i].1.has_unopened_slot()
                        && best_unopened
                            .map(|(bb, bi, _)| key < (bb, bi))
                            .unwrap_or(true)
                    {
                        best_unopened = Some((key.0, key.1, i));
                    }
                }
                best_unopened.map(|(_, _, i)| i).unwrap_or(best_any.2)
            };

        let dispatch_agg =
            |mut req: TcpDnsRequest,
             next_ip: &mut usize,
             backends: &[(&'static TcpDnsEndpoint, Rc<TcpPool>)]| {
                let n = backends.len();
                let start = *next_ip % n;
                *next_ip = next_ip.wrapping_add(1);

                // Spread across healthy least-loaded ready slots first; if load >= threshold and an IP
                // still has unopened lazy slots, expand lazily so all 6*8=48 TCP sockets warm up!
                let mut order: Vec<(bool, usize, usize)> = Vec::with_capacity(n);
                for offset in 0..n {
                    let i = (start + offset) % n;
                    if backends[i].1.has_ready_capacity() {
                        order.push((
                            backends[i].1.is_backed_off(),
                            backends[i].1.total_inflight(),
                            i,
                        ));
                    }
                }
                order.sort_by_key(|&(backed, inf, _)| (backed, inf));

                let min_ready_load = order
                    .first()
                    .filter(|&&(backed, _, _)| !backed)
                    .map(|&(_, l, _)| l)
                    .unwrap_or(usize::MAX);
                if min_ready_load >= TCP_LAZY_OPEN_INFLIGHT_THRESHOLD {
                    for offset in 0..n {
                        let i = (start + offset) % n;
                        if !backends[i].1.is_backed_off() && backends[i].1.has_unopened_slot() {
                            let (ep, ref pool) = backends[i];
                            dispatch_tcp_request(
                                req,
                                pool,
                                ep,
                                &retry_tx,
                                &udp,
                                &metrics,
                                &b_stop_flag,
                                &b_stop_notify,
                                &b_shut_flag,
                                &b_shut_notify,
                            );
                            return;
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
                        Ok(()) => return,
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
                            Ok(()) => return,
                            Err(r) => req = r,
                        }
                    }
                }

                let b_idx = pick_backend(next_ip, backends);
                let (ep, ref pool) = backends[b_idx];
                dispatch_tcp_request(
                    req,
                    pool,
                    ep,
                    &retry_tx,
                    &udp,
                    &metrics,
                    &b_stop_flag,
                    &b_stop_notify,
                    &b_shut_flag,
                    &b_shut_notify,
                );
            };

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
                _ = tokio::time::sleep(TCP_EXTRA_SLOT_SWEEP_INTERVAL), if has_extra => {
                    for (_, p) in backends.iter() {
                        p.evict_idle_extra_slots(TCP_EXTRA_SLOT_IDLE_TTL);
                    }
                }
                Some(retry_req) = retry_rx.recv() => {
                    dispatch_agg(retry_req, &mut next_ip, &backends);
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
                    dispatch_agg(
                        TcpDnsRequest { orig_txid, src_addr, query, retries: 0, permit },
                        &mut next_ip,
                        &backends,
                    );
                }
            }
        }
        for (_, p) in backends.iter() {
            p.abort_all();
        }
    });

    Some(TcpDnsAggregatorHandle {
        local_addr,
        port,
        endpoint_count,
        metrics,
        stop_flag,
        stop_notify,
        join: Some(join),
    })
}

/// Fast (~150ms) parallelism test for Yandex plain TCP:53 (`77.88.8.8:53`).
/// Sends 1 `9probe` to measure `single_rtt`, then pipelines 8 unique `9probe` queries in a single
/// `write_all()`. On real mobile LTE (MegaFon/T2/MTS/T-Mobile) all 8 responses arrive in ~1-1.5x
/// `single_rtt` (true parallel pipelining -> `true`). On intercepted Wi-Fi port 53 they arrive
/// sequentially (~8x `single_rtt` -> `false`).
pub async fn probe_tcp53_parallelism(
    domain: &str,
    shutdown_flag: &Arc<AtomicBool>,
    shutdown_notify: &Arc<Notify>,
) -> Option<u64> {
    if shutdown_flag.load(Ordering::SeqCst) {
        return None;
    }
    let addr: SocketAddr = SocketAddr::from(([77, 88, 8, 8], 53));
    let mut stream = match tokio::select! {
        _ = shutdown_notify.notified() => return None,
        res = tokio::time::timeout(Duration::from_millis(700), TcpStream::connect(addr)) => res,
    } {
        Ok(Ok(s)) => s,
        _ => {
            tracing::info!(
                "TCP:53 parallelism probe (77.88.8.8:53): connect timeout/error -> parallel=false"
            );
            return None;
        }
    };
    let _ = stream.set_nodelay(true);

    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(1337);

    let build_frame = |id: u16, idx: u64| -> Option<Vec<u8>> {
        let qname = format!("9probe.p53{:x}{:x}.{}.", seed & 0xfffff, idx, domain);
        let pkt = encode_query_with_edns(
            &QueryParams {
                id,
                qname: &qname,
                qtype: RR_TXT,
                qclass: CLASS_IN,
                rd: true,
                cd: false,
                qdcount: 1,
                is_query: true,
            },
            EDNS_UDP_PAYLOAD_LARGE,
        )
        .ok()?;
        let mut frame = Vec::with_capacity(2 + pkt.len());
        frame.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
        frame.extend_from_slice(&pkt);
        Some(frame)
    };

    // Step 1: 1 warmup/RTT probe.
    let f0 = build_frame(0x5300, 0)?;
    let t0 = Instant::now();
    if tokio::time::timeout(Duration::from_millis(600), stream.write_all(&f0))
        .await
        .map(|r| r.is_ok())
        != Ok(true)
    {
        return None;
    }
    let mut len_buf = [0u8; 2];
    if tokio::time::timeout(Duration::from_millis(600), stream.read_exact(&mut len_buf))
        .await
        .map(|r| r.is_ok())
        != Ok(true)
    {
        return None;
    }
    let flen = u16::from_be_bytes(len_buf) as usize;
    if !(12..=8192).contains(&flen) {
        return None;
    }
    let mut rbuf = vec![0u8; flen];
    if tokio::time::timeout(Duration::from_millis(600), stream.read_exact(&mut rbuf))
        .await
        .map(|r| r.is_ok())
        != Ok(true)
    {
        return None;
    }
    let ok0 = decode_response(&rbuf)
        .map(|p| p.starts_with(b"SLIPOK9:"))
        .unwrap_or(false);
    let single_rtt_ms = t0.elapsed().as_millis().max(1) as u64;
    if !ok0 {
        tracing::info!(
            "TCP:53 parallelism probe (77.88.8.8:53): warmup failed ({}ms) -> parallel=false",
            single_rtt_ms
        );
        return None;
    }

    // Step 2: Pipeline 8 unique 9probe queries in a SINGLE write_all().
    let mut burst = Vec::with_capacity(8 * 128);
    for i in 1..=8u64 {
        let fi = build_frame(0x5300 + i as u16, i)?;
        burst.extend_from_slice(&fi);
    }
    let max_budget_ms = (single_rtt_ms.saturating_mul(4)).clamp(450, 900);
    let t1 = Instant::now();
    if tokio::time::timeout(
        Duration::from_millis(max_budget_ms),
        stream.write_all(&burst),
    )
    .await
    .map(|r| r.is_ok())
        != Ok(true)
    {
        return None;
    }

    let mut ok_count = 0usize;
    let deadline = Instant::now() + Duration::from_millis(max_budget_ms);
    for _ in 0..8 {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        if tokio::time::timeout(rem, stream.read_exact(&mut len_buf))
            .await
            .map(|r| r.is_ok())
            != Ok(true)
        {
            break;
        }
        let n = u16::from_be_bytes(len_buf) as usize;
        if !(12..=16384).contains(&n) {
            break;
        }
        if rbuf.len() < n {
            rbuf.resize(n, 0);
        }
        let rem2 = deadline.saturating_duration_since(Instant::now());
        if rem2.is_zero()
            || tokio::time::timeout(rem2, stream.read_exact(&mut rbuf[..n]))
                .await
                .map(|r| r.is_ok())
                != Ok(true)
        {
            break;
        }
        if decode_response(&rbuf[..n])
            .map(|p| p.starts_with(b"SLIPOK9:"))
            .unwrap_or(false)
        {
            ok_count += 1;
        }
    }
    let all_8_ms = t1.elapsed().as_millis() as u64;
    let parallel = ok_count == 8
        && all_8_ms <= (single_rtt_ms.saturating_mul(5) / 2).max(160)
        && all_8_ms <= 600;
    tracing::info!(
        "TCP:53 parallelism probe (77.88.8.8:53): ok={}/8 single_rtt={}ms all_8={}ms -> parallel={}",
        ok_count,
        single_rtt_ms,
        all_8_ms,
        parallel
    );
    if parallel {
        Some(single_rtt_ms)
    } else {
        None
    }
}

/// Fast 1-RTT probe for a secondary IPv6 Multi-NS domain (e.g. `t2.example.com`) over `77.88.8.8:1253/tcp`.
/// Checks `9probe` (900 B) + `9tcp24000` (Big-Batch) in a single pipelined TCP burst without requiring
/// `9big3850` (which IPv6 MTU 1280 drops on UDP). Returns `true` if `t2.<rest>` responds `SLIPOK9:`.
pub async fn probe_secondary_domain_tcp1253(
    domain: &str,
    shutdown_flag: &Arc<AtomicBool>,
    shutdown_notify: &Arc<Notify>,
) -> bool {
    if shutdown_flag.load(Ordering::SeqCst) {
        return false;
    }
    let addr: SocketAddr = SocketAddr::from(([77, 88, 8, 8], 1253));
    let mut stream = match tokio::select! {
        _ = shutdown_notify.notified() => return false,
        res = tokio::time::timeout(Duration::from_millis(600), TcpStream::connect(addr)) => res,
    } {
        Ok(Ok(s)) => s,
        _ => return false,
    };
    let _ = stream.set_nodelay(true);

    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(42);
    let qname9 = format!("9probe.t2{:x}.{}.", seed & 0xfffff, domain);
    let qname_tcp = format!(
        "9tcp24000.t2{:x}.{}.",
        (seed.wrapping_add(1)) & 0xfffff,
        domain
    );

    let Ok(p9) = encode_query_with_edns(
        &QueryParams {
            id: 0x7201,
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
            id: 0x7202,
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
    if tokio::time::timeout(Duration::from_millis(650), stream.write_all(&req))
        .await
        .map(|r| r.is_ok())
        != Ok(true)
    {
        return false;
    }

    let mut got_ok9 = false;
    let mut got_big = false;
    let deadline = Instant::now() + Duration::from_millis(1100);
    let mut len_buf = [0u8; 2];
    for _ in 0..2 {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        if tokio::time::timeout(rem, stream.read_exact(&mut len_buf))
            .await
            .map(|r| r.is_ok())
            != Ok(true)
        {
            break;
        }
        let n = u16::from_be_bytes(len_buf) as usize;
        if !(12..=TCP_MAX_DNS_RESPONSE_BYTES).contains(&n) {
            break;
        }
        let mut buf = Vec::with_capacity(n.max(16_384));
        buf.resize(n, 0);
        let rem2 = deadline.saturating_duration_since(Instant::now());
        if rem2.is_zero()
            || tokio::time::timeout(rem2, stream.read_exact(&mut buf))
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
    let ok = got_ok9 && got_big && elapsed_ms <= 1000;
    tracing::info!(
        "Secondary IPv6 Multi-NS probe ({} via 77.88.8.8:1253): ok9={} tcp24k={} ({}ms) -> use={}",
        domain,
        got_ok9,
        got_big,
        elapsed_ms,
        ok
    );
    ok
}
