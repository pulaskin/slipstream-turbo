use slipstream_dns::{
    decode_response, unpack_batch_ranges, BATCH_RESPONSE_MAGIC, CLASS_IN, RR_TXT,
};
use std::cell::RefCell;
use std::net::SocketAddr;
use tokio::net::UdpSocket;

/// Safe upper bound for a single UDP datagram on macOS/iOS loopback (127.0.0.1).
/// Darwin returns EMSGSIZE (errno 40) above 9,216 bytes by default.
pub const LOCAL_UDP_SAFE_MAX_BYTES: usize = 7_500;
const MINI_BATCH_MAX_PACKETS: usize = 6;
const MINI_BATCH_MAX_PAYLOAD_BYTES: usize = 7_000;

thread_local! {
    /// Single thread-local scratch pair reused across every Big-Batch split so
    /// 42 KB -> 6×7 KB loopback splitting performs ZERO Malloc Small allocations!
    static MINI_BATCH_SCRATCH: RefCell<(Vec<u8>, Vec<u8>)> = RefCell::new((
        Vec::with_capacity(MINI_BATCH_MAX_PAYLOAD_BYTES + 16),
        Vec::with_capacity(LOCAL_UDP_SAFE_MAX_BYTES + 256),
    ));
}

/// Encodes a minimal valid DNS TXT response (`id`, `QR=1`, `RD=1`, `RA=1`, tiny 1-label question `x.`)
/// carrying `txt_payload` split into 255-byte TXT character-strings into `out` without reallocating.
fn encode_minimal_txt_response_into(orig_txid: [u8; 2], txt_payload: &[u8], out: &mut Vec<u8>) {
    let payload_len = txt_payload.len();
    let chunk_count = payload_len.div_ceil(255).max(1);
    let rdlen = payload_len + chunk_count;
    out.clear();
    out.reserve(12 + 7 + 12 + rdlen);

    // DNS Header (12 bytes)
    out.push(orig_txid[0]);
    out.push(orig_txid[1]);
    out.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, RCODE=0
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

    // Question: "x." TXT IN (7 bytes)
    out.extend_from_slice(&[1, b'x', 0]);
    out.extend_from_slice(&RR_TXT.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());

    // Answer: pointer to offset 12 (0xC0 0x0C), TXT IN, TTL=0
    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&RR_TXT.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&(rdlen as u16).to_be_bytes());

    let mut cursor = 0usize;
    while cursor < payload_len {
        let chunk = (payload_len - cursor).min(255);
        out.push(chunk as u8);
        out.extend_from_slice(&txt_payload[cursor..cursor + chunk]);
        cursor += chunk;
    }
}

/// Streams an oversized DNS TXT response (`> LOCAL_UDP_SAFE_MAX_BYTES`, e.g. 42 KB Big-Batch
/// or 38 KB `9tcp38000` probe response) into loopback-safe (`<= 7.2 KB`) DNS TXT packets using
/// a single reusable thread-local scratch pair (ZERO Malloc Small allocations per Big-Batch!).
pub fn for_each_large_dns_chunk<F: FnMut(&[u8])>(
    raw_dns: &[u8],
    orig_txid: [u8; 2],
    mut on_chunk: F,
) {
    let Some(payload) = decode_response(raw_dns) else {
        return;
    };

    MINI_BATCH_SCRATCH.with(|cell| {
        let mut guard = cell.borrow_mut();
        let (ref mut sb, ref mut pkt_buf) = *guard;

        // Compact synthetic acknowledgement for `9tcp<size>` probe so probe_single_candidate
        // receives exact verified payload size over 127.0.0.1 UDP without hitting EMSGSIZE.
        if payload.starts_with(b"SLIPTCP:") {
            let ack = format!("SLIPTCPOK:{}", payload.len());
            encode_minimal_txt_response_into(orig_txid, ack.as_bytes(), pkt_buf);
            on_chunk(pkt_buf);
            return;
        }

        let ranges = unpack_batch_ranges(&payload);
        if ranges.is_empty() {
            return;
        }

        let mut chunk_slices: [(usize, usize); MINI_BATCH_MAX_PACKETS] =
            [(0, 0); MINI_BATCH_MAX_PACKETS];
        let mut slice_count = 0usize;
        let mut chunk_bytes: usize = 3; // "SB" + count

        let flush = |slices: &[(usize, usize)],
                     count: usize,
                     sb: &mut Vec<u8>,
                     pkt_buf: &mut Vec<u8>,
                     on_chunk: &mut F| {
            if count == 0 {
                return;
            }
            if count == 1 {
                let (s, l) = slices[0];
                encode_minimal_txt_response_into(orig_txid, &payload[s..s + l], pkt_buf);
                on_chunk(pkt_buf);
            } else {
                sb.clear();
                sb.push(BATCH_RESPONSE_MAGIC[0]);
                sb.push(BATCH_RESPONSE_MAGIC[1]);
                sb.push(count as u8);
                for &(s, l) in &slices[..count] {
                    sb.extend_from_slice(&(l as u16).to_be_bytes());
                    sb.extend_from_slice(&payload[s..s + l]);
                }
                encode_minimal_txt_response_into(orig_txid, sb, pkt_buf);
                on_chunk(pkt_buf);
            }
        };

        for (start, len) in ranges {
            if len == 0 || start + len > payload.len() || len > MINI_BATCH_MAX_PAYLOAD_BYTES {
                continue;
            }
            let needed = 2 + len;
            if slice_count > 0
                && (slice_count >= MINI_BATCH_MAX_PACKETS
                    || chunk_bytes + needed > MINI_BATCH_MAX_PAYLOAD_BYTES)
            {
                flush(&chunk_slices, slice_count, sb, pkt_buf, &mut on_chunk);
                slice_count = 0;
                chunk_bytes = 3;
            }
            chunk_slices[slice_count] = (start, len);
            slice_count += 1;
            chunk_bytes += needed;
        }
        flush(&chunk_slices, slice_count, sb, pkt_buf, &mut on_chunk);
    });
}

thread_local! {
    /// Reusable buffer pools for per-connection read/write buffers so hundreds of 19-req
    /// TCP/DoT connection rotations never churn Apple's Malloc Small zone!
    static READ_BUF_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
    static WRITE_BUF_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

pub struct PooledBuf {
    buf: Vec<u8>,
    is_read: bool,
}

impl PooledBuf {
    pub fn take_read(len: usize) -> Self {
        let mut buf = READ_BUF_POOL
            .with(|p| p.borrow_mut().pop())
            .unwrap_or_else(|| vec![0u8; len]);
        if buf.len() != len {
            buf.resize(len, 0);
        }
        Self { buf, is_read: true }
    }

    pub fn take_write(cap: usize) -> Self {
        let mut buf = WRITE_BUF_POOL
            .with(|p| p.borrow_mut().pop())
            .unwrap_or_else(|| Vec::with_capacity(cap));
        buf.clear();
        Self {
            buf,
            is_read: false,
        }
    }
}

impl std::ops::Deref for PooledBuf {
    type Target = Vec<u8>;
    fn deref(&self) -> &Self::Target {
        &self.buf
    }
}

impl std::ops::DerefMut for PooledBuf {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.buf
    }
}

impl Drop for PooledBuf {
    fn drop(&mut self) {
        let mut buf = std::mem::take(&mut self.buf);
        if self.is_read {
            if buf.capacity() <= 8192 {
                READ_BUF_POOL.with(|p| {
                    let mut list = p.borrow_mut();
                    if list.len() < 24 {
                        list.push(buf);
                    }
                });
            }
        } else if buf.capacity() <= 4096 {
            buf.clear();
            WRITE_BUF_POOL.with(|p| {
                let mut list = p.borrow_mut();
                if list.len() < 24 {
                    list.push(buf);
                }
            });
        }
    }
}

pub fn clear_pooled_bufs() {
    READ_BUF_POOL.with(|p| p.borrow_mut().clear());
    WRITE_BUF_POOL.with(|p| p.borrow_mut().clear());
}

/// Binds a local 127.0.0.1:0 UDP socket with enlarged SO_RCVBUF (512 KB) / SO_SNDBUF (256 KB)
/// so rapid Big-Batch mini-batch bursts on iOS/macOS loopback never drop datagrams.
pub fn bind_loopback_udp() -> std::io::Result<UdpSocket> {
    slipstream_core::net::bind_udp_socket_addr(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        "bridge-loopback-udp",
    )
}

#[inline]
fn is_transient_send_err(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::WouldBlock {
        return true;
    }
    // Darwin (iOS/macOS) returns ENOBUFS (55) when the loopback UDP queue is momentarily full.
    matches!(err.raw_os_error(), Some(55) | Some(105))
}

/// Sends a minimal 12-byte synthetic DNS SERVFAIL (`QR=1, RD=1, RA=1, RCODE=2`) back to the
/// local slipstream client so `resolver.inflight_poll_ids` clears immediately (`0ms`) instead
/// of stalling pacing for `AUTHORITATIVE_POLL_TIMEOUT_US` (2.0s) when a bridge drops a query.
#[inline]
pub fn send_synthetic_servfail(udp: &UdpSocket, orig_txid: [u8; 2], dst: SocketAddr) {
    let pkt: [u8; 12] = [
        orig_txid[0],
        orig_txid[1],
        0x81,
        0x82, // QR=1, RD=1, RA=1, RCODE=2 (SERVFAIL)
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    let _ = udp.try_send_to(&pkt, dst);
}

/// Zero-allocation async sender for oversized DNS responses on loopback UDP.
/// Fast path uses `udp.try_send_to` directly from the thread-local scratch buffer (0 allocs);
/// falls back to async `send_to` with short ENOBUFS/WouldBlock retry so iOS loopback never drops chunks.
pub async fn send_large_dns_chunks(
    udp: &UdpSocket,
    raw_dns: &[u8],
    orig_txid: [u8; 2],
    dst: SocketAddr,
) {
    let mut deferred: Vec<Vec<u8>> = Vec::new();
    for_each_large_dns_chunk(raw_dns, orig_txid, |pkt| {
        if deferred.is_empty() {
            match udp.try_send_to(pkt, dst) {
                Ok(_) => return,
                Err(ref e) if is_transient_send_err(e) => {}
                Err(_) => return,
            }
        }
        deferred.push(pkt.to_vec());
    });
    for pkt in deferred {
        for attempt in 0..4u8 {
            match udp.send_to(&pkt, dst).await {
                Ok(_) => break,
                Err(ref e) if is_transient_send_err(e) && attempt < 3 => {
                    if attempt == 0 {
                        tokio::task::yield_now().await;
                    } else {
                        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    }
                }
                Err(_) => break,
            }
        }
    }
}
