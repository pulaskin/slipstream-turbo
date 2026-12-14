use crate::error::ClientError;
use slipstream_core::net::{
    bind_first_resolved_with_ipv4_fallback, bind_tcp_listener_addr, bind_udp_socket_addr,
};
use tokio::net::{TcpListener as TokioTcpListener, UdpSocket as TokioUdpSocket};

pub(crate) fn compute_mtu(domain_len: usize) -> Result<u32, ClientError> {
    // Wire length of domain suffix is (domain_len + 2): leading label length + trailing NUL.
    let suffix_wire = domain_len.saturating_add(2);
    if suffix_wire >= 255 {
        return Err(ClientError::new(
            "Domain name is too long for DNS transport",
        ));
    }
    let avail_wire = 255 - suffix_wire;
    let full_labels = avail_wire / 64;
    let rem = avail_wire % 64;
    let base32_chars = full_labels * 63 + rem.saturating_sub(1);
    let mut mtu = (base32_chars * 5) / 8;
    while mtu > 0 && (mtu * 8).div_ceil(5) > base32_chars {
        mtu -= 1;
    }
    if mtu == 0 {
        return Err(ClientError::new(
            "MTU computed to zero; check domain length",
        ));
    }
    Ok(mtu as u32)
}

pub(crate) async fn bind_udp_socket() -> Result<TokioUdpSocket, ClientError> {
    bind_first_resolved_with_ipv4_fallback(
        "::",
        0,
        |addr| bind_udp_socket_addr(addr, "UDP socket"),
        "UDP socket",
    )
    .await
    .map(|(socket, _)| socket)
    .map_err(map_io)
}

pub(crate) async fn bind_tcp_listener(
    host: &str,
    port: u16,
) -> Result<(TokioTcpListener, String), std::io::Error> {
    bind_first_resolved_with_ipv4_fallback(host, port, bind_tcp_listener_addr, "TCP listener").await
}

pub(crate) fn map_io(err: std::io::Error) -> ClientError {
    ClientError::new(err.to_string())
}
