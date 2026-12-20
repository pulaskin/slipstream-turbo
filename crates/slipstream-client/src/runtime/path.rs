use crate::dns::{
    refresh_resolver_path, reset_resolver_path, resolver_mode_to_c,
    sockaddr_storage_to_socket_addr, PeerAddrMode, ResolverState,
};
use crate::error::ClientError;
use crate::streams::{ClientState, PathEvent};
use slipstream_ffi::picoquic::{
    picoquic_cnx_t, picoquic_get_default_path_quality, picoquic_get_path_addr,
    picoquic_get_path_quality, slipstream_get_path_id_from_unique, slipstream_set_path_ack_delay,
    slipstream_set_path_mode, PICOQUIC_PACKET_LOOP_SEND_MAX,
};
use slipstream_ffi::ResolverMode;
use std::net::SocketAddr;

const AUTHORITATIVE_LOOP_MULTIPLIER: usize = 4;
const UDP_GENTLE_LOOP_MULTIPLIER: usize = 1;
const DOH_BALANCED_LOOP_BURST_NUM: usize = 36;
const DOH_BALANCED_LOOP_BURST_DEN: usize = 10;
const DOH_BALANCED_DATA_SEND_NUM: usize = 48;
const DOH_BALANCED_DATA_SEND_DEN: usize = 10;
const DOT_FAST_LOOP_BURST_NUM: usize = 48;
const DOT_FAST_LOOP_BURST_DEN: usize = 10;
const DOT_FAST_DATA_SEND_NUM: usize = 64;
const DOT_FAST_DATA_SEND_DEN: usize = 10;
const TCP_FAST_LOOP_BURST_NUM: usize = 80;
const TCP_FAST_LOOP_BURST_DEN: usize = 10;
const TCP_FAST_DATA_SEND_NUM: usize = 128;
const TCP_FAST_DATA_SEND_DEN: usize = 10;

pub(crate) fn apply_path_mode(
    cnx: *mut picoquic_cnx_t,
    resolver: &mut ResolverState,
) -> Result<(), ClientError> {
    if !refresh_resolver_path(cnx, resolver) {
        return Ok(());
    }
    unsafe {
        slipstream_set_path_mode(cnx, resolver.path_id, resolver_mode_to_c(resolver.mode));
        slipstream_set_path_ack_delay(cnx, resolver.path_id, 1);
    }
    Ok(())
}

pub(crate) fn fetch_path_quality(
    cnx: *mut picoquic_cnx_t,
    resolver: &ResolverState,
) -> slipstream_ffi::picoquic::picoquic_path_quality_t {
    let mut quality = slipstream_ffi::picoquic::picoquic_path_quality_t::default();
    let mut ret = -1;
    if let Some(unique_path_id) = resolver.unique_path_id {
        ret = unsafe { picoquic_get_path_quality(cnx, unique_path_id, &mut quality as *mut _) };
    }
    if ret != 0 {
        unsafe {
            picoquic_get_default_path_quality(cnx, &mut quality as *mut _);
        }
    }
    quality
}

pub(crate) fn drain_path_events(
    cnx: *mut picoquic_cnx_t,
    resolvers: &mut [ResolverState],
    state_ptr: *mut ClientState,
    peer_addr_mode: PeerAddrMode,
) {
    if state_ptr.is_null() {
        return;
    }
    let events = unsafe { (*state_ptr).take_path_events() };
    if events.is_empty() {
        return;
    }
    for event in events {
        match event {
            PathEvent::Available(unique_path_id) => {
                if let Some(addr) = path_peer_addr(cnx, unique_path_id) {
                    if let Some(resolver) =
                        find_resolver_by_addr_mut(resolvers, addr, peer_addr_mode)
                    {
                        let path_id =
                            unsafe { slipstream_get_path_id_from_unique(cnx, unique_path_id) };
                        if path_id >= 0 {
                            resolver.unique_path_id = Some(unique_path_id);
                            resolver.path_id = path_id;
                            resolver.added = true;
                        } else {
                            resolver.unique_path_id = None;
                        }
                    }
                }
            }
            PathEvent::Deleted(unique_path_id) => {
                if let Some(resolver) = find_resolver_by_unique_id_mut(resolvers, unique_path_id) {
                    reset_resolver_path(resolver);
                }
            }
        }
    }
}

fn path_peer_addr(cnx: *mut picoquic_cnx_t, unique_path_id: u64) -> Option<SocketAddr> {
    let mut storage: slipstream_ffi::SockaddrStorage = unsafe { std::mem::zeroed() };
    let ret = unsafe { picoquic_get_path_addr(cnx, unique_path_id, 2, &mut storage) };
    if ret != 0 {
        return None;
    }
    sockaddr_storage_to_socket_addr(&storage).ok()
}

pub(crate) fn loop_burst_total(resolvers: &[ResolverState], base: usize, cc_profile: u8) -> usize {
    resolvers.iter().fold(0usize, |acc, resolver| {
        acc.saturating_add(path_burst_for_base(base, resolver.mode, cc_profile))
    })
}

pub(crate) fn loop_send_burst_total(
    resolvers: &[ResolverState],
    base: usize,
    cc_profile: u8,
) -> usize {
    match cc_profile {
        2 => resolvers.iter().fold(0usize, |acc, _| {
            acc.saturating_add(
                base.saturating_mul(DOH_BALANCED_DATA_SEND_NUM)
                    .saturating_div(DOH_BALANCED_DATA_SEND_DEN)
                    .max(1),
            )
        }),
        3 => resolvers.iter().fold(0usize, |acc, _| {
            acc.saturating_add(
                base.saturating_mul(DOT_FAST_DATA_SEND_NUM)
                    .saturating_div(DOT_FAST_DATA_SEND_DEN)
                    .max(1),
            )
        }),
        4 => resolvers.iter().fold(0usize, |acc, _| {
            acc.saturating_add(
                base.saturating_mul(TCP_FAST_DATA_SEND_NUM)
                    .saturating_div(TCP_FAST_DATA_SEND_DEN)
                    .max(1),
            )
        }),
        _ => loop_burst_total(resolvers, base, cc_profile),
    }
}

pub(crate) fn path_poll_burst_max(resolver: &ResolverState, cc_profile: u8) -> usize {
    path_burst_for_base(PICOQUIC_PACKET_LOOP_SEND_MAX, resolver.mode, cc_profile)
}

fn path_burst_for_base(base: usize, mode: ResolverMode, cc_profile: u8) -> usize {
    match mode {
        ResolverMode::Authoritative => match cc_profile {
            2 => base
                .saturating_mul(DOH_BALANCED_LOOP_BURST_NUM)
                .saturating_div(DOH_BALANCED_LOOP_BURST_DEN)
                .max(1),
            3 => base
                .saturating_mul(DOT_FAST_LOOP_BURST_NUM)
                .saturating_div(DOT_FAST_LOOP_BURST_DEN)
                .max(1),
            4 => base
                .saturating_mul(TCP_FAST_LOOP_BURST_NUM)
                .saturating_div(TCP_FAST_LOOP_BURST_DEN)
                .max(1),
            _ => base.saturating_mul(AUTHORITATIVE_LOOP_MULTIPLIER),
        },
        ResolverMode::Recursive => match cc_profile {
            1 => base.saturating_mul(UDP_GENTLE_LOOP_MULTIPLIER),
            2 => base
                .saturating_mul(DOH_BALANCED_LOOP_BURST_NUM)
                .saturating_div(DOH_BALANCED_LOOP_BURST_DEN)
                .max(1),
            3 => base
                .saturating_mul(DOT_FAST_LOOP_BURST_NUM)
                .saturating_div(DOT_FAST_LOOP_BURST_DEN)
                .max(1),
            4 => base
                .saturating_mul(TCP_FAST_LOOP_BURST_NUM)
                .saturating_div(TCP_FAST_LOOP_BURST_DEN)
                .max(1),
            _ => base.saturating_mul(AUTHORITATIVE_LOOP_MULTIPLIER),
        },
    }
}

pub(crate) fn find_resolver_by_addr_mut(
    resolvers: &mut [ResolverState],
    addr: SocketAddr,
    peer_addr_mode: PeerAddrMode,
) -> Option<&mut ResolverState> {
    let addr = peer_addr_mode.canonicalize(addr);
    resolvers.iter_mut().find(|resolver| resolver.addr == addr)
}

fn find_resolver_by_unique_id_mut(
    resolvers: &mut [ResolverState],
    unique_path_id: u64,
) -> Option<&mut ResolverState> {
    resolvers
        .iter_mut()
        .find(|resolver| resolver.unique_path_id == Some(unique_path_id))
}
