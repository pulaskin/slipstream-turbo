use std::fmt;

pub const RR_A: u16 = 1;
pub const RR_TXT: u16 = 16;
pub const RR_OPT: u16 = 41;
pub const CLASS_IN: u16 = 1;
pub const EDNS_UDP_PAYLOAD: u16 = 1232;
pub const EDNS_UDP_PAYLOAD_LARGE: u16 = 4096;
/// 2-byte magic prefix for Multi-Packet QUIC Batch TXT responses: b"SB" + count(u8) + [len(u16be) + pkt]*
pub const BATCH_RESPONSE_MAGIC: [u8; 2] = *b"SB";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rcode {
    Ok,
    FormatError,
    ServerFailure,
    NameError,
}

impl Rcode {
    pub fn to_u8(self) -> u8 {
        match self {
            Rcode::Ok => 0,
            Rcode::FormatError => 1,
            Rcode::ServerFailure => 2,
            Rcode::NameError => 3,
        }
    }

    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Rcode::Ok),
            1 => Some(Rcode::FormatError),
            2 => Some(Rcode::ServerFailure),
            3 => Some(Rcode::NameError),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub name: String,
    /// Exact raw wire labels (supports arbitrary 8-bit bytes 0x00..=0xFF including non-UTF-8).
    /// When empty, `encode_response` falls back to encoding `name`.
    pub raw_labels: Vec<Vec<u8>>,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone)]
pub struct DecodedQuery {
    pub id: u16,
    pub rd: bool,
    pub cd: bool,
    pub question: Question,
    pub payload: Vec<u8>,
    /// True when the client requested a batch-capable prefix ('_', '1', '0', '~', '!').
    pub batch_ok: bool,
    /// True when the client supports Adaptive TC=1 -> TCP/53 Big-Batch ('~', '!').
    pub tcp_batch_ok: bool,
    /// Client/resolver advertised EDNS UDP payload size (512 if no OPT record).
    pub client_edns_size: u16,
}

#[derive(Debug, Clone)]
pub enum DecodeQueryError {
    Drop,
    Reply {
        id: u16,
        rd: bool,
        cd: bool,
        question: Option<Question>,
        rcode: Rcode,
    },
    ProbeReply {
        id: u16,
        rd: bool,
        cd: bool,
        question: Question,
        payload: Vec<u8>,
        edns_udp_size: u16,
    },
    /// Probe `9tcp<size>`: server replies TC=1 on UDP, or `<size>` bytes TXT on TCP/53.
    TcpProbe {
        id: u16,
        rd: bool,
        cd: bool,
        question: Question,
        size: usize,
    },
}

#[derive(Debug, Clone)]
pub struct QueryParams<'a> {
    pub id: u16,
    pub qname: &'a str,
    pub qtype: u16,
    pub qclass: u16,
    pub rd: bool,
    pub cd: bool,
    pub qdcount: u16,
    pub is_query: bool,
}

#[derive(Debug, Clone)]
pub struct ResponseParams<'a> {
    pub id: u16,
    pub rd: bool,
    pub cd: bool,
    pub question: &'a Question,
    pub payload: Option<&'a [u8]>,
    pub rcode: Option<Rcode>,
    /// EDNS UDP payload size to advertise in response OPT record (0 => default 1232).
    pub edns_udp_size: u16,
    /// When true, sets TC=1 (truncated) with empty Answer/Authority to trigger TCP/53 retry.
    pub tc: bool,
}

#[derive(Debug, Clone)]
pub struct DnsError {
    message: String,
}

impl DnsError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for DnsError {}
