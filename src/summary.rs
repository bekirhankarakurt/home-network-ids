//! Owned per-packet summary passed from the parser stage to detectors.
//!
//! Parsing happens on borrowed views ([`crate::packet`]); only the fields the
//! detectors and the dashboard need are copied out, so the capture buffer can
//! be released immediately.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::packet::ipv6::PROTO_ICMPV6;
use crate::packet::{
    self, arp::ArpOp, dhcp, dns::Question, DhcpMessage, DnsMessage, Ipv6Packet, MacAddr, Network,
    ParseResult, RouterAdvert, TcpFlags, Transport,
};
use crate::time::Timestamp;

const DNS_PORT: u16 = 53;
const DHCP_SERVER_PORT: u16 = 67;
/// Hop limit proving that a neighbour discovery message was not forwarded.
const ND_HOP_LIMIT: u8 = 255;

/// Coarse protocol class used for traffic statistics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    /// ARP
    Arp,
    /// TCP over IPv4/IPv6
    Tcp,
    /// UDP over IPv4/IPv6
    Udp,
    /// ICMP / `ICMPv6`
    Icmp,
    /// Other IP protocol or later fragment
    OtherIp,
    /// Non-IP EtherType
    Other,
}

impl Proto {
    /// All classes, in display order.
    pub const ALL: [Self; 6] = [
        Self::Tcp,
        Self::Udp,
        Self::Icmp,
        Self::Arp,
        Self::OtherIp,
        Self::Other,
    ];

    /// Short label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Arp => "ARP",
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
            Self::Icmp => "ICMP",
            Self::OtherIp => "IP-other",
            Self::Other => "non-IP",
        }
    }
}

/// TCP fields used by the port-scan detector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpInfo {
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Control flags.
    pub flags: TcpFlags,
}

/// ARP fields used by the spoofing detector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpInfo {
    /// Operation.
    pub op: ArpOp,
    /// Sender hardware address.
    pub sender_mac: MacAddr,
    /// Sender protocol address.
    pub sender_ip: Ipv4Addr,
    /// Target hardware address.
    pub target_mac: MacAddr,
    /// Target protocol address.
    pub target_ip: Ipv4Addr,
}

impl ArpInfo {
    /// Sender announces its own address.
    pub fn is_gratuitous(&self) -> bool {
        self.sender_ip == self.target_ip && !self.sender_ip.is_unspecified()
    }
}

/// DNS fields used by the anomaly detector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsInfo {
    /// Transaction ID.
    pub id: u16,
    /// Response (true) or query (false).
    pub response: bool,
    /// Response code.
    pub rcode: u8,
    /// Decoded question names.
    pub questions: Vec<Question>,
}

/// DHCP server replies that hand out a configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DhcpReply {
    /// `DHCPOFFER`
    Offer,
    /// `DHCPACK`
    Ack,
}

impl DhcpReply {
    /// Upper-case name.
    pub fn label(self) -> &'static str {
        match self {
            Self::Offer => "OFFER",
            Self::Ack => "ACK",
        }
    }
}

/// DHCP fields used by the rogue-server detector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DhcpInfo {
    /// Kind of reply.
    pub kind: DhcpReply,
    /// Server identifier (option 54), if present and well formed.
    pub server_id: Option<Ipv4Addr>,
}

/// IPv6 router advertisement fields used by the rogue-router detector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RaInfo {
    /// Default router lifetime in seconds.
    pub router_lifetime: u16,
    /// Hosts would route general traffic through the sender.
    pub default_route: bool,
    /// First DNS server announced, if any.
    pub dns_server: Option<Ipv6Addr>,
}

/// Everything downstream stages know about one frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketSummary {
    /// Capture time.
    pub ts: Timestamp,
    /// Frame length on the wire.
    pub len: usize,
    /// Ethernet source.
    pub src_mac: MacAddr,
    /// Ethernet destination.
    pub dst_mac: MacAddr,
    /// Outer VLAN ID.
    pub vlan: Option<u16>,
    /// Protocol class.
    pub proto: Proto,
    /// Source IP for IP packets.
    pub src_ip: Option<IpAddr>,
    /// Destination IP for IP packets.
    pub dst_ip: Option<IpAddr>,
    /// TCP details.
    pub tcp: Option<TcpInfo>,
    /// UDP ports `(src, dst)`.
    pub udp: Option<(u16, u16)>,
    /// ARP details.
    pub arp: Option<ArpInfo>,
    /// DNS details for well-formed UDP/53 payloads.
    pub dns: Option<DnsInfo>,
    /// DHCP details for `DHCPv4` OFFER and ACK replies.
    pub dhcp: Option<DhcpInfo>,
    /// Router advertisement details, if hosts on the link would accept it.
    pub ra: Option<RaInfo>,
}

impl PacketSummary {
    /// Parses `frame` and extracts a summary.
    ///
    /// `wire_len` is the original length when the capture was truncated.
    ///
    /// # Errors
    ///
    /// Returns the parser error for malformed link, network or transport
    /// headers. Malformed DNS, DHCP or router advertisement payloads only clear
    /// their own field.
    pub fn from_frame(ts: Timestamp, frame: &[u8], wire_len: usize) -> ParseResult<Self> {
        let p = packet::parse(frame)?;
        let (src_ip, dst_ip) = p.ip_pair().unzip();
        let mut s = Self {
            ts,
            len: wire_len.max(frame.len()),
            src_mac: p.ethernet.src(),
            dst_mac: p.ethernet.dst(),
            vlan: p.ethernet.vlan(),
            proto: Proto::Other,
            src_ip,
            dst_ip,
            tcp: None,
            udp: None,
            arp: None,
            dns: None,
            dhcp: None,
            ra: None,
        };
        match p.network {
            Network::Arp(a) => {
                s.proto = Proto::Arp;
                s.arp = Some(ArpInfo {
                    op: a.op(),
                    sender_mac: a.sender_mac(),
                    sender_ip: a.sender_ip(),
                    target_mac: a.target_mac(),
                    target_ip: a.target_ip(),
                });
            }
            Network::Ipv4(_) => s.proto = Proto::OtherIp,
            Network::Ipv6(ip) => {
                s.proto = Proto::OtherIp;
                s.ra = parse_ra(&ip);
            }
            Network::Other(_) => {}
        }
        match p.transport {
            Some(Transport::Tcp(t)) => {
                s.proto = Proto::Tcp;
                s.tcp = Some(TcpInfo {
                    src_port: t.src_port(),
                    dst_port: t.dst_port(),
                    flags: t.flags(),
                });
            }
            Some(Transport::Udp(u)) => {
                s.proto = Proto::Udp;
                s.udp = Some((u.src_port(), u.dst_port()));
                if u.src_port() == DNS_PORT || u.dst_port() == DNS_PORT {
                    s.dns = parse_dns(u.payload());
                }
                if u.src_port() == DHCP_SERVER_PORT {
                    s.dhcp = parse_dhcp(u.payload());
                }
            }
            Some(Transport::Icmp(_)) => s.proto = Proto::Icmp,
            Some(Transport::Other(_)) | None => {}
        }
        Ok(s)
    }
}

fn parse_dns(payload: &[u8]) -> Option<DnsInfo> {
    let m = DnsMessage::new(payload).ok()?;
    Some(DnsInfo {
        id: m.id(),
        response: m.is_response(),
        rcode: m.rcode(),
        questions: m.questions().ok()?,
    })
}

fn parse_dhcp(payload: &[u8]) -> Option<DhcpInfo> {
    let m = DhcpMessage::new(payload).ok()?;
    if !m.is_reply() {
        return None;
    }
    let kind = match m.message_type()? {
        dhcp::OFFER => DhcpReply::Offer,
        dhcp::ACK => DhcpReply::Ack,
        _ => return None,
    };
    Some(DhcpInfo {
        kind,
        server_id: m.server_id(),
    })
}

/// Applies the receiver checks of RFC 4861, section 6.1.2, except the checksum.
fn parse_ra(ip: &Ipv6Packet<'_>) -> Option<RaInfo> {
    if ip.hop_limit() != ND_HOP_LIMIT || !ip.src().is_unicast_link_local() {
        return None;
    }
    let (PROTO_ICMPV6, Some(body)) = ip.upper_layer().ok()? else {
        return None;
    };
    let ra = RouterAdvert::new(body).ok()?;
    Some(RaInfo {
        router_lifetime: ra.router_lifetime(),
        default_route: ra.offers_default_route(),
        dns_server: ra.dns_server(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::dhcp::tests::reply;
    use crate::synth::{self, LAPTOP, ROUTER};

    fn dhcp_info(sport: u16, payload: &[u8]) -> Option<DhcpInfo> {
        let frame = synth::udp_frame(ROUTER, LAPTOP, sport, 68, payload);
        let s = PacketSummary::from_frame(Timestamp(0), &frame, frame.len()).unwrap();
        s.dhcp
    }

    #[test]
    fn only_server_offers_and_acks_are_summarised() {
        let ack = reply(&[53, 1, 5, 54, 4, 192, 168, 1, 1, 255]);
        let expected = DhcpInfo {
            kind: DhcpReply::Ack,
            server_id: Some(ROUTER.ip),
        };
        assert_eq!(dhcp_info(67, &ack), Some(expected));
        assert_eq!(dhcp_info(6700, &ack), None);
        assert_eq!(dhcp_info(67, &ack[..200]), None);
        assert_eq!(dhcp_info(67, &reply(&[53, 1, 6, 255])), None);
        let mut request = ack;
        request[0] = 1;
        assert_eq!(dhcp_info(67, &request), None);
    }

    fn ra_info(frame: &[u8]) -> Option<RaInfo> {
        let s = PacketSummary::from_frame(Timestamp(0), frame, frame.len()).unwrap();
        assert_ne!(s.proto, Proto::Other);
        s.ra
    }

    #[test]
    fn router_advert_must_pass_receiver_checks() {
        let frame = synth::router_advert(ROUTER.mac, 1800, &[]);
        let expected = RaInfo {
            router_lifetime: 1800,
            default_route: true,
            dns_server: None,
        };
        assert_eq!(ra_info(&frame), Some(expected));

        // Offsets: next header 20, hop limit 21, source 22, ICMPv6 type 54.
        for (offset, value) in [(20, 1), (21, 254), (22, 0x20), (54, 133)] {
            let mut bad = frame.clone();
            bad[offset] = value;
            assert_eq!(ra_info(&bad), None, "offset {offset}");
        }
        let empty_option = synth::router_advert(ROUTER.mac, 1800, &[0; 8]);
        assert_eq!(ra_info(&empty_option), None);
    }

    #[test]
    fn router_advert_behind_an_extension_header_is_found() {
        let mut frame = synth::router_advert(ROUTER.mac, 1800, &[]);
        // Insert an empty destination options header (type 60).
        frame.splice(54..54, [58, 0, 1, 4, 0, 0, 0, 0]);
        frame[19] += 8;
        frame[20] = 60;
        assert!(ra_info(&frame).is_some());
    }
}
