//! Rogue DHCPv4 server detection.
//!
//! Watches server replies (OFFER and ACK) and reports `rogue_dhcp_server`
//! (high) when the server identifier or the source address is not trusted.
//! Trusted servers come from the configured allow list. Without one, the first
//! server seen on each VLAN is learned and any different server is reported.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

use super::Detector;
use crate::alert::{Alert, Severity};
use crate::config::Dhcp;
use crate::summary::PacketSummary;

const NAME: &str = "dhcp";

/// Rogue DHCP server detector; see the module docs.
pub struct DhcpDetector {
    allowed: Vec<Ipv4Addr>,
    /// First `[server identifier, source address]` per VLAN. The 12-bit VLAN ID
    /// bounds the map, and entries are never replaced.
    learned: HashMap<Option<u16>, [Ipv4Addr; 2]>,
}

impl DhcpDetector {
    /// Creates the detector from its configuration section.
    pub fn new(cfg: &Dhcp) -> Self {
        Self {
            allowed: cfg.allowed_servers.clone(),
            learned: HashMap::new(),
        }
    }
}

impl Detector for DhcpDetector {
    fn name(&self) -> &'static str {
        NAME
    }

    fn inspect(&mut self, pkt: &PacketSummary, out: &mut Vec<Alert>) {
        let (Some(reply), Some(IpAddr::V4(source))) = (pkt.dhcp, pkt.src_ip) else {
            return;
        };
        // Option 54 is mandatory in replies; fall back to the sender without it.
        let server = reply.server_id.unwrap_or(source);
        let trusted: &[Ipv4Addr] = if self.allowed.is_empty() {
            self.learned.entry(pkt.vlan).or_insert([server, source])
        } else {
            &self.allowed
        };
        if trusted.contains(&server) && trusted.contains(&source) {
            return;
        }

        let mut expected: Vec<String> = trusted.iter().map(ToString::to_string).collect();
        expected.dedup();
        out.push(
            Alert::new(
                pkt.ts,
                NAME,
                "rogue_dhcp_server",
                Severity::High,
                format!(
                    "DHCP {} from {source} ({}) for server {server} (expected {})",
                    reply.kind.label(),
                    pkt.src_mac,
                    expected.join(", ")
                ),
            )
            .ip(IpAddr::V4(source))
            .mac(pkt.src_mac)
            .detail("server_id", server.to_string())
            .detail("message_type", reply.kind.label())
            .detail("expected_servers", expected),
        );
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::detect::Engine;
    use crate::packet::dhcp::{tests::reply, ACK, OFFER};
    use crate::synth::{self, Host, ATTACKER, LAPTOP, ROUTER};
    use crate::time::Timestamp;

    fn packet(secs: u64, from: Host, kind: u8, server: Option<Ipv4Addr>) -> PacketSummary {
        let mut options = vec![53, 1, kind];
        if let Some(ip) = server {
            options.extend_from_slice(&[54, 4]);
            options.extend_from_slice(&ip.octets());
        }
        options.push(255);
        let frame = synth::udp_frame(from, LAPTOP, 67, 68, &reply(&options));
        PacketSummary::from_frame(Timestamp(secs * 1_000_000), &frame, frame.len()).unwrap()
    }

    fn detector(allowed: &[Ipv4Addr]) -> DhcpDetector {
        DhcpDetector::new(&Dhcp {
            allowed_servers: allowed.to_vec(),
            ..Dhcp::default()
        })
    }

    fn run(d: &mut DhcpDetector, pkts: &[PacketSummary]) -> Vec<Alert> {
        let mut out = Vec::new();
        for p in pkts {
            d.inspect(p, &mut out);
        }
        out
    }

    #[test]
    fn second_server_is_reported_when_learning() {
        let alerts = run(
            &mut detector(&[]),
            &[
                packet(0, ROUTER, OFFER, Some(ROUTER.ip)),
                packet(1, ROUTER, ACK, Some(ROUTER.ip)),
                packet(2, ATTACKER, OFFER, Some(ATTACKER.ip)),
                packet(3, ROUTER, ACK, Some(ROUTER.ip)),
            ],
        );
        assert_eq!(alerts.len(), 1);
        let a = &alerts[0];
        assert_eq!((a.kind, a.severity), ("rogue_dhcp_server", Severity::High));
        assert_eq!(a.src_ip, Some(IpAddr::V4(ATTACKER.ip)));
        assert_eq!(a.src_mac, Some(ATTACKER.mac));
        assert_eq!(a.details["server_id"], "192.168.1.66");
        assert_eq!(a.details["message_type"], "OFFER");
        assert_eq!(a.details["expected_servers"][0], "192.168.1.1");
    }

    #[test]
    fn allow_list_applies_to_the_first_reply() {
        let mut d = detector(&[ROUTER.ip]);
        let alerts = run(
            &mut d,
            &[
                packet(0, ATTACKER, ACK, Some(ATTACKER.ip)),
                packet(1, ROUTER, ACK, Some(ROUTER.ip)),
            ],
        );
        assert_eq!(alerts.len(), 1);
        assert!(d.learned.is_empty());

        let both = [ROUTER.ip, ATTACKER.ip];
        let pkts = both.map(|ip| packet(0, ATTACKER, OFFER, Some(ip)));
        assert_eq!(run(&mut detector(&both), &pkts).len(), 0);
    }

    #[test]
    fn forged_or_missing_server_id_is_reported() {
        let mut d = detector(&[ROUTER.ip]);
        let pkts = [
            packet(0, ATTACKER, OFFER, Some(ROUTER.ip)),
            packet(1, ATTACKER, OFFER, None),
            packet(2, ROUTER, OFFER, Some(ATTACKER.ip)),
        ];
        assert_eq!(run(&mut d, &pkts).len(), 3);
    }

    #[test]
    fn relayed_replies_are_learned_as_one_server() {
        let remote = Some(Ipv4Addr::new(10, 0, 0, 5));
        let pkts = [0, 1].map(|s| packet(s, ROUTER, ACK, remote));
        assert_eq!(run(&mut detector(&[]), &pkts).len(), 0);
    }

    #[test]
    fn vlans_are_learned_separately() {
        let mut guest = packet(1, ATTACKER, ACK, Some(ATTACKER.ip));
        guest.vlan = Some(20);
        let mut rogue = packet(2, ROUTER, ACK, Some(ROUTER.ip));
        rogue.vlan = Some(20);
        let mut d = detector(&[]);
        let home = packet(0, ROUTER, ACK, Some(ROUTER.ip));
        assert_eq!(run(&mut d, &[home, guest]).len(), 0);
        assert_eq!(run(&mut d, &[rogue]).len(), 1);
    }

    #[test]
    fn repeats_are_rate_limited() {
        let d = Box::new(detector(&[ROUTER.ip]));
        let mut engine = Engine::new(vec![d], Duration::from_secs(60));
        let mut out = Vec::new();
        for s in [0, 1, 30, 61] {
            engine.process(&packet(s, ATTACKER, OFFER, None), &mut out);
        }
        assert_eq!(out.len(), 2);
        assert_eq!(engine.suppressed(), 2);
    }
}
