//! Rogue IPv6 router advertisement detection.
//!
//! Reports `rogue_router_advertisement` when an advertisement comes from a MAC
//! address that is not trusted. Trusted routers come from the configured allow
//! list. Without one, the first router seen on each VLAN is learned.
//!
//! Severity is high if the sender offers a default route or a DNS server, as
//! either lets it intercept traffic. Other advertisements, such as those sent
//! by Thread border routers for their own prefix, are neither learned nor
//! reported while learning, and are medium when an allow list is set.

use std::collections::HashMap;

use super::Detector;
use crate::alert::{Alert, Severity};
use crate::config::Ra;
use crate::packet::MacAddr;
use crate::summary::PacketSummary;

const NAME: &str = "ra";

/// Rogue router advertisement detector; see the module docs.
pub struct RaDetector {
    allowed: Vec<MacAddr>,
    /// First router per VLAN. The 12-bit VLAN ID bounds the map, and entries
    /// are never replaced.
    learned: HashMap<Option<u16>, MacAddr>,
}

impl RaDetector {
    /// Creates the detector from its configuration section.
    pub fn new(cfg: &Ra) -> Self {
        Self {
            allowed: cfg.allowed_routers.clone(),
            learned: HashMap::new(),
        }
    }
}

impl Detector for RaDetector {
    fn name(&self) -> &'static str {
        NAME
    }

    fn inspect(&mut self, pkt: &PacketSummary, out: &mut Vec<Alert>) {
        let (Some(ra), Some(source)) = (pkt.ra, pkt.src_ip) else {
            return;
        };
        let intercepts = ra.default_route || ra.dns_server.is_some();
        let trusted: &[MacAddr] = if !self.allowed.is_empty() {
            &self.allowed
        } else if intercepts {
            std::slice::from_ref(self.learned.entry(pkt.vlan).or_insert(pkt.src_mac))
        } else {
            return;
        };
        if trusted.contains(&pkt.src_mac) {
            return;
        }

        let severity = if intercepts {
            Severity::High
        } else {
            Severity::Medium
        };
        let expected: Vec<String> = trusted.iter().map(ToString::to_string).collect();
        let mut alert = Alert::new(
            pkt.ts,
            NAME,
            "rogue_router_advertisement",
            severity,
            format!(
                "IPv6 router advertisement from {source} ({}), expected {}",
                pkt.src_mac,
                expected.join(", ")
            ),
        )
        .ip(source)
        .mac(pkt.src_mac)
        // A harmless advertisement must not suppress a harmful one.
        .dedup(severity)
        .detail("default_route", ra.default_route)
        .detail("router_lifetime_secs", ra.router_lifetime)
        .detail("expected_routers", expected);
        if let Some(dns) = ra.dns_server {
            alert = alert.detail("dns_server", dns.to_string());
        }
        out.push(alert);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::detect::Engine;
    use crate::packet::ra::tests::{rdnss, route};
    use crate::synth::{self, ATTACKER, PI, ROUTER};
    use crate::time::Timestamp;

    fn packet(secs: u64, from: MacAddr, lifetime: u16, options: &[u8]) -> PacketSummary {
        let frame = synth::router_advert(from, lifetime, options);
        PacketSummary::from_frame(Timestamp(secs * 1_000_000), &frame, frame.len()).unwrap()
    }

    fn detector(allowed: &[MacAddr]) -> RaDetector {
        RaDetector::new(&Ra {
            allowed_routers: allowed.to_vec(),
            ..Ra::default()
        })
    }

    fn run(d: &mut RaDetector, pkts: &[PacketSummary]) -> Vec<Alert> {
        let mut out = Vec::new();
        for p in pkts {
            d.inspect(p, &mut out);
        }
        out
    }

    #[test]
    fn second_router_is_reported_when_learning() {
        let alerts = run(
            &mut detector(&[]),
            &[
                packet(0, ROUTER.mac, 1800, &[]),
                packet(1, ATTACKER.mac, 9000, &rdnss(9)),
                packet(2, ROUTER.mac, 1800, &[]),
            ],
        );
        assert_eq!(alerts.len(), 1);
        let a = &alerts[0];
        assert_eq!(a.kind, "rogue_router_advertisement");
        assert_eq!(a.severity, Severity::High);
        assert_eq!(a.src_mac, Some(ATTACKER.mac));
        assert_eq!(a.src_ip, Some("fe80::66".parse().unwrap()));
        assert_eq!(a.details["default_route"], true);
        assert_eq!(a.details["router_lifetime_secs"], 9000);
        assert_eq!(a.details["dns_server"], "fe80::66");
        assert_eq!(a.details["expected_routers"][0], "38:10:d5:aa:00:01");
    }

    #[test]
    fn dns_or_route_option_alone_is_high() {
        for options in [rdnss(9), route(0, 9)] {
            let alerts = run(
                &mut detector(&[]),
                &[
                    packet(0, ROUTER.mac, 1800, &[]),
                    packet(1, ATTACKER.mac, 0, &options),
                ],
            );
            assert_eq!(alerts.len(), 1);
            assert_eq!(alerts[0].severity, Severity::High);
        }
    }

    #[test]
    fn border_router_is_neither_learned_nor_reported() {
        let border = packet(0, PI.mac, 0, &route(64, 9));
        let router = packet(1, ROUTER.mac, 1800, &[]);
        let pkts = [border.clone(), router, border];
        assert_eq!(run(&mut detector(&[]), &pkts).len(), 0);
    }

    #[test]
    fn allow_list_reports_every_unlisted_sender() {
        let mut d = detector(&[ROUTER.mac]);
        let alerts = run(
            &mut d,
            &[
                packet(0, ATTACKER.mac, 1800, &[]),
                packet(1, PI.mac, 0, &route(64, 9)),
                packet(2, ROUTER.mac, 1800, &[]),
            ],
        );
        let severities: Vec<_> = alerts.iter().map(|a| a.severity).collect();
        assert_eq!(severities, [Severity::High, Severity::Medium]);
        assert!(d.learned.is_empty());
    }

    #[test]
    fn vlans_are_learned_separately() {
        let mut guest = packet(1, PI.mac, 1800, &[]);
        guest.vlan = Some(20);
        let mut rogue = packet(2, ROUTER.mac, 1800, &[]);
        rogue.vlan = Some(20);
        let mut d = detector(&[]);
        let home = packet(0, ROUTER.mac, 1800, &[]);
        assert_eq!(run(&mut d, &[home, guest]).len(), 0);
        assert_eq!(run(&mut d, &[rogue]).len(), 1);
    }

    #[test]
    fn cooldown_does_not_hide_an_escalation() {
        let d = Box::new(detector(&[ROUTER.mac]));
        let mut engine = Engine::new(vec![d], Duration::from_secs(60));
        let mut out = Vec::new();
        for (secs, lifetime) in [(0, 0), (1, 0), (2, 1800), (3, 1800)] {
            engine.process(&packet(secs, ATTACKER.mac, lifetime, &[]), &mut out);
        }
        let severities: Vec<_> = out.iter().map(|a| a.severity).collect();
        assert_eq!(severities, [Severity::Medium, Severity::High]);
        assert_eq!(engine.suppressed(), 2);
    }
}
