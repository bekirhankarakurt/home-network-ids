//! IPv6 router advertisement parsing (RFC 4861, RFC 4191, RFC 8106).
//!
//! Hosts must discard an advertisement whose option list is malformed
//! (RFC 4861, section 6.1.2), so the whole list is validated up front.

use std::net::Ipv6Addr;

use super::{be16, ensure, ParseError, ParseResult};

/// `ICMPv6` type of a router advertisement.
pub const ROUTER_ADVERTISEMENT: u8 = 134;

const HEADER_LEN: usize = 16;
const OPT_ROUTE_INFO: u8 = 24;
const OPT_RDNSS: u8 = 25;
/// Longest route prefix treated as a default route: `2000::/3` already covers
/// all global unicast addresses.
const MAX_DEFAULT_PREFIX: u8 = 3;

/// Borrowed view of a router advertisement, starting at the `ICMPv6` header.
#[derive(Debug, Clone, Copy)]
pub struct RouterAdvert<'a> {
    buf: &'a [u8],
}

impl<'a> RouterAdvert<'a> {
    /// Validates type, code, length and the option list.
    ///
    /// # Errors
    ///
    /// Returns an error if the message is truncated, is not a router
    /// advertisement, or has an option that is empty or overruns the message.
    pub fn new(buf: &'a [u8]) -> ParseResult<Self> {
        let malformed = |field| ParseError::Malformed { proto: "ra", field };
        ensure("ra", buf, HEADER_LEN)?;
        if buf[0] != ROUTER_ADVERTISEMENT || buf[1] != 0 {
            return Err(malformed("type or code"));
        }
        let mut rest = &buf[HEADER_LEN..];
        while !rest.is_empty() {
            (_, rest) = split_option(rest).ok_or_else(|| malformed("option"))?;
        }
        Ok(Self { buf })
    }

    /// Seconds the sender may be used as a default router; zero means never.
    pub fn router_lifetime(&self) -> u16 {
        be16(self.buf, 6)
    }

    /// True if hosts would send general traffic to the sender, either as a
    /// default router or through a route option covering the global range.
    pub fn offers_default_route(&self) -> bool {
        self.router_lifetime() != 0
            || self
                .live_options(OPT_ROUTE_INFO)
                .any(|o| o[2] <= MAX_DEFAULT_PREFIX)
    }

    /// First DNS server announced with a non-zero lifetime.
    pub fn dns_server(&self) -> Option<Ipv6Addr> {
        self.live_options(OPT_RDNSS).find_map(|o| {
            let addr: [u8; 16] = o.get(8..24)?.try_into().ok()?;
            Some(Ipv6Addr::from(addr))
        })
    }

    /// Options of type `kind` that are not being withdrawn. Route information
    /// and DNS server options both keep their lifetime in bytes 4 to 7.
    fn live_options(&self, kind: u8) -> impl Iterator<Item = &'a [u8]> {
        let mut rest = &self.buf[HEADER_LEN..];
        std::iter::from_fn(move || {
            let (option, tail) = split_option(rest)?;
            rest = tail;
            Some(option)
        })
        .filter(move |o| o[0] == kind && o[4..8] != [0; 4])
    }
}

/// Splits off the first option, which is at least eight bytes long.
fn split_option(area: &[u8]) -> Option<(&[u8], &[u8])> {
    let len = usize::from(*area.get(1)?) * 8;
    if len == 0 {
        return None;
    }
    area.split_at_checked(len)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// DNS server announced by [`rdnss`].
    pub(crate) const DNS: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x66);

    /// Recursive DNS server option (RFC 8106).
    pub(crate) fn rdnss(lifetime: u8) -> Vec<u8> {
        let mut o = vec![OPT_RDNSS, 3, 0, 0, 0, 0, 0, lifetime];
        o.extend_from_slice(&DNS.octets());
        o
    }

    /// Route information option (RFC 4191) without prefix bytes.
    pub(crate) fn route(prefix_len: u8, lifetime: u8) -> Vec<u8> {
        vec![OPT_ROUTE_INFO, 1, prefix_len, 0, 0, 0, 0, lifetime]
    }

    fn message(lifetime: u8, options: &[u8]) -> Vec<u8> {
        let mut m = vec![ROUTER_ADVERTISEMENT, 0, 0, 0, 64, 0, 0, lifetime];
        m.resize(HEADER_LEN, 0);
        m.extend_from_slice(options);
        m
    }

    fn offers(lifetime: u8, options: &[u8]) -> (bool, Option<Ipv6Addr>) {
        let m = message(lifetime, options);
        let ra = RouterAdvert::new(&m).unwrap();
        (ra.offers_default_route(), ra.dns_server())
    }

    #[test]
    fn lifetime_and_options_decide_what_is_offered() {
        assert_eq!(offers(30, &[]), (true, None));
        assert_eq!(offers(0, &[]), (false, None));
        assert_eq!(offers(0, &route(0, 9)), (true, None));
        assert_eq!(offers(0, &route(3, 9)), (true, None));
        assert_eq!(offers(0, &route(64, 9)), (false, None));
        let both = [route(64, 9), rdnss(9)].concat();
        assert_eq!(offers(0, &both), (false, Some(DNS)));
    }

    #[test]
    fn withdrawn_options_offer_nothing() {
        let options = [route(0, 0), rdnss(0)].concat();
        assert_eq!(offers(0, &options), (false, None));
    }

    #[test]
    fn dns_option_without_an_address_is_ignored() {
        assert_eq!(offers(0, &[OPT_RDNSS, 1, 0, 0, 0, 0, 0, 9]), (false, None));
    }

    #[test]
    fn every_truncation_is_rejected() {
        let m = message(30, &rdnss(9));
        for cut in 0..m.len() {
            // Without any option left, the message is complete again.
            assert_eq!(RouterAdvert::new(&m[..cut]).is_ok(), cut == HEADER_LEN);
        }
        assert!(RouterAdvert::new(&m).is_ok());
    }

    #[test]
    fn empty_option_wrong_type_and_wrong_code_are_rejected() {
        assert!(RouterAdvert::new(&message(30, &[1, 0, 0, 0, 0, 0, 0, 0])).is_err());
        for i in [0, 1] {
            let mut m = message(30, &[]);
            m[i] += 1;
            assert!(RouterAdvert::new(&m).is_err());
        }
    }
}
