//! DHCPv4 message parsing (RFC 2131/2132): just enough to identify servers.
//!
//! Options are walked with bounds checks. An option that overruns its area ends
//! the walk but keeps what was already decoded, so trailing garbage cannot hide
//! an otherwise valid server reply.

use std::net::Ipv4Addr;

use super::{ensure, ParseError, ParseResult};

const SNAME_OFF: usize = 44;
const FILE_OFF: usize = 108;
const COOKIE_OFF: usize = 236;
const OPTIONS_OFF: usize = 240;
const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
const OP_REPLY: u8 = 2;

const OPT_PAD: u8 = 0;
const OPT_OVERLOAD: u8 = 52;
const OPT_MESSAGE_TYPE: u8 = 53;
const OPT_SERVER_ID: u8 = 54;
const OPT_END: u8 = 255;

/// Message type `DHCPOFFER`.
pub const OFFER: u8 = 2;
/// Message type `DHCPACK`.
pub const ACK: u8 = 5;

/// Borrowed view of a DHCPv4 message.
#[derive(Debug, Clone, Copy)]
pub struct DhcpMessage<'a> {
    buf: &'a [u8],
}

impl<'a> DhcpMessage<'a> {
    /// Validates the fixed header and the magic cookie.
    ///
    /// # Errors
    ///
    /// Returns an error if the header is truncated or the cookie is wrong.
    pub fn new(buf: &'a [u8]) -> ParseResult<Self> {
        ensure("dhcp", buf, OPTIONS_OFF)?;
        if buf[COOKIE_OFF..OPTIONS_OFF] != MAGIC_COOKIE {
            return Err(ParseError::Malformed {
                proto: "dhcp",
                field: "magic cookie",
            });
        }
        Ok(Self { buf })
    }

    /// True for server-to-client messages (`BOOTREPLY`).
    pub fn is_reply(&self) -> bool {
        self.buf[0] == OP_REPLY
    }

    /// DHCP message type (option 53).
    pub fn message_type(&self) -> Option<u8> {
        match self.option(OPT_MESSAGE_TYPE)? {
            [t] => Some(*t),
            _ => None,
        }
    }

    /// Server identifier (option 54).
    pub fn server_id(&self) -> Option<Ipv4Addr> {
        let bytes: [u8; 4] = self.option(OPT_SERVER_ID)?.try_into().ok()?;
        Some(Ipv4Addr::from(bytes))
    }

    /// First value of `code`, also searching the `file` and `sname` fields when
    /// option 52 says they carry options.
    fn option(&self, code: u8) -> Option<&'a [u8]> {
        let main = &self.buf[OPTIONS_OFF..];
        if let Some(value) = find_option(main, code) {
            return Some(value);
        }
        let overload = match find_option(main, OPT_OVERLOAD) {
            Some([v]) => *v,
            _ => 0,
        };
        if overload & 1 != 0 {
            if let Some(value) = find_option(&self.buf[FILE_OFF..COOKIE_OFF], code) {
                return Some(value);
            }
        }
        if overload & 2 != 0 {
            return find_option(&self.buf[SNAME_OFF..FILE_OFF], code);
        }
        None
    }
}

fn find_option(mut area: &[u8], code: u8) -> Option<&[u8]> {
    loop {
        match *area {
            [OPT_PAD, ref rest @ ..] => area = rest,
            [OPT_END, ..] => return None,
            [found, len, ref rest @ ..] => {
                let len = usize::from(len);
                let value = rest.get(..len)?;
                if found == code {
                    return Some(value);
                }
                area = &rest[len..];
            }
            _ => return None,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Builds a `BOOTREPLY` with the given raw option bytes.
    pub(crate) fn reply(options: &[u8]) -> Vec<u8> {
        let mut m = vec![0; COOKIE_OFF];
        m[..3].copy_from_slice(&[OP_REPLY, 1, 6]);
        m.extend_from_slice(&MAGIC_COOKIE);
        m.extend_from_slice(options);
        m
    }

    fn decode(options: &[u8]) -> (Option<u8>, Option<Ipv4Addr>) {
        let buf = reply(options);
        let m = DhcpMessage::new(&buf).unwrap();
        (m.message_type(), m.server_id())
    }

    const SERVER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);

    #[test]
    fn offer_with_padding() {
        let options = [0, 53, 1, OFFER, 0, 0, 54, 4, 192, 168, 1, 1, 255];
        assert_eq!(decode(&options), (Some(OFFER), Some(SERVER)));
        assert!(DhcpMessage::new(&reply(&options)).unwrap().is_reply());
    }

    #[test]
    fn rejects_short_header_and_bad_cookie() {
        let mut buf = reply(&[]);
        assert!(DhcpMessage::new(&buf).is_ok());
        assert!(DhcpMessage::new(&buf[..OPTIONS_OFF - 1]).is_err());
        assert!(DhcpMessage::new(&[]).is_err());
        buf[COOKIE_OFF] = 0;
        assert!(DhcpMessage::new(&buf).is_err());
    }

    #[test]
    fn truncated_options_keep_earlier_values() {
        let options = [53, 1, ACK, 54, 4, 192, 168, 1, 1];
        for cut in 0..options.len() {
            let (kind, server) = decode(&options[..cut]);
            assert_eq!(kind, (cut >= 3).then_some(ACK));
            assert_eq!(server, None);
        }
        assert_eq!(decode(&options), (Some(ACK), Some(SERVER)));
    }

    #[test]
    fn overrunning_and_wrongly_sized_options() {
        assert_eq!(decode(&[53, 1, ACK, 12, 200, 1, 2]), (Some(ACK), None));
        assert_eq!(decode(&[12, 255, 53, 1, ACK]), (None, None));
        assert_eq!(decode(&[53, 0, 54, 3, 192, 168, 1]), (None, None));
        assert_eq!(decode(&[53, 2, ACK, ACK, 54, 0]), (None, None));
    }

    #[test]
    fn options_after_end_are_ignored() {
        assert_eq!(decode(&[255, 53, 1, ACK]), (None, None));
    }

    #[test]
    fn overloaded_fields_are_searched() {
        let mut buf = reply(&[52, 1, 3, 255]);
        buf[FILE_OFF..FILE_OFF + 4].copy_from_slice(&[53, 1, ACK, 255]);
        buf[SNAME_OFF..SNAME_OFF + 6].copy_from_slice(&[54, 4, 192, 168, 1, 1]);
        let m = DhcpMessage::new(&buf).unwrap();
        assert_eq!((m.message_type(), m.server_id()), (Some(ACK), Some(SERVER)));
        buf[OPTIONS_OFF + 2] = 0;
        let m = DhcpMessage::new(&buf).unwrap();
        assert_eq!((m.message_type(), m.server_id()), (None, None));
    }
}
