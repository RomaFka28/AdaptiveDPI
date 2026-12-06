//! Minimal DNS wire codec for the opt-in resolver.
//!
//! The MVP only needs two operations: recognise a standard A query and build
//! an A response for the same question. Parsing is deliberately strict: any
//! compression loop, malformed label, bad count or truncated field is reported
//! as an error, and the caller must then fail open with the original bytes.

use std::net::Ipv4Addr;

use crate::view::ParseError;

/// DNS header length in bytes.
pub const DNS_HEADER_LEN: usize = 12;
/// A record type.
pub const DNS_TYPE_A: u16 = 1;
/// Internet class.
pub const DNS_CLASS_IN: u16 = 1;
/// Maximum encoded name length.
pub const DNS_MAX_NAME_LEN: usize = 255;
/// Maximum compression pointer hops accepted before declaring a loop.
pub const DNS_MAX_POINTER_HOPS: usize = 16;

const FLAG_RESPONSE: u16 = 0x8000;
const DNS_RCODE_MASK: u16 = 0x000F;
const FLAG_RECURSION_DESIRED: u16 = 0x0100;
const FLAG_RECURSION_AVAILABLE: u16 = 0x0080;
const OPCODE_MASK: u16 = 0x7800;

/// Parsed standard DNS query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsQuery {
    /// Transaction id.
    pub id: u16,
    /// Lower-case query name without a trailing dot.
    pub name: String,
    /// Query type.
    pub qtype: u16,
    /// Query class.
    pub qclass: u16,
    /// RD flag copied from the query.
    pub recursion_desired: bool,
    /// Raw question section (QNAME/QTYPE/QCLASS) echoed in the response.
    pub raw_question: Vec<u8>,
}

/// Parses a standard single-question query.
///
/// # Errors
///
/// Returns `ParseError::Truncated` for short input and
/// `ParseError::Malformed` for a response, a non-zero opcode, an unexpected
/// answer/authority count or an invalid name.
pub fn parse_query(payload: &[u8]) -> Result<DnsQuery, ParseError> {
    let header = payload.get(..DNS_HEADER_LEN).ok_or(ParseError::Truncated)?;
    let id = u16::from_be_bytes([header[0], header[1]]);
    let flags = u16::from_be_bytes([header[2], header[3]]);
    if flags & FLAG_RESPONSE != 0 || flags & OPCODE_MASK != 0 {
        return Err(ParseError::Malformed);
    }
    let qdcount = u16::from_be_bytes([header[4], header[5]]);
    let ancount = u16::from_be_bytes([header[6], header[7]]);
    let nscount = u16::from_be_bytes([header[8], header[9]]);
    if qdcount != 1 || ancount != 0 || nscount != 0 {
        return Err(ParseError::Malformed);
    }
    let (name, mut offset) = parse_name(payload, DNS_HEADER_LEN)?;
    let tail = payload
        .get(offset..offset.saturating_add(4))
        .ok_or(ParseError::Truncated)?;
    let qtype = u16::from_be_bytes([tail[0], tail[1]]);
    let qclass = u16::from_be_bytes([tail[2], tail[3]]);
    offset += 4;
    if name.is_empty() {
        return Err(ParseError::Malformed);
    }
    Ok(DnsQuery {
        id,
        name,
        qtype,
        qclass,
        recursion_desired: flags & FLAG_RECURSION_DESIRED != 0,
        raw_question: payload[DNS_HEADER_LEN..offset].to_vec(),
    })
}

/// Builds a NOERROR A response for the query.
///
/// `addresses` may be empty: the result is a valid NODATA response with zero
/// answers. `ttl` is applied to every answer. Returns None for a query that is
/// not A/IN, because an A response would not answer it. The response is capped
/// at [`u16::MAX`] bytes; larger plans are rejected so the caller can fail open.
#[must_use]
pub fn build_a_response(query: &DnsQuery, addresses: &[Ipv4Addr], ttl: u32) -> Option<Vec<u8>> {
    if query.qtype != DNS_TYPE_A || query.qclass != DNS_CLASS_IN {
        return None;
    }
    let answer_count = u16::try_from(addresses.len()).ok()?;
    let mut flags = FLAG_RESPONSE | FLAG_RECURSION_AVAILABLE;
    if query.recursion_desired {
        flags |= FLAG_RECURSION_DESIRED;
    }
    let mut response =
        Vec::with_capacity(DNS_HEADER_LEN + query.raw_question.len() + addresses.len() * 16);
    response.extend_from_slice(&query.id.to_be_bytes());
    response.extend_from_slice(&flags.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&answer_count.to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
    response.extend_from_slice(&query.raw_question);
    for address in addresses {
        response.extend_from_slice(&[0xC0, 0x0C]);
        response.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        response.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        response.extend_from_slice(&ttl.to_be_bytes());
        response.extend_from_slice(&4u16.to_be_bytes());
        response.extend_from_slice(&address.octets());
    }
    u16::try_from(response.len()).ok()?;
    Some(response)
}

/// Parses A answers from a response and returns them with the smallest TTL.
///
/// # Errors
///
/// Returns `ParseError::Truncated` for short input and
/// `ParseError::Malformed` for a query (QR=0), a non-zero RCODE, bad counts,
/// names or record lengths.
pub fn parse_a_response(payload: &[u8]) -> Result<(Vec<Ipv4Addr>, u32), ParseError> {
    let header = payload.get(..DNS_HEADER_LEN).ok_or(ParseError::Truncated)?;
    let flags = u16::from_be_bytes([header[2], header[3]]);
    if flags & FLAG_RESPONSE == 0 {
        return Err(ParseError::Malformed);
    }
    if flags & DNS_RCODE_MASK != 0 {
        return Err(ParseError::Malformed);
    }
    let qdcount = u16::from_be_bytes([header[4], header[5]]);
    let ancount = u16::from_be_bytes([header[6], header[7]]);
    let mut offset = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        let (_, next) = parse_name(payload, offset)?;
        offset = next.checked_add(4).ok_or(ParseError::Truncated)?;
        if offset > payload.len() {
            return Err(ParseError::Truncated);
        }
    }
    let mut addresses = Vec::new();
    let mut min_ttl = u32::MAX;
    for _ in 0..ancount {
        let (_, next) = parse_name(payload, offset)?;
        let tail = payload
            .get(next..next.saturating_add(10))
            .ok_or(ParseError::Truncated)?;
        let record_type = u16::from_be_bytes([tail[0], tail[1]]);
        let class = u16::from_be_bytes([tail[2], tail[3]]);
        let ttl = u32::from_be_bytes([tail[4], tail[5], tail[6], tail[7]]);
        let rdlength = usize::from(u16::from_be_bytes([tail[8], tail[9]]));
        let rdata_start = next.checked_add(10).ok_or(ParseError::Truncated)?;
        let rdata_end = rdata_start
            .checked_add(rdlength)
            .ok_or(ParseError::Truncated)?;
        let rdata = payload
            .get(rdata_start..rdata_end)
            .ok_or(ParseError::Truncated)?;
        if record_type == DNS_TYPE_A && class == DNS_CLASS_IN && rdlength == 4 {
            addresses.push(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]));
            min_ttl = min_ttl.min(ttl);
        }
        offset = rdata_end;
    }
    if addresses.is_empty() {
        min_ttl = 0;
    }
    Ok((addresses, min_ttl))
}

/// Parses a possibly compressed name.
///
/// Pointers must point backwards; a forward or repeated pointer, or too many
/// hops, is rejected as `ParseError::Malformed`.
fn parse_name(payload: &[u8], mut offset: usize) -> Result<(String, usize), ParseError> {
    let mut labels: Vec<String> = Vec::new();
    let mut next: Option<usize> = None;
    let mut hops = 0_usize;
    let mut total = 0_usize;
    loop {
        let length = *payload.get(offset).ok_or(ParseError::Truncated)?;
        if length & 0xC0 == 0xC0 {
            let second = *payload.get(offset + 1).ok_or(ParseError::Truncated)?;
            let pointer = (usize::from(length & 0x3F) << 8) | usize::from(second);
            if next.is_none() {
                next = Some(offset + 2);
            }
            hops += 1;
            if hops > DNS_MAX_POINTER_HOPS || pointer >= offset {
                return Err(ParseError::Malformed);
            }
            offset = pointer;
            continue;
        }
        if length & 0xC0 != 0 {
            return Err(ParseError::Malformed);
        }
        let length = usize::from(length);
        if length == 0 {
            if next.is_none() {
                next = Some(offset + 1);
            }
            break;
        }
        if length > 63 {
            return Err(ParseError::Malformed);
        }
        let start = offset + 1;
        let end = start.checked_add(length).ok_or(ParseError::Truncated)?;
        let label = payload.get(start..end).ok_or(ParseError::Truncated)?;
        total = total.checked_add(length + 1).ok_or(ParseError::Malformed)?;
        // The 255-octet wire limit includes the terminating root byte.
        if total > DNS_MAX_NAME_LEN - 1 {
            return Err(ParseError::Malformed);
        }
        let text = std::str::from_utf8(label).map_err(|_| ParseError::Malformed)?;
        labels.push(text.to_ascii_lowercase());
        offset = end;
    }
    Ok((labels.join("."), next.ok_or(ParseError::Truncated)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str) -> Vec<u8> {
        let mut bytes = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            bytes.push(u8::try_from(label.len()).expect("label fits"));
            bytes.extend_from_slice(label.as_bytes());
        }
        bytes.push(0);
        bytes.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        bytes.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        bytes
    }

    #[test]
    fn parses_a_standard_query() {
        let parsed = parse_query(&query("gemini.google.com")).expect("query");
        assert_eq!(parsed.id, 0x1234);
        assert_eq!(parsed.name, "gemini.google.com");
        assert_eq!(parsed.qtype, DNS_TYPE_A);
        assert_eq!(parsed.qclass, DNS_CLASS_IN);
        assert!(parsed.recursion_desired);
    }

    #[test]
    fn rejects_responses_and_bad_counts() {
        let mut response = query("example.com");
        response[2] |= 0x80;
        assert_eq!(parse_query(&response), Err(ParseError::Malformed));

        let mut zero = query("example.com");
        zero[4] = 0;
        zero[5] = 0;
        assert_eq!(parse_query(&zero), Err(ParseError::Malformed));

        let mut pointer = query("example.com");
        pointer[12] = 0xC0;
        pointer[13] = 0x0C;
        assert_eq!(parse_query(&pointer), Err(ParseError::Malformed));
    }

    #[test]
    fn builds_a_response_with_answers() {
        let query = parse_query(&query("example.com")).expect("query");
        let addresses = [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)];
        let response = build_a_response(&query, &addresses, 60).expect("response");
        assert_eq!(&response[..2], &[0x12, 0x34]);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 2);
        let (parsed, ttl) = parse_a_response(&response).expect("parse response");
        assert_eq!(parsed, addresses);
        assert_eq!(ttl, 60);
    }

    #[test]
    fn builds_nodata_for_an_empty_answer() {
        let query = parse_query(&query("example.com")).expect("query");
        let response = build_a_response(&query, &[], 0).expect("response");
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
        let (parsed, ttl) = parse_a_response(&response).expect("parse response");
        assert!(parsed.is_empty());
        assert_eq!(ttl, 0);
    }

    #[test]
    fn parses_compressed_names_and_rejects_forward_pointers() {
        // Header + question "example.com" + answer name pointer to offset 12.
        let base = query("example.com");
        let mut response = base.clone();
        response[2] |= 0x80;
        response[6] = 0;
        response[7] = 1;
        response.extend_from_slice(&[0xC0, 0x0C]);
        response.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        response.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        response.extend_from_slice(&30u32.to_be_bytes());
        response.extend_from_slice(&4u16.to_be_bytes());
        response.extend_from_slice(&[198, 51, 100, 7]);
        let (addresses, ttl) = parse_a_response(&response).expect("compressed answer");
        assert_eq!(addresses, vec![Ipv4Addr::new(198, 51, 100, 7)]);
        assert_eq!(ttl, 30);

        let mut forward = vec![0; DNS_HEADER_LEN];
        forward[2] = 0x80;
        forward[6] = 1;
        forward.extend_from_slice(&[0xC0, 0x20]);
        assert_eq!(parse_a_response(&forward), Err(ParseError::Malformed));
    }

    #[test]
    fn rejects_truncated_and_oversized_fields() {
        assert_eq!(parse_query(&[]), Err(ParseError::Truncated));
        let mut truncated = query("example.com");
        truncated.truncate(14);
        assert_eq!(parse_query(&truncated), Err(ParseError::Truncated));
    }

    #[test]
    fn build_requires_an_a_in_query() {
        let mut parsed = parse_query(&query("example.com")).expect("query");
        parsed.qtype = 28;
        assert!(build_a_response(&parsed, &[Ipv4Addr::new(192, 0, 2, 1)], 60).is_none());
        parsed.qtype = DNS_TYPE_A;
        parsed.qclass = 3;
        assert!(build_a_response(&parsed, &[Ipv4Addr::new(192, 0, 2, 1)], 60).is_none());
    }

    #[test]
    fn enforces_the_255_octet_wire_name_limit() {
        let allowed = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        assert!(parse_query(&query(&allowed)).is_ok());

        let wire_256 = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62),
        ]
        .join(".");
        // Label bytes plus length octets sum to 255; the wire name is 256.
        assert_eq!(parse_query(&query(&wire_256)), Err(ParseError::Malformed));

        let too_long = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63),
        ]
        .join(".");
        assert_eq!(parse_query(&query(&too_long)), Err(ParseError::Malformed));
    }

    #[test]
    fn parse_rejects_error_rcodes() {
        let query = parse_query(&query("example.com")).expect("query");
        let mut response =
            build_a_response(&query, &[Ipv4Addr::new(192, 0, 2, 1)], 60).expect("response");
        response[3] = 3;
        assert_eq!(parse_a_response(&response), Err(ParseError::Malformed));
    }
}
