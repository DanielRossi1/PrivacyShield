//! Minimal DNS wire-format helpers: just enough to read the question and
//! synthesise "blocked" answers. Everything else is forwarded untouched.

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_HTTPS: u16 = 65;
const HEADER: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub id: u16,
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// Byte offset just after the first question (header + question).
    pub end: usize,
}

/// Parses the first question of a DNS *query*. Returns `None` for responses,
/// malformed packets or queries without a question.
pub fn parse_query(msg: &[u8]) -> Option<Question> {
    if msg.len() < HEADER {
        return None;
    }
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    let is_response = msg[2] & 0x80 != 0;
    let opcode = (msg[2] >> 3) & 0x0f;
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    if is_response || opcode != 0 || qdcount == 0 {
        return None;
    }
    let mut pos = HEADER;
    let mut name = String::new();
    loop {
        let len = *msg.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 || name.len() + len > 253 {
            return None; // compression pointers are not legal in a query's first name
        }
        let label = msg.get(pos..pos + len)?;
        if !name.is_empty() {
            name.push('.');
        }
        for &b in label {
            name.push((b as char).to_ascii_lowercase());
        }
        pos += len;
    }
    let qtype = u16::from_be_bytes([*msg.get(pos)?, *msg.get(pos + 1)?]);
    let qclass = u16::from_be_bytes([*msg.get(pos + 2)?, *msg.get(pos + 3)?]);
    Some(Question { id, name, qtype, qclass, end: pos + 4 })
}

/// Builds the answer returned for a blocked name, Pi-hole "NULL" style:
/// `A → 0.0.0.0`, `AAAA → ::`, anything else → NOERROR/NODATA.
pub fn blocked_response(query: &[u8], q: &Question) -> Vec<u8> {
    let mut out = Vec::with_capacity(q.end + 32);
    out.extend_from_slice(&query[..2]); // id
    let rd = query[2] & 0x01;
    out.push(0x80 | rd); // QR=1, opcode 0, AA=0, TC=0, RD copied
    out.push(0x80); // RA=1, rcode NOERROR
    let rdata: &[u8] = match q.qtype {
        TYPE_A => &[0; 4],
        TYPE_AAAA => &[0; 16],
        _ => &[],
    };
    let ancount: u16 = if rdata.is_empty() { 0 } else { 1 };
    out.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]); // nscount, arcount
    out.extend_from_slice(&query[HEADER..q.end]);
    if ancount == 1 {
        out.extend_from_slice(&[0xc0, 0x0c]); // pointer to the question name
        out.extend_from_slice(&q.qtype.to_be_bytes());
        out.extend_from_slice(&q.qclass.to_be_bytes());
        out.extend_from_slice(&60u32.to_be_bytes()); // TTL
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
    }
    out
}

/// SERVFAIL for a query we could not forward.
pub fn servfail(query: &[u8], q: &Question) -> Vec<u8> {
    let mut out = Vec::with_capacity(q.end);
    out.extend_from_slice(&query[..2]);
    out.push(0x80 | (query[2] & 0x01));
    out.push(0x80 | 2);
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&query[HEADER..q.end]);
    out
}

/// Encodes a query (used by tests and the self-check command).
pub fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_block() {
        let q = build_query(0xbeef, "Tracker.Example.COM", TYPE_A);
        let parsed = parse_query(&q).unwrap();
        assert_eq!(parsed.name, "tracker.example.com");
        assert_eq!(parsed.id, 0xbeef);
        let r = blocked_response(&q, &parsed);
        assert_eq!(&r[..2], &[0xbe, 0xef]);
        assert_eq!(r[2] & 0x80, 0x80);
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 1);
        assert_eq!(&r[r.len() - 4..], &[0, 0, 0, 0]);
        let q6 = build_query(1, "x.y", TYPE_AAAA);
        let r6 = blocked_response(&q6, &parse_query(&q6).unwrap());
        assert_eq!(r6.len(), q6.len() + 12 + 16);
        let qh = build_query(1, "x.y", TYPE_HTTPS);
        let rh = blocked_response(&qh, &parse_query(&qh).unwrap());
        assert_eq!(u16::from_be_bytes([rh[6], rh[7]]), 0);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_query(&[0; 5]).is_none());
        let mut resp = build_query(1, "a.b", TYPE_A);
        resp[2] |= 0x80;
        assert!(parse_query(&resp).is_none());
        let mut trunc = build_query(1, "abc.def", TYPE_A);
        trunc.truncate(15);
        assert!(parse_query(&trunc).is_none());
    }
}
