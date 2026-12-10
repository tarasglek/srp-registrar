//! Discovery proxy (RFC 8766), unicast questions only: a question for `X.default.service.arpa` becomes an
//! mDNS question for `X.local`, the answers come back renamed. No I/O here.

use rs_thread_dns::wire::{class, opcode, rcode, rtype, Header, Parser, Writer, HEADER_LEN};

const SRP_DOMAIN: [&[u8]; 3] = [b"default", b"service", b"arpa"];

/// Answers from mDNS can change without notice (no DNS Push here), so clients may cache them only briefly.
pub const TTL: u32 = 10;

/// A question this proxy answers: one question, class IN or ANY, inside `default.service.arpa`.
pub struct Question {
    pub header: Header,
    /// The labels before `default.service.arpa`.
    pub labels: Vec<Vec<u8>>,
    pub qtype: u16,
    /// End of the question section in the query.
    pub end: usize,
}

pub fn question(query: &[u8]) -> Option<Question> {
    let (mut p, header) = Parser::new(query).ok()?;
    if header.response || header.opcode != opcode::QUERY || header.qd != 1 {
        return None;
    }
    let q = p.question().ok()?;
    if q.qclass != class::IN && q.qclass != class::ANY {
        return None;
    }
    let mut labels = q.name.labels().collect::<Result<Vec<&[u8]>, _>>().ok()?;
    let tail = labels.split_off(labels.len().checked_sub(SRP_DOMAIN.len())?);
    if !tail.iter().zip(SRP_DOMAIN).all(|(a, b)| a.eq_ignore_ascii_case(b)) {
        return None;
    }
    let labels = labels.into_iter().map(<[u8]>::to_vec).collect();
    Some(Question { header, labels, qtype: q.qtype, end: p.offset() })
}

/// The number of answers in a response.
pub fn answer_count(response: &[u8]) -> u16 {
    Parser::new(response).map(|(_, h)| h.an).unwrap_or(0)
}

/// `labels` + `.local` in avahi's escaped text form: letters, digits, `-` and `_` as they are, the rest as
/// `\DDD`, so dots and spaces inside a label stay inside it.
pub fn avahi_name(labels: &[Vec<u8>]) -> String {
    let mut s = String::new();
    for l in labels {
        for &b in l {
            if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
                s.push(b as char);
            } else {
                s.push_str(&format!("\\{b:03}"));
            }
        }
        s.push('.');
    }
    s + "local"
}

/// Uncompressed wire name → labels. avahi hands rdata over uncompressed.
fn parse_name(mut b: &[u8]) -> Option<(Vec<Vec<u8>>, usize)> {
    let (mut labels, mut used) = (Vec::new(), 0);
    loop {
        let (&n, rest) = b.split_first()?;
        used += 1 + n as usize;
        if n == 0 {
            return Some((labels, used));
        }
        if n > 63 || rest.len() < n as usize {
            return None; // compression pointer or short
        }
        labels.push(rest[..n as usize].to_vec());
        b = &rest[n as usize..];
    }
}

fn wire_name(labels: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for l in labels {
        out.push(l.len() as u8);
        out.extend_from_slice(l);
    }
    out.push(0);
    out
}

/// `X.local` → `X.default.service.arpa`; other names unchanged.
fn to_srp_domain(mut labels: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    if labels.last().is_some_and(|l| l.eq_ignore_ascii_case(b"local")) {
        labels.pop();
        labels.extend(SRP_DOMAIN.iter().map(|l| l.to_vec()));
    }
    labels
}

/// mDNS rdata → rdata for the answer: names inside PTR and SRV renamed, others as they are.
pub fn rename_rdata(rt: u16, rdata: &[u8]) -> Option<Vec<u8>> {
    match rt {
        rtype::PTR => {
            let (n, used) = parse_name(rdata)?;
            (used == rdata.len()).then(|| wire_name(&to_srp_domain(n)))
        }
        rtype::SRV => {
            let (fixed, name) = rdata.split_at_checked(6)?;
            let (n, used) = parse_name(name)?;
            (used == name.len()).then(|| [fixed, &wire_name(&to_srp_domain(n))].concat())
        }
        _ => Some(rdata.to_vec()),
    }
}

/// PTR targets of our own answer, as uncompressed rdata, to merge with what mDNS found.
pub fn own_ptr_rdata(response: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let Ok((mut p, h)) = Parser::new(response) else { return out };
    for _ in 0..h.qd {
        if p.question().is_err() {
            return out;
        }
    }
    for _ in 0..h.an {
        let Ok(r) = p.record() else { break };
        if r.rtype != rtype::PTR {
            continue;
        }
        if let Some(labels) = r.ptr().ok().and_then(|n| n.labels().collect::<Result<Vec<&[u8]>, _>>().ok()) {
            out.push(wire_name(&labels.into_iter().map(<[u8]>::to_vec).collect::<Vec<_>>()));
        }
    }
    out
}

/// The response to `query`: its question, then one record per `(type, rdata)`, owner = the question name.
/// Records that do not fit are dropped and TC is set.
pub fn answer(query: &[u8], q: &Question, records: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut buf = vec![0u8; 1232];
    let Ok(mut w) = Writer::new(&mut buf) else { return Vec::new() };
    let mut h = Header { response: true, aa: true, qd: 1, an: 0, ns: 0, ar: 0, ra: false, tc: false, rcode: rcode::SUCCESS, ..q.header };
    if w.put(&query[HEADER_LEN..q.end]).is_err() {
        return Vec::new();
    }
    for (rt, rdata) in records {
        let mark = w.len();
        let ok = (|| {
            w.write_pointer(HEADER_LEN).ok()?;
            let m = w.begin_record(*rt, class::IN, TTL).ok()?;
            w.put(rdata).ok()?;
            w.end_record(m).ok()
        })();
        if ok.is_none() {
            w.truncate(mark);
            h.tc = true;
            break;
        }
        h.an += 1;
    }
    w.set_header(&h);
    w.as_bytes().to_vec()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn query(name: &str, qt: u16) -> Vec<u8> {
        let mut buf = [0u8; 512];
        let mut w = Writer::new(&mut buf).unwrap();
        w.set_header(&Header { id: 7, rd: true, qd: 1, ..Default::default() });
        w.write_question(name, qt, class::IN).unwrap();
        w.as_bytes().to_vec()
    }

    #[test]
    fn question_maps_to_local() {
        let q = question(&query("_ipp._tcp.default.service.arpa", rtype::PTR)).unwrap();
        assert_eq!(avahi_name(&q.labels), "_ipp._tcp.local");
        assert!(question(&query("example.com", rtype::AAAA)).is_none());
    }

    #[test]
    fn escapes_dots_and_spaces() {
        assert_eq!(avahi_name(&[b"My Printer.2".to_vec(), b"_ipp".to_vec()]), "My\\032Printer\\0462._ipp.local");
    }

    #[test]
    fn answer_renames_ptr_and_srv() {
        let qb = query("_ipp._tcp.default.service.arpa", rtype::PTR);
        let q = question(&qb).unwrap();
        let ptr = rename_rdata(rtype::PTR, &wire_name(&[b"p".to_vec(), b"_ipp".to_vec(), b"_tcp".to_vec(), b"local".to_vec()])).unwrap();
        let srv = rename_rdata(rtype::SRV, &[&[0, 0, 0, 0, 2, 0x77][..], &wire_name(&[b"h".to_vec(), b"local".to_vec()])].concat()).unwrap();
        let r = answer(&qb, &q, &[(rtype::PTR, ptr), (rtype::SRV, srv)]);
        let (mut p, h) = Parser::new(&r).unwrap();
        assert!(h.response && h.id == 7 && h.an == 2);
        p.question().unwrap();
        let a = p.record().unwrap();
        assert!(a.name.eq_dotted("_ipp._tcp.default.service.arpa"));
        assert!(a.ptr().unwrap().eq_dotted("p._ipp._tcp.default.service.arpa"));
        let s = p.record().unwrap().srv().unwrap();
        assert_eq!(s.port, 631);
        assert!(s.target.eq_dotted("h.default.service.arpa"));
    }
}
