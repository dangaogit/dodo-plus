//! Best-effort TLS ClientHello SNI extract (no ECH).

/// Return SNI hostname from a TLS record starting at `payload` (TCP data).
pub fn client_hello_sni(payload: &[u8]) -> Option<String> {
    if payload.len() < 9 {
        return None;
    }
    if payload[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    if payload.len() < 5 + rec_len {
        return None;
    }
    let hs = &payload[5..5 + rec_len];
    if hs.is_empty() || hs[0] != 0x01 {
        return None;
    }
    if hs.len() < 4 {
        return None;
    }
    let hs_len = u32::from_be_bytes([0, hs[1], hs[2], hs[3]]) as usize;
    if hs.len() < 4 + hs_len {
        return None;
    }
    let body = &hs[4..4 + hs_len];
    // client_version(2) + random(32) + session_id
    if body.len() < 35 {
        return None;
    }
    let mut i = 34;
    let sid_len = body[i] as usize;
    i += 1 + sid_len;
    if body.len() < i + 2 {
        return None;
    }
    let cs_len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    i += 2 + cs_len;
    if body.len() < i + 1 {
        return None;
    }
    let comp_len = body[i] as usize;
    i += 1 + comp_len;
    if body.len() < i + 2 {
        return None;
    }
    let ext_len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    i += 2;
    let ext_end = i.checked_add(ext_len)?;
    if body.len() < ext_end {
        return None;
    }
    let mut e = i;
    while e + 4 <= ext_end {
        let typ = u16::from_be_bytes([body[e], body[e + 1]]);
        let elen = u16::from_be_bytes([body[e + 2], body[e + 3]]) as usize;
        e += 4;
        if e + elen > ext_end {
            return None;
        }
        if typ == 0 {
            return parse_sni_list(&body[e..e + elen]);
        }
        e += elen;
    }
    None
}

fn parse_sni_list(list: &[u8]) -> Option<String> {
    if list.len() < 5 {
        return None;
    }
    let list_len = u16::from_be_bytes([list[0], list[1]]) as usize;
    let list_end = 2usize.checked_add(list_len)?;
    if list_end != list.len() {
        return None;
    }
    let mut i = 2; // list length
    while i + 3 <= list_end {
        let name_type = list[i];
        let nlen = u16::from_be_bytes([list[i + 1], list[i + 2]]) as usize;
        i += 3;
        if i + nlen > list_end {
            return None;
        }
        if name_type == 0 {
            let raw = &list[i..i + nlen];
            if !is_valid_sni_hostname(raw) {
                return None;
            }
            return String::from_utf8(raw.to_vec()).ok();
        }
        i += nlen;
    }
    None
}

fn is_valid_sni_hostname(raw: &[u8]) -> bool {
    !raw.is_empty()
        && raw.len() <= 253
        && raw
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal ClientHello with SNI = example.com (hand-built).
    fn hello_example_com() -> Vec<u8> {
        let sni = b"example.com";
        let mut ext_body = Vec::new();
        ext_body.extend_from_slice(&((1 + 2 + sni.len()) as u16).to_be_bytes());
        ext_body.push(0);
        ext_body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        ext_body.extend_from_slice(sni);

        let mut ext = Vec::new();
        ext.extend_from_slice(&0u16.to_be_bytes());
        ext.extend_from_slice(&(ext_body.len() as u16).to_be_bytes());
        ext.extend_from_slice(&ext_body);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // client version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session id
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x00, 0x2f]); // one cipher
        body.push(1);
        body.push(0); // null compression
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let hs_len = body.len();
        let mut hs = vec![0x01, 0, 0, 0];
        hs[1] = ((hs_len >> 16) & 0xff) as u8;
        hs[2] = ((hs_len >> 8) & 0xff) as u8;
        hs[3] = (hs_len & 0xff) as u8;
        hs.extend_from_slice(&body);

        let rec_len = hs.len();
        let mut rec = vec![0x16, 0x03, 0x01, 0, 0];
        rec[3] = ((rec_len >> 8) & 0xff) as u8;
        rec[4] = (rec_len & 0xff) as u8;
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn extracts_example_com() {
        assert_eq!(
            client_hello_sni(&hello_example_com()).as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn rejects_non_handshake() {
        assert_eq!(client_hello_sni(&[0x17, 0x03, 0x03, 0, 1, 0]), None);
    }

    #[test]
    fn rejects_cross_record_overread_and_invalid_sni() {
        let mut rec = hello_example_com();
        // Append a second fake record while shrinking first record length by 2 bytes so
        // ClientHello handshake length would cross past the first TLS record boundary.
        let orig_rec_len = u16::from_be_bytes([rec[3], rec[4]]);
        rec[3..5].copy_from_slice(&(orig_rec_len - 2).to_be_bytes());
        rec.extend_from_slice(&[0x17, 0x03, 0x03, 0, 4, 1, 2, 3, 4]);
        assert_eq!(client_hello_sni(&rec), None);

        // Invalid SNI chars (whitespace/control) rejected.
        let mut bad_chars = hello_example_com();
        let pos = bad_chars
            .windows(11)
            .position(|w| w == b"example.com")
            .unwrap();
        bad_chars[pos] = b' ';
        assert_eq!(client_hello_sni(&bad_chars), None);

        // ServerNameList length mismatch rejected.
        let mut bad_list = hello_example_com();
        let ext_list_pos = bad_list
            .windows(11)
            .position(|w| w == b"example.com")
            .unwrap()
            - 5;
        bad_list[ext_list_pos + 1] -= 1;
        assert_eq!(client_hello_sni(&bad_list), None);
    }
}
