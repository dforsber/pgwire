//! Wire-level regression cases, independent of encoders and server availability.
use bytes::{BufMut, BytesMut};
use pgwire::messages::startup::PasswordMessageFamily;
use pgwire::messages::{
    DecodeContext, Message, PgWireBackendMessage, PgWireFrontendMessage, ProtocolVersion,
};

fn context() -> DecodeContext {
    let mut ctx = DecodeContext::new(ProtocolVersion::PROTOCOL3_0);
    ctx.awaiting_ssl = false;
    ctx.awaiting_startup = false;
    ctx
}
fn frame(tag: u8, body: &[u8]) -> BytesMut {
    let mut bytes = BytesMut::new();
    bytes.put_u8(tag);
    bytes.put_u32((body.len() + 4) as u32);
    bytes.extend_from_slice(body);
    bytes
}
fn decode(frontend: bool, bytes: &mut BytesMut) -> Result<bool, pgwire::error::PgWireError> {
    if frontend {
        PgWireFrontendMessage::decode(bytes, &context()).map(|v| v.is_some())
    } else {
        PgWireBackendMessage::decode(bytes, &context()).map(|v| v.is_some())
    }
}
fn reject(frontend: bool, tag: u8, body: &[u8]) {
    let mut bytes = frame(tag, body);
    let next = frame(
        if frontend { b'S' } else { b'Z' },
        if frontend { b"" } else { b"I" },
    );
    bytes.extend_from_slice(&next);
    assert!(
        decode(frontend, &mut bytes).is_err(),
        "accepted {tag:?} {body:?}"
    );
    assert_eq!(
        bytes, next,
        "malformed frame consumed next frame, tag {tag}"
    );
    assert_eq!(decode(frontend, &mut bytes).unwrap(), true);
    assert!(bytes.is_empty());
}

#[test]
fn fragmented_and_adjacent_frames_and_complete_body_truncation() {
    // Every prefix is an incomplete wire frame, but a prefix advertised as a
    // complete body must be rejected. Valid neighbours cannot repair it.
    let cases: &[(bool, u8, &[u8])] = &[
        (true, b'Q', "SELECT 'é'\0".as_bytes()),
        (true, b'P', b"stmt\0SELECT $1\0\0\x01\0\0\0\x17"),
        (
            true,
            b'B',
            b"\0stmt\0\0\x01\0\x01\0\x01\0\0\0\x04\0\0\0\x2a\0\x01\0\x01",
        ),
        (true, b'C', b"Sstmt\0"),
        (true, b'D', b"Pportal\0"),
        (true, b'E', b"portal\0\0\0\0\x01"),
        (true, b'f', b"failure\0"),
        (true, b'H', b""),
        (true, b'S', b""),
        (true, b'X', b""),
        (true, b'c', b""),
        (false, b'R', b"\0\0\0\x05salt"),
        (false, b'S', b"name\0value\0"),
        (false, b'K', b"\0\0\0\x01abcd"),
        (false, b'Z', b"I"),
        (false, b'C', b"SELECT 1\0"),
        (false, b'E', b"SERROR\0C08P01\0Mbad frame\0\0"),
        (false, b'N', b"SNOTICE\0C00000\0Mnotice\0\0"),
        (false, b'A', b"\0\0\0\x01channel\0payload\0"),
        (false, b't', b"\0\x01\0\0\0\x17"),
        (false, b'G', b"\0\0\x01\0\0"),
        (false, b'H', b"\0\0\x01\0\0"),
        (false, b'W', b"\x01\0\x01\0\x01"),
        (false, b'v', b"\0\0\0\x02\0\0\0\x01option\0"),
        (
            false,
            b'T',
            b"\0\x01id\0\0\0\0\0\0\0\0\0\0\x17\0\x04\xff\xff\xff\xff\0\0",
        ),
        (false, b'D', b"\0\x01\0\0\0\x0242"),
    ];
    for &(front, tag, body) in cases {
        let packet = frame(tag, body);
        for n in 0..packet.len() {
            let mut prefix = BytesMut::from(&packet[..n]);
            let original = prefix.clone();
            assert_eq!(
                decode(front, &mut prefix).unwrap(),
                false,
                "tag {tag}, prefix {n}"
            );
            assert_eq!(prefix, original);
        }
        let mut adjacent = packet.clone();
        adjacent.extend_from_slice(&packet);
        assert!(decode(front, &mut adjacent).unwrap(), "valid tag {tag}");
        assert_eq!(adjacent, packet);
        assert!(decode(front, &mut adjacent).unwrap());
        assert!(adjacent.is_empty());
        for n in 0..body.len() {
            reject(front, tag, &body[..n]);
        }
        let mut trailing = body.to_vec();
        trailing.push(0);
        reject(front, tag, &trailing);
    }
}

#[test]
fn malformed_lengths_strings_counts_and_discriminants() {
    for frontend in [true, false] {
        for length in [0_u32, 1, 2, 3, 0x8000_0000, 0xffff_ffff] {
            let mut bytes = BytesMut::new();
            bytes.put_u8(if frontend { b'Q' } else { b'Z' });
            bytes.put_u32(length);
            assert!(
                decode(frontend, &mut bytes).is_err(),
                "invalid length {length}"
            );
        }
    }
    for body in [&b"SELECT 1"[..], b"SELECT \xff\0", b"SELECT 1\0extra"] {
        reject(true, b'Q', body);
    }
    for (tag, body) in [
        (b'P', &b"\0\0\xff\xff"[..]),
        (b'B', b"\0\0\xff\xff"),
        (b'B', b"\0\0\0\0\0\0\xff\xff"),
        (b'B', b"\0\0\0\0\0\x01\xff\xff\xff\xfe\0\0"),
        (b'B', b"\0\0\0\0\0\x01\x7f\xff\xff\xff\0\0"),
        (b'B', b"\0\0\0\x01\0\x02\0\0\0\0"),
        (b'B', b"\0\0\0\x02\0\0\0\0\0\0\0\0"),
        (b'C', b"X\0"),
        (b'D', b"X\0"),
    ] {
        reject(true, tag, body);
    }
    for (tag, body) in [
        (b'T', &b"\xff\xff"[..]),
        (b'G', b"\0\xff\xff"),
        (b'H', b"\0\xff\xff"),
        (b'W', b"\0\xff\xff"),
        (b'v', b"\0\0\0\0\xff\xff\xff\xff"),
        (b'D', b"\0\x01\xff\xff\xff\xfe"),
        (b'D', b"\0\x01\x7f\xff\xff\xff"),
        (b'Z', b"?"),
        (b'R', b"\0\0\0\x63"),
    ] {
        reject(false, tag, body);
    }
}

#[test]
fn startup_lengths_termination_and_negotiation_magic() {
    let ctx = DecodeContext::default();
    for length in [0u32, 1, 3, 4, 7, 10001, u32::MAX] {
        let mut bytes = BytesMut::from(length.to_be_bytes().as_slice());
        assert!(PgWireFrontendMessage::decode(&mut bytes, &ctx).is_err());
    }
    let valid = b"\0\x03\0\0user\0alice\0\0";
    let mut startup_ctx = DecodeContext::default();
    startup_ctx.awaiting_ssl = false;
    for n in 0..valid.len() {
        let mut bytes = BytesMut::new();
        bytes.put_u32((n + 4) as u32);
        bytes.extend_from_slice(&valid[..n]);
        assert!(
            PgWireFrontendMessage::decode(&mut bytes, &startup_ctx).is_err(),
            "startup prefix {n}"
        );
    }
    for magic in [80877103u32, 80877104] {
        for length in [0u32, 7, 9, 16] {
            let mut bytes = BytesMut::new();
            bytes.put_u32(length);
            bytes.put_u32(magic);
            bytes.extend_from_slice(&[0; 8]);
            assert!(PgWireFrontendMessage::decode(&mut bytes, &ctx).is_err());
        }
        let mut bytes = BytesMut::new();
        bytes.put_u32(8);
        bytes.put_u32(magic);
        assert!(PgWireFrontendMessage::decode(&mut bytes, &ctx)
            .unwrap()
            .is_some());
        assert!(bytes.is_empty());
    }
}

#[test]
fn deferred_password_parsing_checks_lengths_and_consumption() {
    let raw = |body: &[u8]| {
        PasswordMessageFamily::decode(&mut frame(b'p', body), &context())
            .unwrap()
            .unwrap()
    };
    for body in [&b"password"[..], b"p\xff\0", b"password\0extra"] {
        assert!(raw(body).into_password().is_err());
    }
    for body in [
        &b"SCRAM-SHA-256"[..],
        b"SCRAM-SHA-256\0",
        b"SCRAM-SHA-256\0\xff\xff\xff\xfe",
        b"SCRAM-SHA-256\0\0\0\0\x02x",
        b"SCRAM-SHA-256\0\xff\xff\xff\xffx",
    ] {
        assert!(raw(body).into_sasl_initial_response().is_err());
    }
    assert_eq!(raw(b"\0").into_password().unwrap().password, "");
    assert!(raw(b"SCRAM-SHA-256\0\xff\xff\xff\xff")
        .into_sasl_initial_response()
        .unwrap()
        .data
        .is_none());
    assert_eq!(
        raw(b"SCRAM-SHA-256\0\0\0\0\0")
            .into_sasl_initial_response()
            .unwrap()
            .data
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn valid_null_empty_binary_and_unsigned_parameter_counts() {
    // NULL, empty, embedded NUL and arbitrary binary bytes are distinct valid values.
    let mut body = BytesMut::from(&b"\0\0\0\x01\0\x01\0\x03"[..]);
    body.put_i32(-1);
    body.put_i32(0);
    body.put_i32(3);
    body.extend_from_slice(b"\0\xffx");
    body.put_u16(0);
    let msg = PgWireFrontendMessage::decode(&mut frame(b'B', &body), &context())
        .unwrap()
        .unwrap();
    if let PgWireFrontendMessage::Bind(b) = msg {
        assert_eq!(b.parameters.len(), 3);
        assert!(b.parameters[0].is_none());
        assert_eq!(b.parameters[1].as_ref().unwrap().len(), 0);
        assert_eq!(b.parameters[2].as_ref().unwrap().as_ref(), b"\0\xffx");
    } else {
        panic!("not Bind");
    }
    let mut body = BytesMut::from(&b"\0SELECT 1\0"[..]);
    body.put_u16(u16::MAX);
    for _ in 0..u16::MAX {
        body.put_u32(23);
    }
    let msg = PgWireFrontendMessage::decode(&mut frame(b'P', &body), &context())
        .unwrap()
        .unwrap();
    if let PgWireFrontendMessage::Parse(p) = msg {
        assert_eq!(p.type_oids.len(), u16::MAX as usize);
        assert!(p.type_oids.iter().all(|oid| *oid == 23));
    } else {
        panic!("not Parse");
    }
}

#[test]
fn generated_complete_frames_never_panic_or_consume_a_neighbour() {
    // Stable adversarial byte corpus: not a substitute for semantic cases above.
    // Count/length fields exercise high bits and body sizes 0..63 on every tag.
    let mut seed = 0xcafe0123u32;
    for (front, tags) in [
        (true, &b"QPB CDEHSXdfcp"[..]),
        (false, &b"R SKZCENAtGHWvTD123nsIcd f"[..]),
    ] {
        for &tag in tags.iter().filter(|t| **t != b' ') {
            for n in 0..64 {
                for _ in 0..16 {
                    let body: Vec<u8> = (0..n)
                        .map(|_| {
                            seed ^= seed << 13;
                            seed ^= seed >> 17;
                            seed ^= seed << 5;
                            seed as u8
                        })
                        .collect();
                    let mut bytes = frame(tag, &body);
                    let neighbour = frame(
                        if front { b'S' } else { b'Z' },
                        if front { b"" } else { b"I" },
                    );
                    bytes.extend_from_slice(&neighbour);
                    let outcome = decode(front, &mut bytes);
                    assert!(
                        !matches!(outcome, Ok(false)),
                        "complete frame deferred: {tag}"
                    );
                    assert_eq!(
                        bytes, neighbour,
                        "cross-frame consumption: {tag}, body {body:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn negotiation_preserves_startup_and_cancel_and_buffers_fragments() {
    use pgwire::messages::SslNegotiationMetaMessage;
    for magic in [80877103u32, 80877104] {
        let mut packet = BytesMut::new();
        packet.put_u32(8);
        packet.put_u32(magic);
        for n in 0..8 {
            let mut prefix = BytesMut::from(&packet[..n]);
            let before = prefix.clone();
            assert!(
                PgWireFrontendMessage::decode(&mut prefix, &DecodeContext::default())
                    .unwrap()
                    .is_none()
            );
            assert_eq!(prefix, before);
        }
        let mut bytes = packet.clone();
        bytes.extend_from_slice(&packet);
        let msg = PgWireFrontendMessage::decode(&mut bytes, &DecodeContext::default())
            .unwrap()
            .unwrap();
        match msg {
            PgWireFrontendMessage::SslNegotiation(SslNegotiationMetaMessage::PostgresSsl(_)) => {
                assert_eq!(magic, 80877103)
            }
            PgWireFrontendMessage::SslNegotiation(SslNegotiationMetaMessage::PostgresGss(_)) => {
                assert_eq!(magic, 80877104)
            }
            _ => panic!("wrong negotiation message"),
        }
        assert_eq!(bytes, packet);
    }
    for (cancel, body) in [
        (false, &b"\0\x03\0\0user\0alice\0\0"[..]),
        (true, &b"\x04\xd2\x16\x2e\0\0\0\x01abcd"[..]),
    ] {
        let mut packet = BytesMut::new();
        packet.put_u32((body.len() + 4) as u32);
        packet.extend_from_slice(body);
        let before = packet.clone();
        let mut ctx = DecodeContext::default();
        assert!(matches!(
            PgWireFrontendMessage::decode(&mut packet, &ctx).unwrap(),
            Some(PgWireFrontendMessage::SslNegotiation(
                SslNegotiationMetaMessage::None
            ))
        ));
        assert_eq!(packet, before, "negotiation ate the startup/cancel packet");
        ctx.awaiting_ssl = false;
        let message = PgWireFrontendMessage::decode(&mut packet, &ctx)
            .unwrap()
            .unwrap();
        if cancel {
            assert!(matches!(message, PgWireFrontendMessage::CancelRequest(_)));
        } else if let PgWireFrontendMessage::Startup(s) = message {
            assert_eq!(s.parameters.get("user").unwrap(), "alice");
        } else {
            panic!("wrong startup message");
        }
        assert!(packet.is_empty());
    }
}
