use std::str;

use bytes::{Buf, BufMut, BytesMut};

use crate::error::{PgWireError, PgWireResult};

/// Read a UTF-8 C string. Only an actual empty string is `None`;
/// missing termination and invalid UTF-8 are malformed complete messages.
pub(crate) fn get_cstring(buf: &mut BytesMut) -> PgWireResult<Option<String>> {
    let end = buf
        .iter()
        .position(|b| *b == 0)
        .ok_or(PgWireError::InvalidMessage("unterminated string"))?;
    let value =
        str::from_utf8(&buf[..end]).map_err(|_| PgWireError::InvalidMessage("invalid UTF-8"))?;
    let value = if value.is_empty() {
        None
    } else {
        Some(value.to_owned())
    };
    buf.advance(end + 1);
    Ok(value)
}

pub(crate) fn truncated(_: impl std::fmt::Debug) -> PgWireError {
    PgWireError::InvalidMessage("truncated field")
}

pub(crate) fn take(buf: &mut BytesMut, length: usize) -> PgWireResult<BytesMut> {
    ensure_count(length, 1, buf)?;
    Ok(buf.split_to(length))
}

pub(crate) fn finish(buf: &BytesMut) -> PgWireResult<()> {
    if buf.is_empty() {
        Ok(())
    } else {
        Err(PgWireError::InvalidMessage("trailing message bytes"))
    }
}

/// Put null-termianted string
///
/// You can put empty string by giving `""` as input.
pub(crate) fn put_cstring(buf: &mut BytesMut, input: &str) {
    buf.put_slice(input.as_bytes());
    buf.put_u8(b'\0');
}

pub(crate) fn put_option_cstring(buf: &mut BytesMut, input: &Option<String>) {
    if let Some(input) = input {
        put_cstring(buf, input);
    } else {
        buf.put_u8(b'\0');
    }
}

/// Try to read message length from buf, without actually move the cursor
pub(crate) fn get_length(buf: &BytesMut, offset: usize) -> Option<usize> {
    if buf.remaining() >= 4 + offset {
        Some((&buf[offset..4 + offset]).get_i32() as usize)
    } else {
        None
    }
}

/// Validate an on-wire element count before it is used to pre-allocate a
/// collection. Counts are unsigned; `count` elements of `elem_size` bytes each
/// must fit in the remaining buffer, or the message cannot be real.
pub(crate) fn ensure_count(count: usize, elem_size: usize, buf: &BytesMut) -> PgWireResult<()> {
    let remaining = buf.remaining();
    let needed = count.saturating_mul(elem_size);
    if needed > remaining {
        Err(PgWireError::InvalidElementCount(count, needed, remaining))
    } else {
        Ok(())
    }
}

/// Check if message_length matches and move the cursor to right position then
/// call the `decode_fn` for the body
pub(crate) fn decode_packet<T, F>(
    buf: &mut BytesMut,
    offset: usize,
    max_size: usize,
    decode_fn: F,
) -> PgWireResult<Option<T>>
where
    F: Fn(&mut BytesMut, usize) -> PgWireResult<T>,
{
    if let Some(msg_len) = get_length(buf, offset) {
        if msg_len < 4 {
            return Err(PgWireError::InvalidMessage("length below header"));
        }
        if msg_len > max_size {
            return Err(PgWireError::MessageTooLarge(max_size, msg_len));
        }

        if buf.remaining() >= msg_len + offset {
            // Isolate this frame before parsing any field. A following frame
            // must never supply missing terminators, counts or payload bytes.
            let mut body = buf.split_to(msg_len + offset);
            body.advance(offset + 4);
            let message = decode_fn(&mut body, msg_len)?;
            finish(&body)?;
            return Ok(Some(message));
        }
    }

    Ok(None)
}

// pub(crate) fn get_and_ensure_message_type(buf: &mut BytesMut, t: u8) -> PgWireResult<()> {
//     let msg_type = buf[0];
//     // ensure the type is corrent
//     if msg_type != t {
//         return Err(PgWireError::InvalidMessageType(t, msg_type));
//     }

//     Ok(())
// }

pub(crate) fn option_string_len(s: &Option<String>) -> usize {
    1 + s.as_ref().map(|s| s.len()).unwrap_or(0)
}

#[cfg(test)]
mod test {
    use super::get_cstring;
    use bytes::{BufMut, BytesMut};

    #[test]
    fn get_cstring_valid() {
        let mut buf = BytesMut::new();
        buf.put(&b"a cstring\0"[..]);
        buf.put(&b"\0"[..]);

        assert_eq!(Some("a cstring".into()), get_cstring(&mut buf).unwrap());
        assert_eq!(None, get_cstring(&mut buf).unwrap());
    }

    #[test]
    fn get_cstring_empty() {
        let mut buf = BytesMut::new();

        assert!(get_cstring(&mut buf).is_err());
    }
}
