use crate::error::Error;

/// Encodes bytes as lowercase hex, wrapped at `line_length` characters with
/// CRLF line endings.
pub fn ascii_armour_wrap(bytes: &[u8], line_length: usize) -> Result<String, Error> {
    if line_length == 0 {
        return Err(Error::InvalidLength);
    }
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        hex.push(HEX[(byte >> 4) as usize] as char);
        hex.push(HEX[(byte & 0x0F) as usize] as char);
    }
    if hex.is_empty() {
        return Ok(String::new());
    }
    let mut output = String::with_capacity(hex.len() + hex.len() / line_length * 2 + 2);
    for chunk in hex.as_bytes().chunks(line_length) {
        output.push_str(std::str::from_utf8(chunk).expect("hex is ASCII"));
        output.push_str("\r\n");
    }
    Ok(output)
}

/// Decodes ASCII armour, ignoring every character that is not a hex digit.
pub fn ascii_armour_unwrap(input: &str) -> Result<Vec<u8>, Error> {
    let digits: Vec<u8> = input
        .bytes()
        .filter(|byte| byte.is_ascii_hexdigit())
        .collect();
    if digits.len() & 1 != 0 {
        return Err(Error::InvalidHex);
    }
    let mut output = Vec::with_capacity(digits.len() / 2);
    for pair in digits.chunks(2) {
        let high = hex_value(pair[0])?;
        let low = hex_value(pair[1])?;
        output.push((high << 4) | low);
    }
    Ok(output)
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn hex_value(byte: u8) -> Result<u8, Error> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(Error::InvalidHex),
    }
}
