use std::cmp::Ordering;
use std::io::Write;

use crate::error::{Error, FormatError};
use crate::types::{
    DICTIONARY, END, FALSE, FLOAT_64, INT_16, INT_32, INT_64, INT_8, LIST, NULL, RAW_16, RAW_32,
    RAW_8, STRING_16, STRING_32, STRING_8, TRUE,
};
use crate::value::Value;

/// Compares two strings the way Java's `String.compareTo` does: lexicographically
/// by UTF-16 code units. Rust's `str::cmp` uses UTF-8 bytes, which disagrees for
/// supplementary characters relative to U+E000..=U+FFFF.
pub(crate) fn java_string_cmp(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// A BDF writer.
pub struct Writer<W> {
    inner: W,
}

impl<W: Write> Writer<W> {
    pub fn new(inner: W) -> Self {
        Self { inner }
    }

    pub fn write_value(&mut self, value: &Value) -> Result<(), Error> {
        match value {
            Value::Null => self.inner.write_all(&[NULL])?,
            Value::Bool(false) => self.inner.write_all(&[FALSE])?,
            Value::Bool(true) => self.inner.write_all(&[TRUE])?,
            Value::Int(i) => self.write_long(*i)?,
            Value::Float(f) => {
                self.inner.write_all(&[FLOAT_64])?;
                self.inner.write_all(&f.to_bits().to_be_bytes())?;
            }
            Value::String(s) => self.write_bytes(STRING_8, STRING_16, STRING_32, s.as_bytes())?,
            Value::Raw(b) => self.write_bytes(RAW_8, RAW_16, RAW_32, b)?,
            Value::List(items) => {
                self.inner.write_all(&[LIST])?;
                for item in items {
                    self.write_value(item)?;
                }
                self.inner.write_all(&[END])?;
            }
            Value::Dictionary(map) => {
                self.inner.write_all(&[DICTIONARY])?;
                let mut entries: Vec<_> = map.iter().collect();
                entries.sort_by(|(a, _), (b, _)| java_string_cmp(a, b));
                for (key, value) in entries {
                    self.write_bytes(STRING_8, STRING_16, STRING_32, key.as_bytes())?;
                    self.write_value(value)?;
                }
                self.inner.write_all(&[END])?;
            }
        }
        Ok(())
    }

    pub fn flush(&mut self) -> Result<(), Error> {
        self.inner.flush().map_err(Error::from)
    }

    pub fn into_inner(self) -> W {
        self.inner
    }

    fn write_long(&mut self, value: i64) -> Result<(), Error> {
        if (i8::MIN as i64..=i8::MAX as i64).contains(&value) {
            self.inner.write_all(&[INT_8, value as i8 as u8])?;
        } else if (i16::MIN as i64..=i16::MAX as i64).contains(&value) {
            self.inner.write_all(&[INT_16])?;
            self.inner.write_all(&(value as i16).to_be_bytes())?;
        } else if (i32::MIN as i64..=i32::MAX as i64).contains(&value) {
            self.inner.write_all(&[INT_32])?;
            self.inner.write_all(&(value as i32).to_be_bytes())?;
        } else {
            self.inner.write_all(&[INT_64])?;
            self.inner.write_all(&value.to_be_bytes())?;
        }
        Ok(())
    }

    fn write_bytes(
        &mut self,
        type_8: u8,
        type_16: u8,
        type_32: u8,
        bytes: &[u8],
    ) -> Result<(), Error> {
        let len = i32::try_from(bytes.len()).map_err(|_| FormatError::InvalidLength)?;
        if len <= i8::MAX as i32 {
            self.inner.write_all(&[type_8, len as u8])?;
        } else if len <= i16::MAX as i32 {
            self.inner.write_all(&[type_16])?;
            self.inner.write_all(&(len as i16).to_be_bytes())?;
        } else {
            self.inner.write_all(&[type_32])?;
            self.inner.write_all(&len.to_be_bytes())?;
        }
        self.inner.write_all(bytes)?;
        Ok(())
    }
}

/// Encodes one canonical BDF value.
pub fn to_vec(value: &Value) -> Vec<u8> {
    let mut writer = Writer::new(Vec::new());
    writer
        .write_value(value)
        .expect("writing BDF to a Vec cannot fail");
    writer.into_inner()
}

/// Writes one canonical BDF value to a stream.
pub fn to_writer<W: Write>(writer: &mut W, value: &Value) -> Result<(), Error> {
    Writer::new(writer).write_value(value)
}
