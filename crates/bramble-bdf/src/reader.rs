use std::collections::BTreeMap;
use std::io::Read;

use crate::error::{Error, FormatError};
use crate::types::{
    DICTIONARY, END, FALSE, FLOAT_64, INT_16, INT_32, INT_64, INT_8, LIST, NULL, RAW_16, RAW_32,
    RAW_8, STRING_16, STRING_32, STRING_8, TRUE,
};
use crate::value::{Type, Value};
use crate::writer::java_string_cmp;

/// The default maximum nesting depth accepted by [`Reader`].
pub const DEFAULT_NESTED_LIMIT: usize = 5;
/// The default maximum size of a string or raw value accepted by [`Reader`].
pub const DEFAULT_MAX_BUFFER_SIZE: usize = 64 * 1024;

/// Limits and compatibility switches for a [`Reader`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReaderOptions {
    /// Reject non-minimal integers and unsorted dictionary keys.
    pub canonical: bool,
    /// Maximum depth of nested lists and dictionaries.
    pub nested_limit: usize,
    /// Maximum byte length of a string or raw value.
    pub max_buffer_size: usize,
}

impl Default for ReaderOptions {
    fn default() -> Self {
        Self {
            canonical: true,
            nested_limit: DEFAULT_NESTED_LIMIT,
            max_buffer_size: DEFAULT_MAX_BUFFER_SIZE,
        }
    }
}

/// A streaming BDF reader.
pub struct Reader<R> {
    inner: R,
    peeked: Option<u8>,
    eof: bool,
    options: ReaderOptions,
}

impl<R: Read> Reader<R> {
    pub fn new(inner: R) -> Self {
        Self::with_options(inner, ReaderOptions::default())
    }

    pub fn with_options(inner: R, options: ReaderOptions) -> Self {
        Self {
            inner,
            peeked: None,
            eof: false,
            options,
        }
    }

    pub fn into_inner(self) -> R {
        self.inner
    }

    /// Returns true if the stream has no more bytes.
    pub fn eof(&mut self) -> Result<bool, Error> {
        self.fill_peek()?;
        Ok(self.peeked.is_none())
    }

    /// Returns the type of the next value without consuming it.
    pub fn peek_type(&mut self) -> Result<Option<Type>, Error> {
        match self.peek_byte()? {
            None => Ok(None),
            Some(byte) => type_of(byte).map(Some),
        }
    }

    /// Reads the next value.
    pub fn read_value(&mut self) -> Result<Value, Error> {
        self.read_value_at(1)
    }

    /// Skips the next value without allocating value storage.
    ///
    /// Like bramble-core, this does not validate UTF-8 or apply the buffer
    /// size limit. Recursion is capped at 1024 levels to prevent stack
    /// exhaustion.
    pub fn skip_value(&mut self) -> Result<(), Error> {
        self.skip_value_at(1)
    }

    fn read_value_at(&mut self, level: usize) -> Result<Value, Error> {
        let byte = self.peek_byte()?.ok_or(FormatError::UnexpectedEof)?;
        match byte {
            NULL => {
                self.consume_peek();
                Ok(Value::Null)
            }
            FALSE => {
                self.consume_peek();
                Ok(Value::Bool(false))
            }
            TRUE => {
                self.consume_peek();
                Ok(Value::Bool(true))
            }
            INT_8 | INT_16 | INT_32 | INT_64 => {
                self.consume_peek();
                self.read_int(byte).map(Value::Int)
            }
            FLOAT_64 => {
                self.consume_peek();
                let bytes = self.read_array::<8>()?;
                Ok(Value::Float(f64::from_bits(u64::from_be_bytes(bytes))))
            }
            STRING_8 | STRING_16 | STRING_32 => {
                self.consume_peek();
                self.read_string(byte).map(Value::String)
            }
            RAW_8 | RAW_16 | RAW_32 => {
                self.consume_peek();
                self.read_raw(byte).map(Value::Raw)
            }
            LIST => {
                self.consume_peek();
                self.read_list(level).map(Value::List)
            }
            DICTIONARY => {
                self.consume_peek();
                self.read_dictionary(level).map(Value::Dictionary)
            }
            END => Err(FormatError::InvalidType.into()),
            _ => Err(FormatError::InvalidType.into()),
        }
    }

    fn read_int(&mut self, byte: u8) -> Result<i64, Error> {
        let value = match byte {
            INT_8 => i8::from_be_bytes(self.read_array::<1>()?) as i64,
            INT_16 => i16::from_be_bytes(self.read_array::<2>()?) as i64,
            INT_32 => i32::from_be_bytes(self.read_array::<4>()?) as i64,
            INT_64 => i64::from_be_bytes(self.read_array::<8>()?),
            _ => unreachable!(),
        };
        if self.options.canonical {
            let minimal = match byte {
                INT_16 => (i8::MIN as i64..=i8::MAX as i64).contains(&value),
                INT_32 => (i16::MIN as i64..=i16::MAX as i64).contains(&value),
                INT_64 => (i32::MIN as i64..=i32::MAX as i64).contains(&value),
                INT_8 => false,
                _ => unreachable!(),
            };
            if minimal {
                return Err(FormatError::NonCanonicalInteger.into());
            }
        }
        Ok(value)
    }

    fn read_string(&mut self, byte: u8) -> Result<String, Error> {
        let len = self.read_length(byte, true)?;
        let bytes = self.read_vec(len)?;
        String::from_utf8(bytes).map_err(|_| FormatError::InvalidUtf8.into())
    }

    fn read_raw(&mut self, byte: u8) -> Result<Vec<u8>, Error> {
        let len = self.read_length(byte, true)?;
        self.read_vec(len)
    }

    fn read_list(&mut self, level: usize) -> Result<Vec<Value>, Error> {
        if level > self.options.nested_limit {
            return Err(FormatError::NestedTooDeep.into());
        }
        let mut items = Vec::new();
        loop {
            self.fill_peek()?;
            match self.peeked {
                None => return Err(FormatError::UnexpectedEof.into()),
                Some(END) => {
                    self.consume_peek();
                    return Ok(items);
                }
                Some(_) => items.push(self.read_value_at(level + 1)?),
            }
        }
    }

    fn read_dictionary(&mut self, level: usize) -> Result<BTreeMap<String, Value>, Error> {
        if level > self.options.nested_limit {
            return Err(FormatError::NestedTooDeep.into());
        }
        let mut map = BTreeMap::new();
        let mut previous: Option<String> = None;
        loop {
            self.fill_peek()?;
            match self.peeked {
                None => return Err(FormatError::UnexpectedEof.into()),
                Some(END) => {
                    self.consume_peek();
                    return Ok(map);
                }
                Some(byte @ (STRING_8 | STRING_16 | STRING_32)) => {
                    self.consume_peek();
                    let key = self.read_string(byte)?;
                    if self.options.canonical {
                        if let Some(previous) = &previous {
                            if java_string_cmp(&key, previous) != std::cmp::Ordering::Greater {
                                return Err(FormatError::NonCanonicalDictionary.into());
                            }
                        }
                    }
                    let value = self.read_value_at(level + 1)?;
                    previous = Some(key.clone());
                    map.insert(key, value);
                }
                Some(_) => return Err(FormatError::InvalidType.into()),
            }
        }
    }

    fn read_length(&mut self, byte: u8, enforce_max: bool) -> Result<usize, Error> {
        let len = match byte {
            STRING_8 | RAW_8 => self.read_array::<1>()?[0] as i8 as i64,
            STRING_16 | RAW_16 => i16::from_be_bytes(self.read_array::<2>()?) as i64,
            STRING_32 | RAW_32 => i32::from_be_bytes(self.read_array::<4>()?) as i64,
            _ => unreachable!(),
        };
        // bramble-core reads the length with readInt16()/readInt32(), which
        // applies the canonical-integer check before the negative-length check.
        if self.options.canonical {
            let non_minimal = match byte {
                STRING_16 | RAW_16 => (i8::MIN as i64..=i8::MAX as i64).contains(&len),
                STRING_32 | RAW_32 => (i16::MIN as i64..=i16::MAX as i64).contains(&len),
                _ => false,
            };
            if non_minimal {
                return Err(FormatError::NonCanonicalInteger.into());
            }
        }
        if len < 0 {
            return Err(FormatError::InvalidLength.into());
        }
        let len = len as usize;
        if enforce_max && len > self.options.max_buffer_size {
            return Err(FormatError::BufferTooLarge.into());
        }
        Ok(len)
    }

    fn read_vec(&mut self, len: usize) -> Result<Vec<u8>, Error> {
        let mut bytes = vec![0; len];
        self.inner.read_exact(&mut bytes)?;
        Ok(bytes)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut bytes = [0; N];
        self.inner.read_exact(&mut bytes)?;
        Ok(bytes)
    }

    fn skip_value_at(&mut self, depth: usize) -> Result<(), Error> {
        // The Java reader allows skipping arbitrarily nested values. Bound the
        // recursion so malformed input cannot overflow the stack.
        const MAX_SKIP_DEPTH: usize = 1024;
        if depth > MAX_SKIP_DEPTH {
            return Err(FormatError::NestedTooDeep.into());
        }
        let byte = self.peek_byte()?.ok_or(FormatError::UnexpectedEof)?;
        match byte {
            NULL | FALSE | TRUE => {
                self.consume_peek();
            }
            INT_8 => {
                self.consume_peek();
                self.skip(1)?;
            }
            INT_16 => {
                self.consume_peek();
                self.skip(2)?;
            }
            INT_32 => {
                self.consume_peek();
                self.skip(4)?;
            }
            INT_64 => {
                self.consume_peek();
                self.skip(8)?;
            }
            FLOAT_64 => {
                self.consume_peek();
                self.skip(8)?;
            }
            STRING_8 | STRING_16 | STRING_32 | RAW_8 | RAW_16 | RAW_32 => {
                self.consume_peek();
                let len = self.read_length(byte, false)?;
                self.skip(len)?;
            }
            LIST => {
                self.consume_peek();
                loop {
                    self.fill_peek()?;
                    match self.peeked {
                        None => return Err(FormatError::UnexpectedEof.into()),
                        Some(END) => {
                            self.consume_peek();
                            break;
                        }
                        Some(_) => self.skip_value_at(depth + 1)?,
                    }
                }
            }
            DICTIONARY => {
                self.consume_peek();
                loop {
                    self.fill_peek()?;
                    match self.peeked {
                        None => return Err(FormatError::UnexpectedEof.into()),
                        Some(END) => {
                            self.consume_peek();
                            break;
                        }
                        Some(byte @ (STRING_8 | STRING_16 | STRING_32)) => {
                            self.consume_peek();
                            let len = self.read_length(byte, false)?;
                            self.skip(len)?;
                            self.skip_value_at(depth + 1)?;
                        }
                        Some(_) => return Err(FormatError::InvalidType.into()),
                    }
                }
            }
            END => return Err(FormatError::InvalidType.into()),
            _ => return Err(FormatError::InvalidType.into()),
        }
        Ok(())
    }

    fn skip(&mut self, mut len: usize) -> Result<(), Error> {
        let mut buffer = [0u8; 4096];
        while len > 0 {
            let take = len.min(buffer.len());
            self.inner.read_exact(&mut buffer[..take])?;
            len -= take;
        }
        Ok(())
    }

    fn peek_byte(&mut self) -> Result<Option<u8>, Error> {
        self.fill_peek()?;
        Ok(self.peeked)
    }

    fn fill_peek(&mut self) -> Result<(), Error> {
        if self.peeked.is_some() || self.eof {
            return Ok(());
        }
        let mut byte = [0u8; 1];
        loop {
            match self.inner.read(&mut byte) {
                Ok(0) => {
                    self.eof = true;
                    return Ok(());
                }
                Ok(_) => {
                    self.peeked = Some(byte[0]);
                    return Ok(());
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(Error::Io(error)),
            }
        }
    }

    fn consume_peek(&mut self) {
        self.peeked = None;
    }
}

fn type_of(byte: u8) -> Result<Type, Error> {
    match byte {
        NULL => Ok(Type::Null),
        FALSE | TRUE => Ok(Type::Bool),
        INT_8 | INT_16 | INT_32 | INT_64 => Ok(Type::Int),
        FLOAT_64 => Ok(Type::Float),
        STRING_8 | STRING_16 | STRING_32 => Ok(Type::String),
        RAW_8 | RAW_16 | RAW_32 => Ok(Type::Raw),
        LIST => Ok(Type::List),
        DICTIONARY => Ok(Type::Dictionary),
        END => Ok(Type::End),
        _ => Err(FormatError::InvalidType.into()),
    }
}

/// Reads one value from a byte slice.
pub fn from_slice(bytes: &[u8]) -> Result<Value, Error> {
    from_slice_with_options(bytes, ReaderOptions::default())
}

/// Reads one value from a byte slice with the given options.
pub fn from_slice_with_options(bytes: &[u8], options: ReaderOptions) -> Result<Value, Error> {
    Reader::with_options(bytes, options).read_value()
}

/// Reads exactly one value and rejects trailing data.
pub fn decode_exact(bytes: &[u8]) -> Result<Value, Error> {
    decode_exact_with_options(bytes, ReaderOptions::default())
}

/// Reads exactly one value with the given options and rejects trailing data.
pub fn decode_exact_with_options(bytes: &[u8], options: ReaderOptions) -> Result<Value, Error> {
    let mut reader = Reader::with_options(bytes, options);
    let value = reader.read_value()?;
    if !reader.eof()? {
        return Err(FormatError::TrailingData.into());
    }
    Ok(value)
}
