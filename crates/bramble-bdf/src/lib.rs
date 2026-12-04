//! Reader and writer for Bramble Data Format (BDF).
#![forbid(unsafe_code)]
//!
//! BDF is a compact, typed, length-prefixed format used by the Bramble
//! protocols. This crate implements the canonical encoding rules from
//! `bramble-core`, including Java `String.compareTo` ordering for dictionary
//! keys and minimal-width integers.
//!
//! ```
//! use bramble_bdf::{to_vec, decode_exact, Value};
//!
//! let value = Value::List(vec![Value::Int(1), Value::String("x".into())]);
//! let bytes = to_vec(&value);
//! assert_eq!(decode_exact(&bytes).unwrap(), value);
//! ```

mod error;
mod reader;
mod types;
mod value;
mod writer;

pub use error::{Error, FormatError};
pub use reader::{
    decode_exact, decode_exact_with_options, from_slice, from_slice_with_options, Reader,
    ReaderOptions, DEFAULT_MAX_BUFFER_SIZE, DEFAULT_NESTED_LIMIT,
};
pub use value::{Type, Value};
pub use writer::{to_vec, to_writer, Writer};
