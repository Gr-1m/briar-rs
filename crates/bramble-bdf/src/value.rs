use std::collections::BTreeMap;

/// A BDF value.
///
/// BDF has no unsigned integers, and its dictionaries have string keys only.
/// Byte arrays are represented by [`Value::Raw`]. Floating point values are
/// kept as raw IEEE-754 doubles so their bit patterns survive a round trip.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Raw(Vec<u8>),
    List(Vec<Value>),
    Dictionary(BTreeMap<String, Value>),
}

/// The type of the next value in a BDF stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Type {
    Null,
    Bool,
    Int,
    Float,
    String,
    Raw,
    List,
    Dictionary,
    /// The end marker of a list or dictionary.
    End,
}
