use std::collections::BTreeMap;

use bramble_bdf::{
    decode_exact, decode_exact_with_options, from_slice, from_slice_with_options, to_vec, Error,
    FormatError, Reader, ReaderOptions, Type, Value, Writer, DEFAULT_MAX_BUFFER_SIZE,
    DEFAULT_NESTED_LIMIT,
};

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(s.len() % 2, 0, "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn dict(entries: &[(&str, Value)]) -> Value {
    Value::Dictionary(
        entries
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect::<BTreeMap<_, _>>(),
    )
}

fn nested_lists(depth: usize) -> Value {
    let mut v = Value::Null;
    for _ in 0..depth {
        v = Value::List(vec![v]);
    }
    v
}

#[test]
fn defaults_match_bramble() {
    let opts = ReaderOptions::default();
    assert_eq!(opts.nested_limit, DEFAULT_NESTED_LIMIT);
    assert_eq!(opts.max_buffer_size, DEFAULT_MAX_BUFFER_SIZE);
    assert!(opts.canonical);
    assert_eq!(DEFAULT_NESTED_LIMIT, 5);
    assert_eq!(DEFAULT_MAX_BUFFER_SIZE, 64 * 1024);
}

#[test]
fn encodes_null_bool_and_floats() {
    assert_eq!(to_vec(&Value::Null), hex("00"));
    assert_eq!(to_vec(&Value::Bool(false)), hex("10"));
    assert_eq!(to_vec(&Value::Bool(true)), hex("11"));
    assert_eq!(to_vec(&Value::Float(1.0)), hex("383ff0000000000000"));
    assert_eq!(to_vec(&Value::Float(-0.0)), hex("388000000000000000"));
    assert_eq!(
        to_vec(&Value::Float(f64::from_bits(0x7ff8_0000_0000_0001))),
        hex("387ff8000000000001")
    );
}

#[test]
fn encodes_integers_at_every_width_boundary() {
    let cases: &[(i64, &str)] = &[
        (-128, "2180"),
        (-129, "22ff7f"),
        (127, "217f"),
        (128, "220080"),
        (-32768, "228000"),
        (-32769, "24ffff7fff"),
        (32767, "227fff"),
        (32768, "2400008000"),
        (i32::MIN as i64, "2480000000"),
        (i32::MIN as i64 - 1, "28ffffffff7fffffff"),
        (i32::MAX as i64, "247fffffff"),
        (i32::MAX as i64 + 1, "280000000080000000"),
        (i64::MIN, "288000000000000000"),
        (i64::MAX, "287fffffffffffffff"),
    ];
    for &(value, bytes) in cases {
        assert_eq!(to_vec(&Value::Int(value)), hex(bytes), "value {value}");
    }
}

#[test]
fn reads_integers_at_every_width_boundary() {
    let cases: &[(i64, &str)] = &[
        (-128, "2180"),
        (-129, "22ff7f"),
        (127, "217f"),
        (128, "220080"),
        (-32768, "228000"),
        (-32769, "24ffff7fff"),
        (32767, "227fff"),
        (32768, "2400008000"),
        (i32::MIN as i64, "2480000000"),
        (i32::MIN as i64 - 1, "28ffffffff7fffffff"),
        (i32::MAX as i64, "247fffffff"),
        (i32::MAX as i64 + 1, "280000000080000000"),
        (i64::MIN, "288000000000000000"),
        (i64::MAX, "287fffffffffffffff"),
    ];
    for &(value, bytes) in cases {
        assert_eq!(from_slice(&hex(bytes)).unwrap(), Value::Int(value));
    }
}

#[test]
fn encodes_strings_with_byte_length_prefixes() {
    assert_eq!(to_vec(&Value::String(String::new())), hex("4100"));
    assert_eq!(
        to_vec(&Value::String("hello".into())),
        hex("410568656c6c6f")
    );
    assert_eq!(to_vec(&Value::String("é".into())), hex("4102c3a9"));
    assert_eq!(to_vec(&Value::String("😀".into())), hex("4104f09f9880"));

    let s127 = "a".repeat(127);
    let mut expected = hex("417f");
    expected.extend_from_slice(s127.as_bytes());
    assert_eq!(to_vec(&Value::String(s127)), expected);

    let s128 = "a".repeat(128);
    let mut expected = hex("420080");
    expected.extend_from_slice(s128.as_bytes());
    assert_eq!(to_vec(&Value::String(s128)), expected);

    let s32767 = "a".repeat(32767);
    let mut expected = hex("427fff");
    expected.extend_from_slice(s32767.as_bytes());
    assert_eq!(to_vec(&Value::String(s32767)), expected);

    let s32768 = "a".repeat(32768);
    let mut expected = hex("4400008000");
    expected.extend_from_slice(s32768.as_bytes());
    assert_eq!(to_vec(&Value::String(s32768)), expected);
}

#[test]
fn encodes_raw_with_byte_length_prefixes() {
    assert_eq!(to_vec(&Value::Raw(vec![])), hex("5100"));
    assert_eq!(to_vec(&Value::Raw(vec![0, 1, 255])), hex("51030001ff"));

    let b127 = vec![0xAB; 127];
    let mut expected = hex("517f");
    expected.extend_from_slice(&b127);
    assert_eq!(to_vec(&Value::Raw(b127)), expected);

    let b128 = vec![0xAB; 128];
    let mut expected = hex("520080");
    expected.extend_from_slice(&b128);
    assert_eq!(to_vec(&Value::Raw(b128)), expected);

    let b32768 = vec![0xAB; 32768];
    let mut expected = hex("5400008000");
    expected.extend_from_slice(&b32768);
    assert_eq!(to_vec(&Value::Raw(b32768)), expected);
}

#[test]
fn encodes_lists_and_dictionaries() {
    assert_eq!(
        to_vec(&Value::List(vec![
            Value::Int(1),
            Value::Bool(true),
            Value::Null
        ])),
        hex("602101110080")
    );
    assert_eq!(
        to_vec(&dict(&[("b", Value::Int(2)), ("a", Value::Int(1))])),
        hex("704101612101410162210280")
    );
    assert_eq!(
        to_vec(&Value::List(vec![
            Value::Dictionary(BTreeMap::from([(
                "x".into(),
                Value::List(vec![Value::Bool(false)])
            )])),
            Value::Raw(vec![9])
        ])),
        hex("60704101786010808051010980")
    );
}

#[test]
fn dictionary_keys_use_java_utf16_order() {
    // Java String.compareTo compares UTF-16 code units. U+1F600 is encoded as
    // D83D DE00, so it sorts before U+FFFD; UTF-8 byte order would sort it
    // after. The canonical wire order must follow Java.
    let value = dict(&[("\u{FFFD}", Value::Null), ("\u{1F600}", Value::Null)]);
    assert_eq!(to_vec(&value), hex("704104f09f9880004103efbfbd0080"));
}

#[test]
fn round_trips_all_value_kinds() {
    let values = vec![
        Value::Null,
        Value::Bool(false),
        Value::Bool(true),
        Value::Int(i64::MIN),
        Value::Int(-1),
        Value::Int(0),
        Value::Int(1),
        Value::Int(i64::MAX),
        Value::Float(0.0),
        Value::Float(-0.0),
        Value::Float(1.5),
        Value::String("hello".into()),
        Value::String("héllo 😀".into()),
        Value::Raw(vec![]),
        Value::Raw(vec![0, 127, 128, 255]),
        Value::List(vec![]),
        Value::List(vec![Value::Null, Value::Bool(true), Value::Int(42)]),
        dict(&[]),
        dict(&[
            ("a", Value::Int(1)),
            ("b", Value::List(vec![Value::String("x".into())])),
            ("c", dict(&[("d", Value::Raw(vec![1, 2, 3]))])),
        ]),
    ];
    for value in values {
        let encoded = to_vec(&value);
        let decoded = decode_exact(&encoded).unwrap();
        assert_eq!(decoded, value, "round trip failed for {value:?}");
    }
}

#[test]
fn preserves_float_bits_including_nan_payloads() {
    for bits in [
        0x0000_0000_0000_0000,
        0x8000_0000_0000_0000,
        0x7ff8_0000_0000_0001,
        0x7ff0_0000_0000_0000,
        0xfff0_0000_0000_0000,
    ] {
        let value = Value::Float(f64::from_bits(bits));
        let decoded = decode_exact(&to_vec(&value)).unwrap();
        match decoded {
            Value::Float(f) => assert_eq!(f.to_bits(), bits),
            other => panic!("expected float, got {other:?}"),
        }
    }
}

#[test]
fn rejects_non_minimal_integers_when_canonical() {
    let cases = [
        ("220001", FormatError::NonCanonicalInteger),
        ("2400000001", FormatError::NonCanonicalInteger),
        ("280000000000000001", FormatError::NonCanonicalInteger),
    ];
    for (bytes, expected) in cases {
        assert_eq!(
            from_slice(&hex(bytes)).unwrap_err(),
            Error::Format(expected),
            "{bytes}"
        );
    }

    let lenient = ReaderOptions {
        canonical: false,
        ..ReaderOptions::default()
    };
    assert_eq!(
        from_slice_with_options(&hex("220001"), lenient).unwrap(),
        Value::Int(1)
    );
    assert_eq!(
        from_slice_with_options(&hex("2400000001"), lenient).unwrap(),
        Value::Int(1)
    );
    assert_eq!(
        from_slice_with_options(&hex("280000000000000001"), lenient).unwrap(),
        Value::Int(1)
    );
}

#[test]
fn rejects_unsorted_or_duplicate_dictionary_keys_when_canonical() {
    // b then a
    assert_eq!(
        from_slice(&hex("70410162004101610080")).unwrap_err(),
        Error::Format(FormatError::NonCanonicalDictionary)
    );
    // a twice
    assert_eq!(
        from_slice(&hex("70410161004101610080")).unwrap_err(),
        Error::Format(FormatError::NonCanonicalDictionary)
    );

    let lenient = ReaderOptions {
        canonical: false,
        ..ReaderOptions::default()
    };
    let value = from_slice_with_options(&hex("70410162004101610080"), lenient).unwrap();
    assert_eq!(value, dict(&[("a", Value::Null), ("b", Value::Null)]));
}

#[test]
fn enforces_nested_limit() {
    assert!(decode_exact(&to_vec(&nested_lists(5))).is_ok());
    assert_eq!(
        decode_exact(&to_vec(&nested_lists(6))).unwrap_err(),
        Error::Format(FormatError::NestedTooDeep)
    );

    let opts = ReaderOptions {
        nested_limit: 2,
        ..ReaderOptions::default()
    };
    assert!(decode_exact_with_options(&to_vec(&nested_lists(2)), opts).is_ok());
    assert_eq!(
        decode_exact_with_options(&to_vec(&nested_lists(3)), opts).unwrap_err(),
        Error::Format(FormatError::NestedTooDeep)
    );
}

#[test]
fn enforces_max_buffer_size() {
    let opts = ReaderOptions {
        max_buffer_size: 3,
        ..ReaderOptions::default()
    };
    assert_eq!(
        from_slice_with_options(&to_vec(&Value::String("abc".into())), opts).unwrap(),
        Value::String("abc".into())
    );
    assert_eq!(
        from_slice_with_options(&to_vec(&Value::String("abcd".into())), opts).unwrap_err(),
        Error::Format(FormatError::BufferTooLarge)
    );
    assert_eq!(
        from_slice_with_options(&to_vec(&Value::Raw(vec![1, 2, 3, 4])), opts).unwrap_err(),
        Error::Format(FormatError::BufferTooLarge)
    );

    let zero = ReaderOptions {
        max_buffer_size: 0,
        ..ReaderOptions::default()
    };
    assert!(from_slice_with_options(&hex("4100"), zero).is_ok());
    assert!(from_slice_with_options(&hex("5100"), zero).is_ok());
    assert_eq!(
        from_slice_with_options(&hex("410161"), zero).unwrap_err(),
        Error::Format(FormatError::BufferTooLarge)
    );
}

#[test]
fn rejects_negative_lengths() {
    for bytes in ["41ff", "51ff"] {
        assert_eq!(
            from_slice(&hex(bytes)).unwrap_err(),
            Error::Format(FormatError::InvalidLength),
            "{bytes}"
        );
    }
    // 16/32-bit negative lengths fail the canonical-integer check first.
    for bytes in ["42ffff", "52ffff", "44ffffffff", "54ffffffff"] {
        assert_eq!(
            from_slice(&hex(bytes)).unwrap_err(),
            Error::Format(FormatError::NonCanonicalInteger),
            "{bytes}"
        );
    }
    let lenient = ReaderOptions {
        canonical: false,
        ..ReaderOptions::default()
    };
    for bytes in ["42ffff", "52ffff", "44ffffffff", "54ffffffff"] {
        assert_eq!(
            from_slice_with_options(&hex(bytes), lenient).unwrap_err(),
            Error::Format(FormatError::InvalidLength),
            "{bytes}"
        );
    }
}

#[test]
fn rejects_invalid_utf8() {
    assert_eq!(
        from_slice(&hex("410180")).unwrap_err(),
        Error::Format(FormatError::InvalidUtf8)
    );
    assert_eq!(
        from_slice(&hex("4102c328")).unwrap_err(),
        Error::Format(FormatError::InvalidUtf8)
    );
}

#[test]
fn rejects_unknown_or_misplaced_type_bytes() {
    assert_eq!(
        from_slice(&hex("99")).unwrap_err(),
        Error::Format(FormatError::InvalidType)
    );
    assert_eq!(
        from_slice(&hex("80")).unwrap_err(),
        Error::Format(FormatError::InvalidType)
    );
    assert_eq!(
        from_slice(&hex("6041")).unwrap_err(),
        Error::Format(FormatError::UnexpectedEof)
    );
}

#[test]
fn rejects_truncated_values() {
    for bytes in [
        "",
        "21",
        "22ff",
        "24000000",
        "2800000000000000",
        "38",
        "383f",
        "41",
        "4101",
        "51",
        "5101",
        "60",
        "6000",
        "70",
        "70410161",
    ] {
        assert_eq!(
            from_slice(&hex(bytes)).unwrap_err(),
            Error::Format(FormatError::UnexpectedEof),
            "{bytes}"
        );
    }
}

#[test]
fn supports_eof_and_peek_without_consuming() {
    let bytes = to_vec(&Value::Int(7));
    let mut reader = Reader::new(bytes.as_slice());
    assert_eq!(reader.peek_type().unwrap(), Some(Type::Int));
    assert_eq!(reader.peek_type().unwrap(), Some(Type::Int));
    assert_eq!(reader.read_value().unwrap(), Value::Int(7));
    assert!(reader.eof().unwrap());
    assert_eq!(reader.peek_type().unwrap(), None);
    assert_eq!(
        reader.read_value().unwrap_err(),
        Error::Format(FormatError::UnexpectedEof)
    );
}

#[test]
fn skip_value_consumes_complete_value() {
    let mut bytes = to_vec(&Value::List(vec![
        Value::Dictionary(BTreeMap::from([(
            "k".into(),
            Value::List(vec![Value::Int(1), Value::String("x".into())]),
        )])),
        Value::Raw(vec![1, 2, 3]),
    ]));
    bytes.extend_from_slice(&to_vec(&Value::Int(42)));
    let mut reader = Reader::new(bytes.as_slice());
    reader.skip_value().unwrap();
    assert_eq!(reader.read_value().unwrap(), Value::Int(42));
    assert!(reader.eof().unwrap());
}

#[test]
fn decode_exact_rejects_trailing_data() {
    assert_eq!(
        decode_exact(&hex("0000")).unwrap_err(),
        Error::Format(FormatError::TrailingData)
    );
    let lenient = ReaderOptions {
        canonical: false,
        ..ReaderOptions::default()
    };
    assert_eq!(
        decode_exact_with_options(&hex("0000"), lenient).unwrap_err(),
        Error::Format(FormatError::TrailingData)
    );
    let mut bytes = to_vec(&Value::Null);
    bytes.extend_from_slice(&to_vec(&Value::Int(1)));
    assert_eq!(from_slice(&bytes).unwrap(), Value::Null);
}

#[test]
fn writer_can_write_to_a_stream() {
    let mut out = Vec::new();
    {
        let mut writer = Writer::new(&mut out);
        writer.write_value(&Value::Int(1)).unwrap();
        writer.write_value(&Value::String("a".into())).unwrap();
        writer.flush().unwrap();
    }
    let mut expected = hex("2101");
    expected.extend_from_slice(&hex("410161"));
    assert_eq!(out, expected);
}

#[test]
fn rejects_non_minimal_string_and_raw_lengths_when_canonical() {
    // bramble-core reads length prefixes with readInt16()/readInt32(), so
    // the canonical-integer check applies to string and raw lengths too.
    for bytes in [
        "420000",
        "42000161",
        "52000161",
        "440000000161",
        "540000000161",
    ] {
        assert_eq!(
            from_slice(&hex(bytes)).unwrap_err(),
            Error::Format(FormatError::NonCanonicalInteger),
            "{bytes}"
        );
    }

    let lenient = ReaderOptions {
        canonical: false,
        ..ReaderOptions::default()
    };
    assert_eq!(
        from_slice_with_options(&hex("42000161"), lenient).unwrap(),
        Value::String("a".into())
    );
    assert_eq!(
        from_slice_with_options(&hex("52000161"), lenient).unwrap(),
        Value::Raw(vec![b'a'])
    );
    assert_eq!(
        from_slice_with_options(&hex("420000"), lenient).unwrap(),
        Value::String(String::new())
    );
}

#[test]
fn skip_value_does_not_validate_utf8_or_nested_limit() {
    let mut bytes = hex("410180");
    bytes.extend_from_slice(&to_vec(&Value::Int(1)));
    let mut reader = Reader::new(bytes.as_slice());
    reader.skip_value().unwrap();
    assert_eq!(reader.read_value().unwrap(), Value::Int(1));

    let deep = to_vec(&nested_lists(6));
    let mut reader = Reader::new(deep.as_slice());
    reader.skip_value().unwrap();
    assert!(reader.eof().unwrap());
}

#[test]
fn rejects_non_string_dictionary_keys() {
    assert_eq!(
        from_slice(&hex("7021010080")).unwrap_err(),
        Error::Format(FormatError::InvalidType)
    );
}

#[test]
fn enforces_nested_limit_for_dictionaries() {
    fn nested_dicts(depth: usize) -> Value {
        let mut value = Value::Null;
        for _ in 0..depth {
            value = dict(&[("a", value)]);
        }
        value
    }
    assert!(decode_exact(&to_vec(&nested_dicts(5))).is_ok());
    assert_eq!(
        decode_exact(&to_vec(&nested_dicts(6))).unwrap_err(),
        Error::Format(FormatError::NestedTooDeep)
    );
}

#[test]
fn dictionary_canonical_order_uses_utf16_code_units() {
    // Emoji (surrogate pair) before U+FFFD is the Java order, so this is valid.
    assert_eq!(
        from_slice(&hex("704104f09f9880004103efbfbd0080")).unwrap(),
        dict(&[("\u{1F600}", Value::Null), ("\u{FFFD}", Value::Null)])
    );
    // U+FFFD before emoji is invalid under Java's compareTo.
    assert_eq!(
        from_slice(&hex("704103efbfbd004104f09f98800080")).unwrap_err(),
        Error::Format(FormatError::NonCanonicalDictionary)
    );
}

#[test]
fn peek_type_reports_invalid_type_bytes() {
    let mut reader = Reader::new(&[0x99u8][..]);
    assert_eq!(
        reader.peek_type().unwrap_err(),
        Error::Format(FormatError::InvalidType)
    );
}

#[test]
fn skip_value_applies_canonical_length_checks() {
    let bytes = hex("42000161");
    let mut reader = Reader::new(bytes.as_slice());
    assert_eq!(
        reader.skip_value().unwrap_err(),
        Error::Format(FormatError::NonCanonicalInteger)
    );
}

#[test]
fn arbitrary_two_byte_inputs_do_not_panic() {
    for a in 0u8..=u8::MAX {
        for b in 0u8..=u8::MAX {
            let _ = from_slice(&[a, b]);
        }
    }
}

#[test]
fn skip_value_does_not_apply_buffer_limit() {
    let bytes = to_vec(&Value::String("abcd".into()));
    let options = ReaderOptions {
        max_buffer_size: 0,
        ..ReaderOptions::default()
    };
    let mut reader = Reader::with_options(bytes.as_slice(), options);
    reader.skip_value().unwrap();
    assert!(reader.eof().unwrap());
}
