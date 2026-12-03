use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Represents a strongly-typed column value captured from a source row image.
#[derive(Debug, Clone, PartialEq)]
pub enum RowValue {
    Null,
    Tiny(i8),
    Short(i16),
    Int24(i32),
    Long(i32),
    LongLong(i64),
    Float(f32),
    Double(f64),
    Decimal(String),
    String(String),
    Blob(Vec<u8>),
    Date(String),
    Time(String),
    DateTime(String),
    Timestamp(u32),
    Year(u16),
    Unknown(u8),
}

impl std::fmt::Display for RowValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RowValue::Null => write!(f, "NULL"),
            RowValue::Tiny(v) => write!(f, "{}", v),
            RowValue::Short(v) => write!(f, "{}", v),
            RowValue::Int24(v) => write!(f, "{}", v),
            RowValue::Long(v) => write!(f, "{}", v),
            RowValue::LongLong(v) => write!(f, "{}", v),
            RowValue::Float(v) => write!(f, "{}", v),
            RowValue::Double(v) => write!(f, "{}", v),
            RowValue::Decimal(v) => write!(f, "{}", v),
            RowValue::String(s) => write!(f, "'{}'", s),
            RowValue::Blob(b) => write!(f, "BLOB({} bytes)", b.len()),
            RowValue::Date(s) => write!(f, "{}", s),
            RowValue::Time(s) => write!(f, "{}", s),
            RowValue::DateTime(s) => write!(f, "{}", s),
            RowValue::Timestamp(v) => write!(f, "TIMESTAMP({})", v),
            RowValue::Year(v) => write!(f, "{}", v),
            RowValue::Unknown(t) => write!(f, "UNKNOWN(0x{:02X})", t),
        }
    }
}

impl Serialize for RowValue {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            RowValue::Null => serializer.serialize_none(),
            RowValue::Tiny(v) => serializer.serialize_i8(*v),
            RowValue::Short(v) => serializer.serialize_i16(*v),
            RowValue::Int24(v) | RowValue::Long(v) => serializer.serialize_i32(*v),
            RowValue::LongLong(v) => serializer.serialize_i64(*v),
            RowValue::Float(v) => serializer.serialize_f32(*v),
            RowValue::Double(v) => serializer.serialize_f64(*v),
            RowValue::Decimal(s) => serializer.serialize_str(s),
            RowValue::String(s) => serializer.serialize_str(s),
            RowValue::Blob(b) => serializer.serialize_str(&hex::encode(b)),
            RowValue::Date(s) | RowValue::Time(s) | RowValue::DateTime(s) => {
                serializer.serialize_str(s)
            }
            RowValue::Timestamp(v) => serializer.serialize_u32(*v),
            RowValue::Year(v) => serializer.serialize_u16(*v),
            RowValue::Unknown(t) => serializer.serialize_str(&format!("0x{:02X}", t)),
        }
    }
}

impl<'de> Deserialize<'de> for RowValue {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RowValueVisitor;

        impl<'de> serde::de::Visitor<'de> for RowValueVisitor {
            type Value = RowValue;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a valid JSON primitive value for RowValue")
            }

            fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(RowValue::Null)
            }

            fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(RowValue::Null)
            }

            fn visit_bool<E>(self, v: bool) -> std::result::Result<Self::Value, E> {
                Ok(RowValue::Tiny(if v { 1 } else { 0 }))
            }

            fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E> {
                Ok(RowValue::LongLong(v))
            }

            fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E> {
                Ok(RowValue::LongLong(v as i64))
            }

            fn visit_f64<E>(self, v: f64) -> std::result::Result<Self::Value, E> {
                Ok(RowValue::Double(v))
            }

            fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E> {
                Ok(RowValue::String(v.to_string()))
            }

            fn visit_string<E>(self, v: String) -> std::result::Result<Self::Value, E> {
                Ok(RowValue::String(v))
            }
        }

        deserializer.deserialize_any(RowValueVisitor)
    }
}
