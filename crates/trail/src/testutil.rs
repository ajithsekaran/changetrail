//! Test helpers shared across modules.

use changetrail_core::{Date, DateTime, RowValue, Time, Timestamp};
use proptest::collection::vec;
use proptest::prelude::*;

pub fn date() -> impl Strategy<Value = Date> {
    (any::<u16>(), any::<u8>(), any::<u8>()).prop_map(|(year, month, day)| Date {
        year,
        month,
        day,
    })
}

/// Any `RowValue`, including values MySQL itself can't produce
/// (month 200, NaN floats): the codec must carry whatever it is given.
pub fn row_value() -> impl Strategy<Value = RowValue> {
    prop_oneof![
        Just(RowValue::Null),
        any::<i64>().prop_map(RowValue::Int),
        any::<u64>().prop_map(RowValue::UInt),
        any::<u32>().prop_map(|b| RowValue::Float(f32::from_bits(b))),
        any::<u64>().prop_map(|b| RowValue::Double(f64::from_bits(b))),
        any::<String>().prop_map(RowValue::Decimal),
        any::<String>().prop_map(RowValue::Text),
        vec(any::<u8>(), 0..300).prop_map(RowValue::Bytes),
        date().prop_map(RowValue::Date),
        (
            any::<bool>(),
            any::<u32>(),
            any::<u8>(),
            any::<u8>(),
            any::<u32>()
        )
            .prop_map(|(negative, hours, minutes, seconds, micros)| {
                RowValue::Time(Time {
                    negative,
                    hours,
                    minutes,
                    seconds,
                    micros,
                })
            }),
        (date(), any::<u8>(), any::<u8>(), any::<u8>(), any::<u32>()).prop_map(
            |(date, hour, minute, second, micros)| RowValue::DateTime(DateTime {
                date,
                hour,
                minute,
                second,
                micros,
            })
        ),
        (any::<i64>(), any::<u32>())
            .prop_map(|(secs, micros)| RowValue::Timestamp(Timestamp { secs, micros })),
        any::<u16>().prop_map(RowValue::Year),
        any::<String>().prop_map(RowValue::Enum),
        vec(any::<String>(), 0..8).prop_map(RowValue::Set),
        any::<u64>().prop_map(RowValue::Bit),
        any::<String>().prop_map(RowValue::Json),
    ]
}
