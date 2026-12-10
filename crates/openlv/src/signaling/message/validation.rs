use serde::{Deserialize, Deserializer, de::Error};
use serde_json::Value;

pub fn object<'de, D: Deserializer<'de>>(d: D) -> Result<Value, D::Error> {
    let value = Value::deserialize(d)?;
    ensure(value.is_object(), "payload must be an object")?;
    Ok(value)
}

pub fn bounded<'de, const MAX: usize, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let value = String::deserialize(d)?;
    let valid = is_bounded_string(&value, MAX);
    ensure(valid, "string is empty or too long")?;
    Ok(value)
}

pub fn bounded_opt<'de, const MAX: usize, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<String>, D::Error> {
    let value = Option::<String>::deserialize(d)?;
    let valid = value.as_deref().is_none_or(|v| is_bounded_string(v, MAX));
    ensure(valid, "string is empty or too long")?;
    Ok(value)
}

pub fn bounded_list<'de, const LEN: usize, const MAX: usize, D: Deserializer<'de>>(
    d: D,
) -> Result<Vec<String>, D::Error> {
    let values = Vec::<String>::deserialize(d)?;
    let valid =
        (1..=LEN).contains(&values.len()) && values.iter().all(|v| is_bounded_string(v, MAX));
    ensure(valid, "list is empty, too long, or has an invalid entry")?;
    Ok(values)
}

fn ensure<E: Error>(valid: bool, msg: &'static str) -> Result<(), E> {
    if valid { Ok(()) } else { Err(E::custom(msg)) }
}

fn is_bounded_string(value: &str, max_length: usize) -> bool {
    !value.is_empty() && value.len() <= max_length
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_bounded_string_limits() {
        assert!(is_bounded_string("hello", 5));
        assert!(!is_bounded_string("", 5));
        assert!(!is_bounded_string("hello!", 5));
    }
}
