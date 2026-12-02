use anyhow::Result;
use serde::de::DeserializeOwned;

// serde-saphyr's defaults (dupe keys error, merge keys, alias expansion budget)
// but with YAML 1.2 booleans, so `no`, `on` and `y` stay strings when the target
// is untyped (parameter defaults and values are `serde_json::Value`)
#[must_use]
pub fn options() -> serde_saphyr::Options {
    serde_saphyr::options! {
        strict_booleans: true,
    }
}

pub fn from_str<T: DeserializeOwned>(text: &str) -> Result<T> {
    Ok(serde_saphyr::from_str_with_options(text, options())?)
}

pub fn from_str_multiple<T: DeserializeOwned>(text: &str) -> Result<Vec<T>> {
    Ok(serde_saphyr::from_multiple_with_options(text, options())?)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    #[test]
    fn keeps_yaml_1_2_booleans() {
        let value: Value = from_str("a: no\nb: on\nc: y\nd: true\ne: False\nf: 0x1F\n").unwrap();
        assert_eq!(
            value,
            json!({ "a": "no", "b": "on", "c": "y", "d": true, "e": false, "f": 31 })
        );
    }

    #[test]
    fn refuses_duplicate_keys() {
        from_str::<Value>("a: 1\na: 2\n").unwrap_err();
    }

    #[test]
    fn reads_streams() {
        let documents: Vec<Value> = from_str_multiple("a: 1\n---\n---\nb: 2\n").unwrap();
        assert_eq!(documents, [json!({ "a": 1 }), json!({ "b": 2 })]);
    }
}
