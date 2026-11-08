//! YAML parsing for recipes, values files, and kube documents.
//!
//! Everything goes through these options, so a catalog's checks and the
//! host parse the same text the same way.

use anyhow::Result;
use serde::de::DeserializeOwned;

/// `serde-saphyr`'s defaults, with YAML 1.2 booleans.
///
/// The defaults make duplicate keys an error, apply merge keys, and budget
/// alias expansion. Only `true` and `false` are booleans, so `no`, `on` and
/// `y` stay strings when the target is untyped (parameter defaults and
/// values are `serde_json::Value`).
#[must_use]
pub fn options() -> serde_saphyr::Options {
    serde_saphyr::options! {
        strict_booleans: true,
    }
}

/// Deserialize one YAML document.
pub fn from_str<T: DeserializeOwned>(text: &str) -> Result<T> {
    Ok(serde_saphyr::from_str_with_options(text, options())?)
}

/// Deserialize every document of a YAML stream. Empty documents are
/// skipped.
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
