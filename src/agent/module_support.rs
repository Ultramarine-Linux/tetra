use crate::prelude::*;

use serde_json::json;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleStatus {
    Available,
    Planned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ModuleInfo {
    pub name: &'static str,
    pub feature: &'static str,
    pub description: &'static str,
    pub status: ModuleStatus,
    pub actions: &'static [&'static str],
    pub privileged_actions: &'static [&'static str],
}

impl ModuleInfo {
    #[must_use]
    pub fn is_privileged(&self, action: &str) -> bool {
        self.privileged_actions.contains(&action)
    }

    #[must_use]
    pub fn metadata_response(&self, action: &str, payload: &Value) -> Option<Value> {
        match action {
            "capabilities" => Some(json!(self)),
            "plan" => Some(json!({
                "module": self.name,
                "feature": self.feature,
                "status": self.status,
                "requested": payload,
            })),
            _ => None,
        }
    }

    #[must_use]
    pub fn effective_user<'a>(&self, action: &str, user: Option<&'a str>) -> Option<&'a str> {
        (!self.is_privileged(action)).then_some(user).flatten()
    }
}

// an empty value or one starting with - would get read as an option
// (podman rm -a, podman logs -f)
pub fn positional<'a>(field: &str, value: &'a str) -> Result<&'a str> {
    ensure!(
        !value.is_empty() && !value.starts_with('-'),
        "`{field}` must not be empty or start with `-`"
    );
    Ok(value)
}

// braces bc a unit struct deserializes from null but not {}
#[allow(clippy::empty_structs_with_brackets)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
pub struct NoPayload {}

pub fn parse_action<T: serde::de::DeserializeOwned>(action: &str, payload: Value) -> Result<T> {
    let payload = if payload.is_null() {
        Value::Object(serde_json::Map::new())
    } else {
        payload
    };
    // json!({ action: payload }) would serialize a copy of the payload
    let mut wrapper = serde_json::Map::new();
    wrapper.insert(action.to_owned(), payload);
    Ok(serde_json::from_value(Value::Object(wrapper))?)
}

#[cfg(test)]
#[must_use]
pub fn variant_names<T: serde::de::DeserializeOwned>() -> &'static [&'static str] {
    use serde::de::{Error as _, Visitor, value::Error};

    struct Names<'a>(&'a mut &'static [&'static str]);

    impl<'de> serde::Deserializer<'de> for Names<'_> {
        type Error = Error;

        fn deserialize_any<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Error> {
            Err(Error::custom("not an enum"))
        }

        fn deserialize_enum<V: Visitor<'de>>(
            self,
            _: &'static str,
            variants: &'static [&'static str],
            _: V,
        ) -> Result<V::Value, Error> {
            *self.0 = variants;
            Err(Error::custom("only the names"))
        }

        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf option unit unit_struct newtype_struct seq tuple
            tuple_struct map struct identifier ignored_any
        }
    }

    let mut names: &'static [&'static str] = &[];
    T::deserialize(Names(&mut names)).ok();
    names
}

pub const REDACTED: &str = "********";

#[must_use]
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;
    use serde_json::json;

    use super::*;

    #[derive(Debug, Deserialize, PartialEq)]
    #[serde(rename_all = "snake_case")]
    enum Action {
        Status(NoPayload),
        Disable {
            #[serde(default)]
            dry_run: bool,
        },
        Remove {
            name: String,
        },
    }

    #[test]
    fn actions_take_null_for_an_empty_payload() {
        for payload in [Value::Null, json!({}), json!({ "x": 1 })] {
            let action: Action = parse_action("status", payload).unwrap();
            assert_eq!(action, Action::Status(NoPayload {}));
        }
        for payload in [json!(""), json!(false), json!([1])] {
            parse_action::<Action>("status", payload).unwrap_err();
        }
        let action: Action = parse_action("disable", Value::Null).unwrap();
        assert_eq!(action, Action::Disable { dry_run: false });
        parse_action::<Action>("remove", Value::Null).unwrap_err();
        parse_action::<Action>("other", Value::Null).unwrap_err();
    }
}
