use crate::otlp::proto::{AnyValue, ArrayValue, KeyValue, KeyValueList, any_value};

pub const REDACTED_VALUE: &str = "[REDACTED]";

const SENSITIVE_PATTERNS: [&str; 10] = [
    "password",
    "secret",
    "token",
    "authorization",
    "cookie",
    "credential",
    "private_key",
    "auth_key",
    "obfs_password",
    "preshared_key",
];

pub fn is_sensitive_key(key: &str) -> bool {
    let normalized: String = key
        .chars()
        .map(|ch| match ch {
            '-' | '.' => '_',
            other => other.to_ascii_lowercase(),
        })
        .collect();
    SENSITIVE_PATTERNS
        .iter()
        .any(|pattern| normalized.contains(pattern))
}

pub fn redact_kv(key: String, value: AnyValue, enabled: bool) -> KeyValue {
    if !enabled {
        return KeyValue::new(key, value);
    }
    if is_sensitive_key(&key) {
        return KeyValue::new(key, AnyValue::string(REDACTED_VALUE));
    }
    KeyValue::new(key, redact_any_value(value))
}

pub fn redact_any_value(value: AnyValue) -> AnyValue {
    match value.value {
        Some(any_value::Value::KvlistValue(list)) => AnyValue {
            value: Some(any_value::Value::KvlistValue(KeyValueList {
                values: list
                    .values
                    .into_iter()
                    .map(|kv| {
                        let inner = kv.value.unwrap_or_default();
                        redact_kv(kv.key, inner, true)
                    })
                    .collect(),
            })),
        },
        Some(any_value::Value::ArrayValue(array)) => AnyValue {
            value: Some(any_value::Value::ArrayValue(ArrayValue {
                values: array.values.into_iter().map(redact_any_value).collect(),
            })),
        },
        other => AnyValue { value: other },
    }
}
