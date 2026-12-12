//! Domain comparisons shared by native rule sets and guest policies.

use std::borrow::Cow;

/// Lowercase a rule query and remove one optional trailing dot.
/// Empty labels and names over 253 bytes (excluding that dot) are rejected.
/// This performs no DNS lookup or IDNA conversion.
pub fn normalize(name: &str) -> Option<Cow<'_, str>> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty()
        || name.len() > 253
        || name.starts_with('.')
        || name.ends_with('.')
        || name.contains("..")
    {
        return None;
    }
    if name
        .bytes()
        .any(|b| b.is_ascii_uppercase() || !b.is_ascii())
    {
        Some(Cow::Owned(name.to_lowercase()))
    } else {
        Some(Cow::Borrowed(name))
    }
}

/// Match a domain or any of its subdomains, ignoring case and one trailing
/// dot on either name. Empty labels never match. No IDNA conversion is applied.
pub fn is_subdomain(name: &str, suffix: &str) -> bool {
    matches_suffix(name, suffix, true)
}

/// Match only subdomains, excluding the parent itself. Uses the same
/// normalization as [`is_subdomain`].
pub fn is_strict_subdomain(name: &str, parent: &str) -> bool {
    matches_suffix(name, parent, false)
}

fn matches_suffix(name: &str, suffix: &str, include_apex: bool) -> bool {
    let (Some(name), Some(suffix)) = (normalize(name), normalize(suffix)) else {
        return false;
    };
    name.strip_suffix(suffix.as_ref())
        .is_some_and(|prefix| (include_apex && prefix.is_empty()) || prefix.ends_with('.'))
}

#[cfg(test)]
mod tests {
    use super::{is_strict_subdomain, is_subdomain};

    #[test]
    fn matches_whole_labels_including_the_apex() {
        assert!(is_subdomain("Example.ORG.", "example.org"));
        assert!(!is_strict_subdomain("Example.ORG.", "example.org"));
        assert!(is_strict_subdomain("a.b.example.org.", "EXAMPLE.org"));
        assert!(!is_strict_subdomain("notexample.org", "example.org"));
        assert!(is_subdomain("a.b.example.org", "EXAMPLE.org."));
        assert!(is_subdomain("www.BÜCHER.test", "bücher.test"));
        assert!(!is_subdomain("notexample.org", "example.org"));
        assert!(!is_subdomain("example.org.test", "example.org"));
    }

    #[test]
    fn malformed_names_cannot_match_even_an_identical_suffix() {
        for name in ["", ".", ".example", "a..example", "example.."] {
            assert!(!is_subdomain(name, name), "{name:?}");
        }
        let max = [
            "x".repeat(63),
            "y".repeat(63),
            "z".repeat(63),
            "a".repeat(61),
        ]
        .join(".");
        assert!(is_subdomain(&format!("{max}."), &max));
        assert!(!is_subdomain(&format!("x{max}"), &"a".repeat(61)));
    }
}
