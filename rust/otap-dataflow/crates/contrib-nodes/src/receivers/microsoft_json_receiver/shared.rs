use crate::receivers::microsoft_json_receiver::data_limits::Budget;
use crate::receivers::microsoft_json_receiver::error::MappingError;
use serde_json::Value;




/// Prefer the longest complete dotted-key match, falling back from dead ends.
/// Charge every attempted lookup, including backtracking, before allocating keys.
pub (crate) fn resolve<'a>(
    value: &'a Value,
    path: &[String],
    budget: &mut Budget,
) -> Result<Option<&'a Value>, MappingError> {
    budget.charge(1)?;
    if path.is_empty() {
        return Ok(Some(value));
    }
    for length in (1..=path.len()).rev() {
        budget.charge(path[..length].iter().map(|part| part.len() + 1).sum())?;
        if let Some(child) = value.get(path[..length].join("."))
            && let Some(found) = resolve(child, &path[length..], budget)?
        {
            return Ok(Some(found));
        }
    }
    Ok(None)
}


/// Find the first `-` that is immediately followed by an ASCII digit and
/// split there. E.g. `"1DS-Web-JS-4.4.1"` -> `("1DS-Web-JS", "4.4.1")`.
pub(crate) fn split_dash_semver(raw: &str) -> (&str, &str) {
    let bytes = raw.as_bytes();
    for i in 0..bytes.len().saturating_sub(1) {
        if bytes[i] == b'-' && bytes[i + 1].is_ascii_digit() {
            return (&raw[..i], &raw[i + 1..]);
        }
    }
    (raw, "")
}


pub (crate) fn pattern_matches(pattern: &str, name: &str) -> bool {
    pattern
        .strip_suffix('*')
        .map_or(pattern == name, |prefix| name.starts_with(prefix))
}


#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Scenario: a longer dotted prefix succeeds or is a dead end before a shorter prefix resolves.
    /// Guarantees: complete dotted matches win and fallback lookups consume additional bounded traversal work.
    #[test]
    fn complete_path_lookup_precedence_and_work() {
        let path = vec!["a".into(), "b".into(), "c".into()];
        let direct = json!({"a.b": {"c": 1}, "a": {"b": {"c": 2}}});
        let fallback = json!({"a.b": {"other": 1}, "a": {"b": {"c": 2}}});
        let mut budget = Budget::new(1024);
        assert_eq!(
            resolve(&direct, &path, &mut budget).expect("direct lookup"),
            Some(&json!(1))
        );
        let direct_work = 1024 - budget.remaining();
        assert_eq!(
            resolve(&fallback, &path, &mut Budget::new(direct_work)),
            Err(MappingError::Limit("traversal work"))
        );
        assert_eq!(
            resolve(&fallback, &path, &mut Budget::new(1024)).expect("fallback"),
            Some(&json!(2))
        );
    }
}