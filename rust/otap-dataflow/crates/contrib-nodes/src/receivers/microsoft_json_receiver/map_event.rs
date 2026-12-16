use super::endpoint_config::{MappingTarget, FieldRule, ValueTransform, EventAction, ScopeField, ScopeSplit, UnmappedMode, ExpectedType, LengthExceeded, Validation, ValidationFailure};

use crate::receivers::microsoft_json_receiver::data_limits::{
    Budget, Limits, json_size,
};
use crate::receivers::microsoft_json_receiver::endpoint_compilation::{CompiledEndpoint, CompiledRule};
use crate::receivers::microsoft_json_receiver::error::MappingError;
use crate::receivers::microsoft_json_receiver::ikey_filter::FilterVerdict;
use crate::receivers::microsoft_json_receiver::shared::{pattern_matches, split_dash_semver, resolve};


use serde::Serialize;
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::collections::BTreeMap;

/// Immutable request metadata, normalized once and reused for all request events.
#[derive(Debug, Default)]
pub(crate) struct RequestLevelMappingContext {
    pub headers: BTreeMap<String, Value>,
    pub origin: Option<String>,
    pub work: usize,
}

#[derive(Debug, PartialEq)]
#[allow(variant_size_differences)] // Accepted data is boxed; drops have no log allocation.
pub(crate) enum MappingOutcome {
    Accepted(Box<MappedLog>),
    Dropped(DropReason),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DropReason {
    InstrumentationKey,
    EventName,
    Override,
}

/// Typed per-event staging representation consumed by the later Arrow builder.
/// Rejection discards it without leaving a partially appended shared Arrow row.
#[derive(Debug, Default, PartialEq, Serialize)]
pub(crate) struct MappedLog {
    pub event_name: Option<String>,
    pub time_unix_nano: Option<u64>,
    pub observed_time_unix_nano: Option<u64>,
    pub trace_id: Option<[u8; 16]>,
    pub span_id: Option<[u8; 8]>,
    pub flags: Option<u32>,
    pub severity_number: Option<i32>,
    pub severity_text: Option<String>,
    pub scope_name: Option<String>,
    pub scope_version: Option<String>,
    pub attributes: BTreeMap<String, Value>,
    pub resource: BTreeMap<String, Value>,
    pub body: Option<Value>,
}

/// Map an already-parsed event, returning a complete log, explicit drop or error.
///
/// The caller must bound encoded/decompressed input and parsing allocations.
/// Processing order:
/// 1. Inspect the input and charge the prepared request metadata.
/// 2. Select overrides from the base event name, then apply iKey policy.
/// 3. Inject selected-rule defaults and map fields into disposable staging.
/// 4. Check the emitted name and final size before returning an accepted log.
///
/// Admission precedes defaults and remapping so they cannot change the name
/// used to select policy. Field validation stays with the mapping traversal.
#[allow(unused)]
pub(crate) fn map_event(
    endpoint: &CompiledEndpoint,
    event: &Value,
    context: &RequestLevelMappingContext,
) -> Result<MappingOutcome, MappingError> {
    let mut budget = Budget::new(endpoint.limits.work);
    let (nodes, event_bytes) = endpoint.inspect_event(event, &mut budget)?;
    budget.charge(context.work)?;

    let selector = base_event_name(endpoint, event, &mut budget)?;
    let selected = endpoint.select_override(selector.as_deref(), &mut budget)?;
    let (rules, ancestor_constraints) = match selected {
        Some(entry) => match entry.action {
            EventAction::Drop => return Ok(MappingOutcome::Dropped(DropReason::Override)),
            EventAction::Reject => return Err(MappingError::RejectedPayload),
            EventAction::Accept => (&entry.rules, &entry.ancestor_constraints),
        },
        None => (&endpoint.rules, &endpoint.ancestor_constraints),
    };
    let remap = match check_ikey(endpoint, event, context, selector.as_deref(), &mut budget)? {
        FilterVerdict::Accept => None,
        FilterVerdict::AcceptRemap(key) => Some(key),
        FilterVerdict::Ignore => {
            return Ok(MappingOutcome::Dropped(DropReason::InstrumentationKey));
        }
        FilterVerdict::Reject => {
            return Err(MappingError::Rejected("instrumentation key policy".into()));
        }
        FilterVerdict::RejectUnauthorized => return Err(MappingError::Unauthorized),
    };

    let logical = endpoint.apply_defaults(event, rules, nodes, event_bytes, &mut budget)?;
    let mut mapper = Mapper::new(
        endpoint,
        ancestor_constraints,
        event,
        budget,
        remap.as_deref(),
    )?;
    // Later mappings take precedence within each attribute namespace.
    mapper.map_environment()?;
    mapper.map_headers(context)?;
    mapper.map_body(&logical, rules)?;
    mapper.finish(selector.as_deref())
}

struct Mapper<'a> {
    endpoint: &'a CompiledEndpoint,
    ancestor_constraints: &'a [usize],
    event: &'a Value,
    budget: Budget,
    output: MappedLog,
    remaining: usize,
    attributes: usize,
    unmapped: Vec<Value>,
    remap: Option<&'a str>,
}

impl<'a> Mapper<'a> {
    fn new(
        endpoint: &'a CompiledEndpoint,
        ancestor_constraints: &'a [usize],
        event: &'a Value,
        budget: Budget,
        remap: Option<&'a str>,
    ) -> Result<Self, MappingError> {
        let mut mapper = Self {
            endpoint,
            ancestor_constraints,
            event,
            budget,
            output: MappedLog::default(),
            remaining: endpoint.limits.output_bytes,
            attributes: 0,
            unmapped: Vec::new(),
            remap,
        };
        mapper.reserve_output_bytes(json_size(&mapper.output, mapper.remaining)?)?;
        Ok(mapper)
    }

    fn map_environment(&mut self) -> Result<(), MappingError> {
        for (key, value) in &self.endpoint.env_resource_attrs {
            self.write_attribute(true, key, value)?;
        }
        Ok(())
    }

    fn map_headers(&mut self, context: &RequestLevelMappingContext) -> Result<(), MappingError> {
        for mapping in &self.endpoint.config.header_mappings {
            let header = &mapping.header;
            let Some(value) = context.headers.get(header) else {
                continue;
            };
            let replacement;
            let value = if header == "apikey"
                && let Some(remap) = self.remap
            {
                replacement = Value::String(remap.to_owned());
                &replacement
            } else {
                value
            };
            self.write_target(&mapping.target, value, std::slice::from_ref(header), None)?;
        }
        Ok(())
    }

    fn map_body(&mut self, logical: &Value, rules: &[CompiledRule]) -> Result<(), MappingError> {
        let (body, _) = self.map_value(logical, &mut Vec::new(), rules, false)?;
        self.output.body = body;
        let unmapped = &self.endpoint.config.unmapped;
        if unmapped.mode == UnmappedMode::Attribute && !self.unmapped.is_empty() {
            let paths = Value::Array(std::mem::take(&mut self.unmapped));
            self.write_attribute(false, &unmapped.attribute_key, &paths)?;
        }
        Ok(())
    }

    fn finish(self, selector: Option<&str>) -> Result<MappingOutcome, MappingError> {
        if let Some(name) = &self.output.event_name {
            self.endpoint.validate_emitted_name(name, selector)?;
            if self
                .endpoint
                .config
                .drop_events
                .iter()
                .any(|pattern| pattern_matches(pattern, name))
            {
                return Ok(MappingOutcome::Dropped(DropReason::EventName));
            }
        }
        // Guard the final representation, including structural overhead.
        _ = json_size(&self.output, self.endpoint.limits.output_bytes)?;
        Ok(MappingOutcome::Accepted(Box::new(self.output)))
    }
}

impl Mapper<'_> {
    pub fn reserve_output_bytes(&mut self, bytes: usize) -> Result<(), MappingError> {
        self.budget.charge(bytes)?;
        self.remaining = self
            .remaining
            .checked_sub(bytes)
            .ok_or(MappingError::Limit("output bytes"))?;
        Ok(())
    }

    pub fn write_attribute(
        &mut self,
        resource: bool,
        key: &str,
        value: &Value,
    ) -> Result<(), MappingError> {
        let exists = if resource {
            self.output.resource.contains_key(key)
        } else {
            self.output.attributes.contains_key(key)
        };
        if !exists {
            if self.attributes >= self.endpoint.limits.attributes {
                return Err(MappingError::Limit("attribute count"));
            }
            self.attributes += 1;
        }
        let bytes = json_size(value, self.remaining)? + json_size(&key, self.remaining)? + 2;
        self.reserve_output_bytes(bytes)?;
        let attributes = if resource {
            &mut self.output.resource
        } else {
            &mut self.output.attributes
        };
        _ = attributes.insert(key.to_owned(), value.clone());
        Ok(())
    }

    /// Map one value recursively, writing explicit targets directly to the staged log.
    ///
    /// The returned pair contains its unmapped body contribution and the retained
    /// original source used for filtered_item_size. These are independent of target writes.
    /// Mapped or dropped containers suppress unmapped descendants, but explicit child
    /// rules still run. A mapped container retains its whole original source once;
    /// a dropped container retains only descendants admitted by their own mappings.
    /// Defaults, coercion, truncation and remapping never change the retained source.
    fn map_value(
        &mut self,
        original: &Value,
        path: &mut Vec<String>,
        rules: &[CompiledRule],
        suppress_unmapped: bool,
    ) -> Result<(Option<Value>, Option<Value>), MappingError> {
        let suppress_unmapped = self.apply_ancestor_constraints(path, rules, suppress_unmapped)?;
        let replacement;
        let mut value = if let Some(remap) = self.remap.filter(|_| path.as_slice() == ["iKey"]) {
            replacement = Value::String(remap.to_owned());
            &replacement
        } else {
            original
        };
        let matched = self.find_matching_rule(path, rules)?;
        let validated;
        if let Some(compiled) = matched {
            let rule = &compiled.rule;
            validated = self.validate_field(value, rule)?;
            let Some(validated) = validated.as_ref() else {
                return Ok((None, None));
            };
            let consumed = rule.consumes_value();
            self.apply_rule_targets(compiled, validated, path)?;
            if consumed {
                if let Value::Object(map) = value {
                    _ = self.map_object_fields(map, path, rules, true)?;
                }
                let retained = self.clone_source_for_size_tracking(path)?;
                return Ok((None, retained));
            }
            if rule.drops_unmapped_descendants() {
                if let Value::Object(map) = value {
                    return self.map_object_fields(map, path, rules, true);
                }
                return Ok((None, None));
            }
            value = validated;
        }
        if let Value::Object(map) = value {
            return self.map_object_fields(map, path, rules, suppress_unmapped);
        }
        if suppress_unmapped {
            Ok((None, None))
        } else {
            self.handle_unmapped_value(value, path)
        }
    }

    fn apply_ancestor_constraints(
        &mut self,
        path: &[String],
        rules: &[CompiledRule],
        mut suppress_unmapped: bool,
    ) -> Result<bool, MappingError> {
        self.budget
            .charge(1 + path.iter().map(String::len).sum::<usize>())?;
        for (depth, _) in path.iter().flat_map(|key| key.split('.')).enumerate() {
            if depth >= self.endpoint.limits.depth {
                return Err(MappingError::Limit("field path depth"));
            }
        }
        // Flattened SDK keys must not bypass constraints on virtual parents.
        self.budget.charge(self.ancestor_constraints.len())?;
        for &index in self.ancestor_constraints {
            let container = &rules[index];
            let Some((child, prefix)) = container.ancestor_child(path, &mut self.budget)? else {
                continue;
            };
            let mut shadowed = false;
            for earlier in &rules[..index] {
                if earlier.matches(&prefix, &mut self.budget)? {
                    shadowed = true;
                    break;
                }
            }
            if shadowed {
                continue;
            }
            if let Some(keys) = &container.rule.allowed_keys
                && !allowed_child(keys, child, &mut self.budget)?
            {
                return Err(MappingError::Rejected(
                    "unlisted flattened child key".into(),
                ));
            }
            suppress_unmapped |= container.rule.drops_unmapped_descendants();
        }
        Ok(suppress_unmapped)
    }

    fn find_matching_rule<'a>(
        &mut self,
        path: &[String],
        rules: &'a [CompiledRule],
    ) -> Result<Option<&'a CompiledRule>, MappingError> {
        for rule in rules {
            if rule.matches(path, &mut self.budget)? {
                return Ok(Some(rule));
            }
        }
        Ok(None)
    }

    fn validate_field(
        &mut self,
        value: &Value,
        rule: &FieldRule,
    ) -> Result<Option<Value>, MappingError> {
        if let Some(keys) = &rule.allowed_keys {
            // Configuration validation cannot know this event's runtime type.
            let object = value
                .as_object()
                .ok_or_else(|| MappingError::Rejected("allowed_keys requires an object".into()))?;
            for key in object.keys() {
                if !allowed_child(keys, key, &mut self.budget)? {
                    return Err(MappingError::Rejected(format!("unlisted child key {key}")));
                }
            }
        }
        // Truncation must not change an identifier, including before an
        // additional target's transform gets to inspect the source.
        if rule
            .validate
            .as_ref()
            .and_then(|v| v.max_length)
            .is_some_and(|max| value.as_str().is_some_and(|raw| raw.len() > max))
        {
            self.budget.charge(rule.also.len() + 1)?;
            if rule
                .target
                .iter()
                .chain(rule.also.iter().map(|also| &also.target))
                .any(|target| matches!(target, MappingTarget::TraceId | MappingTarget::SpanId))
            {
                return Err(MappingError::Rejected(
                    "identifier field length limit".into(),
                ));
            }
        }
        validate_and_coerce(value, rule.validate.as_ref(), &mut self.budget)
    }

    fn apply_rule_targets(
        &mut self,
        compiled: &CompiledRule,
        value: &Value,
        path: &[String],
    ) -> Result<(), MappingError> {
        let rule = &compiled.rule;
        if let Some(target) = &rule.target {
            self.write_target(target, value, path, Some(compiled))?;
        }
        for also in &rule.also {
            let transformed = match &also.transform {
                Some(transform) => Cow::Owned(
                    transform_value(transform, value, self.remaining, &mut self.budget)?
                        .ok_or_else(|| {
                            MappingError::Rejected(format!(
                                "transform cannot be applied at {}",
                                path.join(".")
                            ))
                        })?,
                ),
                None => Cow::Borrowed(value),
            };
            self.write_target(&also.target, &transformed, path, Some(compiled))?;
        }
        Ok(())
    }

    /// Clone the original event value before defaults, coercion, truncation or remapping.
    /// Return None when size tracking is disabled or the source path does not exist,
    /// as with a newly injected default.
    fn clone_source_for_size_tracking(
        &mut self,
        path: &[String],
    ) -> Result<Option<Value>, MappingError> {
        if !self.endpoint.config.filtered_item_size {
            return Ok(None);
        }
        let mut value = self.event;
        for key in path {
            let Some(child) = value.get(key) else {
                return Ok(None);
            };
            value = child;
        }
        self.budget
            .charge(json_size(value, self.budget.remaining())?)?;
        Ok(Some(value.clone()))
    }

    fn map_object_fields(
        &mut self,
        map: &Map<String, Value>,
        path: &mut Vec<String>,
        rules: &[CompiledRule],
        suppress_unmapped: bool,
    ) -> Result<(Option<Value>, Option<Value>), MappingError> {
        let mut body = Map::new();
        let mut retained = Map::new();
        let mut entries: Vec<_> = map.iter().collect();
        entries.sort_by_key(|(key, _)| *key);
        for (key, value) in entries {
            path.push(key.clone());
            let (child_body, child_retained) =
                self.map_value(value, path, rules, suppress_unmapped)?;
            _ = path.pop();
            if !suppress_unmapped && let Some(value) = child_body {
                self.reserve_output_bytes(json_size(key, self.remaining)? + 3)?;
                _ = body.insert(key.clone(), value);
            }
            if let Some(value) = child_retained {
                _ = retained.insert(key.clone(), value);
            }
        }
        if path.is_empty() && self.endpoint.config.filtered_item_size {
            let size = json_size(&retained, self.budget.remaining())?;
            self.budget.charge(size)?;
            self.write_attribute(false, "filtered_item_size", &Value::from(size))?;
        }
        // Preserve empty source objects rather than treating them as absent.
        if map.is_empty() && !path.is_empty() && !suppress_unmapped {
            return self.handle_unmapped_value(&Value::Object(Map::new()), path);
        }
        Ok((
            (!body.is_empty()).then_some(Value::Object(body)),
            (!retained.is_empty()).then_some(Value::Object(retained)),
        ))
    }

    fn handle_unmapped_value(
        &mut self,
        value: &Value,
        path: &[String],
    ) -> Result<(Option<Value>, Option<Value>), MappingError> {
        match self.endpoint.config.unmapped.mode {
            UnmappedMode::Body => {
                self.reserve_output_bytes(json_size(value, self.remaining)?)?;
                Ok((
                    Some(value.clone()),
                    self.clone_source_for_size_tracking(path)?,
                ))
            }
            UnmappedMode::Attribute => {
                if self.unmapped.len() >= self.endpoint.limits.attributes {
                    return Err(MappingError::Limit("unmapped paths"));
                }
                let path = path.join(".");
                self.reserve_output_bytes(json_size(&path, self.remaining)? + 1)?;
                self.unmapped.push(Value::String(path));
                Ok((None, None))
            }
            UnmappedMode::Drop => Ok((None, None)),
        }
    }

    fn build_attribute_key(
        &mut self,
        key: Option<&str>,
        prefix: Option<&str>,
        path: &[String],
        rule: Option<&CompiledRule>,
    ) -> Result<String, MappingError> {
        let source;
        let destination = if let Some(key) = key {
            key
        } else {
            self.budget
                .charge(path.iter().map(|key| key.len() + 1).sum())?;
            let start = rule
                .and_then(|rule| rule.path.iter().position(|part| part == "*"))
                .unwrap_or(0);
            source = path
                .iter()
                .flat_map(|key| key.split('.'))
                .skip(start)
                .collect::<Vec<_>>()
                .join(".");
            &source
        };
        Ok(format!("{}{destination}", prefix.unwrap_or("")))
    }

    fn write_target(
        &mut self,
        target: &MappingTarget,
        value: &Value,
        path: &[String],
        rule: Option<&CompiledRule>,
    ) -> Result<(), MappingError> {
        self.budget.charge(1)?;
        match target {
            MappingTarget::Drop => {}
            MappingTarget::Attribute { key, prefix } | MappingTarget::Resource { key, prefix } => {
                let key =
                    self.build_attribute_key(key.as_deref(), prefix.as_deref(), path, rule)?;
                let encoded;
                let value = if value.is_object() || value.is_array() {
                    let size = json_size(value, self.remaining)?;
                    self.budget.charge(size)?;
                    encoded = Value::String(value.to_string());
                    &encoded
                } else {
                    value
                };
                self.write_attribute(
                    matches!(target, MappingTarget::Resource { .. }),
                    &key,
                    value,
                )?;
            }
            MappingTarget::EventName { .. } => {
                let name = event_name(
                    target,
                    value,
                    self.event,
                    &mut self.budget,
                    self.endpoint.limits,
                )?;
                self.reserve_output_bytes(json_size(&name, self.remaining)?)?;
                self.output.event_name = Some(name);
            }
            MappingTarget::Timestamp | MappingTarget::ObservedTimestamp => {
                if let Some(raw) = value.as_str() {
                    self.budget.charge(raw.len())?;
                }
                self.reserve_output_bytes(20)?;
                let time = parse_timestamp_nanos(value)?;
                if matches!(target, MappingTarget::Timestamp) {
                    self.output.time_unix_nano = Some(time);
                } else {
                    self.output.observed_time_unix_nano = Some(time);
                }
            }
            MappingTarget::TraceId => {
                if let Some(id) = hex_id(value)? {
                    self.reserve_output_bytes(65)?;
                    self.output.trace_id = Some(id);
                }
            }
            MappingTarget::SpanId => {
                if let Some(id) = hex_id(value)? {
                    self.reserve_output_bytes(33)?;
                    self.output.span_id = Some(id);
                }
            }
            MappingTarget::TraceFlags => {
                if let Some(raw) = value.as_str() {
                    self.budget.charge(raw.len())?;
                }
                self.reserve_output_bytes(10)?;
                let flags = value
                    .as_u64()
                    .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| MappingError::Rejected("invalid trace flags".into()))?;
                self.output.flags = Some(flags);
            }
            MappingTarget::Severity { map } => {
                if let Some(raw) = value.as_str() {
                    self.budget.charge(raw.len().saturating_mul(2))?;
                }
                let key = string_value(value)
                    .ok_or_else(|| MappingError::Rejected("severity requires a scalar".into()))?;
                let (number, text) = map
                    .get(&key)
                    .map_or((0, "UNSPECIFIED"), |e| (e.number, e.text.as_str()));
                self.reserve_output_bytes(json_size(&text, self.remaining)?)?;
                self.output.severity_number = Some(number);
                self.output.severity_text = Some(text.to_owned());
            }
            MappingTarget::Scope { field, split } => {
                let raw = value
                    .as_str()
                    .ok_or_else(|| MappingError::Rejected("scope requires a string".into()))?;
                self.reserve_output_bytes(json_size(&raw, self.remaining)?)?;
                match field {
                    ScopeField::Name => self.output.scope_name = Some(raw.to_owned()),
                    ScopeField::Version => self.output.scope_version = Some(raw.to_owned()),
                    ScopeField::NameVersion => {
                        let (name, version) = match split {
                            Some(ScopeSplit::LastChar(separator)) => {
                                raw.rsplit_once(separator.as_str()).unwrap_or((raw, ""))
                            }
                            Some(ScopeSplit::DashSemver) => split_dash_semver(raw),
                            None => split_dash_semver(raw),
                        };
                        self.output.scope_name = Some(name.to_owned());
                        self.output.scope_version = Some(version.to_owned());
                    }
                }
            }
        }
        Ok(())
    }
}

/// Render strings without JSON quotes, and numbers/booleans as their scalar text.
/// Null, arrays and objects have no supported string value here.
fn string_value(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Parse RFC 3339 into unsigned OTLP nanoseconds, rejecting negative or overflowing times.
fn parse_timestamp_nanos(value: &Value) -> Result<u64, MappingError> {
    value
        .as_str()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .and_then(|t| {
            u64::try_from(t.timestamp())
                .ok()?
                .checked_mul(1_000_000_000)?
                .checked_add(u64::from(t.timestamp_subsec_nanos()))
        })
        .ok_or_else(|| MappingError::Rejected("invalid or out-of-range RFC 3339 timestamp".into()))
}

fn transform_value(
    transform: &ValueTransform,
    value: &Value,
    limit: usize,
    budget: &mut Budget,
) -> Result<Option<Value>, MappingError> {
    budget.charge(json_size(value, budget.remaining())?)?;
    if let ValueTransform::Format { template } = transform {
        budget.charge(template.len().saturating_mul(2))?;
        let Some(raw) = string_value(value) else {
            return Ok(None);
        };
        let count = template.matches("{value}").count();
        let size = (template.len() - count * "{value}".len())
            .checked_add(
                count
                    .checked_mul(raw.len())
                    .ok_or(MappingError::Limit("transform bytes"))?,
            )
            .ok_or(MappingError::Limit("transform bytes"))?;
        if size > limit {
            return Err(MappingError::Limit("transform bytes"));
        }
        budget.charge(size)?;
    }
    if let ValueTransform::SplitTake { delimiter, .. } = transform {
        let Some(raw) = value.as_str() else {
            return Ok(None);
        };
        budget.charge(raw.len().saturating_mul(2).saturating_add(delimiter.len()))?;
        return Ok(transform.apply(value));
    }
    Ok(transform.apply(value))
}

fn allowed_child(keys: &[String], key: &str, budget: &mut Budget) -> Result<bool, MappingError> {
    budget.charge(key.len() + 1)?;
    let head = key.split('.').next();
    for allowed in keys {
        budget.charge(allowed.len().saturating_mul(2).saturating_add(1))?;
        if allowed == key || Some(allowed.as_str()) == head {
            return Ok(true);
        }
    }
    Ok(false)
}

fn hex_id<const N: usize>(value: &Value) -> Result<Option<[u8; N]>, MappingError> {
    let raw = value
        .as_str()
        .ok_or_else(|| MappingError::Rejected("identifier requires a string".into()))?;
    if raw.len() != N * 2 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(MappingError::Rejected(
            "invalid hexadecimal identifier".into(),
        ));
    }
    let mut id = [0; N];
    for (byte, pair) in id.iter_mut().zip(raw.as_bytes().as_chunks::<2>().0) {
        let hex = |b: u8| {
            if b.is_ascii_digit() {
                b - b'0'
            } else {
                b.to_ascii_lowercase() - b'a' + 10
            }
        };
        *byte = hex(pair[0]) * 16 + hex(pair[1]);
    }
    Ok(id.iter().any(|byte| *byte != 0).then_some(id))
}

impl RequestLevelMappingContext {
    pub fn instrumentation_key<'a>(&'a self, event: &'a Value) -> Option<&'a str> {
        event
            .get("iKey")
            .and_then(Value::as_str)
            .or_else(|| self.headers.get("apikey").and_then(Value::as_str))
    }

    /// Normalize decoded header names, rejecting duplicates before event processing.
    /// Cache their byte cost; every event still consumes its own work allowance.
    #[allow(unused)]
    pub fn new(
        headers: BTreeMap<String, String>,
        origin: Option<String>,
        limits: Limits,
    ) -> Result<Self, MappingError> {
        let mut budget = Budget::new(limits.work);
        let mut normalized = BTreeMap::new();
        for (mut key, value) in headers {
            budget.charge(key.len() + value.len() + 1)?;
            key.make_ascii_lowercase();
            if normalized.insert(key, Value::String(value)).is_some() {
                return Err(MappingError::Rejected(
                    "duplicate case-insensitive header".into(),
                ));
            }
        }
        if let Some(origin) = &origin {
            budget.charge(origin.len())?;
        }
        Ok(Self {
            headers: normalized,
            origin,
            work: limits.work - budget.remaining(),
        })
    }
}

fn check_ikey(
    compiled_endpoint: &CompiledEndpoint,
    event: &Value,
    context: &RequestLevelMappingContext,
    selector: Option<&str>,
    budget: &mut Budget,
) -> Result<FilterVerdict, MappingError> {
    let Some(validator) = &compiled_endpoint.ikey_validator else {
        return Ok(FilterVerdict::Accept);
    };
    budget.charge(validator.comparison_work())?;
    Ok(validator.check(
        context.instrumentation_key(event),
        selector,
        context.origin.as_deref(),
    ))
}

fn base_event_name(
    compiled_endpoint: &CompiledEndpoint,
    event: &Value,
    budget: &mut Budget,
) -> Result<Option<String>, MappingError> {
    for rule in &compiled_endpoint.rules {
        if let Some(target @ MappingTarget::EventName { .. }) = &rule.rule.target
            && let Some(value) = resolve(event, &rule.path, budget)?
            && let Some(value) =
                validate_and_coerce(value, rule.rule.validate.as_ref(), budget)?
        {
            return event_name(target, &value, event, budget, compiled_endpoint.limits).map(Some);
        }
    }
    Ok(None)
}

fn event_name(
    target: &MappingTarget,
    value: &Value,
    event: &Value,
    budget: &mut Budget,
    limits: Limits,
) -> Result<String, MappingError> {
    let MappingTarget::EventName {
        prefix,
        split_last,
        strip_segment,
    } = target
    else {
        return Err(MappingError::Config("event-name selector target".into()));
    };
    let raw = value
        .as_str()
        .ok_or_else(|| MappingError::Rejected("event name requires a string".into()))?;
    budget.charge(raw.len())?;
    let mut name = raw.to_owned();
    if let Some(strip) = strip_segment {
        let match_path = strip
            .match_field()
            .map(|p| p.split('.').map(str::to_owned).collect::<Vec<_>>());
        let field = match &match_path {
            Some(path) => resolve(event, path, budget)?.and_then(Value::as_str),
            None => None,
        };
        let mut offset = 0;
        for (index, segment) in raw.split('.').enumerate() {
            if index == strip.index() {
                let end = offset + segment.len();
                if strip.matches_segment(segment, field) {
                    name = if end < raw.len() {
                        format!("{}{}", &raw[..offset], &raw[end + 1..])
                    } else {
                        raw[..offset.saturating_sub(1)].to_owned()
                    };
                }
                break;
            }
            offset += segment.len() + 1;
        }
    }
    if let Some(separator) = split_last
        && let Some((_, tail)) = name.rsplit_once(separator.as_str())
    {
        name = tail.to_owned();
    }
    let prefix = prefix.as_deref().unwrap_or("");
    if prefix.len().saturating_add(name.len()) > limits.output_bytes {
        return Err(MappingError::Limit("event-name bytes"));
    }
    Ok(format!("{prefix}{name}"))
}

fn validate_and_coerce(
    value: &Value,
    validation: Option<&Validation>,
    budget: &mut Budget,
) -> Result<Option<Value>, MappingError> {
    let Some(validation) = validation else {
        budget.charge(json_size(value, budget.remaining())?)?;
        return Ok(Some(value.clone()));
    };
    let failure = || match validation.on_validation_failure {
        ValidationFailure::Skip => Ok(None),
        ValidationFailure::Reject => Err(MappingError::Rejected("field type validation".into())),
    };
    let converted = match validation.expected_type {
        Some(ExpectedType::String) if !value.is_string() => return failure(),
        Some(ExpectedType::Integer) => match value
            .as_i64()
            .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
        {
            Some(n) => Value::from(n),
            None => return failure(),
        },
        Some(ExpectedType::Float) if value.is_number() => value.clone(),
        Some(ExpectedType::Float) => match value
            .as_f64()
            .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
            .and_then(serde_json::Number::from_f64)
        {
            Some(n) => Value::Number(n),
            None => return failure(),
        },
        Some(ExpectedType::Boolean) if !value.is_boolean() => return failure(),
        Some(ExpectedType::StringCoerce) if !value.is_string() => {
            let size = json_size(value, budget.remaining())?;
            budget.charge(size)?;
            Value::String(value.to_string())
        }
        _ => {
            budget.charge(json_size(value, budget.remaining())?)?;
            value.clone()
        }
    };
    if let (Some(max), Value::String(s)) = (validation.max_length, &converted)
        && s.len() > max
    {
        return match validation.on_length_exceeded {
            LengthExceeded::Reject => Err(MappingError::Rejected("field length limit".into())),
            LengthExceeded::Truncate => {
                let mut end = max;
                while !s.is_char_boundary(end) {
                    end -= 1;
                }
                Ok(Some(Value::String(s[..end].to_owned())))
            }
        };
    }
    Ok(Some(converted))
}

#[cfg(test)]
#[path = "map_event/tests.rs"]
mod additional_tests;
