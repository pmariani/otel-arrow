// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//! Compile endpoint settings, mapping rules and admission policies within a shared work budget.

use crate::receivers::microsoft_json_receiver::shared::{pattern_matches, resolve};

use super::data_limits::{Budget, Limits, inspect_json, json_size};
use super::error::MappingError;
use super::ikey_filter::IkeyValidator;

use super::endpoint_config::{EndpointConfig, MappingTarget, FieldRule, OnMissing, ValueTransform, EventAction, EventOverride, EventNameValidation, ScopeField, ScopeSplit};

use serde_json::{Map, Value};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug)]
pub(crate) struct CompiledEndpoint {
    pub config: EndpointConfig,
    pub rules: Vec<CompiledRule>,
    pub ancestor_constraints: Vec<usize>,
    pub overrides: Vec<CompiledOverride>,
    pub ikey_validator: Option<IkeyValidator>,
    pub env_resource_attrs: BTreeMap<String, Value>,
    pub event_pattern_work: usize,
    pub limits: Limits,
}

#[derive(Debug)]
pub (crate) struct CompiledOverride {
    pub pattern: String,
    pub action: EventAction,
    pub rules: Vec<CompiledRule>,
    pub ancestor_constraints: Vec<usize>,
}

#[derive(Debug, Clone)]
pub(crate) struct CompiledRule {
    pub path: Vec<String>,
    pub rule: FieldRule,
    pub allocation_work: usize,
}



// Conservative work units per DP state, in addition to compared string bytes:
// state resets, transition checks, result writes and boundary merging.
const SELECTOR_STATE_WORK: usize = 4;


/// Index rules whose allow-list or drop policy also constrains flattened children.
/// Preserve declaration order so the mapper can apply first-match precedence.
fn compile_ancestor_constraint_indices(
    rules: &[CompiledRule],
    budget: &mut Budget,
) -> Result<Vec<usize>, MappingError> {
    budget.charge(rules.len())?;
    Ok(rules
        .iter()
        .enumerate()
        .filter_map(|(index, rule)| rule.rule.constrains_descendants().then_some(index))
        .collect())
}

fn validate_event_name_rules(
    rules: &[CompiledRule],
    budget: &mut Budget,
) -> Result<(), MappingError> {
    let mut names = 0;
    for (index, rule) in rules.iter().enumerate() {
        if rule
            .rule
            .also
            .iter()
            .any(|also| also.target.is_event_name())
        {
            return Err(MappingError::Config(
                "event_name must be a primary target, not an additional target".into(),
            ));
        }
        if rule
            .rule
            .target
            .as_ref()
            .is_some_and(MappingTarget::is_event_name)
        {
            names += 1;
            if names > 1 || rule.path.iter().any(|segment| segment == "*") {
                return Err(MappingError::Config(
                    "each mapping requires at most one exact event_name target".into(),
                ));
            }
            for earlier in &rules[..index] {
                if selector_overlap(&earlier.path, &rule.path, budget)? {
                    return Err(MappingError::Config(
                        "event_name target must precede overlapping field rules".into(),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_container_rules(
    rules: &[CompiledRule],
    budget: &mut Budget,
) -> Result<(), MappingError> {
    for (index, parent) in rules.iter().enumerate() {
        budget.charge(1)?;
        if !parent.rule.coerces_unmapped_value() {
            continue;
        }
        budget.charge(parent.path.iter().map(|part| part.len() + 1).sum())?;
        let mut descendants = parent.path.clone();
        descendants.push("*".into());
        for (child_index, child) in rules.iter().enumerate() {
            budget.charge(1)?;
            if child_index != index && selector_overlap(&descendants, &child.path, budget)? {
                return Err(MappingError::Config(format!(
                    "targetless string_coerce rule `{}` overlaps descendant rule `{}`",
                    parent.path.join("."),
                    child.path.join(".")
                )));
            }
        }
    }
    Ok(())
}

/// Check whether two configured selectors could match the same source field,
/// including a wildcard consuming several segments inside one literal dotted key.
fn selector_overlap(
    pattern: &[String],
    path: &[String],
    budget: &mut Budget,
) -> Result<bool, MappingError> {
    let bytes = pattern.iter().chain(path).map(String::len).sum::<usize>();
    budget.charge(
        bytes
            .saturating_add(SELECTOR_STATE_WORK)
            .saturating_mul(pattern.len() + 1)
            .saturating_mul(path.len() + 1),
    )?;
    let mut current = vec![false; path.len() + 1];
    let mut next = current.clone();
    current[0] = true;
    for expected in pattern {
        next.fill(false);
        for (index, part) in path.iter().enumerate() {
            // Either selector's wildcard can cover several literal dotted
            // segments. Each wildcard must consume at least one segment.
            next[index + 1] = match (expected.as_str(), part.as_str()) {
                ("*", "*") => current[index] || next[index] || current[index + 1],
                ("*", _) => current[index] || next[index],
                (_, "*") => current[index] || current[index + 1],
                _ => current[index] && expected == part,
            };
        }
        std::mem::swap(&mut current, &mut next);
    }
    Ok(current[path.len()])
}

fn validate_pattern(pattern: &str) -> Result<(), MappingError> {
    if pattern.is_empty() || pattern.strip_suffix('*').unwrap_or(pattern).contains('*') {
        return Err(MappingError::Config(format!(
            "invalid event pattern `{pattern}`"
        )));
    }
    Ok(())
}

fn compile_field_rules(
    source: &[FieldRule],
    limits: Limits,
    budget: &mut Budget,
) -> Result<Vec<CompiledRule>, MappingError> {
    fn compile_nested_rules(
        source: &[FieldRule],
        prefix: &[String],
        result: &mut Vec<CompiledRule>,
        limits: Limits,
        budget: &mut Budget,
    ) -> Result<(), MappingError> {
        for rule in source {
            if rule.target.is_none()
                && rule.children.as_ref().is_none_or(Vec::is_empty)
                && rule.validate.is_none()
                && rule.allowed_keys.is_none()
                && rule.required.is_none()
                && rule.also.is_empty()
            {
                return Err(MappingError::Config(
                    "targetless leaf rules require validation or mapping metadata".into(),
                ));
            }
            let before = budget.remaining();
            budget.charge(rule.path.len() + 1)?;
            if result.len() >= limits.rules {
                return Err(MappingError::Limit("compiled rules"));
            }
            let mut path = prefix.to_vec();
            for part in rule.path.split('.') {
                if part.is_empty() || (part.contains('*') && part != "*") {
                    return Err(MappingError::Config(format!(
                        "invalid field path `{}`",
                        rule.path
                    )));
                }
                if path.len() >= limits.depth {
                    return Err(MappingError::Limit("rule depth"));
                }
                path.push(part.to_owned());
            }
            if path.len() > limits.depth {
                return Err(MappingError::Limit("rule depth"));
            }
            budget.charge(path.iter().map(String::len).sum::<usize>())?;
            if let Some(required) = &rule.required {
                if path.iter().any(|p| p == "*") {
                    return Err(MappingError::Config(
                        "required wildcard paths are ambiguous".into(),
                    ));
                }
                if matches!(required.on_missing, OnMissing::Default)
                    && required.default_value.is_none()
                {
                    return Err(MappingError::Config(
                        "required default action needs default_value".into(),
                    ));
                }
                if let Some(value) = &required.default_value {
                    _ = inspect_json(value, limits, budget)?;
                }
            }
            if let Some(target) = &rule.target {
                validate_target(target, budget)?;
            }
            if let Some(keys) = &rule.allowed_keys {
                for key in keys {
                    budget.charge(key.len() + 1)?;
                }
            }
            budget.charge(rule.also.len())?;
            for also in &rule.also {
                validate_target(&also.target, budget)?;
                if let Some(transform) = &also.transform {
                    match transform {
                        ValueTransform::SplitTake { delimiter, .. } if delimiter.is_empty() => {
                            return Err(MappingError::Config(
                                "split delimiter must not be empty".into(),
                            ));
                        }
                        ValueTransform::Format { template } => budget.charge(template.len())?,
                        ValueTransform::SplitTake { delimiter, .. } => {
                            budget.charge(delimiter.len())?
                        }
                        _ => {}
                    }
                }
            }
            let flat = FieldRule {
                path: rule.path.clone(),
                target: rule.target.clone(),
                validate: rule.validate.clone(),
                allowed_keys: rule.allowed_keys.clone(),
                required: rule.required.clone(),
                also: rule.also.clone(),
                children: None,
            };
            result.push(CompiledRule {
                path: path.clone(),
                rule: flat,
                allocation_work: before - budget.remaining(),
            });
            if let Some(children) = &rule.children {
                compile_nested_rules(children, &path, result, limits, budget)?;
            }
        }
        Ok(())
    }
    let mut result = Vec::new();
    compile_nested_rules(source, &[], &mut result, limits, budget)?;
    Ok(result)
}

impl CompiledEndpoint {
    /// Compile one endpoint's base/override rules, policies and protocol settings.
    /// The environment resolver is injected so tests never mutate process state.
    /// External iKey filter files are loaded synchronously when configured.
    pub fn compile(
        config: &EndpointConfig,
        config_dir: Option<&Path>,
        environment: &impl Fn(&str) -> Result<String, std::env::VarError>,
    ) -> Result<Self, MappingError> {
        Self::with_limits(config, config_dir, environment, Limits::default())
    }

    pub fn with_limits(
        config: &EndpointConfig,
        config_dir: Option<&Path>,
        environment: &impl Fn(&str) -> Result<String, std::env::VarError>,
        limits: Limits,
    ) -> Result<Self, MappingError> {
        limits.validate()?;
        config.validate()?;

        let mut budget = Budget::new(limits.work);
        let rules = compile_field_rules(&config.rules, limits, &mut budget)?;
        validate_event_name_rules(&rules, &mut budget)?;
        validate_container_rules(&rules, &mut budget)?;
        let overrides = compile_overrides(&config, &rules, limits, &mut budget)?;
        let event_pattern_work = event_pattern_work(config, &overrides)?;
        validate_header_mappings(config, &mut budget)?;
        let ikey_validator = config.compile_ikey_validator(config_dir, &mut budget)?;
        let env_resource_attrs = config.resolve_environment_attributes(environment, &mut budget)?;
        let config = config.clone().normalize_http_settings()?;
        let ancestor_constraints = compile_ancestor_constraint_indices(&rules, &mut budget)?;
        Ok(Self {
            config,
            rules,
            ancestor_constraints,
            overrides,
            ikey_validator,
            env_resource_attrs,
            event_pattern_work,
            limits,
        })
    }

    pub fn inspect_event(
        &self,
        event: &Value,
        budget: &mut Budget,
    ) -> Result<(usize, usize), MappingError> {
        let nodes = inspect_json(event, self.limits, budget)?;
        if !event.is_object() {
            return Err(MappingError::Rejected("expected a JSON object".into()));
        }
        let event_limit = self
            .config
            .max_event_size
            .unwrap_or(usize::MAX)
            .min(budget.remaining());
        let event_bytes = json_size(event, event_limit)?;
        budget.charge(event_bytes)?;
        Ok((nodes, event_bytes))
    }

    pub fn select_override(
        &self,
        selector: Option<&str>,
        budget: &mut Budget,
    ) -> Result<Option<&CompiledOverride>, MappingError> {
        budget.charge(self.event_pattern_work)?;
        Ok(selector.and_then(|name| {
            self.overrides
                .iter()
                .find(|entry| pattern_matches(&entry.pattern, name))
        }))
    }


    /// Inject defaults before mapping so nested defaults follow the same field policies.
    pub fn apply_defaults<'a>(
        &self,
        event: &'a Value,
        rules: &[CompiledRule],
        mut nodes: usize,
        event_bytes: usize,
        budget: &mut Budget,
    ) -> Result<Cow<'a, Value>, MappingError> {
        let mut logical = Cow::Borrowed(event);
        for rule in rules {
            let Some(required) = &rule.rule.required else {
                continue;
            };
            if resolve(&logical, &rule.path, budget)?.is_some() {
                continue;
            }
            let default = required.default_for_missing(&rule.path)?;
            budget.charge(json_size(default, self.limits.output_bytes)?)?;
            if matches!(logical, Cow::Borrowed(_)) {
                budget.charge(event_bytes)?;
            }
            insert_default(
                logical.to_mut(),
                &rule.path,
                default,
                self.limits,
                budget,
                &mut nodes,
                1,
            )?;
        }
        Ok(logical)
    }

    pub fn validate_emitted_name(
        &self,
        name: &str,
        selector: Option<&str>,
    ) -> Result<(), MappingError> {
        validate_name(name, &self.config.event_name_validation)?;
        // Defaults, overrides or duplicate dotted/nested representations must
        // not emit a name different from the one used for admission policy.
        if (!self.overrides.is_empty() || self.ikey_validator.is_some()) && selector != Some(name) {
            return Err(MappingError::Rejected(
                "mapped event name differs from the policy-selected event name".into(),
            ));
        }
        Ok(())
    }
}

fn compile_overrides(
    config: &EndpointConfig,
    base: &[CompiledRule],
    limits: Limits,
    budget: &mut Budget,
) -> Result<Vec<CompiledOverride>, MappingError> {
    let mut overrides = Vec::new();
    let mut remaining_rules = limits.rules - base.len();
    let mut entries: Vec<_> = config.event_overrides.iter().collect();
    entries.sort_by_key(|(pattern, _)| *pattern);
    for (pattern, entry) in entries {
        let compiled =
            CompiledOverride::compile(pattern, entry, base, remaining_rules, limits, budget)?;
        remaining_rules -= compiled.rules.len();
        overrides.push(compiled);
    }
    overrides.sort_by(CompiledOverride::compare_precedence);
    Ok(overrides)
}

fn event_pattern_work(
    config: &EndpointConfig,
    overrides: &[CompiledOverride],
) -> Result<usize, MappingError> {
    for pattern in &config.drop_events {
        validate_pattern(pattern)?;
    }
    Ok(overrides
        .iter()
        .map(|entry| entry.pattern.as_str())
        .chain(config.drop_events.iter().map(String::as_str))
        .fold(0usize, |work, pattern| {
            work.saturating_add(pattern.len()).saturating_add(1)
        }))
}

fn validate_header_mappings(endpoint_config: &EndpointConfig, budget: &mut Budget) -> Result<(), MappingError> {
    for mapping in &endpoint_config.header_mappings {
        mapping.validate()?;
        validate_target(&mapping.target, budget)?;
    }
    Ok(())
}


fn validate_target(
    target: &MappingTarget,
    budget: &mut Budget,
) -> Result<(), MappingError> {
    match target {
        MappingTarget::EventName {
            prefix,
            split_last,
            strip_segment,
        } => {
            if let Some(prefix) = prefix {
                budget.charge(prefix.len())?;
            }
            if split_last.as_deref() == Some("") {
                return Err(MappingError::Config(
                    "event-name split delimiter must not be empty".into(),
                ));
            }
            if let Some(separator) = split_last {
                budget.charge(separator.len())?;
            }
            if let Some(path) = strip_segment.as_ref().and_then(|strip| strip.match_field()) {
                budget.charge(path.len())?;
            }
            if let Some(strip) = strip_segment
                && let Some(path) = strip.match_field()
                && (path.is_empty() || path.split('.').any(|p| p.is_empty() || p.contains('*')))
            {
                return Err(MappingError::Config(
                    "strip_segment needs an exact match_field path".into(),
                ));
            }
        }
        MappingTarget::Attribute { key, prefix } | MappingTarget::Resource { key, prefix } => {
            if key.as_deref() == Some("") {
                return Err(MappingError::Config(
                    "attribute key must not be empty".into(),
                ));
            }
            if let Some(key) = key {
                budget.charge(key.len())?;
            }
            if let Some(prefix) = prefix {
                budget.charge(prefix.len())?;
            }
        }
        MappingTarget::Scope {
            split: Some(_),
            field: ScopeField::Name | ScopeField::Version,
        } => {
            return Err(MappingError::Config(
                "scope split requires name_version".into(),
            ));
        }
        MappingTarget::Scope {
            split: Some(ScopeSplit::LastChar(delimiter)),
            ..
        } if delimiter.is_empty() => {
            return Err(MappingError::Config(
                "scope split delimiter must not be empty".into(),
            ));
        }
        MappingTarget::Scope {
            split: Some(ScopeSplit::LastChar(delimiter)),
            ..
        } => budget.charge(delimiter.len())?,
        MappingTarget::Severity { map } => {
            for (key, entry) in map {
                budget.charge(key.len() + entry.text.len() + 1)?;
                if !(0..=24).contains(&entry.number) {
                    return Err(MappingError::Config(
                        "severity numbers must be in 0..=24".into(),
                    ));
                }
            }
        }
        _ => {}
    }
    Ok(())
}


fn validate_name(name: &str, validation: &EventNameValidation) -> Result<(), MappingError> {
    let valid = match validation {
        EventNameValidation::None => true,
        EventNameValidation::PrintableAscii => {
            !name.is_empty() && name.bytes().all(|b| (b'!'..=b'~').contains(&b))
        }
        EventNameValidation::OtelSemconv => {
            name.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
                && name
                    .bytes()
                    .last()
                    .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_')
                && !name
                    .as_bytes()
                    .windows(2)
                    .any(|p| b"._".contains(&p[0]) && b"._".contains(&p[1]))
        }
    };
    if valid {
        Ok(())
    } else {
        Err(MappingError::Rejected("invalid final event name".into()))
    }
}

fn insert_default(
    value: &mut Value,
    path: &[String],
    default: &Value,
    limits: Limits,
    budget: &mut Budget,
    nodes: &mut usize,
    depth: usize,
) -> Result<(), MappingError> {
    if path.is_empty() {
        return Err(MappingError::Config("empty default path".into()));
    }
    let map = value
        .as_object_mut()
        .ok_or_else(|| MappingError::Rejected("default field has a non-object parent".into()))?;
    if path.len() == 1 {
        budget.charge(path[0].len() + 1)?;
        let added = inspect_json(
            default,
            Limits {
                nodes: limits.nodes.saturating_sub(*nodes),
                depth: limits.depth.saturating_sub(depth),
                ..limits
            },
            budget,
        )?;
        *nodes += added;
        _ = map.insert(path[0].clone(), default.clone());
        return Ok(());
    }
    // Honor dotted literal parent keys using the same precedence as lookup.
    let mut length = 1;
    for candidate in (1..path.len()).rev() {
        budget.charge(path[..candidate].iter().map(|part| part.len() + 1).sum())?;
        if map.contains_key(&path[..candidate].join(".")) {
            length = candidate;
            break;
        }
    }
    budget.charge(path[..length].iter().map(|part| part.len() + 1).sum())?;
    let key = path[..length].join(".");
    let child = match map.entry(key) {
        serde_json::map::Entry::Occupied(entry) => entry.into_mut(),
        serde_json::map::Entry::Vacant(entry) => {
            if depth >= limits.depth {
                return Err(MappingError::Limit("nesting depth"));
            }
            if *nodes >= limits.nodes {
                return Err(MappingError::Limit("value nodes"));
            }
            budget.charge(1)?;
            *nodes += 1;
            entry.insert(Value::Object(Map::new()))
        }
    };
    insert_default(
        child,
        &path[length..],
        default,
        limits,
        budget,
        nodes,
        depth + 1,
    )
}

impl CompiledOverride {
    pub(super) fn compile(
        pattern: &str,
        entry: &EventOverride,
        base: &[CompiledRule],
        remaining_rules: usize,
        limits: Limits,
        budget: &mut Budget,
    ) -> Result<Self, MappingError> {
        validate_pattern(pattern)?;
        budget.charge(pattern.len())?;
        let additions = compile_field_rules(&entry.rules, limits, budget)?;
        let inherited = if entry.inherit_rules { base } else { &[] };
        let rules = Self::merge_rules(inherited, additions, remaining_rules, budget)?;
        validate_event_name_rules(&rules, budget)?;
        validate_container_rules(&rules, budget)?;
        let ancestor_constraints = compile_ancestor_constraint_indices(&rules, budget)?;
        Ok(Self {
            pattern: pattern.to_owned(),
            action: entry.action.clone(),
            rules,
            ancestor_constraints,
        })
    }

    fn merge_rules(
        inherited: &[CompiledRule],
        additions: Vec<CompiledRule>,
        remaining_rules: usize,
        budget: &mut Budget,
    ) -> Result<Vec<CompiledRule>, MappingError> {
        if inherited.len() > remaining_rules {
            return Err(MappingError::Limit("compiled rules"));
        }
        for rule in inherited {
            budget.charge(rule.allocation_work)?;
        }
        let mut merged = inherited.to_vec();
        for addition in additions {
            if let Some(existing) = addition.find_same_path(&mut merged, budget)? {
                existing.apply_override(addition);
            } else {
                if merged.len() >= remaining_rules {
                    return Err(MappingError::Limit("compiled rules"));
                }
                merged.push(addition);
            }
        }
        Ok(merged)
    }

    /// Exact overrides precede globs; overlapping globs use the longest prefix.
    pub(super) fn compare_precedence(&self, other: &Self) -> std::cmp::Ordering {
        self.pattern
            .ends_with('*')
            .cmp(&other.pattern.ends_with('*'))
            .then_with(|| other.pattern.len().cmp(&self.pattern.len()))
            .then_with(|| self.pattern.cmp(&other.pattern))
    }
}

impl CompiledRule {

     fn find_same_path<'a>(
        &self,
        rules: &'a mut [Self],
        budget: &mut Budget,
    ) -> Result<Option<&'a mut Self>, MappingError> {
        let path_work = self.path.iter().map(String::len).sum::<usize>() + self.path.len();
        for candidate in rules {
            budget.charge(
                path_work
                    + candidate.path.iter().map(String::len).sum::<usize>()
                    + candidate.path.len()
                    + 1,
            )?;
            if candidate.path == self.path {
                return Ok(Some(candidate));
            }
        }
        Ok(None)
    }

    fn apply_override(&mut self, mut addition: Self) {
        if addition.rule.target.is_some() {
            if addition.rule.required.is_none() {
                addition.rule.required = self.rule.required.take();
            }
            *self = addition;
            return;
        }

        // A targetless override only overlays explicitly supplied metadata.
        let overlay = addition.rule;
        if overlay.required.is_some() {
            self.rule.required = overlay.required;
        }
        if overlay.allowed_keys.is_some() {
            self.rule.allowed_keys = overlay.allowed_keys;
        }
        if overlay.validate.is_some() {
            self.rule.validate = overlay.validate;
        }
        if !overlay.also.is_empty() {
            self.rule.also = overlay.also;
        }
    }

    /// Find the immediate child below a matching actual or virtual ancestor.
    ///
    /// Returns the child key and the matched parent prefix, preserving actual
    /// object-key boundaries for precedence checks. For `groups.*.parent`,
    /// `["groups", "foo.bar", "parent.bad"]` yields `bad` below
    /// `["groups", "foo.bar", "parent"]`. A matching field itself is not a child.
    pub fn ancestor_child<'a>(
        &self,
        path: &'a [String],
        budget: &mut Budget,
    ) -> Result<Option<(&'a str, Vec<String>)>, MappingError> {
        budget.charge(path.iter().map(|key| key.len() + 1).sum::<usize>() + 1)?;
        let root_mismatch = self.path.first().is_some_and(|first| {
            first != "*"
                && path.first().and_then(|key| key.split('.').next()) != Some(first.as_str())
        });
        if root_mismatch {
            return Ok(None);
        }
        let source_segments = path.iter().map(|key| key.split('.').count()).sum::<usize>();
        if source_segments <= self.path.len() || self.matches(path, budget)? {
            return Ok(None);
        }
        let mut preceding_parts = 0;
        for (index, key) in path.iter().enumerate() {
            budget.charge(key.len() + 1)?;
            // Prefer a whole literal key before interpreting its dots as
            // virtual boundaries, just as the matcher does for wildcards.
            for end in std::iter::once(key.len()).chain(
                key.char_indices()
                    .rev()
                    .filter_map(|(offset, ch)| (ch == '.').then_some(offset)),
            ) {
                budget.charge(end + 1)?;
                if preceding_parts + key[..end].split('.').count() < self.path.len() {
                    continue;
                }
                let child = if end == key.len() {
                    path.get(index + 1).map(String::as_str)
                } else {
                    Some(&key[end + 1..])
                };
                let Some(child) = child else { continue };
                budget
                    .charge(path[..index].iter().map(|s| s.len() + 1).sum::<usize>() + end + 1)?;
                let mut prefix = path[..index].to_vec();
                prefix.push(key[..end].to_owned());
                if self.matches(&prefix, budget)? {
                    return Ok(Some((child, prefix)));
                }
            }
            preceding_parts += key.split('.').count();
        }
        Ok(None)
    }

    /// Match a complete source path whose entries are actual object keys.
    ///
    /// Exact segments may cross dotted-key boundaries; a wildcard can consume
    /// the remainder of one literal key. Thus `tags.*` matches
    /// `["tags", "ai.user.id"]`, without matching two separate nested keys.
    /// `current[i]` tracks matched pattern prefixes; `boundary` retains wildcard
    /// matches until the actual object key ends. Work is charged before DP allocation.
    pub fn matches(&self, path: &[String], budget: &mut Budget) -> Result<bool, MappingError> {
        let pattern_bytes = self.path.iter().map(String::len).sum::<usize>();
        budget.charge(pattern_bytes + path.iter().map(String::len).sum::<usize>() + 1)?;
        let parts = path.iter().map(|key| key.split('.').count()).sum::<usize>();
        // Account for every DP row, string comparison and boundary pass before
        // allocating scratch buffers or entering the multiplicative loop.
        let row_work = pattern_bytes.saturating_add(SELECTOR_STATE_WORK * (self.path.len() + 1));
        budget
            .charge(row_work.saturating_mul(parts.saturating_add(path.len()).saturating_add(1)))?;
        let mut current = vec![false; self.path.len() + 1];
        let mut next = current.clone();
        let mut boundary = current.clone();
        current[0] = true;
        for key in path {
            boundary.fill(false);
            for part in key.split('.') {
                next.fill(false);
                for (index, expected) in self.path.iter().enumerate() {
                    if current[index] {
                        if expected == "*" {
                            // A wildcard also captures the remainder of a literal key.
                            boundary[index + 1] = true;
                            next[index + 1] = true;
                        } else if expected == part {
                            next[index + 1] = true;
                        }
                    }
                }
                std::mem::swap(&mut current, &mut next);
            }
            for (matched, end) in current.iter_mut().zip(&boundary) {
                *matched |= end;
            }
        }
        Ok(current[self.path.len()])
    }
}


#[cfg(test)]
#[path = "endpoint_compilation/tests.rs"]
mod additional_tests;
