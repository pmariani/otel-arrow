// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

use super::super::config::{self, Config};
use super::super::data_limits::{
    Budget, Limits, json_size,
};
use super::super::error::MappingError;
use super::super::startup::load_endpoints;
use serde_json::{Value, json};
use std::collections::BTreeMap;

use super::super::endpoint_config::{ValueTransform, EndpointConfig};

use super::*;

use super::super::map_event::*;

fn no_environment(_: &str) -> Result<String, std::env::VarError> {
    Err(std::env::VarError::NotPresent)
}

/// Scenario: targetless string coercion overlaps nested, dotted or wildcard descendant rules in either declaration order.
/// Guarantees: compilation rejects parents that would serialize dropped children or bypass child attribute mappings.
#[test]
fn targetless_string_coerce_rejects_descendant_rules() {
    for target in [
        json!({"kind": "drop"}),
        json!({"kind": "attribute", "key": "visible"}),
    ] {
        let config = serde_json::from_value(json!({
            "rules": [{
                "path": "data",
                "validate": {"expected_type": "string_coerce"},
                "children": [{"path": "secret", "target": target}]
            }]
        }))
        .expect("nested config");
        assert!(matches!(
            CompiledEndpoint::compile(&config, None, &no_environment),
            Err(MappingError::Config(message)) if message.contains("targetless string_coerce")
        ));

        for (parent, child) in [
            ("data", "data.secret"),
            ("data", "data.*"),
            ("groups.*", "groups.*.secret"),
            ("groups.*", "groups.app.secret"),
            ("data.*", "*.secret"),
            ("*.data", "groups.*.secret"),
        ] {
            let parent = json!({
                "path": parent, "validate": {"expected_type": "string_coerce"}
            });
            let child = json!({"path": child, "target": target});
            for rules in [json!([parent, child]), json!([child, parent])] {
                let config = serde_json::from_value(json!({"rules": rules})).expect("config");
                assert!(matches!(
                    CompiledEndpoint::compile(&config, None, &no_environment),
                    Err(MappingError::Config(message)) if message.contains("targetless string_coerce")
                ));
            }
        }
    }
}

/// Scenario: overrides introduce coercion, descendants or validation overlays alongside inherited rules.
/// Guarantees: both inherited and standalone override mappings reject ambiguous targetless container coercion.
#[test]
fn targetless_string_coerce_rejects_ambiguous_overrides() {
    let parent = json!({"path": "data", "validate": {"expected_type": "string_coerce"}});
    let child = json!({"path": "data.secret", "target": {"kind": "drop"}});
    for config in [
        json!({
            "rules": [parent],
            "event_overrides": {"E": {"rules": [child]}}
        }),
        json!({
            "rules": [child],
            "event_overrides": {"E": {"rules": [parent]}}
        }),
        json!({
            "rules": [{"path": "data", "validate": {}}, child],
            "event_overrides": {"E": {"rules": [parent]}}
        }),
        json!({
            "event_overrides": {"E": {"inherit_rules": false, "rules": [parent, child]}}
        }),
    ] {
        let config = serde_json::from_value(config).expect("config");
        assert!(matches!(
            CompiledEndpoint::compile(&config, None, &no_environment),
            Err(MappingError::Config(message)) if message.contains("targetless string_coerce")
        ));
    }
}

/// Scenario: an empty wildcard value is formatted by a large placeholder-only template into a drop target.
/// Guarantees: template scanning consumes work even when the transform and destination emit no bytes.
#[test]
fn empty_format_drop_fanout_is_work_bounded() {
    let template = "{value}".repeat(2048);
    let config = serde_json::from_value(json!({
        "rules": [{
            "path": "*",
            "also": [{
                "target": {"kind": "drop"},
                "transform": {"kind": "format", "template": template}
            }]
        }]
    }))
    .expect("config");
    let mut ep = CompiledEndpoint::compile(&config, None, &no_environment).expect("compile");
    ep.limits.work = 8192;
    assert_eq!(
        map_event(&ep, &json!({"a": ""}), &RequestLevelMappingContext::default()),
        Err(MappingError::Limit("traversal work"))
    );
    ep.limits.work = 128 * 1024;
    assert!(
        map_event(&ep, &json!({"a": ""}), &RequestLevelMappingContext::default())
            .is_ok()
    );
    let event = Value::Object((0..32).map(|i| (format!("k{i}"), json!(""))).collect());
    assert_eq!(
        map_event(&ep, &event, &RequestLevelMappingContext::default()),
        Err(MappingError::Limit("traversal work"))
    );
}

/// Scenario: negative split indices select forward parts separated by overlapping delimiters.
/// Guarantees: mapper transforms agree with apply(), including out-of-range and minimum i32 indices.
#[test]
fn split_transforms_preserve_forward_delimiter_semantics() {
    for (raw, delimiter) in [("a---b", "--"), ("aaaaa", "aa"), ("a-b-c", "-")] {
        for index in [i32::MIN, -4, -2, -1, 0, 1, 3] {
            let transform = ValueTransform::SplitTake {
                delimiter: delimiter.into(),
                index,
            };
            let expected = transform.apply(&json!(raw));
            if raw == "a---b" && index == -1 {
                assert_eq!(expected, Some(json!("-b")));
            }
            let config = serde_json::from_value(json!({
                "rules": [{
                    "path": "value",
                    "also": [{
                        "target": {"kind": "attribute", "key": "part"},
                        "transform": {"kind": "split_take", "delimiter": delimiter, "index": index}
                    }]
                }]
            }))
            .expect("config");
            let ep = CompiledEndpoint::compile(&config, None, &no_environment).expect("compile");
            let result = map_event(&ep, &json!({"value": raw}), &RequestLevelMappingContext::default());
            match expected {
                Some(part) => {
                    let MappingOutcome::Accepted(log) = result.expect("map") else {
                        panic!("expected accepted log");
                    };
                    assert_eq!(
                        log.attributes["part"], part,
                        "{raw:?} {delimiter:?} {index}"
                    );
                }
                None => assert!(matches!(result, Err(MappingError::Rejected(_)))),
            }
        }
    }
}

/// Scenario: many additional drop targets receive one large validated string.
/// Guarantees: untransformed fanout borrows its input and does not copy payload-sized values for each target.
#[test]
fn untransformed_drop_fanout_borrows_large_values() {
    let targets: Vec<_> = (0..4096)
        .map(|_| json!({"target": {"kind": "drop"}}))
        .collect();
    let config = serde_json::from_value(json!({"rules": [{"path": "large", "also": targets}]}))
        .expect("schema");
    let ep = CompiledEndpoint::compile(&config, None, &no_environment).expect("compile");
    assert!(
        map_event(
            &ep,
            &json!({"large": "x".repeat(2 * 1024 * 1024)}),
            &RequestLevelMappingContext::default()
        )
        .is_ok()
    );
}

/// Scenario: inherited rules contain large owned target strings in each supported string-bearing target option.
/// Guarantees: compilation refuses expansion before cloning those bytes beyond the startup work allowance.
#[test]
fn inherited_target_strings_are_fully_budgeted() {
    let large = "x".repeat(512 * 1024);
    for target in [
        json!({"kind": "event_name", "split_last": large}),
        json!({"kind": "event_name", "strip_segment": {"index": 1, "match_field": large}}),
        json!({"kind": "severity", "map": {large.clone(): {"number": 1, "text": "TRACE"}}}),
        json!({"kind": "scope", "field": "name_version", "split": {"last_char": large}}),
    ] {
        let config: EndpointConfig =
            serde_json::from_value(json!({"rules": [{"path": "value", "target": target}]}))
                .expect("schema");
        assert!(CompiledEndpoint::compile(&config, None, &no_environment).is_ok());
        let mut expanded = config;
        expanded.event_overrides =
            serde_json::from_value(json!({"A": {}, "B": {}, "C": {}, "D": {}})).expect("overrides");
        assert!(matches!(
            CompiledEndpoint::with_limits(
                &expanded,
                None,
                &no_environment,
                Limits {
                    work: 2 * 1024 * 1024,
                    ..Limits::default()
                }
            ),
            Err(MappingError::Limit("traversal work"))
        ));
    }
}

/// Scenario: deep wildcard rules are checked against deep source paths with a limited traversal budget.
/// Guarantees: matching charges its multiplicative DP cost at both primary and allowed-key call sites, without timing assertions.
#[test]
fn wildcard_matching_charges_multiplicative_work() {
    let path = std::iter::repeat_n("x", 32).collect::<Vec<_>>().join(".");
    let config: EndpointConfig = serde_json::from_value(json!({
        "rules": [{"path": path, "target": {"kind": "drop"}}]
    }))
    .expect("schema");
    let ep = CompiledEndpoint::compile(&config, None, &no_environment).expect("compile");
    let rule = &ep.rules[0];
    let source = vec!["x".to_owned(); 32];
    let mut budget = Budget::new(1_000_000);
    assert_eq!(rule.matches(&source, &mut budget), Ok(true));
    let charged = 1_000_000 - budget.remaining();
    assert!(charged >= 32 * 32);
    assert_eq!(
        rule.matches(&source, &mut Budget::new(charged - 1)),
        Err(MappingError::Limit("traversal work"))
    );
    assert_eq!(rule.matches(&source, &mut Budget::new(charged)), Ok(true));
    let mut dotted = Budget::new(charged);
    assert_eq!(rule.matches(&[path], &mut dotted), Ok(true));

    let deep = std::iter::repeat_n("*", 31).collect::<Vec<_>>().join(".");
    for metadata_only in [false, true] {
        let rules: Vec<_> = (0..8)
            .map(|i| {
                if metadata_only {
                    json!({"path": format!("r{i}.{deep}"), "allowed_keys": ["x"]})
                } else {
                    json!({"path": format!("r{i}.{deep}"), "target": {"kind": "drop"}})
                }
            })
            .collect();
        let config = serde_json::from_value(json!({"rules": rules})).expect("schema");
        let mut ep = CompiledEndpoint::compile(&config, None, &no_environment).expect("compile");
        let mut event = json!({"message": "kept"});
        for _ in 0..33 {
            event = json!({"x": event});
        }
        assert!(map_event(&ep, &event, &RequestLevelMappingContext::default()).is_ok());
        ep.limits.work = 100_000;
        assert_eq!(
            map_event(&ep, &event, &RequestLevelMappingContext::default()),
            Err(MappingError::Limit("traversal work"))
        );
    }
}

/// Scenario: inherited override rules compare long common-prefix paths under a constrained compiler budget.
/// Guarantees: startup merging accounts for path comparison depth instead of charging only candidate count.
#[test]
fn override_merging_charges_path_comparisons() {
    let prefix = std::iter::repeat_n("segment", 15)
        .collect::<Vec<_>>()
        .join(".");
    let rules: Vec<_> = (0..16)
        .map(|i| json!({"path": format!("{prefix}.field{i}"), "target": {"kind": "drop"}}))
        .collect();
    let mut config: EndpointConfig =
        serde_json::from_value(json!({"rules": rules})).expect("schema");
    let limits = Limits {
        work: 40_000,
        ..Limits::default()
    };
    assert!(CompiledEndpoint::with_limits(&config, None, &no_environment, limits).is_ok());
    config.event_overrides =
        serde_json::from_value(json!({"Evt": {"rules": rules}})).expect("overrides");
    assert!(CompiledEndpoint::compile(&config, None, &no_environment).is_ok());
    assert!(matches!(
        CompiledEndpoint::with_limits(&config, None, &no_environment, limits),
        Err(MappingError::Limit("traversal work"))
    ));
}

/// Scenario: accepted media types contain malformed tokens or valid mixed-case parameterized types.
/// Guarantees: invalid type/subtype syntax fails compilation while valid types normalize and ignore parameters.
#[test]
fn accepted_media_types_require_valid_tokens() {
    for media_type in [
        "application/json garbage",
        "application /json",
        "application/ json",
        "/json",
        "application/",
        "application/json/extra",
        "application/(json)",
        "application/j\u{00e9}son",
        "application/json\r\nextra",
        ";charset=utf-8",
    ] {
        let config = serde_json::from_value(json!({"accepted_content_types": [media_type]}))
            .expect("schema");
        assert!(
            matches!(
                CompiledEndpoint::compile(&config, None, &no_environment),
                Err(MappingError::Config(_))
            ),
            "{media_type}"
        );
    }
    let ep = endpoint(
        "accepted_content_types: [' Application/JSON; charset=utf-8 ', 'Application/vnd.example+json; profile=\"logs\"', 'application/x-ndjson']",
    );
    assert_eq!(
        ep.config.accepted_content_types,
        [
            "application/json",
            "application/vnd.example+json",
            "application/x-ndjson"
        ]
    );
}

/// Scenario: multiple fields, wildcards or additional targets can produce competing event names.
/// Guarantees: compilation refuses ambiguous names before overrides or iKey allow-lists can check a different name.
#[test]
fn ambiguous_event_name_targets_fail_compilation() {
    for policy in [
        "event_overrides: { Blocked: { action: reject } }",
        "ikey_filter: { keys: { key: { action: accept, allowed_events: [Allowed] } } }",
    ] {
        let yaml = format!(
            r#"
rules:
  - path: first
    target: {{ kind: event_name }}
  - path: second
    target: {{ kind: event_name }}
{policy}
"#,
        );
        let config = serde_yaml::from_str(&yaml).expect("schema");
        assert!(matches!(
            CompiledEndpoint::compile(&config, None, &no_environment),
            Err(MappingError::Config(_))
        ));
    }
    for yaml in [
        "rules: [{ path: 'names.*', target: { kind: event_name } }]",
        "rules: [{ path: name, also: [{ target: { kind: event_name } }] }]",
        "rules: [{ path: name, target: { kind: event_name } }]\nevent_overrides: { Evt: { rules: [{ path: other, target: { kind: event_name } }] } }",
        "event_overrides: { Evt: { inherit_rules: false, rules: [{ path: a, target: { kind: event_name } }, { path: b, target: { kind: event_name } }] } }",
    ] {
        let config = serde_yaml::from_str(yaml).expect("schema");
        assert!(
            matches!(
                CompiledEndpoint::compile(&config, None, &no_environment),
                Err(MappingError::Config(_))
            ),
            "{yaml}"
        );
    }
}


/// Scenario: endpoint startup loads exactly 64 routes and then encounters a 65th route, invalid receiver config or malformed YAML.
/// Guarantees: route caps and startup failures are explicit and never return a partial endpoint set.
#[test]
fn endpoint_route_limit_and_load_errors_are_explicit() {
    let dir = tempfile::tempdir().expect("directory");
    std::fs::write(dir.path().join("endpoint.yaml"), "rules: []").expect("endpoint");
    let mut config: Config =
        serde_json::from_value(json!({"listening_addr": "127.0.0.1:4319"})).expect("config");
    for i in 0..64 {
        _ = config.endpoints.insert(
            format!("/route{i}"),
            config::EndpointFileRef {
                config_file: "endpoint.yaml".into(),
            },
        );
    }
    assert_eq!(
        load_endpoints(&config, dir.path())
            .expect("64 routes")
            .len(),
        64
    );
    _ = config.endpoints.insert(
        "/overflow".into(),
        config::EndpointFileRef {
            config_file: "endpoint.yaml".into(),
        },
    );
    assert!(matches!(
        load_endpoints(&config, dir.path()),
        Err(MappingError::Config(message)) if message.contains("endpoint count")
    ));
    _ = config.endpoints.remove("/overflow");
    std::fs::write(dir.path().join("endpoint.yaml"), "rules: [").expect("malformed endpoint");
    assert!(matches!(
        load_endpoints(&config, dir.path()),
        Err(MappingError::Config(_))
    ));
    config.max_request_body_size = 0;
    assert!(matches!(
        load_endpoints(&config, dir.path()),
        Err(MappingError::Config(_))
    ));
}

/// Scenario: invalid target-specific options, header tokens and protocol normalization inputs are compiled.
/// Guarantees: semantic configuration errors fail before input processing while valid protocol tokens normalize consistently.
#[test]
fn compiler_validates_targets_and_normalizes_protocol_fields() {
    for yaml in [
        "rules: [{ path: name, target: { kind: event_name, split_last: '' } }]",
        "rules: [{ path: name, target: { kind: event_name, strip_segment: { index: 1, match_field: 'tags.*' } } }]",
        "rules: [{ path: name, target: { kind: event_name, strip_segment: { index: 1, match_field: 'tags..key' } } }]",
        "rules: [{ path: name, target: { kind: scope, field: name, split: dash_semver } }]",
        "rules: [{ path: name, target: { kind: scope, field: name_version, split: { last_char: '' } } }]",
        "rules: [{ path: level, target: { kind: severity, map: { high: { number: 25, text: invalid } } } }]",
        "header_mappings: [{ header: 'bad header', target: { kind: attribute } }]",
        "allowed_methods: ['bad method']",
        "accepted_content_types: [invalid]",
        "query_string_headers: { ApiKey: X-Api-Key, apikey: X-Api-Key }",
        "query_string_headers: { key: 'bad header' }",
    ] {
        let config = serde_yaml::from_str(yaml).expect("schema");
        assert!(
            matches!(
                CompiledEndpoint::compile(&config, None, &no_environment),
                Err(MappingError::Config(_))
            ),
            "{yaml}"
        );
    }
    let ep = endpoint(
        r#"
allowed_methods: [post]
accepted_content_types: [" Application/JSON; charset=utf-8 "]
cors: { max_age_seconds: 12, cache_control: "max-age=<max-age>" }
query_string_headers: { ApiKey: X-Api-Key }
"#,
    );
    assert_eq!(ep.config.allowed_methods, ["POST"]);
    assert_eq!(ep.config.accepted_content_types, ["application/json"]);
    assert_eq!(ep.config.cors.cache_control, "max-age=12");
    assert_eq!(ep.config.query_string_headers["apikey"], "x-api-key");
}

/// Scenario: compilation inherits base rules and encounters a very small work budget or invalid zero safeguards.
/// Guarantees: compile-time expansion is budgeted and every zero safeguard is refused rather than disabling its limit.
#[test]
fn compiler_work_budget_and_safeguards_are_enforced() {
    let config: EndpointConfig = serde_yaml::from_str(
        r#"
rules:
  - path: name
    target: { kind: event_name, prefix: "long-prefix." }
  - path: data
    allowed_keys: [long_allowed_key]
event_overrides:
  Evt: {}
"#,
    )
    .expect("config");
    assert!(matches!(
        CompiledEndpoint::with_limits(
            &config,
            None,
            &no_environment,
            Limits {
                work: 32,
                ..Limits::default()
            }
        ),
        Err(MappingError::Limit("traversal work"))
    ));
    for limits in [
        Limits {
            depth: 0,
            ..Limits::default()
        },
        Limits {
            depth: 65,
            ..Limits::default()
        },
        Limits {
            nodes: 0,
            ..Limits::default()
        },
        Limits {
            work: 0,
            ..Limits::default()
        },
        Limits {
            output_bytes: 0,
            ..Limits::default()
        },
        Limits {
            attributes: 0,
            ..Limits::default()
        },
        Limits {
            rules: 0,
            ..Limits::default()
        },
    ] {
        assert!(matches!(
            CompiledEndpoint::with_limits(&config, None, &no_environment, limits),
            Err(MappingError::Config(_))
        ));
    }
}

/// Scenario: explicit reject validation receives invalid strings, integers, floats and booleans.
/// Guarantees: all type failures refuse the event rather than emitting partial attributes.
#[test]
fn strict_type_validation_rejects_each_invalid_type() {
    for (expected, value) in [
        ("string", json!(1)),
        ("integer", json!("not an integer")),
        ("float", json!("Infinity")),
        ("boolean", json!("true")),
    ] {
        let ep = endpoint(&format!(
            "rules:\n  - path: value\n    target: {{ kind: attribute }}\n    validate: {{ expected_type: {expected}, on_validation_failure: reject }}"
        ));
        assert!(matches!(
            map_event(&ep, &json!({"value": value}), &RequestLevelMappingContext::default()),
            Err(MappingError::Rejected(_))
        ));
    }
}

/// Scenario: top-level input is not an object, or container-only validation receives a scalar.
/// Guarantees: invalid event shape and invalid allowed-key containers are explicit refusals.
#[test]
fn invalid_event_and_container_shapes_are_refused() {
    let ep = endpoint("rules: [{ path: container, allowed_keys: [allowed] }]");
    for input in [
        json!(null),
        json!([]),
        json!("string"),
        json!({"container": 1}),
    ] {
        assert!(matches!(
            map_event(&ep, &input, &RequestLevelMappingContext::default()),
            Err(MappingError::Rejected(_))
        ));
    }
}

/// Scenario: an already-compiled endpoint uses a tiny unmapped-path budget.
/// Guarantees: paths-only mode refuses excess paths before returning an accepted log.
#[test]
fn unmapped_path_collection_is_bounded() {
    let config = serde_yaml::from_str("unmapped: { mode: attribute }").expect("config");
    let ep = CompiledEndpoint::with_limits(
        &config,
        None,
        &no_environment,
        Limits {
            attributes: 1,
            ..Limits::default()
        },
    )
    .expect("compile");
    assert_eq!(
        map_event(&ep, &json!({"a": 1, "b": 2}), &RequestLevelMappingContext::default()),
        Err(MappingError::Limit("unmapped paths"))
    );
}

fn endpoint(yaml: &str) -> CompiledEndpoint {
    let config: EndpointConfig = serde_yaml::from_str(yaml).expect("endpoint schema");
    CompiledEndpoint::compile(&config, None, &no_environment).expect("compile endpoint")
}

/// Scenario: each receiver-local endpoint example is compiled with its existing schema.
/// Guarantees: expanded browser, OneCollector and preserving configurations are executable by the mapper.
#[test]
fn all_shipped_endpoints_compile() {
    for yaml in [
        include_str!("../configuration/azure-monitor-browser-events.yaml"),
        include_str!("../configuration/onecollector-1ds-endpoint.yaml"),
        include_str!("../configuration/azure-monitor-envelope.yaml"),
    ] {
        let compiled = endpoint(yaml);
        assert!(!compiled.rules.is_empty());
        assert!(compiled.config.cors.cache_control.contains("3600"));
        assert!(!compiled.config.cors.cache_control.contains("<max-age>"));
    }
}

/// Scenario: malformed timestamps, trace IDs and flags are supplied without explicit validation.
/// Guarantees: semantic conversion errors reject the event instead of silently erasing or corrupting OTel fields.
#[test]
fn invalid_semantic_fields_fail_explicitly_without_panics() {
    for (kind, values) in [
        (
            "trace_id",
            vec![json!("\u{00e9}".repeat(16)), json!("xyz"), json!(1)],
        ),
        ("span_id", vec![json!("z".repeat(16)), json!("00")]),
        (
            "timestamp",
            vec![
                json!("not time"),
                json!("1960-01-01T00:00:00Z"),
                json!("9999-01-01T00:00:00Z"),
            ],
        ),
        ("trace_flags", vec![json!(-1), json!(u64::MAX), json!("no")]),
    ] {
        let ep = endpoint(&format!(
            "rules:\n  - path: value\n    target: {{ kind: {kind} }}"
        ));
        for value in values {
            assert!(matches!(
                map_event(&ep, &json!({"value": value}), &RequestLevelMappingContext::default()),
                Err(MappingError::Rejected(_))
            ));
        }
    }
}

/// Scenario: invalid rule paths, patterns, targets and missing defaults are compiled.
/// Guarantees: unusable configuration fails before processing input rather than selecting silent fallback behavior.
#[test]
fn invalid_endpoint_contracts_fail_compilation() {
    for yaml in [
        "body_format: []",
        "max_event_size: 0",
        "event_overrides: { 'a*b': {} }",
        "rules: [{ path: 'a..b', target: { kind: drop } }]",
        "rules: [{ path: 'a.*', required: {} }]",
        "rules: [{ path: a, required: { on_missing: default } }]",
        "rules: [{ path: a, target: { kind: attribute, key: '' } }]",
        "rules: [{ path: a, also: [{ target: { kind: attribute }, transform: { kind: split_take, delimiter: '' } }] }]",
        "header_mappings: [{ header: x, target: { kind: timestamp } }]",
        "env_resource_attrs: { A: duplicate, B: duplicate }",
    ] {
        let config = serde_yaml::from_str(yaml).expect("schema accepts contract");
        assert!(
            CompiledEndpoint::compile(&config, None, &no_environment).is_err(),
            "{yaml}"
        );
    }
}

/// Scenario: compiled override expansion reaches its exact rule limit and rule depth reaches its configured boundary.
/// Guarantees: replacement overrides do not consume extra rule slots, and the next expanded rule or nesting level fails.
#[test]
fn compilation_rule_and_depth_limits_are_exact() {
    let config: EndpointConfig = serde_yaml::from_str(
        r#"
rules:
  - path: name
    target: { kind: event_name }
event_overrides:
  exact:
    rules:
      - path: name
        target: { kind: event_name, prefix: "prefix." }
"#,
    )
    .expect("config");
    assert!(
        CompiledEndpoint::with_limits(
            &config,
            None,
            &no_environment,
            Limits {
                rules: 2,
                ..Limits::default()
            }
        )
        .is_ok()
    );
    assert!(matches!(
        CompiledEndpoint::with_limits(
            &config,
            None,
            &no_environment,
            Limits {
                rules: 1,
                ..Limits::default()
            }
        ),
        Err(MappingError::Limit("compiled rules"))
    ));
    let config: EndpointConfig =
        serde_yaml::from_str("rules: [{ path: a.b, target: { kind: drop } }]").expect("config");
    assert!(
        CompiledEndpoint::with_limits(
            &config,
            None,
            &no_environment,
            Limits {
                depth: 2,
                ..Limits::default()
            }
        )
        .is_ok()
    );
    assert!(matches!(
        CompiledEndpoint::with_limits(
            &config,
            None,
            &no_environment,
            Limits {
                depth: 1,
                ..Limits::default()
            }
        ),
        Err(MappingError::Limit("rule depth"))
    ));
}

/// Scenario: mapping work and input depth limits are exceeded even though output is dropped.
/// Guarantees: dropping data cannot bypass inspection safeguards, and repeated mappings do not share exhausted budgets.
#[test]
fn work_and_depth_limits_apply_before_cloning_or_dropping() {
    let config: EndpointConfig = serde_yaml::from_str("unmapped: { mode: drop }").expect("config");
    let ep = CompiledEndpoint::with_limits(
        &config,
        None,
        &no_environment,
        Limits {
            work: 32,
            ..Limits::default()
        },
    )
    .expect("compile");
    assert!(matches!(
        map_event(&ep,
            &json!({"value": "x".repeat(40)}),
            &RequestLevelMappingContext::default()
        ),
        Err(MappingError::Limit("traversal work"))
    ));
    let ep = CompiledEndpoint::with_limits(
        &config,
        None,
        &no_environment,
        Limits {
            depth: 2,
            ..Limits::default()
        },
    )
    .expect("compile");
    assert!(matches!(
        map_event(&ep, &json!({"a": [1]}), &RequestLevelMappingContext::default()),
        Err(MappingError::Limit("nesting depth"))
    ));
    assert!(
        map_event(&ep, &json!({"a": 1}), &RequestLevelMappingContext::default())
            .is_ok()
    );
}

/// Scenario: a configured additional-target transform expands excessively or cannot select a string part.
/// Guarantees: oversized expansion and invalid transforms fail atomically rather than emitting only the primary target.
#[test]
fn transform_expansion_and_invalid_selection_are_explicit_failures() {
    let config: EndpointConfig = serde_yaml::from_str(
        r#"
rules:
  - path: value
    target: { kind: attribute, key: original }
    also:
      - target: { kind: attribute, key: expanded }
        transform: { kind: format, template: "{value}{value}{value}{value}{value}{value}" }
"#,
    )
    .expect("config");
    let ep = CompiledEndpoint::with_limits(
        &config,
        None,
        &no_environment,
        Limits {
            output_bytes: 512,
            ..Limits::default()
        },
    )
    .expect("compile");
    assert!(matches!(
        map_event(&ep,
            &json!({"value": "x".repeat(100)}),
            &RequestLevelMappingContext::default()
        ),
        Err(MappingError::Limit(_))
    ));
    let ep = endpoint(
        r#"
rules:
  - path: value
    target: { kind: attribute }
    also:
      - target: { kind: attribute, key: selected }
        transform: { kind: split_take, delimiter: ".", index: 10 }
"#,
    );
    assert!(matches!(
        map_event(&ep, &json!({"value": "one.part"}), &RequestLevelMappingContext::default()),
        Err(MappingError::Rejected(_))
    ));
}

/// Scenario: source headers differ only by case and an environment resolver reports non-Unicode data.
/// Guarantees: ambiguous headers and invalid environment values are surfaced rather than silently selecting or omitting data.
#[test]
fn context_errors_are_not_hidden() {
    assert!(matches!(
        RequestLevelMappingContext::new(
            BTreeMap::from([("X-Key".into(), "a".into()), ("x-key".into(), "b".into())]),
            None,
            Limits::default(),
        ),
        Err(MappingError::Rejected(_))
    ));
    let config = serde_yaml::from_str("env_resource_attrs: { ENV: resource }").expect("config");
    assert!(matches!(
        CompiledEndpoint::compile(&config, None, &|_| Err(std::env::VarError::NotUnicode(
            "invalid".into()
        ))),
        Err(MappingError::Config(_))
    ));
}

/// Scenario: one attribute fits the exact cumulative emitted-byte budget and then loses one byte of capacity.
/// Guarantees: output admission uses a measurable byte boundary rather than checking only the final oversized result.
#[test]
fn cumulative_output_budget_has_an_exact_boundary() {
    let config =
        serde_yaml::from_str("rules: [{ path: a, target: { kind: attribute } }]").expect("config");
    let empty = json_size(&MappedLog::default(), usize::MAX).expect("empty size");
    let entry = json_size(&"a", usize::MAX).expect("key size")
        + json_size(&1, usize::MAX).expect("value size")
        + 2;
    for (limit, success) in [(empty + entry, true), (empty + entry - 1, false)] {
        let ep = CompiledEndpoint::with_limits(
            &config,
            None,
            &no_environment,
            Limits {
                output_bytes: limit,
                ..Limits::default()
            },
        )
        .expect("compile");
        let outcome = map_event(&ep, &json!({"a": 1}), &RequestLevelMappingContext::default());
        if success {
            assert!(matches!(outcome, Ok(MappingOutcome::Accepted(_))));
        } else {
            assert_eq!(outcome, Err(MappingError::Limit("output bytes")));
        }
    }
}

/// Scenario: an input contains a dotted key with more virtual path segments than allowed.
/// Guarantees: even a wildcard mapping refuses excessive logical depth before expanding the complete key into a path.
#[test]
fn dotted_keys_obey_the_path_depth_limit() {
    let ep = endpoint("rules: [{ path: '*', target: { kind: attribute } }]");
    let event = json!({ "a.".repeat(100_000): 1 });
    assert_eq!(
        map_event(&ep, &event, &RequestLevelMappingContext::default()),
        Err(MappingError::Limit("field path depth"))
    );
}
