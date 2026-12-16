use super::Error;

use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

/// Reference to an external endpoint configuration YAML file.
///
/// Endpoint configurations are always loaded from external files.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EndpointFileRef {
    /// Path to a YAML file containing a full `EndpointConfig`.
    /// Relative paths are resolved against the pipeline config directory.
    pub config_file: String,
}




/// Configuration for the Microsoft JSON receiver.
///
/// # Example
///
/// ```yaml
/// config:
///   listening_addr: "0.0.0.0:4319"
///   allowed_origins:
///     - "https://example.com"
///   max_request_body_size: 3145728
/// ```
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Address on which the receiver listens for HTTP requests.
    #[allow(unused)]
    pub(crate) listening_addr: SocketAddr,

    /// Allowed CORS origins. Use `["*"]` to allow any origin.
    /// Defaults to `["*"]`.
    #[serde(default = "default_allowed_origins")]
    pub(crate) allowed_origins: Vec<String>,

    /// Maximum request body size in bytes.
    #[serde(default = "default_max_request_body_size")]
    pub(crate) max_request_body_size: u32,

    /// Maximum concurrent in-flight requests.
    #[serde(default = "default_max_concurrent_requests")]
    pub(crate) max_concurrent_requests: usize,

    /// Request timeout.
    #[serde(default = "default_timeout", with = "humantime_serde")]
    pub(crate) timeout: Option<Duration>,

    /// Maximum time allowed to receive HTTP headers.
    #[serde(default = "default_header_read_timeout", with = "humantime_serde")]
    pub(crate) header_read_timeout: Option<Duration>,

    /// Per-endpoint configurations.
    ///
    /// Keys are URL path prefixes (e.g. `"/OneCollector/1.0"`,
    /// `"/v2/track"`).  Each value must contain a `config_file` field
    /// pointing to an external YAML file with the full endpoint
    /// configuration.
    #[serde(default)]
    pub(crate) endpoints: HashMap<String, EndpointFileRef>,

    /// Where to emit user-agent attributes (`user_agent.original`,
    /// `browser.*`, `os.*`, `device.*`).  Default: `resource`.
    #[serde(default)]
    #[allow(unused)]
    pub(crate) user_agent_attr_target: EnrichmentTarget,

    /// Where to emit HTTP semantic convention attributes
    /// (`http.request.method`).  Default: `resource`.
    #[serde(default)]
    #[allow(unused)]
    pub(crate) http_attr_target: EnrichmentTarget,

    /// When set, a UUID v4 is generated once at receiver startup and
    /// emitted as a resource attribute with this key on every event.
    /// Useful in horizontally-scaled deployments (e.g. Azure Container
    /// Apps) to distinguish which replica produced a given log record.
    ///
    /// Example: `instance_id_attr: "ms.container_app.instance_id"`
    #[serde(default)]
    pub(crate) instance_id_attr: Option<String>,

    /// When set, the request origin domain (from the `Origin` header,
    /// or the authority portion of the `Referer` header) is emitted as
    /// a resource attribute with this key on every event.
    ///
    /// The stored value is the full origin URL (e.g.
    /// `https://myapp.example.com`).  If no `Origin` or `Referer`
    /// header is present the attribute is omitted.
    ///
    /// Example: `origin_attr: "http.origin"`
    #[serde(default)]
    pub(crate) origin_attr: Option<String>,
}

#[derive(Debug, Default, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EnrichmentTarget {
    /// Emit as OTel resource attributes (default).
    #[default]
    Resource,
    /// Emit as OTel log record attributes.
    LogAttribute,
}

/// Default maximum request body size (3 MiB).
///
/// This acts as a hard cap across all endpoints.  Per-endpoint limits
/// (set in the endpoint YAML) may be lower but never higher.
const DEFAULT_MAX_REQUEST_BODY_SIZE: u32 = 3 * 1024 * 1024;

/// Default maximum concurrent requests.
const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 256;

/// Maximum endpoint routes accepted during receiver configuration validation.
const MAX_ENDPOINTS: usize = 64;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

impl Config {
    /// Validates receiver-level limits and endpoint references.
    pub fn validate(&self) -> Result<(), Error> {
        if self.max_request_body_size == 0 {
            return Err(Error::Config(
                "max_request_body_size must be greater than zero".to_owned(),
            ));
        }
        if self.max_concurrent_requests == 0 {
            return Err(Error::Config(
                "max_concurrent_requests must be greater than zero".to_owned(),
            ));
        }
        validate_optional_duration("timeout", self.timeout)?;
        validate_optional_duration("header_read_timeout", self.header_read_timeout)?;

        if self.allowed_origins.is_empty()
            || self
                .allowed_origins
                .iter()
                .any(|origin| origin.trim().is_empty())
        {
            return Err(Error::Config(
                "allowed_origins must contain at least one non-empty origin".to_owned(),
            ));
        }

        if self.endpoints.len() > MAX_ENDPOINTS {
            return Err(Error::Config(format!(
                "endpoint count must not exceed {MAX_ENDPOINTS}"
            )));
        }
        for (path, endpoint) in &self.endpoints {
            if !path.starts_with('/') {
                return Err(Error::Config(format!(
                    "endpoint path `{path}` must start with '/'"
                )));
            }
            if endpoint.config_file.trim().is_empty() {
                return Err(Error::Config(format!(
                    "endpoint path `{path}` requires a non-empty config_file"
                )));
            }
        }

        validate_optional_attribute("instance_id_attr", self.instance_id_attr.as_deref())?;
        validate_optional_attribute("origin_attr", self.origin_attr.as_deref())
    }
}

fn validate_optional_duration(name: &str, duration: Option<Duration>) -> Result<(), Error> {
    if duration.is_some_and(|value| value.is_zero()) {
        return Err(Error::Config(format!("{name} must be greater than zero")));
    }
    Ok(())
}

fn validate_optional_attribute(name: &str, attribute: Option<&str>) -> Result<(), Error> {
    if attribute.is_some_and(|value| value.trim().is_empty()) {
        return Err(Error::Config(format!("{name} must not be empty")));
    }
    Ok(())
}

fn default_allowed_origins() -> Vec<String> {
    vec!["*".to_string()]
}

const fn default_max_request_body_size() -> u32 {
    DEFAULT_MAX_REQUEST_BODY_SIZE
}

const fn default_max_concurrent_requests() -> usize {
    DEFAULT_MAX_CONCURRENT_REQUESTS
}

const fn default_timeout() -> Option<Duration> {
    Some(Duration::from_secs(30))
}

const fn default_header_read_timeout() -> Option<Duration> {
    Some(Duration::from_secs(5))
}

#[cfg(test)]
mod tests {
    use super::{
        Config, EnrichmentTarget};
    use serde_json::json;
    use std::time::Duration;

    /// Scenario: A Microsoft JSON receiver config omits both timeout settings.
    /// Guarantees: Header reads default to 5 seconds while request processing defaults to 30 seconds.
    #[test]
    fn config_uses_distinct_timeout_defaults() {
        let config: Config = serde_json::from_value(json!({
            "listening_addr": "127.0.0.1:4319"
        }))
        .unwrap();

        assert_eq!(config.header_read_timeout, Some(Duration::from_secs(5)));
        assert_eq!(config.timeout, Some(Duration::from_secs(30)));
        assert_eq!(config.max_request_body_size, 3 * 1024 * 1024);
        assert_eq!(config.max_concurrent_requests, 256);
        assert_eq!(config.allowed_origins, ["*"]);
        assert_eq!(config.user_agent_attr_target, EnrichmentTarget::Resource);
        assert_eq!(config.http_attr_target, EnrichmentTarget::Resource);
        config.validate().expect("default config is valid");
    }

    /// Scenario: A Microsoft JSON receiver config supplies a custom direct header read timeout.
    /// Guarantees: Humantime values override the 5-second default.
    #[test]
    fn config_deserializes_header_read_timeout() {
        let config: Config = serde_json::from_value(json!({
            "listening_addr": "127.0.0.1:4319",
            "header_read_timeout": "2s"
        }))
        .unwrap();

        assert_eq!(config.header_read_timeout, Some(Duration::from_secs(2)));
    }

    /// Scenario: A Microsoft JSON receiver config still uses the removed request_host_attr field.
    /// Guarantees: Deserialization rejects the legacy field instead of silently ignoring it.
    #[test]
    fn config_rejects_removed_request_host_attr() {
        let result = serde_json::from_value::<Config>(json!({
            "listening_addr": "127.0.0.1:4319",
            "request_host_attr": "http.host"
        }));

        assert!(result.is_err());
    }

    /// Scenario: Receiver-level settings deserialize but contain unsafe zero values or malformed endpoint references.
    /// Guarantees: Semantic validation rejects each invalid configuration before runtime construction.
    #[test]
    fn validation_rejects_invalid_receiver_settings() {
        for (config, expected) in [
            (
                json!({
                    "listening_addr": "127.0.0.1:4319",
                    "max_request_body_size": 0
                }),
                "max_request_body_size",
            ),
            (
                json!({
                    "listening_addr": "127.0.0.1:4319",
                    "timeout": "0s"
                }),
                "timeout",
            ),
            (
                json!({
                    "listening_addr": "127.0.0.1:4319",
                    "endpoints": {
                        "OneCollector/1.0": {"config_file": "endpoint.yaml"}
                    }
                }),
                "must start with '/'",
            ),
        ] {
            let config: Config = serde_json::from_value(config).expect("config deserializes");
            let error = config.validate().expect_err("config must be rejected");
            assert!(error.to_string().contains(expected), "{error}");
        }
    }

    /// Scenario: A receiver supplies every retained receiver-level configuration setting.
    /// Guarantees: Listener, limits, endpoints, enrichment targets, and attributes deserialize and validate together.
    #[test]
    fn complete_receiver_config_deserializes() {
        let config: Config = serde_json::from_value(json!({
            "listening_addr": "0.0.0.0:4319",
            "allowed_origins": ["https://example.com"],
            "max_request_body_size": 1024,
            "max_concurrent_requests": 8,
            "timeout": "10s",
            "header_read_timeout": "2s",
            "endpoints": {
                "/v2/track": {"config_file": "application-insights.yaml"}
            },
            "user_agent_attr_target": "log_attribute",
            "http_attr_target": "resource",
            "instance_id_attr": "service.instance.id",
            "origin_attr": "http.request.header.origin"
        }))
        .expect("complete receiver config");

        config.validate().expect("complete config is valid");
        assert_eq!(
            config.instance_id_attr.as_deref(),
            Some("service.instance.id")
        );
    }

}
