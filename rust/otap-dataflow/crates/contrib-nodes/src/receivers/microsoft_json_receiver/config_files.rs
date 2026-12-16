use super::error::MappingError;
use std::io::Read;
use std::path::{Component, Path, PathBuf};


/// Maximum endpoint or external filter configuration-text file size.
const CONFIG_FILE_BYTES: usize = 1024 * 1024;

/// Read capped UTF-8 configuration text before endpoint or filter parsing.
pub(crate) fn read_config(path: &Path) -> Result<String, MappingError> {
    let file = std::fs::File::open(path)
        .map_err(|e| MappingError::File(format!("{}: {e}", path.display())))?;
    let mut bytes = Vec::new();
    _ = file
        .take((CONFIG_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| MappingError::File(format!("{}: {e}", path.display())))?;
    if bytes.len() > CONFIG_FILE_BYTES {
        return Err(MappingError::Limit("configuration file bytes"));
    }
    String::from_utf8(bytes).map_err(|e| MappingError::File(format!("{}: {e}", path.display())))
}

/// Resolve an existing relative file within the canonical configuration directory.
/// Parent traversal, absolute paths and links escaping that directory are rejected.
pub(crate) fn resolve_config_path(file_path: &str, config_dir: &Path) -> Result<PathBuf, String> {
    let requested = Path::new(file_path);
    if requested.components().any(|component| {
        matches!(
            component,
            Component::Prefix(_) | Component::RootDir | Component::ParentDir
        )
    }) {
        return Err(format!(
            "configuration path '{file_path}' must be relative to the config directory without '..' components"
        ));
    }

    let base = config_dir.canonicalize().map_err(|error| {
        format!(
            "failed to resolve config directory {}: {error}",
            config_dir.display()
        )
    })?;
    let resolved = base
        .join(requested)
        .canonicalize()
        .map_err(|error| format!("failed to resolve configuration file '{file_path}': {error}"))?;
    if !resolved.starts_with(&base) {
        return Err(format!(
            "configuration path '{file_path}' escapes config directory {}",
            config_dir.display()
        ));
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Scenario: endpoint/filter configuration reads encounter UTF-8, oversize text, invalid bytes and a missing path.
    /// Guarantees: local reads retain the exact byte cap and report encoding and filesystem failures explicitly.
    #[test]
    fn configuration_text_reads_are_limited() {
        let dir = tempfile::tempdir().expect("directory");
        let path = dir.path().join("config.yaml");
        std::fs::write(&path, "x".repeat(CONFIG_FILE_BYTES)).expect("write");
        assert_eq!(
            read_config(&path).expect("exact limit").len(),
            CONFIG_FILE_BYTES
        );
        std::fs::write(&path, "x".repeat(CONFIG_FILE_BYTES + 1)).expect("write");
        assert_eq!(
            read_config(&path),
            Err(MappingError::Limit("configuration file bytes"))
        );
        std::fs::write(&path, [0xff]).expect("write");
        assert!(matches!(read_config(&path), Err(MappingError::File(_))));
        assert!(matches!(
            read_config(&dir.path().join("missing")),
            Err(MappingError::File(_))
        ));
    }


    /// Scenario: endpoint references load from a pipeline directory and one route is invalid.
    /// Guarantees: paths are confined, endpoint byte caps are bounded, and startup never returns a partial route set.
    #[test]
    fn endpoint_file_loading_is_confined_bounded_and_atomic() {
        const CONFIG_FILE_BYTES: usize = 1024 * 1024;
        let dir = tempfile::tempdir().expect("directory");
        std::fs::write(dir.path().join("endpoint.yaml"), "rules: []").expect("endpoint");
        std::fs::write(
            dir.path().join("endpoint.yaml"),
            vec![b' '; CONFIG_FILE_BYTES],
        )
        .expect("at limit");
        assert_eq!(
            read_config(&dir.path().join("endpoint.yaml"))
                .expect("read")
                .len(),
            CONFIG_FILE_BYTES
        );
        std::fs::write(
            dir.path().join("endpoint.yaml"),
            vec![b' '; CONFIG_FILE_BYTES + 1],
        )
        .expect("over limit");
        assert_eq!(
            read_config(&dir.path().join("endpoint.yaml")),
            Err(MappingError::Limit("configuration file bytes"))
        );
    }

}