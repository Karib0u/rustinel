//! Path-prefix matching policies used by detection and active response.
//!
//! Keep the existing policies explicit: YARA and response use directory
//! boundaries, while IOC configuration accepts raw prefixes (including empty
//! prefixes). Response comparisons fold ASCII case on Unix too. Unifying these
//! policies would change which files are scanned or which responses are allowed.
//! Excluded directory prefixes use a leading `!` in the effective module lists.

use super::normalize_path_for_comparison;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathAllowlistPolicy {
    ScannerDirectory,
    IocPrefix,
    ResponseDirectory,
}

impl PathAllowlistPolicy {
    pub fn normalize_path(self, path: &str) -> String {
        if self == Self::ResponseDirectory {
            return normalize_path_for_comparison(path);
        }
        #[cfg(windows)]
        {
            path.trim().replace('/', "\\").to_ascii_lowercase()
        }
        #[cfg(not(windows))]
        {
            path.trim().to_string()
        }
    }

    pub fn normalize_prefixes(self, values: &[String]) -> Vec<String> {
        let separator = match self {
            Self::ResponseDirectory if !cfg!(any(target_os = "linux", target_os = "macos")) => '\\',
            _ if cfg!(windows) => '\\',
            _ => '/',
        };
        values
            .iter()
            .filter(|value| self == Self::IocPrefix || !value.trim().is_empty())
            .map(|value| {
                let mut normalized = self.normalize_path(value);
                if (self != Self::IocPrefix || normalized.starts_with('!'))
                    && !normalized.ends_with(separator)
                {
                    normalized.push(separator);
                }
                normalized
            })
            .collect()
    }

    pub fn is_match(self, path: &str, normalized_prefixes: &[String]) -> bool {
        if normalized_prefixes.is_empty() {
            return false;
        }
        matches_normalized(&self.normalize_path(path), normalized_prefixes)
    }
}

pub(crate) fn matches_normalized(path: &str, normalized_prefixes: &[String]) -> bool {
    if has_parent_dir_segment(path) {
        return false;
    }
    if normalized_prefixes.iter().any(|prefix| {
        prefix
            .strip_prefix('!')
            .is_some_and(|excluded| path.starts_with(excluded))
    }) {
        return false;
    }
    normalized_prefixes
        .iter()
        .any(|prefix| !prefix.starts_with('!') && path.starts_with(prefix))
}

fn has_parent_dir_segment(path: &str) -> bool {
    path.split(['/', '\\']).any(|segment| segment == "..")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parent_traversal_segments_never_match_allowlist() {
        let prefixes = PathAllowlistPolicy::ScannerDirectory
            .normalize_prefixes(&["/usr/bin".to_string(), r"C:\Windows".to_string()]);
        assert!(!PathAllowlistPolicy::ScannerDirectory
            .is_match("/usr/bin/../../tmp/evil", &prefixes));
        assert!(!PathAllowlistPolicy::ResponseDirectory
            .is_match("/usr/bin/../tmp/evil", &prefixes));
        assert!(!PathAllowlistPolicy::IocPrefix
            .is_match(r"C:\Windows\..\Temp\evil.exe", &prefixes));
    }
}
