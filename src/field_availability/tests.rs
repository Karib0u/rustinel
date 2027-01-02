use semver::Version;

use super::query::since_version_error;
use super::UNRELEASED;

fn error(since: &str, current: &str) -> Option<String> {
    since_version_error(since, &Version::parse(current).unwrap())
}

#[test]
fn since_accepts_released_versions_up_to_the_current_release() {
    assert_eq!(error("1.7.0", "1.8.0"), None);
    assert_eq!(error("1.8.0", "1.8.0"), None);
}

#[test]
fn since_accepts_the_release_a_candidate_prepares() {
    assert_eq!(error("1.9.0", "1.9.0-rc.1"), None);
    assert!(error("1.9.1", "1.9.0-rc.1").is_some());
}

#[test]
fn since_rejects_guesses_prereleases_and_garbage() {
    assert!(error("1.9.0", "1.8.0").is_some());
    assert!(error("1.9.0-rc.1", "1.9.0").is_some());
    assert!(error("next", "1.8.0").is_some());
}

#[test]
fn since_accepts_the_unreleased_marker() {
    assert_eq!(error(UNRELEASED, "1.8.0"), None);
}
