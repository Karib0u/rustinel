//! The compiled Sigma rule store.
//!
//! Rustinel keeps one RSigma correlation engine for the complete loaded
//! collection. Its inner detection engine still exposes logsource routing, but
//! the correlation state and all referenced rules share one owner.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

use anyhow::Result;
use rsigma_eval::{CorrelationConfig, CorrelationEngine, EvaluationResult, MatchDetailLevel};
use rsigma_parser::{FilterRuleTarget, Level, SigmaCollection, Status};

use super::deferred::DeferredRules;
use super::logsource::logsource_key;
use super::LogSourceKey;
use crate::models::{MatchDebugLevel, NormalizedEvent, SigmaRuleMetadata};
use crate::vocab::ProcessStartKey;

const MAX_SIGMA_TAGS: usize = 64;
const MAX_SIGMA_TAG_BYTES: usize = 256;
const MAX_SIGMA_REFERENCES: usize = 32;
const MAX_SIGMA_REFERENCE_BYTES: usize = 2_048;
const MAX_SIGMA_AUTHOR_BYTES: usize = 512;
pub(crate) const CORRELATION_REORDER_BUDGET: Duration = Duration::from_secs(2);
pub(crate) const CORRELATION_REORDER_CAPACITY: usize = 4_096;

pub(crate) type CorrelationEventKey = (u64, String, String, u16);

pub(crate) struct PendingCorrelation {
    pub(crate) key: CorrelationEventKey,
    pub(crate) event: NormalizedEvent,
    pub(crate) process_start_key: Option<ProcessStartKey>,
    pub(crate) passes: Vec<Vec<EvaluationResult>>,
    pub(crate) complete: bool,
    pub(crate) evaluate_by: Instant,
}

pub(crate) struct EarlyDeferred {
    pub(crate) detections: Vec<EvaluationResult>,
    pub(crate) received_at: Instant,
}

pub(crate) struct CorrelationState {
    pub(crate) engine: CorrelationEngine,
    pub(crate) pending: VecDeque<PendingCorrelation>,
    /// `key -> monotonic sequence` for `O(1)` lookup into `pending`.
    pub(crate) pending_index: HashMap<CorrelationEventKey, u64>,
    pub(crate) pending_head_seq: u64,
    pub(crate) pending_next_seq: u64,
    pub(crate) early_deferred: HashMap<CorrelationEventKey, EarlyDeferred>,
    pub(crate) early_deferred_evictions: u64,
    pub(crate) expired: HashSet<CorrelationEventKey>,
    pub(crate) expired_order: VecDeque<CorrelationEventKey>,
}

impl CorrelationState {
    fn new(engine: CorrelationEngine) -> Self {
        Self {
            engine,
            pending: VecDeque::new(),
            pending_index: HashMap::new(),
            pending_head_seq: 0,
            pending_next_seq: 0,
            early_deferred: HashMap::new(),
            early_deferred_evictions: 0,
            expired: HashSet::new(),
            expired_order: VecDeque::new(),
        }
    }

    pub(crate) fn push_pending(&mut self, entry: PendingCorrelation) {
        let seq = self.pending_next_seq;
        self.pending_next_seq = self.pending_next_seq.wrapping_add(1);
        self.pending_index.insert(entry.key.clone(), seq);
        self.pending.push_back(entry);
    }

    pub(crate) fn pop_pending(&mut self) -> Option<PendingCorrelation> {
        let entry = self.pending.pop_front()?;
        let seq = self.pending_head_seq;
        self.pending_head_seq = self.pending_head_seq.wrapping_add(1);
        if self.pending_index.get(&entry.key) == Some(&seq) {
            self.pending_index.remove(&entry.key);
        }
        Some(entry)
    }

    pub(crate) fn get_pending_mut(
        &mut self,
        key: &CorrelationEventKey,
    ) -> Option<&mut PendingCorrelation> {
        let &seq = self.pending_index.get(key)?;
        let offset = seq.wrapping_sub(self.pending_head_seq) as usize;
        self.pending.get_mut(offset)
    }

    pub(crate) fn remember_expired(&mut self, key: CorrelationEventKey) {
        if self.expired.insert(key.clone()) {
            self.expired_order.push_back(key);
        }
        while self.expired_order.len() > CORRELATION_REORDER_CAPACITY {
            if let Some(oldest) = self.expired_order.pop_front() {
                self.expired.remove(&oldest);
            }
        }
    }
}

/// Compiled RSigma rules, correlation state, counts, and rule metadata.
///
/// Deliberately not `Default`: the engine has to be built through
/// [`RuleStore::new`], which applies the match-detail and event-inclusion
/// settings a bare `CorrelationEngine` would silently miss.
pub(crate) struct RuleStore {
    engine: RwLock<CorrelationState>,
    counts: HashMap<LogSourceKey, usize>,
    /// Rule id or title to description. RSigma result headers do not carry the
    /// description, so it is captured when the collection is loaded.
    descriptions: HashMap<String, String>,
    /// Rule id or title to the raw detection condition. RSigma result headers
    /// do not carry it, so it is captured for match-debug output.
    conditions: HashMap<String, String>,
    /// Bounded operator-facing metadata not carried by RSigma result headers.
    metadata: HashMap<(Option<String>, String), SigmaRuleMetadata>,
    /// `(effective_id, title)` pairs assigned to named rules that had no ID.
    /// RSigma uses the ID field to route detection results into correlations,
    /// so these IDs are removed again before Rustinel builds an alert.
    synthetic_detection_ids: std::collections::HashSet<(String, String)>,
    /// `(effective_id, title)` -> `rule.name` for detection rules that carry a
    /// `name`, so correlation references by name are matched even when the rule
    /// also has an `id`.
    detection_names: HashMap<(Option<String>, String), String>,
    /// Rule identities referenced by correlations with `generate: false` (the
    /// Sigma default) and not by any `generate: true` correlation.
    correlation_only_rules: HashSet<String>,
    /// Rule identities referenced by at least one correlation with
    /// `generate: true`. Wins over `correlation_only_rules` regardless of load
    /// order.
    generated_rules: HashSet<String>,
    /// Rules evaluated only after artifact resolution.
    deferred: DeferredRules,
}

impl RuleStore {
    pub(crate) fn new(match_debug: MatchDebugLevel) -> Self {
        let mut engine = CorrelationEngine::new(CorrelationConfig::default());
        // Rustinel keeps the NormalizedEvent on the alert and enriches process
        // context itself, so RSigma does not need to copy the event into every
        // detection result.
        engine.set_include_event(false);
        engine.set_match_detail(match_detail_level(match_debug));

        Self {
            engine: RwLock::new(CorrelationState::new(engine)),
            counts: HashMap::new(),
            descriptions: HashMap::new(),
            conditions: HashMap::new(),
            metadata: HashMap::new(),
            synthetic_detection_ids: std::collections::HashSet::new(),
            detection_names: HashMap::new(),
            correlation_only_rules: HashSet::new(),
            generated_rules: HashSet::new(),
            deferred: DeferredRules::default(),
        }
    }

    /// Acquire a shared read guard for stateless detection evaluation and
    /// quick emptiness checks.
    ///
    /// A poisoned lock is recovered rather than propagated so a panic on one
    /// event never turns into a permanent Sigma outage.
    pub(crate) fn read(&self) -> RwLockReadGuard<'_, CorrelationState> {
        self.engine.read().unwrap_or_else(|poisoned| {
            tracing::warn!(
                "Sigma correlation engine lock was poisoned by an earlier panic; \
                 continuing with the recovered state"
            );
            poisoned.into_inner()
        })
    }

    /// Lock the shared engine exclusively for correlation state updates or
    /// rule loading.
    ///
    /// A poisoned lock is recovered rather than propagated. Correlation
    /// windows may be left mid-update, which costs at most an inaccurate
    /// aggregate; losing detection entirely is worse.
    pub(crate) fn lock(&self) -> RwLockWriteGuard<'_, CorrelationState> {
        self.engine.write().unwrap_or_else(|poisoned| {
            tracing::warn!(
                "Sigma correlation engine lock was poisoned by an earlier panic; \
                 continuing with the recovered state"
            );
            poisoned.into_inner()
        })
    }

    /// Rules that only the deferred pass evaluates.
    pub(crate) fn deferred(&self) -> &DeferredRules {
        &self.deferred
    }

    /// Per-logsource loaded-rule counts, for engine stats.
    pub(crate) fn counts(&self) -> &HashMap<LogSourceKey, usize> {
        &self.counts
    }

    /// Add one complete, already-filtered Sigma collection.
    pub(crate) fn add_collection(&mut self, collection: &SigmaCollection) -> Result<()> {
        // RSigma resolves correlation references by the result's rule ID first.
        // Give an ID-less named rule its name as an internal ID so correlations
        // that use that name also work. The ID is restored before alert mapping.
        let mut compiled_collection = collection.clone();
        let mut synthetic_ids = Vec::new();
        for rule in &mut compiled_collection.rules {
            if rule.id.is_none() {
                if let Some(name) = rule.name.as_deref().filter(|name| !name.is_empty()) {
                    rule.id = Some(name.to_string());
                    synthetic_ids.push((name.to_string(), rule.title.clone()));
                }
            }
        }

        // The evaluator resolves filter targets by ID or title, while Sigma
        // also permits the detection rule's name. Expand name references to
        // every effective ID before handing the collection to the evaluator.
        let mut filter_targets_by_name: HashMap<String, Vec<String>> = HashMap::new();
        for rule in &compiled_collection.rules {
            let Some(name) = rule.name.as_ref() else {
                continue;
            };
            let effective_target = rule.id.as_ref().unwrap_or(&rule.title);
            filter_targets_by_name
                .entry(name.clone())
                .or_default()
                .push(effective_target.clone());
        }
        for filter in &mut compiled_collection.filters {
            let FilterRuleTarget::Specific(references) = &mut filter.rules else {
                continue;
            };
            let mut expanded = Vec::new();
            let mut seen = std::collections::HashSet::new();
            for reference in references.iter() {
                if seen.insert(reference.clone()) {
                    expanded.push(reference.clone());
                }
                if let Some(targets) = filter_targets_by_name.get(reference) {
                    for target in targets {
                        if seen.insert(target.clone()) {
                            expanded.push(target.clone());
                        }
                    }
                }
            }
            *references = expanded;
        }

        let mut engine = self.lock();
        engine
            .engine
            .add_collection(&compiled_collection)
            .map_err(|err| anyhow::anyhow!("{err}"))?;
        drop(engine);
        self.synthetic_detection_ids.extend(synthetic_ids);
        self.deferred
            .extend(DeferredRules::classify(&compiled_collection));

        for rule in &compiled_collection.rules {
            if let Some(name) = rule.name.as_deref().filter(|name| !name.is_empty()) {
                self.detection_names
                    .insert((rule.id.clone(), rule.title.clone()), name.to_string());
            }
        }
        for rule in &collection.rules {
            *self
                .counts
                .entry(logsource_key(&rule.logsource))
                .or_default() += 1;
            self.remember_description(rule.id.as_deref(), &rule.title, &rule.description);
            self.remember_metadata(
                rule.id.as_deref(),
                &rule.title,
                sigma_metadata(
                    rule.level,
                    rule.status,
                    rule.author.as_deref(),
                    &rule.tags,
                    &rule.references,
                ),
            );
            if let Some(condition) = rule.detection.condition_strings.first() {
                self.remember_condition(rule.id.as_deref(), &rule.title, condition);
            }
        }
        for correlation in &collection.correlations {
            for rule_ref in &correlation.rules {
                if correlation.generate {
                    self.generated_rules.insert(rule_ref.clone());
                    self.correlation_only_rules.remove(rule_ref);
                } else if !self.generated_rules.contains(rule_ref) {
                    self.correlation_only_rules.insert(rule_ref.clone());
                }
            }
            self.remember_description(
                correlation.id.as_deref(),
                &correlation.title,
                &correlation.description,
            );
            self.remember_metadata(
                correlation.id.as_deref(),
                &correlation.title,
                sigma_metadata(
                    correlation.level,
                    correlation.status,
                    correlation.author.as_deref(),
                    &correlation.tags,
                    &correlation.references,
                ),
            );
        }

        Ok(())
    }

    fn remember_description(
        &mut self,
        id: Option<&str>,
        title: &str,
        description: &Option<String>,
    ) {
        let Some(description) = description else {
            return;
        };

        if let Some(id) = id {
            self.descriptions
                .insert(id.to_string(), description.clone());
        }
        self.descriptions
            .insert(title.to_string(), description.clone());
    }

    fn remember_condition(&mut self, id: Option<&str>, title: &str, condition: &str) {
        if let Some(id) = id {
            self.conditions
                .insert(id.to_string(), condition.to_string());
        }
        self.conditions
            .insert(title.to_string(), condition.to_string());
    }

    fn remember_metadata(&mut self, id: Option<&str>, title: &str, metadata: SigmaRuleMetadata) {
        if metadata.is_empty() {
            return;
        }
        self.metadata
            .insert((id.map(str::to_string), title.to_string()), metadata);
    }

    pub(crate) fn description_for(
        &self,
        rule_id: Option<&str>,
        rule_title: &str,
    ) -> Option<String> {
        rule_id
            .and_then(|id| self.descriptions.get(id))
            .or_else(|| self.descriptions.get(rule_title))
            .cloned()
    }

    pub(crate) fn condition_for(&self, rule_id: Option<&str>, rule_title: &str) -> Option<String> {
        rule_id
            .and_then(|id| self.conditions.get(id))
            .or_else(|| self.conditions.get(rule_title))
            .cloned()
    }

    pub(crate) fn metadata_for(
        &self,
        rule_id: Option<&str>,
        rule_title: &str,
    ) -> Option<SigmaRuleMetadata> {
        self.metadata
            .get(&(rule_id.map(str::to_string), rule_title.to_string()))
            .cloned()
    }

    pub(crate) fn is_correlation_only_detection(&self, result: &EvaluationResult) -> bool {
        if !result.is_detection() || self.correlation_only_rules.is_empty() {
            return false;
        }
        let name = self
            .detection_names
            .get(&(
                result.header.rule_id.clone(),
                result.header.rule_title.clone(),
            ))
            .map(String::as_str);
        let identities = [
            result.header.rule_id.as_deref(),
            name,
            Some(result.header.rule_title.as_str()),
        ];
        identities
            .into_iter()
            .flatten()
            .any(|identity| self.correlation_only_rules.contains(identity))
            && !identities
                .into_iter()
                .flatten()
                .any(|identity| self.generated_rules.contains(identity))
    }

    pub(crate) fn restore_synthetic_detection_id(&self, result: &mut EvaluationResult) {
        if !result.is_detection() {
            return;
        }

        if let Some(id) = result.header.rule_id.as_deref() {
            if self
                .synthetic_detection_ids
                .contains(&(id.to_string(), result.header.rule_title.clone()))
            {
                result.header.rule_id = None;
            }
        }
    }
}

fn sigma_metadata(
    level: Option<Level>,
    status: Option<Status>,
    author: Option<&str>,
    tags: &[String],
    references: &[String],
) -> SigmaRuleMetadata {
    let (tags, tags_truncated) = bounded_strings(tags, MAX_SIGMA_TAGS, MAX_SIGMA_TAG_BYTES);
    let (references, references_truncated) =
        bounded_strings(references, MAX_SIGMA_REFERENCES, MAX_SIGMA_REFERENCE_BYTES);
    let (author, author_truncated) = author
        .map(|author| bounded_string(author, MAX_SIGMA_AUTHOR_BYTES))
        .map(|(author, truncated)| (Some(author), truncated))
        .unwrap_or((None, false));

    SigmaRuleMetadata {
        level: level.map(|level| level.as_str().to_string()),
        status: status.map(status_name).map(str::to_string),
        author,
        tags,
        references,
        truncated: tags_truncated || references_truncated || author_truncated,
    }
}

fn status_name(status: Status) -> &'static str {
    match status {
        Status::Stable => "stable",
        Status::Test => "test",
        Status::Experimental => "experimental",
        Status::Deprecated => "deprecated",
        Status::Unsupported => "unsupported",
    }
}

fn bounded_strings(values: &[String], max_count: usize, max_bytes: usize) -> (Vec<String>, bool) {
    let mut truncated = values.len() > max_count;
    let values = values
        .iter()
        .take(max_count)
        .map(|value| {
            let (value, value_truncated) = bounded_string(value, max_bytes);
            truncated |= value_truncated;
            value
        })
        .collect();
    (values, truncated)
}

fn bounded_string(value: &str, max_bytes: usize) -> (String, bool) {
    if value.len() <= max_bytes {
        return (value.to_string(), false);
    }
    let mut end = max_bytes;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    (value[..end].to_string(), true)
}

fn match_detail_level(debug: MatchDebugLevel) -> MatchDetailLevel {
    match debug {
        MatchDebugLevel::Off => MatchDetailLevel::Off,
        MatchDebugLevel::Summary => MatchDetailLevel::Summary,
        MatchDebugLevel::Full => MatchDetailLevel::Full,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sigma_metadata_is_bounded_without_splitting_utf8() {
        let tags = (0..=MAX_SIGMA_TAGS)
            .map(|index| format!("tag-{index}"))
            .collect::<Vec<_>>();
        let references = vec!["é".repeat(MAX_SIGMA_REFERENCE_BYTES)];

        let metadata = sigma_metadata(
            Some(Level::High),
            Some(Status::Stable),
            Some(&"a".repeat(MAX_SIGMA_AUTHOR_BYTES + 1)),
            &tags,
            &references,
        );

        assert_eq!(metadata.tags.len(), MAX_SIGMA_TAGS);
        assert!(metadata.references[0].len() <= MAX_SIGMA_REFERENCE_BYTES);
        assert!(metadata.author.as_ref().unwrap().len() <= MAX_SIGMA_AUTHOR_BYTES);
        assert!(metadata.truncated);
    }
}
