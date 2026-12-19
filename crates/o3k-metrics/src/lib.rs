//! Bounded, dependency-free Prometheus text exposition for O3K processes.
//!
//! This crate intentionally implements only the small metrics surface defined
//! by ADR-0199 / SPEC-0053. Metric names, help text, label names, and label
//! value vocabularies are owned by callers at bounded instrumentation points.
//! The registry enforces a hard logical-series cap and renders deterministic
//! Prometheus text format 0.0.4 without accepting arbitrary tenant, resource,
//! request-path, or secret values.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{
    Arc, Mutex, MutexGuard,
    atomic::{AtomicU64, Ordering},
};
use std::time::Duration;

/// Default hard bound on logical metric series (a histogram is one logical
/// series regardless of its fixed bucket count).
pub const DEFAULT_MAX_SERIES: usize = 2048;

/// Maximum rendered label value length in bytes. Instrumentation call sites
/// pass only bounded enum values or matched route templates; this is a final
/// defensive bound, not a secret-redaction mechanism.
pub const MAX_LABEL_VALUE_BYTES: usize = 160;

/// Prometheus text exposition content type.
pub const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Fixed HTTP request duration buckets in seconds.
pub const HTTP_DURATION_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

/// Fixed reconciler loop duration buckets in seconds.
pub const RECONCILER_DURATION_BUCKETS: &[f64] =
    &[0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0];

/// Fixed bounded database probe duration buckets in seconds.
pub const DB_PROBE_DURATION_BUCKETS: &[f64] = &[
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
];

const DROPPED_METRIC: &str = "o3k_metrics_dropped_observations_total";
const DROPPED_HELP: &str = "Total metric observations or initializations dropped because the bounded series cap was reached.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MetricKind {
    Counter,
    Gauge,
    Histogram,
}

impl MetricKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Counter => "counter",
            Self::Gauge => "gauge",
            Self::Histogram => "histogram",
        }
    }
}

#[derive(Clone, Copy)]
struct FamilyDef {
    help: &'static str,
    kind: MetricKind,
    buckets: &'static [f64],
}

struct HistogramValue {
    buckets: Vec<u64>,
    sum: f64,
    count: u64,
}

enum SeriesValue {
    Counter(f64),
    Gauge(f64),
    Histogram(HistogramValue),
}

type Labels = Vec<(String, String)>;

struct Inner {
    defs: BTreeMap<String, FamilyDef>,
    series: BTreeMap<String, BTreeMap<Labels, SeriesValue>>,
}

impl Inner {
    fn new() -> Self {
        Self {
            defs: BTreeMap::new(),
            series: BTreeMap::new(),
        }
    }

    fn series_count(&self) -> usize {
        self.series.values().map(BTreeMap::len).sum()
    }
}

/// Shared bounded metrics registry.
#[derive(Clone)]
pub struct Metrics {
    inner: Arc<Mutex<Inner>>,
    max_series: usize,
    dropped: Arc<AtomicU64>,
}

impl std::fmt::Debug for Metrics {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Metrics")
            .field("max_series", &self.max_series)
            .field("series_count", &self.series_count())
            .field("dropped_observations", &self.dropped_observations())
            .finish()
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    /// Creates a registry with the default hard series bound.
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_series(DEFAULT_MAX_SERIES)
    }

    /// Creates a registry with an explicit hard series bound.
    #[must_use]
    pub fn with_max_series(max_series: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner::new())),
            max_series,
            dropped: Arc::new(AtomicU64::new(0)),
        }
    }

    #[must_use]
    pub const fn max_series(&self) -> usize {
        self.max_series
    }

    /// Returns the current number of logical series in the registry.
    #[must_use]
    pub fn series_count(&self) -> usize {
        self.lock_inner().series_count()
    }

    #[must_use]
    pub fn dropped_observations(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    fn lock_inner(&self) -> MutexGuard<'_, Inner> {
        match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn normalize_labels(labels: &[(&str, &str)]) -> Option<Labels> {
        let mut normalized: Labels = Vec::with_capacity(labels.len());
        for (name, value) in labels {
            if !is_valid_label_name(name) {
                return None;
            }
            normalized.push(((*name).to_owned(), bounded_label_value(value)));
        }
        normalized.sort_by(|left, right| left.0.cmp(&right.0));
        if normalized.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return None;
        }
        Some(normalized)
    }

    fn reject_invalid_observation(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
    }

    fn ensure_definition(inner: &mut Inner, name: &str, def: FamilyDef) {
        inner.defs.entry(name.to_owned()).or_insert(def);
    }

    fn allow_new_series<'a>(
        &self,
        inner: &'a mut Inner,
        name: &str,
        labels: &Labels,
    ) -> Option<&'a mut BTreeMap<Labels, SeriesValue>> {
        let already_present = inner
            .series
            .get(name)
            .is_some_and(|family| family.contains_key(labels));
        if !already_present && inner.series_count() >= self.max_series {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        Some(inner.series.entry(name.to_owned()).or_default())
    }

    fn set_scalar(&self, name: &str, def: FamilyDef, labels: &[(&str, &str)], value: f64) {
        let Some(labels) = Self::normalize_labels(labels) else {
            self.reject_invalid_observation();
            return;
        };
        let mut inner = self.lock_inner();
        Self::ensure_definition(&mut inner, name, def);
        let Some(family) = self.allow_new_series(&mut inner, name, &labels) else {
            return;
        };
        let value = if value.is_finite() { value } else { 0.0 };
        family.insert(
            labels,
            match def.kind {
                MetricKind::Counter => SeriesValue::Counter(value),
                MetricKind::Gauge => SeriesValue::Gauge(value),
                MetricKind::Histogram => return,
            },
        );
    }

    fn increment_counter(&self, name: &str, def: FamilyDef, labels: &[(&str, &str)]) {
        self.add_counter(name, def, labels, 1.0);
    }

    fn add_counter(&self, name: &str, def: FamilyDef, labels: &[(&str, &str)], delta: f64) {
        let Some(labels) = Self::normalize_labels(labels) else {
            self.reject_invalid_observation();
            return;
        };
        let mut inner = self.lock_inner();
        Self::ensure_definition(&mut inner, name, def);
        let Some(family) = self.allow_new_series(&mut inner, name, &labels) else {
            return;
        };
        if let SeriesValue::Counter(value) =
            family.entry(labels).or_insert(SeriesValue::Counter(0.0))
        {
            *value += delta;
        }
    }

    fn observe_histogram(
        &self,
        name: &str,
        def: FamilyDef,
        labels: &[(&str, &str)],
        duration: Duration,
    ) {
        let Some(labels) = Self::normalize_labels(labels) else {
            self.reject_invalid_observation();
            return;
        };
        let mut inner = self.lock_inner();
        Self::ensure_definition(&mut inner, name, def);
        let Some(family) = self.allow_new_series(&mut inner, name, &labels) else {
            return;
        };
        let value = duration.as_secs_f64();
        let value = if value.is_finite() {
            value.max(0.0)
        } else {
            0.0
        };
        let entry = family.entry(labels).or_insert_with(|| {
            SeriesValue::Histogram(HistogramValue {
                buckets: vec![0; def.buckets.len()],
                sum: 0.0,
                count: 0,
            })
        });
        if let SeriesValue::Histogram(histogram) = entry {
            // Store per-bucket counts; the renderer produces Prometheus
            // cumulative buckets.
            if let Some(index) = def.buckets.iter().position(|upper| value <= *upper) {
                histogram.buckets[index] = histogram.buckets[index].saturating_add(1);
            }
            histogram.sum += value;
            histogram.count = histogram.count.saturating_add(1);
        }
    }

    /// Records one handled HTTP request and its duration.
    pub fn record_http_request(
        &self,
        service: &str,
        method: &str,
        route: &str,
        status: &str,
        duration: Duration,
    ) {
        let labels = [
            ("service", service),
            ("method", method),
            ("route", route),
            ("status", status),
        ];
        self.increment_counter(
            "o3k_http_requests_total",
            FamilyDef {
                help: "Total HTTP requests handled by an O3K service.",
                kind: MetricKind::Counter,
                buckets: &[],
            },
            &labels,
        );
        self.observe_histogram(
            "o3k_http_request_duration_seconds",
            FamilyDef {
                help: "HTTP request duration in seconds by bounded route labels.",
                kind: MetricKind::Histogram,
                buckets: HTTP_DURATION_BUCKETS,
            },
            &labels,
            duration,
        );
    }

    /// Initializes zero-valued series for a bounded reconciler name so the
    /// scrape exposes the family before the first scheduled pass completes.
    /// Initialization is one registry critical section and never resets an
    /// existing counter, histogram, or gauge value.
    pub fn init_reconciler(&self, service: &str, reconciler: &str) {
        let Some(success_labels) = Self::normalize_labels(&[
            ("service", service),
            ("reconciler", reconciler),
            ("outcome", "success"),
        ]) else {
            self.reject_invalid_observation();
            return;
        };
        let Some(error_labels) = Self::normalize_labels(&[
            ("service", service),
            ("reconciler", reconciler),
            ("outcome", "error"),
        ]) else {
            self.reject_invalid_observation();
            return;
        };
        let Some(loop_labels) =
            Self::normalize_labels(&[("service", service), ("reconciler", reconciler)])
        else {
            self.reject_invalid_observation();
            return;
        };
        let mut inner = self.lock_inner();
        Self::ensure_definition(
            &mut inner,
            "o3k_reconciler_runs_total",
            FamilyDef {
                help: "Total reconciler loop passes by bounded outcome.",
                kind: MetricKind::Counter,
                buckets: &[],
            },
        );
        Self::ensure_definition(
            &mut inner,
            "o3k_reconciler_duration_seconds",
            FamilyDef {
                help: "Reconciler loop pass duration in seconds.",
                kind: MetricKind::Histogram,
                buckets: RECONCILER_DURATION_BUCKETS,
            },
        );
        Self::ensure_definition(
            &mut inner,
            "o3k_reconciler_lag_seconds",
            FamilyDef {
                help: "Last observed reconciler scheduling lag in seconds.",
                kind: MetricKind::Gauge,
                buckets: &[],
            },
        );
        if let Some(family) =
            self.allow_new_series(&mut inner, "o3k_reconciler_runs_total", &success_labels)
        {
            family
                .entry(success_labels)
                .or_insert(SeriesValue::Counter(0.0));
        }
        if let Some(family) =
            self.allow_new_series(&mut inner, "o3k_reconciler_runs_total", &error_labels)
        {
            family
                .entry(error_labels)
                .or_insert(SeriesValue::Counter(0.0));
        }
        if let Some(family) =
            self.allow_new_series(&mut inner, "o3k_reconciler_duration_seconds", &loop_labels)
        {
            family.entry(loop_labels.clone()).or_insert_with(|| {
                SeriesValue::Histogram(HistogramValue {
                    buckets: vec![0; RECONCILER_DURATION_BUCKETS.len()],
                    sum: 0.0,
                    count: 0,
                })
            });
        }
        if let Some(family) =
            self.allow_new_series(&mut inner, "o3k_reconciler_lag_seconds", &loop_labels)
        {
            family.entry(loop_labels).or_insert(SeriesValue::Gauge(0.0));
        }
    }

    /// Records one completed reconciler loop pass.
    pub fn record_reconciler_run(
        &self,
        service: &str,
        reconciler: &str,
        outcome: &str,
        duration: Duration,
        lag: Duration,
    ) {
        let run_labels = [
            ("service", service),
            ("reconciler", reconciler),
            ("outcome", outcome),
        ];
        self.increment_counter(
            "o3k_reconciler_runs_total",
            FamilyDef {
                help: "Total reconciler loop passes by bounded outcome.",
                kind: MetricKind::Counter,
                buckets: &[],
            },
            &run_labels,
        );
        let loop_labels = [("service", service), ("reconciler", reconciler)];
        self.observe_histogram(
            "o3k_reconciler_duration_seconds",
            FamilyDef {
                help: "Reconciler loop pass duration in seconds.",
                kind: MetricKind::Histogram,
                buckets: RECONCILER_DURATION_BUCKETS,
            },
            &loop_labels,
            duration,
        );
        self.set_scalar(
            "o3k_reconciler_lag_seconds",
            FamilyDef {
                help: "Last observed reconciler scheduling lag in seconds.",
                kind: MetricKind::Gauge,
                buckets: &[],
            },
            &loop_labels,
            lag.as_secs_f64(),
        );
    }

    /// Sets the number of durable operations in one bounded non-terminal state.
    pub fn set_operations_state(&self, service: &str, state: &str, count: u64) {
        self.set_scalar(
            "o3k_operations",
            FamilyDef {
                help: "Current durable non-terminal operations by bounded state.",
                kind: MetricKind::Gauge,
                buckets: &[],
            },
            &[("service", service), ("state", state)],
            count as f64,
        );
    }

    /// Counts one work-lease acquisition outcome.
    pub fn record_lease_acquisition(&self, service: &str, kind: &str, outcome: &str) {
        self.increment_counter(
            "o3k_lease_acquisitions_total",
            FamilyDef {
                help: "Total work-lease acquisition attempts by bounded work kind and outcome.",
                kind: MetricKind::Counter,
                buckets: &[],
            },
            &[("service", service), ("kind", kind), ("outcome", outcome)],
        );
    }

    /// Counts one observed lease loss or failed renewal/release.
    pub fn record_lease_loss(&self, service: &str, kind: &str, reason: &str) {
        self.increment_counter(
            "o3k_lease_losses_total",
            FamilyDef {
                help: "Total observed work-lease losses by bounded work kind and reason.",
                kind: MetricKind::Counter,
                buckets: &[],
            },
            &[("service", service), ("kind", kind), ("reason", reason)],
        );
    }

    /// Counts one rejected stale or conflicting fence/lease operation.
    pub fn record_fencing_rejection(&self, service: &str, kind: &str, reason: &str) {
        self.increment_counter(
            "o3k_fencing_rejections_total",
            FamilyDef {
                help: "Total operations rejected because a controller or workflow fence was not current.",
                kind: MetricKind::Counter,
                buckets: &[],
            },
            &[("service", service), ("kind", kind), ("reason", reason)],
        );
    }

    /// Counts one local workflow-lease guard rejection caused by quiescence,
    /// contention, lock availability, or uncertain renewal/release state.
    pub fn record_lease_guard_rejection(&self, service: &str, kind: &str, reason: &str) {
        self.increment_counter(
            "o3k_lease_guard_rejections_total",
            FamilyDef {
                help: "Total operations rejected locally by a bounded lease guard before mutation.",
                kind: MetricKind::Counter,
                buckets: &[],
            },
            &[("service", service), ("kind", kind), ("reason", reason)],
        );
    }

    /// Counts one bounded metrics sampler failure. Callers retain the last
    /// successful gauge values instead of overwriting them with fabricated
    /// zeros when sampling fails.
    pub fn record_sampler_error(&self, service: &str, sampler: &str) {
        self.increment_counter(
            "o3k_metrics_sampler_errors_total",
            FamilyDef {
                help: "Total bounded metrics sampler sample failures.",
                kind: MetricKind::Counter,
                buckets: &[],
            },
            &[("service", service), ("sampler", sampler)],
        );
    }

    /// Sets a database connection-pool gauge.
    pub fn set_db_pool_connections(&self, service: &str, backend: &str, state: &str, count: u32) {
        self.set_scalar(
            "o3k_db_pool_connections",
            FamilyDef {
                help: "Database connection pool connections by bounded backend and state.",
                kind: MetricKind::Gauge,
                buckets: &[],
            },
            &[("service", service), ("backend", backend), ("state", state)],
            f64::from(count),
        );
    }

    /// Records one bounded database readiness probe and its duration.
    pub fn record_db_probe(&self, service: &str, backend: &str, success: bool, duration: Duration) {
        let labels = [("service", service), ("backend", backend)];
        self.observe_histogram(
            "o3k_db_probe_duration_seconds",
            FamilyDef {
                help: "Duration in seconds of the bounded database readiness probe.",
                kind: MetricKind::Histogram,
                buckets: DB_PROBE_DURATION_BUCKETS,
            },
            &labels,
            duration,
        );
        self.add_counter(
            "o3k_db_probe_failures_total",
            FamilyDef {
                help: "Total failed bounded database readiness probes.",
                kind: MetricKind::Counter,
                buckets: &[],
            },
            &labels,
            if success { 0.0 } else { 1.0 },
        );
    }

    /// Sets the current number of compute agents in a bounded session state.
    pub fn set_agent_sessions(&self, service: &str, state: &str, count: usize) {
        self.set_scalar(
            "o3k_agent_sessions",
            FamilyDef {
                help: "Current compute agents by bounded session state.",
                kind: MetricKind::Gauge,
                buckets: &[],
            },
            &[("service", service), ("state", state)],
            count as f64,
        );
    }

    /// Sets an explicitly named gauge. Used for the shared service-readiness
    /// metric that pre-dates the domain-specific helpers.
    pub fn set_gauge(
        &self,
        name: &'static str,
        help: &'static str,
        value: f64,
        labels: &[(&'static str, &str)],
    ) {
        self.set_scalar(
            name,
            FamilyDef {
                help,
                kind: MetricKind::Gauge,
                buckets: &[],
            },
            labels,
            value,
        );
    }

    /// Sets a gauge and renders the registry in one lock critical section so
    /// concurrent scrapes cannot observe a different value than this update.
    /// Invalid labels still drop the observation and render the existing state.
    #[must_use]
    pub fn set_gauge_and_render(
        &self,
        name: &'static str,
        help: &'static str,
        value: f64,
        labels: &[(&'static str, &str)],
    ) -> String {
        let normalized = Self::normalize_labels(labels);
        let mut inner = self.lock_inner();
        let Some(labels) = normalized else {
            self.reject_invalid_observation();
            return self.render_inner(&inner);
        };
        let def = FamilyDef {
            help,
            kind: MetricKind::Gauge,
            buckets: &[],
        };
        Self::ensure_definition(&mut inner, name, def);
        if let Some(family) = self.allow_new_series(&mut inner, name, &labels) {
            let value = if value.is_finite() { value } else { 0.0 };
            family.insert(labels, SeriesValue::Gauge(value));
        }
        self.render_inner(&inner)
    }

    /// Renders deterministic Prometheus text exposition format 0.0.4.
    #[must_use]
    pub fn render(&self) -> String {
        let inner = self.lock_inner();
        self.render_inner(&inner)
    }

    fn render_inner(&self, inner: &Inner) -> String {
        let mut output = String::new();
        for (name, def) in &inner.defs {
            if name == DROPPED_METRIC {
                continue;
            }
            let Some(family) = inner.series.get(name) else {
                continue;
            };
            if family.is_empty() {
                continue;
            }
            let _ = writeln!(output, "# HELP {name} {}", escape_help(def.help));
            let _ = writeln!(output, "# TYPE {name} {}", def.kind.as_str());
            for (labels, value) in family {
                render_series(&mut output, name, def, labels, value);
            }
        }
        let dropped = self.dropped.load(Ordering::Relaxed);
        let _ = writeln!(output, "# HELP {DROPPED_METRIC} {DROPPED_HELP}");
        let _ = writeln!(output, "# TYPE {DROPPED_METRIC} counter");
        let _ = writeln!(output, "{DROPPED_METRIC} {dropped}");
        output
    }
}

fn render_series(
    output: &mut String,
    name: &str,
    def: &FamilyDef,
    labels: &Labels,
    value: &SeriesValue,
) {
    match value {
        SeriesValue::Counter(value) | SeriesValue::Gauge(value) => {
            let _ = writeln!(
                output,
                "{name}{} {}",
                render_labels(labels, None),
                format_float(*value)
            );
        }
        SeriesValue::Histogram(histogram) => {
            let mut cumulative = 0u64;
            for (index, upper) in def.buckets.iter().enumerate() {
                cumulative = cumulative
                    .saturating_add(histogram.buckets.get(index).copied().unwrap_or_default());
                let _ = writeln!(
                    output,
                    "{name}_bucket{} {}",
                    render_labels(labels, Some(&format_float(*upper))),
                    cumulative
                );
            }
            let _ = writeln!(
                output,
                "{name}_bucket{} {}",
                render_labels(labels, Some("+Inf")),
                histogram.count
            );
            let _ = writeln!(
                output,
                "{name}_sum{} {}",
                render_labels(labels, None),
                format_float(histogram.sum)
            );
            let _ = writeln!(
                output,
                "{name}_count{} {}",
                render_labels(labels, None),
                histogram.count
            );
        }
    }
}

fn render_labels(labels: &Labels, le: Option<&str>) -> String {
    if labels.is_empty() && le.is_none() {
        return String::new();
    }
    let mut rendered = String::from("{");
    for (index, (name, value)) in labels.iter().enumerate() {
        if index > 0 {
            rendered.push(',');
        }
        let _ = write!(rendered, "{}=\"{}\"", name, escape_label_value(value));
    }
    if let Some(le) = le {
        if !labels.is_empty() {
            rendered.push(',');
        }
        let _ = write!(rendered, "le=\"{}\"", escape_label_value(le));
    }
    rendered.push('}');
    rendered
}

fn format_float(value: f64) -> String {
    if !value.is_finite() || value == 0.0 {
        "0".to_owned()
    } else {
        format!("{value}")
    }
}

fn escape_help(value: &str) -> String {
    value.replace('\\', "\\\\").replace('\n', "\\n")
}

fn escape_label_value(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '"' => escaped.push_str("\\\""),
            character if character.is_control() => escaped.push(' '),
            character => escaped.push(character),
        }
    }
    escaped
}

fn is_valid_label_name(name: &str) -> bool {
    let mut characters = name.chars();
    let Some(first) = characters.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    characters.all(|character| character.is_ascii_alphanumeric() || character == '_')
}

fn bounded_label_value(value: &str) -> String {
    let mut sanitized = String::new();
    for character in value.chars() {
        if character.is_control() || character.is_whitespace() {
            sanitized.push('_');
        } else {
            sanitized.push(character);
        }
    }
    if sanitized.len() <= MAX_LABEL_VALUE_BYTES {
        return sanitized;
    }
    let mut end = MAX_LABEL_VALUE_BYTES;
    while !sanitized.is_char_boundary(end) {
        end -= 1;
    }
    sanitized.truncate(end);
    sanitized
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_prometheus_text_with_help_type_and_histogram_buckets() {
        let metrics = Metrics::with_max_series(16);
        metrics.record_http_request(
            "o3kd",
            "GET",
            "/v2.1/{project_id}/servers/{id}",
            "200",
            Duration::from_millis(15),
        );
        let rendered = metrics.render();
        assert!(rendered.contains("# TYPE o3k_http_requests_total counter"));
        assert!(rendered.contains(
            "o3k_http_requests_total{method=\"GET\",route=\"/v2.1/{project_id}/servers/{id}\",service=\"o3kd\",status=\"200\"} 1"
        ));
        assert!(rendered.contains("# TYPE o3k_http_request_duration_seconds histogram"));
        assert!(rendered.contains("o3k_http_request_duration_seconds_bucket{"));
        assert!(rendered.contains("le=\"0.005\"} 0"));
        assert!(rendered.contains("le=\"0.01\"} 0"));
        assert!(rendered.contains("le=\"0.025\"} 1"));
        assert!(rendered.contains("le=\"1\"} 1"));
        assert!(rendered.contains("le=\"+Inf\"} 1"));
        assert!(rendered.contains("o3k_http_request_duration_seconds_count{"));
        assert!(rendered.contains(&format!("{DROPPED_METRIC} 0")));
    }

    #[test]
    fn series_cap_drops_new_observations_and_counts_drops() {
        let metrics = Metrics::with_max_series(2);
        metrics.record_http_request(
            "o3kd",
            "GET",
            "/v2.1/{project_id}/servers",
            "200",
            Duration::from_millis(1),
        );
        metrics.record_http_request(
            "o3kd",
            "GET",
            "/v2.1/{project_id}/flavors",
            "200",
            Duration::from_millis(1),
        );
        metrics.record_http_request(
            "o3kd",
            "GET",
            "/v2.1/{project_id}/networks",
            "200",
            Duration::from_millis(1),
        );
        assert_eq!(metrics.series_count(), 2);
        // The second and third requests each drop both their counter and
        // histogram observations once the two-series cap is full.
        assert_eq!(metrics.dropped_observations(), 4);
        let rendered = metrics.render();
        assert!(rendered.contains("o3k_http_requests_total"));
        assert!(!rendered.contains("/v2.1/{project_id}/networks"));
        assert!(rendered.contains(&format!("{DROPPED_METRIC} 4")));
    }

    #[test]
    fn records_lease_acquisition_loss_and_fencing_rejection() {
        let metrics = Metrics::new();
        metrics.record_lease_acquisition("o3k-compute", "create_convergence", "acquired");
        metrics.record_lease_loss("o3k-compute", "create_convergence", "release_not_held");
        metrics.record_fencing_rejection("o3kd", "storage_workflow", "stale_epoch");
        let rendered = metrics.render();
        assert!(rendered.contains("# TYPE o3k_lease_acquisitions_total counter"));
        assert!(rendered.contains(
            "o3k_lease_acquisitions_total{kind=\"create_convergence\",outcome=\"acquired\",service=\"o3k-compute\"} 1"
        ));
        assert!(rendered.contains("# TYPE o3k_lease_losses_total counter"));
        assert!(rendered.contains(
            "o3k_lease_losses_total{kind=\"create_convergence\",reason=\"release_not_held\",service=\"o3k-compute\"} 1"
        ));
        assert!(rendered.contains("# TYPE o3k_fencing_rejections_total counter"));
        assert!(rendered.contains(
            "o3k_fencing_rejections_total{kind=\"storage_workflow\",reason=\"stale_epoch\",service=\"o3kd\"} 1"
        ));
    }

    #[test]
    fn label_values_escape_quotes_and_backslashes_and_scrub_controls() {
        let metrics = Metrics::new();
        metrics.set_gauge(
            "o3k_test_gauge",
            "Test gauge.",
            1.0,
            &[("label", "value\"with\\escape\nand-newline")],
        );
        let rendered = metrics.render();
        assert!(rendered.contains("label=\"value\\\"with\\\\escape_and-newline\""));
        assert_eq!(escape_label_value("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }

    #[test]
    fn reinitializing_reconciler_preserves_existing_counters_histograms_and_lag() {
        let metrics = Metrics::new();
        metrics.init_reconciler("o3k-compute", "attachment");
        metrics.record_reconciler_run(
            "o3k-compute",
            "attachment",
            "success",
            Duration::from_millis(50),
            Duration::from_millis(7),
        );
        metrics.init_reconciler("o3k-compute", "attachment");
        let rendered = metrics.render();
        assert!(
            rendered.contains(
                "o3k_reconciler_runs_total{outcome=\"success\",reconciler=\"attachment\",service=\"o3k-compute\"} 1"
            ),
            "re-init reset counter: {rendered}"
        );
        assert!(
            rendered.contains(
                "o3k_reconciler_duration_seconds_count{reconciler=\"attachment\",service=\"o3k-compute\"} 1"
            ),
            "re-init reset histogram: {rendered}"
        );
        assert!(
            rendered.contains(
                "o3k_reconciler_lag_seconds{reconciler=\"attachment\",service=\"o3k-compute\"} 0.007"
            ),
            "re-init reset lag gauge: {rendered}"
        );
    }

    #[test]
    fn malformed_or_duplicate_label_names_are_dropped_and_counted() {
        let metrics = Metrics::new();
        metrics.set_gauge(
            "o3k_test_gauge",
            "Test gauge.",
            1.0,
            &[("valid_name", "kept")],
        );
        assert_eq!(metrics.series_count(), 1);
        assert_eq!(metrics.dropped_observations(), 0);

        for invalid in [
            &[("bad-name", "x")][..],
            &[("9starts_with_digit", "x")][..],
            &[("", "x")][..],
            &[("has space", "x")][..],
            &[("duplicate", "a"), ("duplicate", "b")][..],
        ] {
            metrics.set_gauge("o3k_test_gauge", "Test gauge.", 2.0, invalid);
        }
        assert_eq!(metrics.series_count(), 1);
        assert_eq!(metrics.dropped_observations(), 5);
        let rendered = metrics.render();
        assert!(rendered.contains("valid_name=\"kept\""));
        assert!(!rendered.contains("bad-name"));
        assert!(!rendered.contains("duplicate"));
        assert!(rendered.contains(&format!("{DROPPED_METRIC} 5")));
    }

    #[test]
    fn set_gauge_and_render_returns_matching_snapshot_under_concurrency() {
        let metrics = Metrics::with_max_series(4);
        std::thread::scope(|scope| {
            for writer in 0..4 {
                let metrics = &metrics;
                scope.spawn(move || {
                    for tick in 0..64 {
                        let value = (writer * 1000 + tick + 1) as f64;
                        let rendered = metrics.set_gauge_and_render(
                            "o3k_test_gauge",
                            "Test gauge.",
                            value,
                            &[("service", "o3k-compute")],
                        );
                        let expected = format!("o3k_test_gauge{{service=\"o3k-compute\"}} {value}");
                        assert!(
                            rendered.contains(&expected),
                            "rendered readiness value did not match its snapshot: {rendered}"
                        );
                    }
                });
            }
        });
        assert_eq!(metrics.series_count(), 1);
    }

    #[test]
    fn records_lease_guard_rejections_and_sampler_errors() {
        let metrics = Metrics::new();
        metrics.record_lease_guard_rejection("o3kd", "storage_workflow", "quiescing");
        metrics.record_sampler_error("o3kd", "operation_state_counts");
        let rendered = metrics.render();
        assert!(rendered.contains("# TYPE o3k_lease_guard_rejections_total counter"));
        assert!(rendered.contains(
            "o3k_lease_guard_rejections_total{kind=\"storage_workflow\",reason=\"quiescing\",service=\"o3kd\"} 1"
        ));
        assert!(rendered.contains("# TYPE o3k_metrics_sampler_errors_total counter"));
        assert!(rendered.contains(
            "o3k_metrics_sampler_errors_total{sampler=\"operation_state_counts\",service=\"o3kd\"} 1"
        ));
    }
}
