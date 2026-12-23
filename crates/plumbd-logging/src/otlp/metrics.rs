use crate::otlp::proto::{
    AGGREGATION_TEMPORALITY_CUMULATIVE, AnyValue, ExportMetricsServiceRequest, Gauge,
    InstrumentationScope, KeyValue, Metric, NumberDataPoint, Resource, ResourceMetrics,
    ScopeMetrics, Sum, metric, number_data_point,
};

const FORBIDDEN_METRIC_ATTR_KEYS: [&str; 9] = [
    "session_id",
    "source",
    "destination",
    "endpoint",
    "address",
    "target",
    "peer",
    "client",
    "remote",
];

/// Static low-cardinality attribute pair for a metric data point.
///
/// Using `&'static str` prevents dynamic high-cardinality labels (such as
/// session IDs or endpoints) from entering metric series.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetricAttr {
    pub key: &'static str,
    pub value: &'static str,
}

impl MetricAttr {
    pub const fn new(key: &'static str, value: &'static str) -> Self {
        Self { key, value }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricKind {
    /// Cumulative monotonic integer sum.
    Counter,
    /// Point-in-time integer gauge.
    Gauge,
}

#[derive(Debug, Clone)]
pub struct MetricPoint {
    pub attributes: &'static [MetricAttr],
    pub value: u64,
}

impl MetricPoint {
    pub fn new(value: u64) -> Self {
        Self {
            attributes: &[],
            value,
        }
    }

    pub fn with_attrs(attributes: &'static [MetricAttr], value: u64) -> Self {
        Self { attributes, value }
    }
}

#[derive(Debug, Clone)]
pub struct MetricFamily {
    pub name: &'static str,
    pub description: &'static str,
    pub unit: &'static str,
    pub kind: MetricKind,
    pub points: Vec<MetricPoint>,
}

/// Callback invoked periodically and on graceful shutdown to collect metrics
/// without coupling `plumbd-logging` to `plumbd-engine` or `plumbd-policy`.
pub trait MetricsSource: Send + Sync {
    fn collect(&self, out: &mut Vec<MetricFamily>);
}

pub(crate) fn build_metrics_request(
    resource: &Resource,
    scope: &InstrumentationScope,
    start_time_unix_nano: u64,
    now_unix_nano: u64,
    families: Vec<MetricFamily>,
) -> ExportMetricsServiceRequest {
    let metrics = families
        .into_iter()
        .map(|family| {
            let start = match family.kind {
                MetricKind::Counter => start_time_unix_nano,
                MetricKind::Gauge => 0,
            };
            let data_points = family
                .points
                .into_iter()
                .map(|point| {
                    let attributes = point
                        .attributes
                        .iter()
                        .map(|attr| {
                            debug_assert!(
                                !FORBIDDEN_METRIC_ATTR_KEYS
                                    .iter()
                                    .any(|bad| attr.key.eq_ignore_ascii_case(bad)),
                                "high-cardinality metric attribute key forbidden: {}",
                                attr.key
                            );
                            KeyValue::new(attr.key, AnyValue::string(attr.value))
                        })
                        .collect();
                    let clamped = i64::try_from(point.value).unwrap_or(i64::MAX);
                    NumberDataPoint {
                        start_time_unix_nano: start,
                        time_unix_nano: now_unix_nano,
                        value: Some(number_data_point::Value::AsInt(clamped)),
                        attributes,
                        flags: 0,
                    }
                })
                .collect();

            let data = match family.kind {
                MetricKind::Counter => Some(metric::Data::Sum(Sum {
                    data_points,
                    aggregation_temporality: AGGREGATION_TEMPORALITY_CUMULATIVE,
                    is_monotonic: true,
                })),
                MetricKind::Gauge => Some(metric::Data::Gauge(Gauge { data_points })),
            };

            Metric {
                name: family.name.to_owned(),
                description: family.description.to_owned(),
                unit: family.unit.to_owned(),
                data,
            }
        })
        .collect();

    ExportMetricsServiceRequest {
        resource_metrics: vec![ResourceMetrics {
            resource: Some(resource.clone()),
            scope_metrics: vec![ScopeMetrics {
                scope: Some(scope.clone()),
                metrics,
                schema_url: String::new(),
            }],
            schema_url: String::new(),
        }],
    }
}
