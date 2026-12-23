use crate::otlp::{
    ExporterHealth, SignalKind, now_unix_nanos,
    proto::{
        AnyValue, KeyValue, LogRecord, SEVERITY_NUMBER_DEBUG, SEVERITY_NUMBER_ERROR,
        SEVERITY_NUMBER_INFO, SEVERITY_NUMBER_TRACE, SEVERITY_NUMBER_WARN, SPAN_KIND_INTERNAL,
        STATUS_CODE_ERROR, Span, SpanEvent, SpanStatus, TRACE_FLAG_SAMPLED,
    },
    redact::redact_kv,
};
use std::{
    fmt::{self, Write as _},
    sync::Arc,
};
use tokio::sync::mpsc;
use tracing::{
    Event, Level, Metadata, Subscriber,
    field::{Field, Visit},
    level_filters::LevelFilter,
    span,
    subscriber::Interest,
};
use tracing_subscriber::{
    EnvFilter, Layer,
    layer::{Context, Filter},
    registry::{LookupSpan, SpanRef},
};

const MAX_ATTRIBUTES: usize = 128;
const MAX_SPAN_EVENTS: usize = 64;
const POLICY_TARGET: &str = "plumbd::policy";

tokio::task_local! {
    pub(crate) static IN_OTLP_EXPORTER: bool;
}

fn in_otlp_exporter() -> bool {
    IN_OTLP_EXPORTER.try_with(|inside| *inside).unwrap_or(false)
}

pub(crate) fn is_excluded_target(target: &str) -> bool {
    const PREFIXES: [&str; 6] = [
        "plumbd::otlp",
        "hyper",
        "hyper_util",
        "rustls",
        "tokio_rustls",
        "h2",
    ];
    PREFIXES.iter().any(|prefix| {
        target == *prefix
            || target
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with("::"))
    })
}

pub(crate) struct OtlpFilter {
    log_filter: Option<EnvFilter>,
    trace_filter: Option<EnvFilter>,
}

impl OtlpFilter {
    pub(crate) fn new(log_filter: Option<EnvFilter>, trace_filter: Option<EnvFilter>) -> Self {
        Self {
            log_filter,
            trace_filter,
        }
    }

    fn allows_log_event<S>(&self, event: &Event<'_>, cx: &Context<'_, S>) -> bool
    where
        S: Subscriber + for<'a> LookupSpan<'a>,
    {
        let meta = event.metadata();
        if is_excluded_target(meta.target()) {
            return false;
        }
        self.log_filter.as_ref().is_some_and(|f| {
            <EnvFilter as Filter<S>>::enabled(f, meta, cx)
                && <EnvFilter as Filter<S>>::event_enabled(f, event, cx)
        })
    }

    fn allows_trace_span<S>(&self, meta: &Metadata<'_>, cx: &Context<'_, S>) -> bool
    where
        S: Subscriber + for<'a> LookupSpan<'a>,
    {
        if is_excluded_target(meta.target()) {
            return false;
        }
        self.trace_filter
            .as_ref()
            .is_some_and(|f| <EnvFilter as Filter<S>>::enabled(f, meta, cx))
    }

    fn allows_trace_event<S>(&self, event: &Event<'_>, cx: &Context<'_, S>) -> bool
    where
        S: Subscriber + for<'a> LookupSpan<'a>,
    {
        let meta = event.metadata();
        if is_excluded_target(meta.target()) {
            return false;
        }
        self.trace_filter.as_ref().is_some_and(|f| {
            <EnvFilter as Filter<S>>::enabled(f, meta, cx)
                && <EnvFilter as Filter<S>>::event_enabled(f, event, cx)
        })
    }
}

pub(crate) struct SharedOtlpFilter(pub(crate) Arc<OtlpFilter>);

fn combine_interest(a: Interest, b: Interest) -> Interest {
    if a.is_always() || b.is_always() {
        Interest::always()
    } else if a.is_never() && b.is_never() {
        Interest::never()
    } else {
        Interest::sometimes()
    }
}

impl<S> Filter<S> for SharedOtlpFilter
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn enabled(&self, meta: &Metadata<'_>, cx: &Context<'_, S>) -> bool {
        if is_excluded_target(meta.target()) {
            return false;
        }
        let log = self
            .0
            .log_filter
            .as_ref()
            .is_some_and(|f| <EnvFilter as Filter<S>>::enabled(f, meta, cx));
        let trace = self
            .0
            .trace_filter
            .as_ref()
            .is_some_and(|f| <EnvFilter as Filter<S>>::enabled(f, meta, cx));
        log || trace
    }

    fn callsite_enabled(&self, meta: &'static Metadata<'static>) -> Interest {
        if is_excluded_target(meta.target()) {
            return Interest::never();
        }
        let log = self
            .0
            .log_filter
            .as_ref()
            .map_or_else(Interest::never, |f| {
                <EnvFilter as Filter<S>>::callsite_enabled(f, meta)
            });
        let trace = self
            .0
            .trace_filter
            .as_ref()
            .map_or_else(Interest::never, |f| {
                <EnvFilter as Filter<S>>::callsite_enabled(f, meta)
            });
        combine_interest(log, trace)
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        let log = self
            .0
            .log_filter
            .as_ref()
            .and_then(<EnvFilter as Filter<S>>::max_level_hint);
        let trace = self
            .0
            .trace_filter
            .as_ref()
            .and_then(<EnvFilter as Filter<S>>::max_level_hint);
        match (log, trace) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => Some(LevelFilter::OFF),
        }
    }

    fn event_enabled(&self, event: &Event<'_>, cx: &Context<'_, S>) -> bool {
        self.0.allows_log_event(event, cx) || self.0.allows_trace_event(event, cx)
    }

    fn on_new_span(&self, attrs: &span::Attributes<'_>, id: &span::Id, ctx: Context<'_, S>) {
        if let Some(f) = &self.0.log_filter {
            <EnvFilter as Filter<S>>::on_new_span(f, attrs, id, ctx.clone());
        }
        if let Some(f) = &self.0.trace_filter {
            <EnvFilter as Filter<S>>::on_new_span(f, attrs, id, ctx);
        }
    }

    fn on_record(&self, id: &span::Id, values: &span::Record<'_>, ctx: Context<'_, S>) {
        if let Some(f) = &self.0.log_filter {
            <EnvFilter as Filter<S>>::on_record(f, id, values, ctx.clone());
        }
        if let Some(f) = &self.0.trace_filter {
            <EnvFilter as Filter<S>>::on_record(f, id, values, ctx);
        }
    }

    fn on_enter(&self, id: &span::Id, ctx: Context<'_, S>) {
        if let Some(f) = &self.0.log_filter {
            <EnvFilter as Filter<S>>::on_enter(f, id, ctx.clone());
        }
        if let Some(f) = &self.0.trace_filter {
            <EnvFilter as Filter<S>>::on_enter(f, id, ctx);
        }
    }

    fn on_exit(&self, id: &span::Id, ctx: Context<'_, S>) {
        if let Some(f) = &self.0.log_filter {
            <EnvFilter as Filter<S>>::on_exit(f, id, ctx.clone());
        }
        if let Some(f) = &self.0.trace_filter {
            <EnvFilter as Filter<S>>::on_exit(f, id, ctx);
        }
    }

    fn on_close(&self, id: span::Id, ctx: Context<'_, S>) {
        if let Some(f) = &self.0.log_filter {
            <EnvFilter as Filter<S>>::on_close(f, id.clone(), ctx.clone());
        }
        if let Some(f) = &self.0.trace_filter {
            <EnvFilter as Filter<S>>::on_close(f, id, ctx);
        }
    }
}

#[derive(Clone, Copy)]
enum ParentTrace {
    Sampled {
        trace_id: [u8; 16],
        span_id: [u8; 8],
    },
    Unsampled,
}

enum OtlpSpanState {
    Sampled(Box<ActiveSpan>),
    Unsampled,
}

struct ActiveSpan {
    trace_id: [u8; 16],
    span_id: [u8; 8],
    parent_span_id: Option<[u8; 8]>,
    name: String,
    start_time_unix_nano: u64,
    attributes: Vec<KeyValue>,
    dropped_attributes_count: u32,
    events: Vec<SpanEvent>,
    dropped_events_count: u32,
    status: Option<SpanStatus>,
}

pub(crate) struct OtlpLayer {
    filter: Arc<OtlpFilter>,
    logs_tx: Option<mpsc::Sender<LogRecord>>,
    traces_tx: Option<mpsc::Sender<Span>>,
    sample_rate: f64,
    redact_sensitive: bool,
    health: Arc<ExporterHealth>,
}

impl OtlpLayer {
    pub(crate) fn new(
        filter: Arc<OtlpFilter>,
        logs_tx: Option<mpsc::Sender<LogRecord>>,
        traces_tx: Option<mpsc::Sender<Span>>,
        sample_rate: f64,
        redact_sensitive: bool,
        health: Arc<ExporterHealth>,
    ) -> Self {
        debug_assert!(
            sample_rate.is_finite() && (0.0..=1.0).contains(&sample_rate),
            "trace sample rate must be within 0.0..=1.0"
        );
        Self {
            filter,
            logs_tx,
            traces_tx,
            sample_rate,
            redact_sensitive,
            health,
        }
    }
}

fn find_parent_trace<S>(span_ref: &SpanRef<'_, S>) -> Option<(span::Id, ParentTrace)>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    for ancestor in span_ref.scope() {
        let extensions = ancestor.extensions();
        if let Some(state) = extensions.get::<OtlpSpanState>() {
            let trace = match state {
                OtlpSpanState::Sampled(active) => ParentTrace::Sampled {
                    trace_id: active.trace_id,
                    span_id: active.span_id,
                },
                OtlpSpanState::Unsampled => ParentTrace::Unsampled,
            };
            return Some((ancestor.id(), trace));
        }
    }
    None
}

impl<S> Layer<S> for OtlpLayer
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, attrs: &span::Attributes<'_>, id: &span::Id, ctx: Context<'_, S>) {
        if self.traces_tx.is_none() || in_otlp_exporter() {
            return;
        }
        let meta = attrs.metadata();
        if !self.filter.allows_trace_span(meta, &ctx) {
            return;
        }

        // Resolve parent trace state before mutably borrowing the new span's extensions.
        let parent_trace = if attrs.is_root() {
            None
        } else if let Some(parent_id) = attrs.parent() {
            ctx.span(parent_id)
                .and_then(|s| find_parent_trace(&s))
                .map(|(_, trace)| trace)
        } else {
            ctx.lookup_current()
                .and_then(|s| find_parent_trace(&s))
                .map(|(_, trace)| trace)
        };

        let state = match parent_trace {
            Some(ParentTrace::Unsampled) => OtlpSpanState::Unsampled,
            Some(ParentTrace::Sampled {
                trace_id,
                span_id: parent_span_id,
            }) => {
                let active = build_active_span(
                    meta,
                    attrs,
                    trace_id,
                    Some(parent_span_id),
                    self.redact_sensitive,
                );
                OtlpSpanState::Sampled(Box::new(active))
            }
            None => {
                if sample_root(self.sample_rate) {
                    let active = build_active_span(
                        meta,
                        attrs,
                        random_trace_id(),
                        None,
                        self.redact_sensitive,
                    );
                    OtlpSpanState::Sampled(Box::new(active))
                } else {
                    OtlpSpanState::Unsampled
                }
            }
        };

        if let Some(span) = ctx.span(id) {
            span.extensions_mut().insert(state);
        }
    }

    fn on_record(&self, id: &span::Id, values: &span::Record<'_>, ctx: Context<'_, S>) {
        if self.traces_tx.is_none() || in_otlp_exporter() {
            return;
        }
        let Some(span) = ctx.span(id) else {
            return;
        };
        let mut extensions = span.extensions_mut();
        let Some(OtlpSpanState::Sampled(active)) = extensions.get_mut::<OtlpSpanState>() else {
            return;
        };
        let mut visitor = AttrVisitor::new(false, self.redact_sensitive, MAX_ATTRIBUTES);
        values.record(&mut visitor);
        for kv in visitor.attributes {
            if let Some(existing) = active.attributes.iter_mut().find(|a| a.key == kv.key) {
                existing.value = kv.value;
            } else if active.attributes.len() < MAX_ATTRIBUTES {
                active.attributes.push(kv);
            } else {
                active.dropped_attributes_count = active.dropped_attributes_count.saturating_add(1);
            }
        }
        active.dropped_attributes_count = active
            .dropped_attributes_count
            .saturating_add(visitor.dropped);
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        if in_otlp_exporter() {
            return;
        }
        let want_log = self.logs_tx.is_some() && self.filter.allows_log_event(event, &ctx);
        let want_trace = self.traces_tx.is_some() && self.filter.allows_trace_event(event, &ctx);
        if !want_log && !want_trace {
            return;
        }

        let meta = event.metadata();
        let now = now_unix_nanos();
        let is_policy = meta.target() == POLICY_TARGET;
        let mut visitor = AttrVisitor::new(is_policy, self.redact_sensitive, MAX_ATTRIBUTES);
        event.record(&mut visitor);

        let span_ctx = ctx
            .event_span(event)
            .and_then(|span_ref| find_parent_trace(&span_ref));

        if want_log && let Some(logs_tx) = &self.logs_tx {
            let (trace_id, span_id, flags) = match span_ctx {
                Some((_, ParentTrace::Sampled { trace_id, span_id })) => {
                    (trace_id.to_vec(), span_id.to_vec(), TRACE_FLAG_SAMPLED)
                }
                _ => (Vec::new(), Vec::new(), 0),
            };
            let (severity_number, severity_text) = map_severity(*meta.level());
            let mut attributes = visitor.attributes.clone();
            let mut dropped_attributes_count = visitor.dropped;
            push_attr(
                &mut attributes,
                &mut dropped_attributes_count,
                MAX_ATTRIBUTES,
                KeyValue::new("log.target", AnyValue::string(meta.target())),
            );
            let record = LogRecord {
                time_unix_nano: now,
                observed_time_unix_nano: now,
                severity_number,
                severity_text: severity_text.to_owned(),
                body: visitor.message.clone().map(AnyValue::string),
                attributes,
                dropped_attributes_count,
                flags,
                trace_id,
                span_id,
                event_name: visitor.event_name.clone().unwrap_or_default(),
            };
            if logs_tx.try_send(record).is_err() {
                self.health.record_drop(SignalKind::Logs);
            }
        }

        if want_trace
            && let Some((span_id, ParentTrace::Sampled { .. })) = span_ctx
            && let Some(span) = ctx.span(&span_id)
        {
            let mut extensions = span.extensions_mut();
            if let Some(OtlpSpanState::Sampled(active)) = extensions.get_mut::<OtlpSpanState>() {
                if *meta.level() == Level::ERROR {
                    active.status = Some(SpanStatus {
                        message: visitor
                            .message
                            .clone()
                            .or_else(|| visitor.event_name.clone())
                            .unwrap_or_else(|| "error".to_owned()),
                        code: STATUS_CODE_ERROR,
                    });
                }
                if active.events.len() < MAX_SPAN_EVENTS {
                    let name = visitor
                        .event_name
                        .or(visitor.message)
                        .unwrap_or_else(|| meta.name().to_owned());
                    active.events.push(SpanEvent {
                        time_unix_nano: now,
                        name,
                        attributes: visitor.attributes,
                        dropped_attributes_count: visitor.dropped,
                    });
                } else {
                    active.dropped_events_count = active.dropped_events_count.saturating_add(1);
                }
            }
        }
    }

    fn on_close(&self, id: span::Id, ctx: Context<'_, S>) {
        let Some(traces_tx) = &self.traces_tx else {
            return;
        };
        if in_otlp_exporter() {
            return;
        }
        let Some(span) = ctx.span(&id) else {
            return;
        };
        let state = span.extensions_mut().remove::<OtlpSpanState>();
        let Some(OtlpSpanState::Sampled(active)) = state else {
            return;
        };
        let end = now_unix_nanos().max(active.start_time_unix_nano);
        let otlp_span = Span {
            trace_id: active.trace_id.to_vec(),
            span_id: active.span_id.to_vec(),
            trace_state: String::new(),
            parent_span_id: active
                .parent_span_id
                .map_or_else(Vec::new, |parent| parent.to_vec()),
            name: active.name,
            kind: SPAN_KIND_INTERNAL,
            start_time_unix_nano: active.start_time_unix_nano,
            end_time_unix_nano: end,
            attributes: active.attributes,
            dropped_attributes_count: active.dropped_attributes_count,
            events: active.events,
            dropped_events_count: active.dropped_events_count,
            dropped_links_count: 0,
            status: active.status,
            flags: TRACE_FLAG_SAMPLED,
        };
        if traces_tx.try_send(otlp_span).is_err() {
            self.health.record_drop(SignalKind::Traces);
        }
    }
}

fn build_active_span(
    meta: &Metadata<'_>,
    attrs: &span::Attributes<'_>,
    trace_id: [u8; 16],
    parent_span_id: Option<[u8; 8]>,
    redact_sensitive: bool,
) -> ActiveSpan {
    let mut visitor = AttrVisitor::new(false, redact_sensitive, MAX_ATTRIBUTES);
    attrs.record(&mut visitor);
    let mut attributes = visitor.attributes;
    let mut dropped = visitor.dropped;
    push_attr(
        &mut attributes,
        &mut dropped,
        MAX_ATTRIBUTES,
        KeyValue::new("code.namespace", AnyValue::string(meta.target())),
    );
    ActiveSpan {
        trace_id,
        span_id: random_span_id(),
        parent_span_id,
        name: meta.name().to_owned(),
        start_time_unix_nano: now_unix_nanos(),
        attributes,
        dropped_attributes_count: dropped,
        events: Vec::new(),
        dropped_events_count: 0,
        status: None,
    }
}

fn map_severity(level: Level) -> (i32, &'static str) {
    match level {
        Level::TRACE => (SEVERITY_NUMBER_TRACE, "TRACE"),
        Level::DEBUG => (SEVERITY_NUMBER_DEBUG, "DEBUG"),
        Level::INFO => (SEVERITY_NUMBER_INFO, "INFO"),
        Level::WARN => (SEVERITY_NUMBER_WARN, "WARN"),
        Level::ERROR => (SEVERITY_NUMBER_ERROR, "ERROR"),
    }
}

fn sample_root(rate: f64) -> bool {
    if rate <= 0.0 {
        return false;
    }
    if rate >= 1.0 {
        return true;
    }
    let unit = ((rand::random::<u64>() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64));
    unit < rate
}

fn random_trace_id() -> [u8; 16] {
    loop {
        let bytes = rand::random::<[u8; 16]>();
        if bytes != [0; 16] {
            return bytes;
        }
    }
}

fn random_span_id() -> [u8; 8] {
    loop {
        let bytes = rand::random::<[u8; 8]>();
        if bytes != [0; 8] {
            return bytes;
        }
    }
}

fn push_attr(attrs: &mut Vec<KeyValue>, dropped: &mut u32, max: usize, kv: KeyValue) {
    if attrs.len() < max {
        attrs.push(kv);
    } else {
        *dropped = dropped.saturating_add(1);
    }
}

struct AttrVisitor {
    is_policy: bool,
    redact_sensitive: bool,
    max_attrs: usize,
    message: Option<String>,
    event_name: Option<String>,
    attributes: Vec<KeyValue>,
    dropped: u32,
}

impl AttrVisitor {
    fn new(is_policy: bool, redact_sensitive: bool, max_attrs: usize) -> Self {
        Self {
            is_policy,
            redact_sensitive,
            max_attrs,
            message: None,
            event_name: None,
            attributes: Vec::new(),
            dropped: 0,
        }
    }

    fn push_value(&mut self, key: &str, value: AnyValue) {
        let kv = redact_kv(key.to_owned(), value, self.redact_sensitive);
        push_attr(&mut self.attributes, &mut self.dropped, self.max_attrs, kv);
    }

    fn record_string_value(&mut self, field: &Field, value: String) {
        let name = field.name();
        if name == "message" {
            self.message = Some(value);
            return;
        }
        if self.is_policy && name == "attributes" && self.record_policy_json(&value) {
            return;
        }
        if name == "event" {
            self.event_name = Some(value.clone());
        }
        self.push_value(name, AnyValue::string(value));
    }

    fn record_policy_json(&mut self, raw: &str) -> bool {
        let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(raw)
        else {
            return false;
        };
        for (key, value) in map {
            let full_key = format!("policy.{key}");
            let any = json_to_any_value(value);
            let kv = redact_kv(full_key, any, self.redact_sensitive);
            push_attr(&mut self.attributes, &mut self.dropped, self.max_attrs, kv);
        }
        true
    }
}

fn json_to_any_value(value: serde_json::Value) -> AnyValue {
    match value {
        serde_json::Value::Null => AnyValue { value: None },
        serde_json::Value::Bool(v) => AnyValue::bool(v),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                AnyValue::int(i)
            } else if let Some(u) = n.as_u64() {
                AnyValue::string(u.to_string())
            } else if let Some(f) = n.as_f64() {
                AnyValue::double(f)
            } else {
                AnyValue::string(n.to_string())
            }
        }
        serde_json::Value::String(s) => AnyValue::string(s),
        serde_json::Value::Array(items) => {
            AnyValue::array(items.into_iter().map(json_to_any_value).collect())
        }
        serde_json::Value::Object(map) => AnyValue::kvlist(
            map.into_iter()
                .map(|(k, v)| KeyValue::new(k, json_to_any_value(v)))
                .collect(),
        ),
    }
}

impl Visit for AttrVisitor {
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.push_value(field.name(), AnyValue::double(value));
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.push_value(field.name(), AnyValue::int(value));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        match i64::try_from(value) {
            Ok(v) => self.push_value(field.name(), AnyValue::int(v)),
            Err(_) => self.push_value(field.name(), AnyValue::string(value.to_string())),
        }
    }

    fn record_i128(&mut self, field: &Field, value: i128) {
        match i64::try_from(value) {
            Ok(v) => self.push_value(field.name(), AnyValue::int(v)),
            Err(_) => self.push_value(field.name(), AnyValue::string(value.to_string())),
        }
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        match i64::try_from(value) {
            Ok(v) => self.push_value(field.name(), AnyValue::int(v)),
            Err(_) => self.push_value(field.name(), AnyValue::string(value.to_string())),
        }
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.push_value(field.name(), AnyValue::bool(value));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.record_string_value(field, value.to_owned());
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.record_string_value(field, value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let mut rendered = String::new();
        let _ = write!(&mut rendered, "{value:?}");
        self.record_string_value(field, rendered);
    }
}
