//! Host stderr subscriber shared by the CLI and the native test runner.
use std::{fmt, io::IsTerminal};
use tracing::{Event, Subscriber};
use tracing_subscriber::{
    fmt::{
        FmtContext, FormatEvent, FormatFields,
        format::{self, Writer},
    },
    registry::LookupSpan,
};

pub fn init_logging(json: bool) -> Result<(), String> {
    let filter = tracing_subscriber::EnvFilter::builder()
        .with_default_directive(tracing::level_filters::LevelFilter::INFO.into())
        .from_env()
        .map_err(|error| format!("invalid RUST_LOG filter: {error}"))?;
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr);

    match json {
        false => subscriber
            .with_ansi(std::io::stderr().is_terminal())
            .try_init(),
        true => subscriber.json().event_format(PolicyJson).try_init(),
    }
    .map_err(|error| format!("initialize logging: {error}"))
}

struct PolicyJson;

impl<S, N> FormatEvent<S, N> for PolicyJson
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let json = format::format().json();
        if event.metadata().target() != "plumbd::policy" {
            return json.format_event(ctx, writer, event);
        }
        let mut line = String::new();
        json.format_event(ctx, Writer::new(&mut line), event)?;
        let mut record: serde_json::Value = serde_json::from_str(&line).map_err(|_| fmt::Error)?;
        if let Some(fields) = record["fields"]["attributes"].as_str() {
            record["fields"]["attributes"] =
                serde_json::from_str(fields).map_err(|_| fmt::Error)?;
        }
        writeln!(writer, "{record}")
    }
}
