//! Shared by the standalone Cargo benchmarks. Each sample measures one complete workload.
use std::{io, num::NonZeroUsize};

pub type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

pub struct Suite {
    filter: String,
    runs: usize,
    matched: bool,
}

impl Suite {
    pub fn new() -> Result<Self> {
        let mut args = std::env::args().skip(1);
        let mut filter = None;
        let mut runs = 5;
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--bench" => {}
                "--runs" => {
                    runs = args
                        .next()
                        .ok_or("missing --runs count")?
                        .parse::<NonZeroUsize>()?
                        .get();
                }
                _ if !arg.starts_with('-') && filter.is_none() => filter = Some(arg),
                _ => {
                    return Err(
                        format!("unexpected argument {arg}, use [--runs N] [filter]").into(),
                    );
                }
            }
        }
        Ok(Self {
            filter: filter.unwrap_or_default(),
            runs,
            matched: false,
        })
    }

    pub fn measure(
        &mut self,
        name: &str,
        unit: &str,
        mut sample: impl FnMut() -> Result<f64>,
    ) -> Result {
        if !name.contains(&self.filter) {
            return Ok(());
        }
        self.matched = true;
        let mut values = Vec::new();
        for run in 1..=self.runs {
            let value = sample().map_err(|e| io::Error::other(format!("{name} run {run}: {e}")))?;
            assert!(value.is_finite() && value > 0., "{name} run {run}: {value}");
            values.push(value);
        }
        values.sort_by(f64::total_cmp);
        let last = values.len() - 1;
        let median = (values[last / 2] + values[values.len() / 2]) / 2.;
        println!(
            "{name} median={median:.3} {unit} min={:.3} max={:.3} runs={}",
            values[0], values[last], self.runs
        );
        Ok(())
    }

    pub fn finish(self) -> Result {
        if !self.matched {
            return Err(format!("no benchmark matched {:?}", self.filter).into());
        }
        Ok(())
    }
}
