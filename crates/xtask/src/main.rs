#[cfg(target_os = "linux")]
mod bench;
mod fixture;
#[cfg(target_os = "linux")]
mod interop;
#[cfg(target_os = "linux")]
mod netns;
#[cfg(target_os = "linux")]
mod packets;
#[cfg(target_os = "linux")]
mod procfs;
#[cfg(target_os = "linux")]
mod tun_test;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use std::{
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

#[derive(Parser)]
#[command(
    name = "xtask",
    about = "Plumbd build, verification, interop, and benchmark tasks"
)]
struct Cli {
    #[command(subcommand)]
    command: Task,
}

#[derive(Subcommand)]
enum Task {
    /// Format Rust, guest WASI crates, and repo files.
    Fmt,
    /// Run PR verification checks (format, lint, deps, feature builds, tests).
    Check,
    /// Run full Nightly verification suite (check, pulley, Linux TUN E2E, smoke bench, UDP churn, interop).
    Nightly,
    /// Run dual-side protocol interop tests against external `sing-box` and `hysteria` binaries.
    #[cfg(target_os = "linux")]
    Interop(interop::InteropArgs),
    /// Run isolated Linux netns real `/dev/net/tun` E2E tests.
    #[cfg(target_os = "linux")]
    TunTest(tun_test::TunTestArgs),
    /// Run isolated Linux TUN benchmarks or 64-port UDP churn regression.
    #[cfg(target_os = "linux")]
    Bench(bench::BenchArgs),
    /// Native Rust TUN fixture (bypasses WASI) for fast non-E2E workflows and overhead comparison.
    TunFixture(fixture::TunFixtureArgs),
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("xtask: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    let root = workspace_root()?;
    match cli.command {
        Task::Fmt => format_all(&root),
        Task::Check => check_all(&root),
        Task::Nightly => nightly_all(&root),
        #[cfg(target_os = "linux")]
        Task::Interop(args) => interop::run(&root, args),
        #[cfg(target_os = "linux")]
        Task::TunTest(args) => tun_test::run(&root, args),
        #[cfg(target_os = "linux")]
        Task::Bench(args) => bench::run(&root, args),
        Task::TunFixture(args) => fixture::run_tun_fixture(args),
    }
}

fn workspace_root() -> Result<PathBuf> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .context("unable to locate workspace root")
}

fn format_all(root: &Path) -> Result<()> {
    exec(root, "cargo", &["fmt", "--all"])?;
    exec(
        root,
        "cargo",
        &["fmt", "--manifest-path", "guests/Cargo.toml", "--all"],
    )?;
    exec(root, "oxfmt", &["--write", "."])?;
    Ok(())
}

fn check_all(root: &Path) -> Result<()> {
    exec(root, "cargo", &["fmt", "--all", "--", "--check"])?;
    exec(
        root,
        "cargo",
        &[
            "fmt",
            "--manifest-path",
            "guests/Cargo.toml",
            "--all",
            "--",
            "--check",
        ],
    )?;
    exec(root, "oxfmt", &["--check", "."])?;
    exec(root, "rumdl", &["check", "."])?;
    exec(
        root,
        "cargo",
        &["deny", "check", "bans", "licenses", "sources"],
    )?;
    exec(
        root,
        "cargo",
        &[
            "deny",
            "--manifest-path",
            "guests/Cargo.toml",
            "--config",
            "deny.toml",
            "check",
            "bans",
            "licenses",
            "sources",
        ],
    )?;
    exec(root, "cargo-machete", &["--with-metadata", "crates"])?;
    exec(root, "cargo-machete", &["--with-metadata", "guests"])?;
    exec(
        root,
        "cargo",
        &[
            "test",
            "--manifest-path",
            "guests/Cargo.toml",
            "--locked",
            "-p",
            "plumbd-policy-sdk",
        ],
    )?;
    exec(
        root,
        "cargo",
        &[
            "clippy",
            "--manifest-path",
            "guests/Cargo.toml",
            "--target",
            "wasm32-wasip3",
            "--locked",
            "--",
            "-D",
            "warnings",
        ],
    )?;
    exec(
        root,
        "cargo",
        &[
            "build",
            "--manifest-path",
            "guests/Cargo.toml",
            "--target",
            "wasm32-wasip3",
            "--locked",
            "-p",
            "plumbd-test-policy",
            "-p",
            "plumbd-e2e-policy",
        ],
    )?;
    exec(
        root,
        "cargo",
        &[
            "clippy",
            "--workspace",
            "--all-targets",
            "--locked",
            "--",
            "-D",
            "warnings",
        ],
    )?;
    for lib_crate in [
        "plumbd-core",
        "plumbd-address",
        "plumbd-rules",
        "plumbd-netstack",
        "plumbd-tun",
        "plumbd-proto",
        "plumbd-dns",
        "plumbd-ss2022",
        "plumbd-anytls",
        "plumbd-hysteria2",
        "plumbd-engine",
        "plumbd-host",
        "plumbd-policy",
    ] {
        exec(
            root,
            "cargo",
            &["check", "--locked", "-p", lib_crate, "--lib"],
        )?;
    }
    for minimal_crate in [
        "plumbd-proto",
        "plumbd-dns",
        "plumbd-ss2022",
        "plumbd-anytls",
        "plumbd-hysteria2",
        "plumbd-engine",
    ] {
        exec(
            root,
            "cargo",
            &[
                "check",
                "--locked",
                "-p",
                minimal_crate,
                "--lib",
                "--no-default-features",
            ],
        )?;
    }
    for (crate_name, feature) in [
        ("plumbd-proto", "http-inbound"),
        ("plumbd-proto", "http-outbound"),
        ("plumbd-proto", "socks5-inbound"),
        ("plumbd-proto", "socks5-outbound"),
        ("plumbd-ss2022", "inbound"),
        ("plumbd-ss2022", "outbound"),
        ("plumbd-anytls", "inbound"),
        ("plumbd-anytls", "outbound"),
        ("plumbd-hysteria2", "inbound"),
        ("plumbd-hysteria2", "outbound"),
    ] {
        exec(
            root,
            "cargo",
            &[
                "check",
                "--locked",
                "-p",
                crate_name,
                "--lib",
                "--no-default-features",
                "--features",
                feature,
            ],
        )?;
    }
    exec(
        root,
        "cargo",
        &[
            "check",
            "--locked",
            "-p",
            "plumbd-policy",
            "--lib",
            "--no-default-features",
            "--features",
            "pulley",
        ],
    )?;
    exec(
        root,
        "cargo",
        &[
            "check",
            "--locked",
            "-p",
            "plumbd-policy",
            "--lib",
            "--no-default-features",
            "--features",
            "pulley,http-outbound,socks5-outbound,ss2022-outbound,anytls-outbound,hysteria2-outbound",
        ],
    )?;
    verify_mobile_feature_invariants(root)?;
    exec(root, "cargo", &["test", "--workspace", "--locked"])?;
    // `--workspace` unifies features (enabling all protocol inbound/outbound
    // features via `plumbd-engine`), so also run unit tests with default features
    // disabled.
    for minimal_crate in [
        "plumbd-proto",
        "plumbd-ss2022",
        "plumbd-anytls",
        "plumbd-hysteria2",
        "plumbd-engine",
    ] {
        exec(
            root,
            "cargo",
            &[
                "test",
                "--locked",
                "-p",
                minimal_crate,
                "--lib",
                "--no-default-features",
            ],
        )?;
    }
    Ok(())
}

fn nightly_all(root: &Path) -> Result<()> {
    check_all(root)?;
    let pulley_cwasm = root.join("target/test-pulley.cwasm");
    let pulley_cwasm_str = pulley_cwasm.to_str().context("non-UTF-8 target path")?;
    exec_with_env(
        root,
        "cargo",
        &[
            "test",
            "--locked",
            "-p",
            "plumbd-policy",
            "--features",
            "pulley",
            "--",
            "--include-ignored",
        ],
        &[("PLUMBD_WRITE_PULLEY_CWASM", pulley_cwasm_str)],
    )?;
    exec_with_env(
        root,
        "cargo",
        &[
            "test",
            "--locked",
            "-p",
            "plumbd-policy",
            "--no-default-features",
            "--features",
            "pulley",
            "--test",
            "pulley_only",
        ],
        &[("PLUMBD_PULLEY_CWASM", pulley_cwasm_str)],
    )?;

    #[cfg(target_os = "linux")]
    {
        let require_interop = std::env::var("PLUMBD_REQUIRE_INTEROP").is_ok_and(|v| v == "1");
        interop::run(
            root,
            interop::InteropArgs {
                sing_box: None,
                hysteria: None,
                suite: interop::InteropSuite::All,
                require_all: require_interop,
                release: false,
            },
        )?;

        let xtask_exe = std::env::current_exe().context("resolve current xtask binary")?;
        let xtask_str = xtask_exe.to_string_lossy().into_owned();
        exec(root, &xtask_str, &["tun-test", "--profile", "quick"])?;
        let mut bench_args: Vec<String> = vec!["bench".into(), "--profile".into(), "smoke".into()];
        if let Ok(sb) = std::env::var("SING_BOX_BIN")
            && !sb.is_empty()
        {
            bench_args.push("--sing-box".into());
            bench_args.push(sb);
        }
        if let Ok(out_dir) = std::env::var("PLUMBD_BENCH_OUTPUT_DIR")
            && !out_dir.is_empty()
        {
            bench_args.push("--output-dir".into());
            bench_args.push(out_dir);
        }
        let bench_arg_refs: Vec<&str> = bench_args.iter().map(String::as_str).collect();
        exec(root, &xtask_str, &bench_arg_refs)?;
        exec(root, &xtask_str, &["bench", "--udp-churn-check"])?;
    }

    Ok(())
}

fn cargo_tree_features(root: &Path, args: &[&str]) -> Result<String> {
    eprintln!("+ cargo {}", args.join(" "));
    let output = Command::new("cargo")
        .args(args)
        .current_dir(root)
        .output()
        .context("failed to run `cargo tree`")?;
    if !output.status.success() {
        bail!(
            "`cargo tree` failed with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn line_has_feature(line: &str, feature: &str) -> bool {
    let Some(bracket_start) = line.rfind('[') else {
        return false;
    };
    let Some((features, _)) = line[bracket_start + 1..].split_once(']') else {
        return false;
    };
    features.split(',').any(|f| f.trim() == feature)
}

fn line_has_inbound_feature(line: &str) -> bool {
    let Some(bracket_start) = line.rfind('[') else {
        return false;
    };
    let Some((features, _)) = line[bracket_start + 1..].split_once(']') else {
        return false;
    };
    features.split(',').any(|f| {
        let f = f.trim();
        f == "inbound" || f.ends_with("-inbound")
    })
}

fn verify_mobile_feature_invariants(root: &Path) -> Result<()> {
    for pulley_features in [
        "pulley",
        "pulley,http-outbound,socks5-outbound,ss2022-outbound,anytls-outbound,hysteria2-outbound",
    ] {
        let pulley_tree = cargo_tree_features(
            root,
            &[
                "tree",
                "--locked",
                "-p",
                "plumbd-policy",
                "--no-default-features",
                "--features",
                pulley_features,
                "-f",
                "{p} [{f}]",
            ],
        )?;
        for line in pulley_tree.lines() {
            if line.contains("plumbd-") && line_has_inbound_feature(line) {
                bail!(
                    "mobile Pulley build unexpectedly enabled an inbound feature: {}",
                    line.trim()
                );
            }
            if (line.contains("wasmtime ") || line.contains("plumbd-policy "))
                && line_has_feature(line, "cranelift")
            {
                bail!(
                    "mobile Pulley build unexpectedly enabled `cranelift` feature: {}",
                    line.trim()
                );
            }
            if line.contains("wasmtime-cranelift ") {
                bail!(
                    "mobile Pulley build unexpectedly depends on `wasmtime-cranelift`: {}",
                    line.trim()
                );
            }
            if line.contains("plumbd-host ") {
                bail!(
                    "mobile Pulley build unexpectedly depends on `plumbd-host`: {}",
                    line.trim()
                );
            }
        }
    }

    let host_tree = cargo_tree_features(
        root,
        &["tree", "--locked", "-p", "plumbd-host", "-f", "{p} [{f}]"],
    )?;
    for line in host_tree.lines() {
        if line.contains("plumbd-") && line_has_inbound_feature(line) {
            bail!(
                "plumbd-host unexpectedly enabled an inbound feature: {}",
                line.trim()
            );
        }
    }
    Ok(())
}

fn exec(root: &Path, program: &str, args: &[&str]) -> Result<()> {
    exec_with_env(root, program, args, &[])
}

fn exec_with_env(root: &Path, program: &str, args: &[&str], envs: &[(&str, &str)]) -> Result<()> {
    eprintln!("+ {program} {}", args.join(" "));
    let mut cmd = Command::new(program);
    cmd.args(args).current_dir(root);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let status = cmd
        .status()
        .with_context(|| format!("failed to start `{program}`"))?;
    if !status.success() {
        bail!("`{program} {}` exited with {status}", args.join(" "));
    }
    Ok(())
}
