#[cfg(target_os = "linux")]
mod bench;
mod fixture;
#[cfg(target_os = "linux")]
mod interop;
#[cfg(target_os = "linux")]
mod netns;
#[cfg(target_os = "linux")]
#[path = "../../plumbd-cli/src/observer.rs"]
mod observer;
#[cfg(target_os = "linux")]
mod packets;
#[cfg(target_os = "linux")]
mod procfs;
#[cfg(target_os = "linux")]
mod tun_test;
#[cfg(target_os = "linux")]
mod udp_conformance;
mod verify;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use std::{
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};
use verify::{Packages, TestArgs};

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
    /// Format Rust packages, or both workspaces and repository files.
    Fmt {
        #[command(flatten)]
        packages: Packages,
        /// Report formatting differences without writing files.
        #[arg(long)]
        check: bool,
    },
    /// Lint Markdown and GitHub Actions workflows.
    Lint,
    /// Run Clippy on the selected packages, including tests and optional features.
    Clippy(Packages),
    /// Check Rust documentation without building dependency docs.
    Doc(Packages),
    /// Check dependencies in both workspaces.
    Deps {
        /// Also check the advisory database (requires network access).
        #[arg(long)]
        advisories: bool,
    },
    /// Check isolated library builds and mobile feature constraints.
    Features(Packages),
    /// Run native tests, including the guest SDK.
    Test(TestArgs),
    /// Run default host checks and unit tests, or fully check explicitly selected packages.
    Check(Packages),
    /// Run the full nightly verification suite.
    Nightly,
    /// Test protocol interoperability against independent peers.
    #[cfg(target_os = "linux")]
    Interop(interop::InteropArgs),
    /// Run isolated Linux netns real `/dev/net/tun` E2E tests.
    #[cfg(target_os = "linux")]
    TunTest(tun_test::TunTestArgs),
    /// Compare UDP mapping, filtering and reply delivery in an isolated netns.
    #[cfg(target_os = "linux")]
    UdpConformance {
        /// Probe SS2022, AnyTLS UoT and Hysteria 2 behind SOCKS5 instead of the core TUN paths.
        #[arg(long)]
        protocols: bool,
        /// Also substitute sing-box at either or both ends of each proxy relay.
        #[arg(long, requires = "protocols")]
        sing_box: Option<PathBuf>,
    },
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
        Task::Fmt { packages, check } => packages.fmt(&root, check),
        Task::Lint => verify::lint(&root),
        Task::Clippy(packages) => packages.clippy(&root),
        Task::Doc(packages) => packages.doc(&root),
        Task::Deps { advisories } => verify::deps(&root, advisories),
        Task::Features(packages) => verify::features(&root, &packages),
        Task::Test(args) => args.run(&root),
        Task::Check(packages) => packages.check(&root),
        Task::Nightly => nightly_all(&root),
        #[cfg(target_os = "linux")]
        Task::Interop(args) => interop::run(&root, args),
        #[cfg(target_os = "linux")]
        Task::TunTest(args) => tun_test::run(&root, args),
        #[cfg(target_os = "linux")]
        Task::UdpConformance {
            protocols,
            sing_box,
        } => udp_conformance::run(&root, protocols, sing_box.as_deref()),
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

fn nightly_all(root: &Path) -> Result<()> {
    verify::nightly(root)?;

    #[cfg(target_os = "linux")]
    {
        let require_interop = std::env::var("PLUMBD_REQUIRE_INTEROP").is_ok_and(|v| v == "1");
        interop::run(
            root,
            interop::InteropArgs {
                sing_box: None,
                hysteria: None,
                xray: None,
                wg: None,
                suite: interop::InteropSuite::All,
                require_all: require_interop,
                release: false,
            },
        )?;

        let xtask_exe = std::env::current_exe().context("resolve current xtask binary")?;
        let xtask_str = xtask_exe.to_string_lossy().into_owned();
        exec(root, &xtask_str, &["tun-test", "--profile", "quick"])?;
        exec(root, &xtask_str, &["udp-conformance"])?;
        let mut protocols = vec!["udp-conformance", "--protocols"];
        let sing_box = interop::find_sing_box(None);
        if let Some(path) = sing_box.as_deref() {
            protocols.extend([
                "--sing-box",
                path.to_str().context("non-UTF-8 sing-box path")?,
            ]);
        }
        exec(root, &xtask_str, &protocols)?;
        exec(root, &xtask_str, &["bench", "--udp-churn-check"])?;
    }

    Ok(())
}

fn exec(root: &Path, program: &str, args: &[&str]) -> Result<()> {
    exec_with_env(root, program, args, &[])
}

fn exec_with_env(root: &Path, program: &str, args: &[&str], envs: &[(&str, &str)]) -> Result<()> {
    eprintln!("+ {program} {}", args.join(" "));
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(root)
        .env("CARGO_BUILD_WARNINGS", "deny");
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
