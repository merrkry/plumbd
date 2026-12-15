use std::{path::Path, process::Command};

use anyhow::{Context, Result, bail};
use clap::Args;

use crate::{exec, exec_with_env};

const SDK: &str = "plumbd-policy-sdk";
const POLICIES: [&str; 2] = ["plumbd-test-policy", "plumbd-e2e-policy"];
const GUESTS: &str = "guests/Cargo.toml";
const WASI: &str = "wasm32-wasip3";

#[derive(Args, Default)]
pub struct Packages {
    /// Select a package by name from either workspace. Repeat for multiple packages.
    #[arg(short, long, value_name = "NAME")]
    package: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Group {
    Host,
    Guests,
    Sdk,
    Policies,
}

impl Packages {
    fn includes(&self, name: &str) -> bool {
        self.package.is_empty() || self.package.iter().any(|p| p == name)
    }

    fn select(&self, group: Group) -> Vec<&str> {
        match group {
            Group::Sdk => [SDK].into_iter().filter(|p| self.includes(p)).collect(),
            Group::Policies => POLICIES.into_iter().filter(|p| self.includes(p)).collect(),
            Group::Host | Group::Guests => self
                .package
                .iter()
                .map(String::as_str)
                .filter(|name| {
                    let guest = *name == SDK || POLICIES.contains(name);
                    guest == (group == Group::Guests)
                })
                .collect(),
        }
    }

    fn cargo(&self, root: &Path, group: Group, command: &str, flags: &[&str]) -> Result<()> {
        let mut args = vec![command];
        if command != "fmt" {
            args.push("--locked");
        }
        if group != Group::Host {
            args.extend(["--manifest-path", GUESTS]);
        }
        if self.package.is_empty() && matches!(group, Group::Host | Group::Guests) {
            args.push(if command == "fmt" {
                "--all"
            } else {
                "--workspace"
            });
        } else {
            let selected = self.select(group);
            if selected.is_empty() {
                return Ok(());
            }
            for name in selected {
                args.extend(["-p", name]);
            }
        }
        args.extend_from_slice(flags);
        if command == "doc" {
            return exec_with_env(root, "cargo", &args, &[("RUSTDOCFLAGS", "-D warnings")]);
        }
        exec(root, "cargo", &args)
    }

    pub fn fmt(&self, root: &Path, check: bool) -> Result<()> {
        let flags: &[&str] = if check { &["--check"] } else { &[] };
        self.cargo(root, Group::Host, "fmt", flags)?;
        self.cargo(root, Group::Guests, "fmt", flags)?;
        if self.package.is_empty() {
            exec(
                root,
                "oxfmt",
                &[if check { "--check" } else { "--write" }, "."],
            )?;
        }
        Ok(())
    }

    pub fn clippy(&self, root: &Path) -> Result<()> {
        self.cargo(
            root,
            Group::Host,
            "clippy",
            &["--all-targets", "--all-features"],
        )?;
        self.cargo(root, Group::Guests, "clippy", &["--target", WASI])?;
        self.cargo(root, Group::Sdk, "clippy", &["--all-targets"])
    }

    pub fn doc(&self, root: &Path) -> Result<()> {
        self.cargo(root, Group::Host, "doc", &["--no-deps"])?;
        self.cargo(root, Group::Guests, "doc", &["--target", WASI, "--no-deps"])
    }

    pub fn check(&self, root: &Path) -> Result<()> {
        self.fmt(root, true)?;
        if !self.package.is_empty() {
            self.check_targets(root)?;
            self.cargo(root, Group::Host, "test", &["--all-features"])?;
            return self.cargo(root, Group::Sdk, "test", &[]);
        }
        lint(root)?;
        deps(root, false)?;
        self.cargo(root, Group::Host, "clippy", &[])?;
        self.cargo(root, Group::Host, "doc", &["--no-deps"])?;
        self.cargo(root, Group::Host, "test", &["--lib", "--bins"])
    }

    fn check_targets(&self, root: &Path) -> Result<()> {
        self.clippy(root)?;
        self.doc(root)?;
        self.cargo(root, Group::Policies, "build", &["--target", WASI])
    }
}

pub fn nightly(root: &Path) -> Result<()> {
    let packages = Packages::default();
    packages.fmt(root, true)?;
    lint(root)?;
    deps(root, true)?;
    packages.check_targets(root)?;
    features(root, &packages)?;
    packages.cargo(root, Group::Host, "test", &[])?;
    packages.cargo(root, Group::Sdk, "test", &[])?;
    minimal_tests(root)
}

#[derive(Args)]
pub struct TestArgs {
    #[command(flatten)]
    packages: Packages,
    /// Run only library unit tests.
    #[arg(long, group = "target")]
    lib: bool,
    /// Run only this integration test target.
    #[arg(long, group = "target")]
    test: Option<String>,
    /// Run only documentation tests.
    #[arg(long, group = "target")]
    doc: bool,
    /// Enable these Cargo features.
    #[arg(short = 'F', long)]
    features: Vec<String>,
    #[arg(long)]
    no_default_features: bool,
    #[arg(long)]
    all_features: bool,
    /// Run tests whose names contain this string.
    filter: Option<String>,
    /// Arguments passed to the test harness, e.g. --exact or --nocapture.
    #[arg(last = true)]
    args: Vec<String>,
}

impl TestArgs {
    fn test_sdk(&self) -> bool {
        if self.packages.package.is_empty() {
            return self.test.is_none() && self.features.is_empty();
        }
        self.packages.includes(SDK)
    }

    pub fn run(&self, root: &Path) -> Result<()> {
        if self
            .packages
            .package
            .iter()
            .any(|p| POLICIES.contains(&p.as_str()))
        {
            bail!(
                "WASI policies run through host integration tests, use -p plumbd-policy --test policy"
            );
        }
        let mut flags = Vec::new();
        if self.lib {
            flags.push("--lib");
        }
        if let Some(name) = &self.test {
            flags.extend(["--test", name]);
        }
        if self.doc {
            flags.push("--doc");
        }
        for feature in &self.features {
            flags.extend(["--features", feature]);
        }
        if self.no_default_features {
            flags.push("--no-default-features");
        }
        if self.all_features {
            flags.push("--all-features");
        }
        if let Some(filter) = &self.filter {
            flags.push(filter);
        }
        if !self.args.is_empty() {
            flags.push("--");
            flags.extend(self.args.iter().map(String::as_str));
        }
        self.packages.cargo(root, Group::Host, "test", &flags)?;
        if self.test_sdk() {
            self.packages.cargo(root, Group::Sdk, "test", &flags)?;
        }
        Ok(())
    }
}

pub fn lint(root: &Path) -> Result<()> {
    exec(root, "rumdl", &["check", "."])?;
    exec(root, "actionlint", &[])
}

pub fn deps(root: &Path, advisories: bool) -> Result<()> {
    for (manifest, dir) in [("Cargo.toml", "crates"), (GUESTS, "guests")] {
        let mut args = vec![
            "deny",
            "--locked",
            "--manifest-path",
            manifest,
            "--config",
            "deny.toml",
            "check",
            "bans",
            "licenses",
            "sources",
        ];
        if advisories {
            args.push("advisories");
        }
        exec(root, "cargo", &args)?;
        exec(root, "cargo-machete", &["--with-metadata", dir])?;
    }
    Ok(())
}

const PULLEY: [&str; 4] = [
    "pulley",
    "pulley,wireguard",
    "pulley,tailscale",
    "pulley,http-outbound,socks5-outbound,ss2022-outbound,anytls-outbound,vless-outbound,hysteria2-outbound",
];

pub fn features(root: &Path, packages: &Packages) -> Result<()> {
    let libraries = [
        "plumbd-core",
        "plumbd-address",
        "plumbd-rules",
        "plumbd-netstack",
        "plumbd-ip",
        "plumbd-tun",
        "plumbd-wireguard",
        "plumbd-tailscale",
        "plumbd-proto",
        "plumbd-dns",
        "plumbd-ss2022",
        "plumbd-vless",
        "plumbd-anytls",
        "plumbd-hysteria2",
        "plumbd-engine",
        "plumbd-host",
        "plumbd-policy",
    ];
    for name in &packages.package {
        if !libraries.contains(&name.as_str()) {
            bail!("no isolated feature checks for {name}");
        }
    }
    for lib_crate in libraries {
        if packages.includes(lib_crate) {
            exec(
                root,
                "cargo",
                &["check", "--locked", "-p", lib_crate, "--lib"],
            )?;
        }
    }
    for (name, features) in [
        (
            "plumbd-proto",
            &[
                "",
                "http-inbound",
                "http-outbound",
                "socks5-inbound",
                "socks5-outbound",
            ][..],
        ),
        ("plumbd-dns", &[""]),
        ("plumbd-ss2022", &["", "inbound", "outbound"]),
        ("plumbd-vless", &["", "inbound", "outbound"]),
        ("plumbd-anytls", &["", "inbound", "outbound"]),
        ("plumbd-hysteria2", &["", "inbound", "outbound"]),
        ("plumbd-engine", &["", "wireguard", "tailscale"]),
        ("plumbd-policy", &PULLEY),
    ] {
        if !packages.includes(name) {
            continue;
        }
        for &feature in features {
            let mut args = vec![
                "check",
                "--locked",
                "-p",
                name,
                "--lib",
                "--no-default-features",
            ];
            if !feature.is_empty() {
                args.extend(["--features", feature]);
            }
            exec(root, "cargo", &args)?;
        }
    }
    if packages.includes("plumbd-policy") {
        verify_pulley_features(root)?;
    }
    if packages.includes("plumbd-host") {
        verify_host_features(root)?;
    }
    Ok(())
}

fn minimal_tests(root: &Path) -> Result<()> {
    // `--workspace` unifies features (enabling all protocol inbound/outbound
    // features via `plumbd-engine`), so also run unit tests with default features
    // disabled.
    for minimal_crate in [
        "plumbd-proto",
        "plumbd-ss2022",
        "plumbd-vless",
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
    // The same guest must still load and release sockets with tunnel features disabled.
    exec(
        root,
        "cargo",
        &[
            "test",
            "--locked",
            "-p",
            "plumbd-policy",
            "--no-default-features",
            "--features",
            "cranelift,host",
            "--test",
            "policy",
            "--",
            "--exact",
            "wasi_wireguard_disabled_releases_the_socket",
            "wasi_tailscale_node_shutdown_is_local_to_the_interface",
        ],
    )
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

fn verify_pulley_features(root: &Path) -> Result<()> {
    for pulley_features in PULLEY {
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

    Ok(())
}

fn verify_host_features(root: &Path) -> Result<()> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cli, Task};
    use clap::Parser;

    #[test]
    fn mixed_selection_keeps_policies_out_of_native_tests() {
        let Task::Check(packages) = Cli::parse_from([
            "xtask",
            "check",
            "-p",
            "plumbd-core",
            "-p",
            "plumbd-test-policy",
            "-p",
            "plumbd-policy-sdk",
        ])
        .command
        else {
            unreachable!()
        };
        assert_eq!(packages.select(Group::Host), ["plumbd-core"]);
        assert_eq!(
            packages.select(Group::Guests),
            ["plumbd-test-policy", "plumbd-policy-sdk"]
        );
        assert_eq!(packages.select(Group::Sdk), ["plumbd-policy-sdk"]);
        assert_eq!(packages.select(Group::Policies), ["plumbd-test-policy"]);
    }

    #[test]
    fn host_test_targets_and_features_do_not_select_sdk_tests() {
        for args in [["--test", "host"], ["--features", "http-inbound"]] {
            let Task::Test(test) =
                Cli::parse_from(["xtask", "test"].into_iter().chain(args)).command
            else {
                unreachable!()
            };
            assert!(!test.test_sdk());
        }
    }
}
