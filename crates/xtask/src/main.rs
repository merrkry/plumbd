use std::{
    env,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("xtask: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let root = workspace_root()?;
    let mut args = env::args().skip(1);
    let Some(command) = args.next() else {
        return Err(usage());
    };
    if args.next().is_some() {
        return Err(usage());
    }

    match command.as_str() {
        "fmt" => format_all(&root),
        "check" => check_all(&root),
        "nightly" => nightly_all(&root),
        _ => Err(usage()),
    }
}

fn usage() -> String {
    "usage: cargo xtask <fmt|check|nightly>".into()
}

fn workspace_root() -> Result<PathBuf, String> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| "unable to locate workspace root".into())
}

fn format_all(root: &Path) -> Result<(), String> {
    exec(root, "cargo", &["fmt", "--all"])?;
    exec(
        root,
        "cargo",
        &["fmt", "--manifest-path", "guests/Cargo.toml", "--all"],
    )?;
    exec(root, "oxfmt", &["--write", "."])?;
    Ok(())
}

fn check_all(root: &Path) -> Result<(), String> {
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
    for no_server_crate in [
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
                no_server_crate,
                "--lib",
                "--no-default-features",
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
    exec(root, "cargo", &["test", "--workspace", "--locked"])?;
    for server_crate in [
        "plumbd-proto",
        "plumbd-dns",
        "plumbd-ss2022",
        "plumbd-anytls",
        "plumbd-hysteria2",
    ] {
        exec(
            root,
            "cargo",
            &[
                "test",
                "--locked",
                "-p",
                server_crate,
                "--features",
                "server",
            ],
        )?;
    }
    Ok(())
}

fn nightly_all(root: &Path) -> Result<(), String> {
    check_all(root)?;
    let pulley_cwasm = root.join("target/test-pulley.cwasm");
    let pulley_cwasm_str = pulley_cwasm
        .to_str()
        .ok_or_else(|| "non-UTF-8 target path".to_owned())?;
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
    Ok(())
}

fn exec(root: &Path, program: &str, args: &[&str]) -> Result<(), String> {
    exec_with_env(root, program, args, &[])
}

fn exec_with_env(
    root: &Path,
    program: &str,
    args: &[&str],
    envs: &[(&str, &str)],
) -> Result<(), String> {
    eprintln!("+ {program} {}", args.join(" "));
    let mut cmd = Command::new(program);
    cmd.args(args).current_dir(root);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let status = cmd
        .status()
        .map_err(|error| format!("failed to start `{program}`: {error}"))?;
    if !status.success() {
        return Err(format!(
            "`{program} {}` exited with {status}",
            args.join(" ")
        ));
    }
    Ok(())
}
