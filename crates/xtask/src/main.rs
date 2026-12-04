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
    exec(root, "oxfmt", &["--write", "."])?;
    Ok(())
}

fn check_all(root: &Path) -> Result<(), String> {
    exec(root, "cargo", &["fmt", "--all", "--", "--check"])?;
    exec(root, "oxfmt", &["--check", "."])?;
    exec(root, "rumdl", &["check", "."])?;
    exec(
        root,
        "cargo",
        &["deny", "check", "bans", "licenses", "sources"],
    )?;
    exec(root, "cargo-machete", &["--with-metadata", "crates"])?;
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
    for lib_crate in ["plumbd-core", "plumbd-engine", "plumbd-host"] {
        exec(
            root,
            "cargo",
            &["check", "--locked", "-p", lib_crate, "--lib"],
        )?;
    }
    exec(root, "cargo", &["test", "--workspace", "--locked"])?;
    Ok(())
}

fn nightly_all(root: &Path) -> Result<(), String> {
    check_all(root)?;
    // Full WASI, external protocol interop, Linux TUN/netns, benchmark smoke, and
    // cross-platform build checks plug in here as those suites land.
    Ok(())
}

fn exec(root: &Path, program: &str, args: &[&str]) -> Result<(), String> {
    eprintln!("+ {program} {}", args.join(" "));
    let status = Command::new(program)
        .args(args)
        .current_dir(root)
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
