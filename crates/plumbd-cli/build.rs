use std::{env, error::Error, fs, path::PathBuf, process::Command};

fn main() -> Result<(), Box<dyn Error>> {
    for input in [
        "about.toml",
        "about.hbs",
        "../../Cargo.toml",
        "../../Cargo.lock",
    ] {
        println!("cargo::rerun-if-changed={input}");
    }
    // Changing a workspace feature can change the dependency graph without changing the lockfile.
    for entry in fs::read_dir("..")? {
        let manifest = entry?.path().join("Cargo.toml");
        if manifest.is_file() {
            println!("cargo::rerun-if-changed={}", manifest.display());
        }
    }

    let out = PathBuf::from(env::var("OUT_DIR")?);
    let status = Command::new("cargo-about")
        .args(["generate", "about.hbs", "--locked", "--fail", "--target"])
        .arg(env::var("TARGET")?)
        .arg("--output-file")
        .arg(out.join("licenses.txt"))
        .status()
        .map_err(|e| {
            format!(
                "run cargo-about (install with mise install github:EmbarkStudios/cargo-about): {e}"
            )
        })?;
    if !status.success() {
        return Err(format!("cargo about generate exited with {status}").into());
    }
    Ok(())
}
