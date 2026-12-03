//! Records `git describe` of the checkout z0d is built from (`rpc::version`, `getinfo`
//! `version`). `Z0D_GIT_DESCRIBE` in the environment overrides it (builds from a source archive);
//! without git and without the override, z0d reports its crate version only.

use std::path::Path;
use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).current_dir(env!("CARGO_MANIFEST_DIR")).output().ok()?;
    let s = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (out.status.success() && !s.is_empty()).then_some(s)
}

fn main() {
    println!("cargo:rerun-if-env-changed=Z0D_GIT_DESCRIBE");
    let describe = std::env::var("Z0D_GIT_DESCRIBE").ok().filter(|s| !s.is_empty()).or_else(|| git(&["describe", "--always", "--tags"]));
    if let Some(d) = describe {
        println!("cargo:rustc-env=Z0D_GIT_DESCRIBE={d}");
    }
    // Rebuild when HEAD moves: HEAD itself, the branch it points to, and packed refs.
    if let (Some(dir), Some(common)) = (git(&["rev-parse", "--absolute-git-dir"]), git(&["rev-parse", "--path-format=absolute", "--git-common-dir"])) {
        let mut watch = vec![Path::new(&dir).join("HEAD"), Path::new(&common).join("packed-refs")];
        if let Some(r) = git(&["symbolic-ref", "-q", "HEAD"]) {
            watch.push(Path::new(&common).join(r));
        }
        for p in watch.into_iter().filter(|p| p.exists()) {
            println!("cargo:rerun-if-changed={}", p.display());
        }
    } else {
        println!("cargo:rerun-if-changed=build.rs");
    }
}
