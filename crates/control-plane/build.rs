#![forbid(unsafe_code)]

use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let dist_dir = Path::new("../../frontend-vue/dist");
    let index_html = dist_dir.join("index.html");

    println!("cargo:rerun-if-changed=../../frontend-vue/dist");
    if index_html.is_file() {
        println!("cargo:rerun-if-changed=../../frontend-vue/dist/index.html");
    }

    if std::env::var("PROFILE").as_deref() == Ok("release") && !index_html.is_file() {
        eprintln!(
            "error: ../../frontend-vue/dist/index.html is missing for release build; \
             run `cd frontend-vue && npm ci && npm run build` first"
        );
        return ExitCode::FAILURE;
    }

    if let Err(err) = std::fs::create_dir_all(dist_dir) {
        eprintln!("cargo:warning=failed to create ../../frontend-vue/dist: {err}");
    }
    ExitCode::SUCCESS
}
