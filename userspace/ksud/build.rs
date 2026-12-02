use std::env;
use std::fs;
use std::path::PathBuf;

// Version: mirror the upstream KernelSU release without depending on git.
// The repository-root Version.txt holds two lines: versionCode then versionName.
// These constants are the fallback used when the file is missing or invalid.
const VERSION_CODE: u32 = 32680110;
const VERSION_NAME: &str = "Beta1.1.0";

/// Reads `<repo>/Version.txt`, where `<repo>` is two levels above this crate.
fn read_version_file() -> Option<String> {
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR")?);
    let path = manifest.join("..").join("..").join("Version.txt");
    if !path.is_file() {
        return None;
    }
    // Only watch an existing file; a missing path would make cargo watch a directory.
    println!("cargo:rerun-if-changed={}", path.display());
    fs::read_to_string(&path).ok()
}

fn get_version() -> (u32, String) {
    let contents = match read_version_file() {
        Some(contents) => contents.replace('\r', "").trim_start_matches('\u{feff}').to_string(),
        None => {
            println!(
                "cargo:warning=Version.txt is missing or unreadable; using fallback {VERSION_CODE} / {VERSION_NAME}"
            );
            return (VERSION_CODE, VERSION_NAME.to_string());
        }
    };
    let mut lines = contents.lines();
    let code = lines.next().map(str::trim).and_then(|line| line.parse::<u32>().ok());
    let name = lines.next().map(str::trim).filter(|name| !name.is_empty());
    match (code.filter(|code| *code > 0), name) {
        (Some(code), Some(name)) => (code, name.to_string()),
        (code, _name) => {
            let reason = if code.is_none() {
                "versionCode is not a positive integer"
            } else {
                "versionName is missing or empty"
            };
            println!(
                "cargo:warning=Version.txt is invalid ({reason}); using fallback {VERSION_CODE} / {VERSION_NAME}"
            );
            (VERSION_CODE, VERSION_NAME.to_string())
        }
    }
}

fn configure_bindgen() {
    // The bindgen::Builder is the main entry point
    // to bindgen, and lets you build up options for
    // the resulting bindings.
    let mut builder = bindgen::Builder::default()
        // The input header we would like to generate
        // bindings for.
        .header("src/ksu_uapi.h")
        .clang_args(["-x", "c++", "-I../../"])
        // Tell cargo to invalidate the built crate whenever any of the
        // included header files changed.
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()));
    if env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("riscv64") {
        // libc does not yet expose Android's RISC-V signal context. Generate
        // it from the target NDK rather than assuming another libc's layout.
        builder = builder.header_contents("ksu_signal_context.h", "#include <sys/ucontext.h>");
    }
    let bindings = builder
        // Finish the builder and generate the bindings.
        .generate()
        // Unwrap the Result and panic on failure.
        .expect("Unable to generate bindings");

    // Write the bindings to the $OUT_DIR/bindings.rs file.
    let out_path = std::path::PathBuf::from(env::var("OUT_DIR").unwrap());
    // for debug, uncomment below
    // let out_path = std::path::PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    bindings
        .write_to_file(out_path.join("bindings.rs"))
        .expect("Couldn't write bindings!");
}

fn main() {
    let (code, name) = get_version();
    if env::var("KSU_PACKAGE_NAME").is_err() {
        println!("cargo:rustc-env=KSU_PACKAGE_NAME=hanasakikoi.tklsu.moe");
    }
    println!("cargo:rustc-env=VERSION_CODE={code}");
    println!("cargo:rustc-env=VERSION_NAME={name}");

    let target_os = env::var("CARGO_CFG_TARGET_OS").expect("CARGO_CFG_TARGET_OS not set");
    if target_os == "android" {
        configure_bindgen();
    }
}
