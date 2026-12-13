use std::fs;
use std::path::Path;

fn main() {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    let version_path = Path::new(&manifest_dir).join("../korben-dns-version.json");
    println!("cargo:rerun-if-changed={}", version_path.display());

    let raw = fs::read_to_string(&version_path).unwrap_or_else(|e| {
        panic!("Failed to read {}: {e}", version_path.display());
    });
    let build = extract_macos_build(&raw).unwrap_or_else(|| {
        panic!("Missing or invalid macos_build in {}", version_path.display());
    });
    println!("cargo:rustc-env=KORBEN_DNS_MACOS_BUILD={build}");
}

fn extract_macos_build(json: &str) -> Option<u64> {
    let marker = "\"macos_build\"";
    let start = json.find(marker)? + marker.len();
    let rest = &json[start..];
    let colon = rest.find(':')?;
    let digits: String = rest[colon + 1..]
        .chars()
        .skip_while(|c| c.is_ascii_whitespace())
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let value = digits.parse::<u64>().ok()?;
    (value >= 1).then_some(value)
}
