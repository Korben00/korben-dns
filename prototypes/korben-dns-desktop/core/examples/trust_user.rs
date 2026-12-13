//! Test driver only; not included in installers or exposed to the web UI.
use korben_dns_core::{read_bounded, trust, Paths};
use std::path::Path;
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    assert_eq!(args.len(), 4, "project cache public-ca enable|disable");
    let paths = Paths::new(Path::new(&args[0]), Path::new(&args[1])).unwrap();
    let pem = String::from_utf8(read_bounded(Path::new(&args[2]), 65536).unwrap()).unwrap();
    let enabled = match args[3].as_str() {
        "enable" => true,
        "disable" => false,
        _ => panic!("Invalid test action"),
    };
    let value = trust::user(&paths, &pem, enabled).unwrap();
    assert_eq!(trust::enrolled(&paths, &pem), enabled);
    println!("{value}");
}
