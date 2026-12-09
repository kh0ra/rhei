fn main() {
    let dir = std::env::var("LIBOQS_LIB_DIR").unwrap_or_else(|_| "/opt/homebrew/lib".into());
    println!("cargo:rerun-if-env-changed=LIBOQS_LIB_DIR");
    println!("cargo:rustc-link-search=native={dir}");
}
