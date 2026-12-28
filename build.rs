fn main() {
    println!("cargo:rerun-if-changed=web/dist/index.html");
    let html = std::fs::read_to_string("web/dist/index.html").unwrap_or_default();
    let version = html.split("<meta ").find_map(|tag| {
        let tag = tag.split('>').next()?;
        if !tag.contains("name=\"aegis-build-version\"") { return None; }
        let value = tag.split("content=\"").nth(1)?.split('"').next()?;
        if !value.is_empty() && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+')) {
            Some(value)
        } else { None }
    }).unwrap_or("unknown");
    println!("cargo:rustc-env=AEGIS_FRONTEND_BUILD_VERSION={version}");
    println!("cargo:rerun-if-env-changed=AEGIS_BUILD_VERSION");
    println!("cargo:rerun-if-env-changed=AEGIS_GIT_COMMIT");
}
