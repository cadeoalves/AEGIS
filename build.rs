fn main() {
    println!("cargo:rerun-if-env-changed=AEGIS_BUILD_VERSION");
    println!("cargo:rerun-if-env-changed=AEGIS_GIT_COMMIT");
}
