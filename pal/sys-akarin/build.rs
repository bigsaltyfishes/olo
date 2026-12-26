fn main() {
    println!("cargo:rerun-if-env-changed=RURUKA_SDK_ROOT");
    let sdk = std::env::var_os("RURUKA_SDK_ROOT")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_dir())
        .or_else(|| {
            let sys = std::path::PathBuf::from("/usr/sdk");
            sys.is_dir().then_some(sys)
        })
        .unwrap_or_else(|| {
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../sdk")
        });
    for sub in ["sysinfo/lib", "audio-client/lib", "bsd/lib"] {
        let dir = sdk.join(sub);
        if dir.is_dir() {
            println!("cargo:rustc-link-search=native={}", dir.display());
        }
    }
}
