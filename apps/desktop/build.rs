fn main() {
    println!("cargo:rerun-if-changed=../../packaging/windows/privacyshield.ico");
    embed_windows_icon();
}

#[cfg(windows)]
fn embed_windows_icon() {
    let mut res = winresource::WindowsResource::new();
    res.set_icon("../../packaging/windows/privacyshield.ico");
    if let Err(e) = res.compile() {
        panic!("failed to embed Windows icon resource: {e}");
    }
}

#[cfg(not(windows))]
fn embed_windows_icon() {}
