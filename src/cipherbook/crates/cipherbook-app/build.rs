fn main() {
    println!("cargo:rerun-if-changed=assets/app_icon.ico");
    println!("cargo:rerun-if-changed=../../frontend");

    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        let ico = std::path::Path::new("assets/app_icon.ico");
        if ico.is_file() {
            res.set_icon("assets/app_icon.ico");
        }
        res.set("ProductName", "Cipher Book");
        res.set("FileDescription", "Cipher Book Offline Encrypted Vault");
        res.compile().expect("Failed to compile Windows icon resource");
    }
}
