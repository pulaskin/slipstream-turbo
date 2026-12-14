fn main() {
    println!("cargo:rerun-if-changed=src/system_dns.c");
    cc::Build::new()
        .file("src/system_dns.c")
        .compile("vitrum_system_dns");
}
