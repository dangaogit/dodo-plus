include!("../res_embed.rs");

fn main() {
    println!("cargo:rerun-if-changed=src/ui/view.oxi");
    println!("cargo:rerun-if-changed=src/ui/theme.toml");
    println!("cargo:rerun-if-changed=../../../../crates/dodo-ui/assets/brand-64.png");
    embed_installer_resources().expect("embed Dodo Plus setup icon and manifest");
}
