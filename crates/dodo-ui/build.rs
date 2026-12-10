fn main() -> Result<(), Box<dyn std::error::Error>> {
    oxiview_macros::prepare_oxi_theme!("theme.toml")
}
