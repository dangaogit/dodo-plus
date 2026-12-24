#[path = "../dodo-bridge/win_icon/embed_icon.rs"]
mod embed_icon;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    embed_icon::embed()?;
    oxiview_macros::prepare_oxi_theme!("theme.toml")
}
