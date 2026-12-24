#[path = "../dodo-bridge/win_icon/embed_icon.rs"]
mod embed_icon;

fn main() -> std::io::Result<()> {
    embed_icon::embed()
}
