#[path = "git_version.rs"]
mod git_version;

fn main() {
    git_version::emit();
}
