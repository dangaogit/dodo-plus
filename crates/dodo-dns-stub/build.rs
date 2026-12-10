#[path = "../dodo-core/git_version.rs"]
mod git_version;

fn main() {
    git_version::emit();
}
