fn main() {
    let pw = std::env::args().nth(1).unwrap_or_else(|| "testpass".into());
    match dodo_core::hash_password(&pw) {
        Ok(h) => println!("{h}"),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}
