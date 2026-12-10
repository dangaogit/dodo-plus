use std::io::{IsTerminal, Read};

fn read_password() -> Result<String, String> {
    if let Ok(pw) = std::env::var("DODO_PASSWORD") {
        return Ok(pw);
    }
    if let Some(arg) = std::env::args().nth(1) {
        eprintln!(
            "warning: passing password via CLI argument is deprecated and exposes it in process listings; use DODO_PASSWORD or stdin"
        );
        return Ok(arg);
    }
    if std::io::stdin().is_terminal() {
        return Err(
            "usage: set DODO_PASSWORD or pipe password on stdin (e.g. printf '%s' \"...\" | hash_password)"
                .into(),
        );
    }
    let mut buf = String::new();
    std::io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| format!("read stdin: {e}"))?;
    Ok(buf.trim_end_matches(&['\r', '\n'][..]).to_string())
}

fn main() {
    let pw = match read_password() {
        Ok(pw) if !pw.is_empty() => pw,
        Ok(_) => {
            eprintln!("error: password must not be empty");
            std::process::exit(1);
        }
        Err(msg) => {
            eprintln!("error: {msg}");
            std::process::exit(1);
        }
    };
    match dodo_core::hash_password(&pw) {
        Ok(h) => println!("{h}"),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}
