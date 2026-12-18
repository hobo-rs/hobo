#[cfg(target_os = "linux")]
fn main() {
    use std::io::Read;
    let result = serde_json::from_reader(std::io::stdin().lock().take(4 * 1024 * 1024))
        .map_err(anyhow::Error::from)
        .and_then(hobo_target::execute);
    match result {
        Ok(v) => println!("{v}"),
        Err(e) => {
            println!("{}", serde_json::json!({"error":e.to_string()}));
            std::process::exit(1)
        }
    }
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux account helper");
    std::process::exit(1)
}
