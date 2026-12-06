//! Memory of a 400 thousand name list in the Rust index. `cargo run --release --example memory`
use egron_engine::blocklist::Index;
use std::process::Command;

fn rss() -> f64 {
    let out = Command::new("ps").args(["-o", "rss=", "-p", &std::process::id().to_string()]).output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().parse::<f64>().unwrap() / 1024.0
}

fn main() {
    let mut text = String::from("L00000000-0000-0000-0000-000000000001\n");
    for i in 0..400_000u32 {
        if i % 4 == 0 {
            text.push_str(&format!("d*.cdn{i}.track{}.example\n", i % 20_000));
        } else {
            text.push_str(&format!("hh{i}.ads{}.example{}.com\n", i % 30_000, i % 7));
        }
    }
    let before = rss();
    let index = Index::parse(&text);
    let after = rss();
    println!("input {:.1} MB; index +{:.1} MB resident", text.len() as f64 / 1048576.0, after - before);
    std::hint::black_box(&index);
}
