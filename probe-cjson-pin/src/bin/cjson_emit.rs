//! cjson-emit — stdin JSON lines -> pl::canon::canonical bytes.
//!
//! Line protocol (for the Python half of the pin, ci/cjson-pin.py):
//!   in:  one JSON document per line (compact or pretty — parsed, not compared)
//!   out: `OK <canonical bytes>` or `ERR` (float / non-object rejection)
//!
//! The driver compares these bytes against compute/envelope.py::canonical
//! over the same input documents. Any mismatch = cross-language drift.
use std::io::BufRead;

fn main() {
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => {
                println!("ERR");
                continue;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let v: serde_json::Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(_) => {
                println!("ERR");
                continue;
            }
        };
        match pl::canon::canonical(&v) {
            Ok(s) => println!("OK {}", s),
            Err(_) => println!("ERR"),
        }
    }
}
