//! Speed of EthLib's SHA-256 over FFI against the `sha2` crate, on one thread
//! and on all cores. `cargo run --release -p pqdc-ethlib --features link --example sha256_bench`

use std::time::Instant;

use sha2::{Digest, Sha256};

fn time(label: &str, len: usize, iterations: u32, threads: usize, f: fn(&[u8]) -> [u8; 32]) -> f64 {
    let start = Instant::now();
    std::thread::scope(|scope| {
        for t in 0..threads {
            scope.spawn(move || {
                let mut data = vec![t as u8; len];
                for _ in 0..iterations {
                    let digest = f(&data);
                    data[0] = digest[0];
                }
            });
        }
    });
    let seconds = start.elapsed().as_secs_f64();
    let calls = iterations as f64 * threads as f64;
    let ns = seconds * 1e9 / iterations as f64;
    let mib = calls * len as f64 / seconds / (1 << 20) as f64;
    println!("{label:8} {len:>8} B  x{threads:<2} {ns:>12.0} ns/call  {mib:>9.1} MiB/s total");
    ns
}

fn main() {
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    pqdc_ethlib::init();
    for (len, iterations) in [(64usize, 20_000u32), (1024, 5_000), (1 << 20, 5)] {
        for threads in [1, cores] {
            let ethlib = time("ethlib", len, iterations, threads, pqdc_ethlib::sha256);
            let sha2 = time("sha2", len, iterations, threads, |d| Sha256::digest(d).into());
            println!("         ratio {:.0}x", ethlib / sha2);
        }
    }
}
