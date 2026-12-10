//! Speed of leanXMSS verification, on one thread and on all cores.
//! `cargo run --release -p pqdc-leanxmss --example xmss_bench`

use std::time::Instant;

use pqdc_crypto::Xmss;
use pqdc_leanxmss::{key_gen, sign, LeanXmss};

fn main() {
    let start = Instant::now();
    let (secret, public) = key_gen(&[1; 32]);
    println!("key_gen           {:>10.1} ms", start.elapsed().as_secs_f64() * 1e3);
    let (pubkey, message) = (public.to_bytes(), [2u8; 32]);
    let start = Instant::now();
    let signature = sign(&secret, &message, 0).to_bytes();
    println!("sign              {:>10.1} ms", start.elapsed().as_secs_f64() * 1e3);

    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    for threads in [1, cores] {
        let iterations = 2_000;
        let start = Instant::now();
        std::thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(|| {
                    for _ in 0..iterations {
                        assert!(LeanXmss.verify(&pubkey, 0, &message, &signature));
                    }
                });
            }
        });
        let seconds = start.elapsed().as_secs_f64();
        println!(
            "verify x{threads:<2}        {:>10.1} us/call  {:>8.0} verifications/s total",
            seconds * 1e6 / iterations as f64,
            (iterations * threads) as f64 / seconds
        );
    }
}
