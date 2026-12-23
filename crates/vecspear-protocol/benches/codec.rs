//! Frame codec benchmark without an external harness.
//!
//! Run with: `cargo bench -p vecspear-protocol --bench codec`
//!
//! Reports nearest-rank percentiles over per-operation samples so a single
//! slow allocation cannot hide in a mean.

use std::time::{Duration, Instant};

use bytes::BytesMut;
use vecspear_core::Limits;
use vecspear_protocol::{decode, encode, Frame, Message};

const WARMUP: usize = 1_000;
const SAMPLES: usize = 20_000;
const PAYLOAD_BYTES: usize = 1024;

fn report(label: &str, samples: &mut [Duration], bytes_per_op: usize) {
    samples.sort_unstable();
    let percentile = |q: f64| {
        let index = ((q / 100.0) * samples.len() as f64).ceil() as usize;
        samples[index.saturating_sub(1).min(samples.len() - 1)]
    };
    let total: Duration = samples.iter().sum();
    let mean = total / samples.len() as u32;
    let ops_per_sec = 1.0 / mean.as_secs_f64();
    let mib_per_sec = ops_per_sec * bytes_per_op as f64 / (1024.0 * 1024.0);
    println!(
        "{label}: samples={} p50={:.1}us p95={:.1}us p99={:.1}us mean={:.1}us {:.0} ops/s {:.1} MiB/s",
        samples.len(),
        percentile(50.0).as_secs_f64() * 1e6,
        percentile(95.0).as_secs_f64() * 1e6,
        percentile(99.0).as_secs_f64() * 1e6,
        mean.as_secs_f64() * 1e6,
        ops_per_sec,
        mib_per_sec,
    );
}

fn main() {
    let limits = Limits::DEFAULT;
    let frame = Frame::Message(Message {
        id: [7u8; 16],
        payload: vec![0xAB; PAYLOAD_BYTES],
    });

    let mut encoded = BytesMut::new();
    encode(&frame, &mut encoded, &limits).expect("encode");
    let encoded = encoded.freeze();
    println!(
        "frame: Message payload={PAYLOAD_BYTES}B encoded={}B",
        encoded.len()
    );

    let mut buf = BytesMut::with_capacity(encoded.len() + 16);
    for _ in 0..WARMUP {
        buf.clear();
        encode(&frame, &mut buf, &limits).expect("encode");
    }
    let mut samples = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        buf.clear();
        let started = Instant::now();
        encode(&frame, &mut buf, &limits).expect("encode");
        samples.push(started.elapsed());
        std::hint::black_box(&buf);
    }
    let encoded_len = buf.len();
    report("encode", &mut samples, encoded_len);

    for _ in 0..WARMUP {
        buf.clear();
        buf.extend_from_slice(&encoded);
        decode(&mut buf, &limits).expect("decode").expect("frame");
    }
    let mut samples = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        buf.clear();
        buf.extend_from_slice(&encoded);
        let started = Instant::now();
        let frame = decode(&mut buf, &limits).expect("decode").expect("frame");
        samples.push(started.elapsed());
        std::hint::black_box(frame);
    }
    report("decode", &mut samples, encoded.len());
}
