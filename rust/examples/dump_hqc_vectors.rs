//! dumps the HQC-128 conformance vectors: twenty captured pairs, each the key pair, the
//! ciphertext, and the shared secret of a fresh encapsulation, provenance-named as
//! liboqs-generated (the official ACVP suite sits behind the demo-server registration, the
//! same honesty the SLH-DSA corpus holds). the decapsulation is the deterministic side: the
//! runner checks decaps(sk, ct) == ss for every vector.

use std::fs;

fn main() {
    oqs::init();
    let scheme = oqs::kem::Kem::new(oqs::kem::Algorithm::Hqc128).expect("the hqc kem");
    let out_dir = std::env::args().nth(1).expect("the output directory");
    let hex = |b: &[u8]| b.iter().map(|x| format!("{:02x}", x)).collect::<String>();

    for count in 0..20 {
        let (public, secret) = scheme.keypair().expect("the keypair");
        let (ciphertext, shared) = scheme.encapsulate(&public).expect("the encapsulation");
        let vector = format!(
            "{{\n  \"algorithm\": \"hqc-128\",\n  \"parameterSet\": \"128\",\n  \"direction\": \"decaps\",\n  \"input\": {{\n    \"publicKey\": \"{}\",\n    \"privateKey\": \"{}\",\n    \"ciphertext\": \"{}\"\n  }},\n  \"expected\": {{\n    \"sharedSecret\": \"{}\"\n  }},\n  \"provenance\": {{\n    \"source\": \"liboqs 0.13.0 (the oqs-sys vendored build), the hqc feature\",\n    \"note\": \"the captured pair of a fresh encapsulation; the decapsulation is the deterministic side the runner checks\"\n  }}\n}}\n",
            hex(public.as_ref()), hex(secret.as_ref()), hex(ciphertext.as_ref()), hex(shared.as_ref()),
        );
        fs::write(format!("{}/hqc-128-count-{:04}.json", out_dir, count), vector).expect("the write");
    }
    println!("the twenty hqc-128 vectors: dumped to {}", out_dir);
}
