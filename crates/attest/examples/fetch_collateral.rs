//! Fetches Intel collateral for a quote: `cargo run -p attest --example
//! fetch_collateral -- <quote> <out.json> [early|standard]`. Used to
//! refresh the test fixtures.

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let quote = std::fs::read(&a[1]).expect("quote");
    let mut q = attest::TsmQuoter::intel(None);
    if a.get(3).map(String::as_str) == Some("standard") {
        q.evaluation = dcap_qvl::collateral::TcbEvaluationDataSet::Standard;
    }
    std::fs::write(&a[2], q.collateral(&quote).expect("collateral")).expect("write");
}
