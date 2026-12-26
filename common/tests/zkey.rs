use common::zkey::*;

#[test]
fn rejects_unknown_depths() {
    let no_download = |_| -> Result<String, String> { panic!("should not download") };
    assert!(ensure(0, no_download).is_err());
    assert!(ensure(33, no_download).is_err());
}
