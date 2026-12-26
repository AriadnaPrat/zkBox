use common::types::*;

#[test]
fn file_names() {
    assert!(is_valid_file_name("notes v2.txt"));
    assert!(!is_valid_file_name("../etc/passwd"));
    assert!(!is_valid_file_name("a/b"));
    assert!(!is_valid_file_name(".."));
    assert!(!is_valid_file_name("."));
    // Windows device names and names Windows would silently change.
    assert!(!is_valid_file_name("CON"));
    assert!(!is_valid_file_name("nul.txt"));
    assert!(!is_valid_file_name("com1.log"));
    assert!(is_valid_file_name("computer.txt"));
    assert!(!is_valid_file_name("a."));
    assert!(!is_valid_file_name(" a"));
    assert!(!is_valid_file_name("a "));
}
