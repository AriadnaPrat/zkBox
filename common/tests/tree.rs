use common::tree::*;
use num_bigint::BigUint;

#[test]
fn leaves_roundtrip() {
    let c = "12345678901234567890123456789";
    assert_eq!(leaf_to_decimal(&commitment_to_leaf(c).unwrap()), c);
    assert!(commitment_to_leaf("not-a-number").is_none());
    assert!(commitment_to_leaf("-1").is_none());
    assert!(commitment_to_leaf("").is_none());
    // 2^256 doesn't fit in 32 bytes.
    let too_big: BigUint = BigUint::from(1u8) << 256u32;
    assert!(commitment_to_leaf(&too_big.to_string()).is_none());
}

#[test]
fn tree_depths() {
    assert_eq!(tree_depth(1), 1);
    assert_eq!(tree_depth(2), 1);
    assert_eq!(tree_depth(3), 2);
    assert_eq!(tree_depth(4), 2);
    assert_eq!(tree_depth(5), 3);
    assert_eq!(tree_depth(1024), 10);
}
