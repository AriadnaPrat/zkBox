use cli::identity::*;

#[test]
fn same_secret_same_identity() {
    let a = IdentityUser::from_secret("0123456789abcdef0123");
    let b = IdentityUser::from_secret(a.export_secret());
    assert_eq!(a.get_commitment(), b.get_commitment());
    assert!(!format!("{a:?}").contains("0123456789abcdef"));
}
