use cli::IdentityUser;
use cli::crypto::*;

#[test]
fn owner_and_member_share_the_group_key() {
    let owner = IdentityUser::from_secret("owner-secret");
    let member = IdentityUser::from_secret("member-secret");
    let owner_pt = verified_point(&public_key(&owner), owner.get_commitment()).unwrap();
    let member_pt = verified_point(&public_key(&member), member.get_commitment()).unwrap();

    let gk = new_group_key();
    let wrapped = wrap_group_key(&owner, member.get_commitment(), member_pt, 0, &gk).unwrap();
    let got = unwrap_group_key(&member, owner.get_commitment(), owner_pt, 0, &wrapped).unwrap();
    assert_eq!(got, gk);

    // The owner can wrap it for themselves too.
    let mine = wrap_group_key(&owner, owner.get_commitment(), owner_pt, 0, &gk).unwrap();
    assert_eq!(
        unwrap_group_key(&owner, owner.get_commitment(), owner_pt, 0, &mine).unwrap(),
        gk
    );

    // Someone else can't unwrap it.
    let eve = IdentityUser::from_secret("eve-secret");
    assert!(unwrap_group_key(&eve, owner.get_commitment(), owner_pt, 0, &wrapped).is_err());

    // A key wrapped for one epoch doesn't open as another one.
    let e2 = wrap_group_key(&owner, member.get_commitment(), member_pt, 2, &gk).unwrap();
    assert!(unwrap_group_key(&member, owner.get_commitment(), owner_pt, 1, &e2).is_err());
    assert_eq!(
        unwrap_group_key(&member, owner.get_commitment(), owner_pt, 2, &e2).unwrap(),
        gk
    );
}

#[test]
fn rejects_a_key_for_another_commitment() {
    let a = IdentityUser::from_secret("a");
    let b = IdentityUser::from_secret("b");
    assert!(verified_point(&public_key(&a), b.get_commitment()).is_err());
}

#[test]
fn files_roundtrip_and_are_bound_to_their_name() {
    let gk = new_group_key();
    let blob = encrypt_file(&gk, 1, "a.txt", 3, b"hola").unwrap();
    assert_ne!(&blob[NONCE_LEN..], b"hola");
    assert_eq!(decrypt_file(&gk, 1, "a.txt", 3, &blob).unwrap(), b"hola");
    assert!(decrypt_file(&gk, 1, "b.txt", 3, &blob).is_err());
    assert!(decrypt_file(&gk, 2, "a.txt", 3, &blob).is_err());
    // The server can't relabel an old version as a newer one.
    assert!(decrypt_file(&gk, 1, "a.txt", 4, &blob).is_err());
    assert!(decrypt_file(&new_group_key(), 1, "a.txt", 3, &blob).is_err());
}
