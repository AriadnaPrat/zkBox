use common::messages::*;
use common::types::*;

fn wk(epoch: i32, key: &str) -> WrappedKey {
    WrappedKey {
        epoch,
        key: key.into(),
    }
}

#[test]
fn messages_fit_in_a_proof() {
    assert_eq!(create_group_message("g", "k").len(), 32);
    assert_ne!(download_message(1, "a"), download_message(2, "a"));
    assert_ne!(download_message(1, "a"), delete_file_message(1, "a"));
    assert_ne!(
        add_member_message(1, "m", &[wk(0, "k1")]),
        add_member_message(1, "m", &[wk(0, "k2")])
    );
    assert_ne!(
        upload_message(1, "a", 0, 1, "h", b"x"),
        upload_message(1, "a", 1, 1, "h", b"x")
    );
    assert_ne!(
        upload_message(1, "a", 0, 1, "h", b"x"),
        upload_message(1, "a", 0, 2, "h", b"x")
    );
    assert_ne!(
        upload_message(1, "a", 0, 1, "h", b"x"),
        upload_message(1, "a", 0, 1, "i", b"x")
    );
    let keys = [MemberKey {
        member: "a".into(),
        key: "k".into(),
    }];
    assert_ne!(
        remove_member_message(1, "m", 1, &keys),
        remove_member_message(1, "m", 2, &keys)
    );
}

#[test]
fn write_tokens_hash_deterministically() {
    assert_eq!(write_token_hash("t"), write_token_hash("t"));
    assert_ne!(write_token_hash("t"), write_token_hash("u"));
    assert_eq!(write_token_hash("t").len(), 64);
}
