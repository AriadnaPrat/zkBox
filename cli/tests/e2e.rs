//! End-to-end test against a running server, with real Semaphore proofs and
//! real encryption.
//!
//! Needs the database and the server up, so it's ignored by default:
//!
//! ```bash
//! cargo run -p server            # in another terminal
//! cargo test -p cli --test e2e -- --ignored --nocapture
//! ```
//!
//! Set `ZKBOX_SERVER` to test a server on another address.
//! The first run downloads the circuit zkeys, so it can take a while.

use cli::api::Api;
use cli::crypto;
use cli::identity::IdentityUser;
use cli::session::Session;
use cli::zk;

fn unique(prefix: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{prefix}-{nanos}")
}

fn user(name: &str) -> Session {
    let s = Session::new(
        IdentityUser::from_secret(&unique(name)),
        Api::from_env().unwrap(),
    );
    s.ensure_registered().unwrap();
    s
}

#[test]
#[ignore = "needs a running server: cargo run -p server"]
fn full_flow_with_zk_proofs_and_encryption() {
    let mut alice = user("alice");
    let mut bob = user("bob");
    let eve = user("eve");
    let api = Api::from_env().unwrap();

    // Eve can't publish her public key under Alice's commitment.
    let eve_pk = crypto::public_key(&eve.identity);
    let msg = common::register_identity_message(alice.me(), &eve_pk);
    let proof = zk::owner_proof(&eve.identity, &msg).unwrap();
    assert!(api.register_identity(alice.me(), eve_pk, proof).is_err());

    // Alice creates a group; she gets the group key wrapped for her.
    let group = alice.create_group("e2e").unwrap();
    assert_eq!(group.members, vec![alice.me().to_string()]);
    assert!(group.my_wrapped_key.is_some());
    let id = group.id;

    // A proof can't be replayed.
    let msg = common::create_group_message("again", "aa");
    let proof = zk::owner_proof(&alice.identity, &msg).unwrap();
    api.create_group("again", alice.me(), "aa".into(), proof.clone())
        .unwrap();
    assert!(
        api.create_group("again", alice.me(), "aa".into(), proof)
            .is_err()
    );

    // Eve can't create a group in Alice's name...
    let forged = zk::owner_proof(&eve.identity, &common::create_group_message("x", "aa")).unwrap();
    assert!(
        api.create_group("x", alice.me(), "aa".into(), forged)
            .is_err()
    );

    // ...nor see which groups Alice is in...
    let snoop = zk::owner_proof(&eve.identity, &common::query_groups_message(alice.me())).unwrap();
    assert!(api.query_groups(alice.me(), snoop).is_err());

    // ...nor add herself to Alice's group.
    let msg = common::add_member_message(id, eve.me(), "aa");
    let proof = zk::owner_proof(&eve.identity, &msg).unwrap();
    assert!(api.add_member(id, eve.me(), "aa".into(), proof).is_err());

    // Alice adds Bob, sharing the group key with him.
    let group = alice.add_member(&group, bob.me()).unwrap();
    assert_eq!(group.members.len(), 2);

    // Bob sees the group and uploads an (encrypted) file.
    let bobs_view = bob.group(id).unwrap();
    assert_eq!(
        bob.group_key(&bobs_view).unwrap(),
        alice.group_key(&group).unwrap()
    );
    let content = b"hola desde zkBox".to_vec();
    bob.upload(&bobs_view, "hola.txt", &content).unwrap();
    assert_eq!(bob.files(&bobs_view).unwrap(), vec!["hola.txt".to_string()]);

    // The server only has ciphertext.
    let msg = common::download_message(id, "hola.txt");
    let proof = zk::membership_proof(&bob.identity, &bobs_view.members, &msg).unwrap();
    let stored = api.download(id, "hola.txt", proof).unwrap();
    assert_ne!(stored, content);
    assert!(
        !stored
            .windows(content.len())
            .any(|w| w == content.as_slice())
    );

    // Alice downloads and decrypts it.
    assert_eq!(alice.download(&group, "hola.txt").unwrap(), content);

    // A proof for one upload can't be used to upload something else.
    let msg = common::upload_message(id, "otro.txt", b"x");
    let proof = zk::membership_proof(&bob.identity, &group.members, &msg).unwrap();
    assert!(api.upload(id, "otro.txt", b"y", proof).is_err());

    // Eve isn't a member: a fake member list gives a different Merkle root,
    // so she can neither list nor download the files.
    let mut fake = group.members.clone();
    fake.push(eve.me().to_string());
    let proof =
        zk::membership_proof(&eve.identity, &fake, &common::list_files_message(id)).unwrap();
    assert!(api.list_files(id, proof).is_err());
    let proof = zk::membership_proof(
        &eve.identity,
        &fake,
        &common::download_message(id, "hola.txt"),
    )
    .unwrap();
    assert!(api.download(id, "hola.txt", proof).is_err());

    // Group lists: each one only sees their own.
    assert!(
        alice
            .groups()
            .unwrap()
            .iter()
            .any(|g| g.id == id && g.owner_commitment == alice.me())
    );
    assert!(bob.groups().unwrap().iter().any(|g| g.id == id));
    assert!(eve.groups().unwrap().iter().all(|g| g.id != id));
}
