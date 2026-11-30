//! End-to-end test against a running server, with real Semaphore proofs.
//!
//! Needs the database and the server up, so it's ignored by default:
//!
//! ```bash
//! cargo run -p server            # in another terminal
//! cargo test -p cli --test e2e -- --ignored --nocapture
//! ```
//!
//! The first run downloads the circuit zkeys, so it can take a few minutes.

use cli::api::Api;
use cli::identity::IdentityUser;
use cli::zk;

fn unique(prefix: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{prefix}-{nanos}")
}

#[test]
#[ignore = "needs a running server: cargo run -p server"]
fn full_flow_with_zk_proofs() {
    let api = Api::from_env();
    let alice = IdentityUser::from_secret(&unique("alice"));
    let bob = IdentityUser::from_secret(&unique("bob"));
    let eve = IdentityUser::from_secret(&unique("eve"));
    for u in [&alice, &bob, &eve] {
        api.register_identity(u.get_commitment()).unwrap();
    }

    // Alice creates a group.
    let proof = zk::owner_proof(&alice, &common::create_group_message("e2e")).unwrap();
    let group = api.create_group("e2e", alice.get_commitment(), proof.clone()).unwrap();
    assert_eq!(group.members, vec![alice.get_commitment().to_string()]);

    // The same proof can't be replayed.
    assert!(api.create_group("e2e", alice.get_commitment(), proof).is_err());

    // Eve can't create a group in Alice's name.
    let forged = zk::owner_proof(&eve, &common::create_group_message("x")).unwrap();
    assert!(api.create_group("x", alice.get_commitment(), forged).is_err());

    // Alice adds Bob. Eve (not the owner) can't add herself.
    let id = group.id;
    let eve_try = zk::owner_proof(&eve, &common::add_member_message(id, eve.get_commitment())).unwrap();
    assert!(api.add_member(id, eve.get_commitment(), eve_try).is_err());

    let proof = zk::owner_proof(&alice, &common::add_member_message(id, bob.get_commitment())).unwrap();
    let group = api.add_member(id, bob.get_commitment(), proof).unwrap();
    assert_eq!(group.members.len(), 2);

    // Bob uploads a file.
    let content = b"hola desde zkBox".to_vec();
    let msg = common::upload_message(id, "hola.txt", &content);
    let proof = zk::membership_proof(&bob, &group.members, &msg).unwrap();
    api.upload(id, "hola.txt", &content, proof.clone()).unwrap();
    assert_eq!(api.files(id).unwrap(), vec!["hola.txt".to_string()]);

    // A proof for one upload can't be used to upload something else.
    assert!(api.upload(id, "hola.txt", b"cambiado", proof).is_err());

    // Alice downloads it.
    let msg = common::download_message(id, "hola.txt");
    let proof = zk::membership_proof(&alice, &group.members, &msg).unwrap();
    assert_eq!(api.download(id, "hola.txt", proof).unwrap(), content);

    // Eve, who isn't a member, can't build a valid proof for this group:
    // putting herself in a fake member list gives a different Merkle root.
    let mut fake = group.members.clone();
    fake.push(eve.get_commitment().to_string());
    let proof = zk::membership_proof(&eve, &fake, &msg).unwrap();
    assert!(api.download(id, "hola.txt", proof).is_err());

    // Membership listing.
    let joined = api.groups_with_member(bob.get_commitment()).unwrap();
    assert!(joined.iter().any(|g| g.id == id));
    let owned = api.groups_owned_by(alice.get_commitment()).unwrap();
    assert!(owned.iter().any(|g| g.id == id));
}
