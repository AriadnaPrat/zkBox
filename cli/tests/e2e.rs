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
use common::WrappedKey;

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
    assert_eq!(group.key_epoch, 0);
    assert_eq!(group.my_wrapped_keys.len(), 1);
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
    let fake_keys = vec![WrappedKey {
        epoch: 0,
        key: "aa".into(),
    }];
    let msg = common::add_member_message(id, eve.me(), &fake_keys);
    let proof = zk::owner_proof(&eve.identity, &msg).unwrap();
    assert!(api.add_member(id, eve.me(), fake_keys, proof).is_err());

    // Alice adds Bob, sharing the group key with him.
    let group = alice.add_member(&group, bob.me()).unwrap();
    assert_eq!(group.members.len(), 2);

    // Bob sees the group and uploads an (encrypted) file.
    let bobs_view = bob.group(id).unwrap();
    assert_eq!(
        bob.group_key(&bobs_view, 0).unwrap(),
        alice.group_key(&group, 0).unwrap()
    );
    let content = b"hola desde zkBox".to_vec();
    bob.upload(&bobs_view, "hola.txt", &content).unwrap();
    let files = bob.files(&bobs_view).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].name, "hola.txt");
    assert_eq!(files[0].key_epoch, 0);

    // The server only has ciphertext.
    let msg = common::download_message(id, "hola.txt");
    let proof = zk::membership_proof(&bob.identity, &bobs_view.members, &msg).unwrap();
    let (_, stored) = api.download(id, "hola.txt", proof).unwrap();
    assert_ne!(stored, content);
    assert!(
        !stored
            .windows(content.len())
            .any(|w| w == content.as_slice())
    );

    // Alice downloads and decrypts it.
    assert_eq!(alice.download(&group, "hola.txt").unwrap(), content);

    // A proof for one upload can't be used to upload something else.
    let msg = common::upload_message(id, "otro.txt", 0, b"x");
    let proof = zk::membership_proof(&bob.identity, &group.members, &msg).unwrap();
    assert!(api.upload(id, "otro.txt", 0, b"y", proof).is_err());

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

    // ---- Removing a member rotates the group key ----

    let mut carol = user("carol");
    let group = alice.add_member(&group, carol.me()).unwrap();
    assert_eq!(group.members.len(), 3);

    // Only the owner can remove members.
    let carols_view = carol.group(id).unwrap();
    assert!(carol.remove_member(&carols_view, bob.me()).is_err());

    let group = alice.remove_member(&group, bob.me()).unwrap();
    assert_eq!(group.key_epoch, 1);
    assert_eq!(
        group.members,
        vec![alice.me().to_string(), carol.me().to_string()]
    );

    // Bob is out: his view of the group is stale and the server has no
    // tree with him in it any more.
    assert!(bob.groups().unwrap().iter().all(|g| g.id != id));
    assert!(bob.files(&bobs_view).is_err());
    assert!(bob.download(&bobs_view, "hola.txt").is_err());
    let msg = common::upload_message(id, "x.txt", 0, b"x");
    let proof = zk::membership_proof(&bob.identity, &bobs_view.members, &msg).unwrap();
    assert!(api.upload(id, "x.txt", 0, b"x", proof).is_err());

    // Carol, who stays, gets the new key. A stale view (epoch 0) can't upload...
    assert!(carol.upload(&carols_view, "nuevo.txt", b"secreto").is_err());
    // ...the fresh one can, and the file uses epoch 1.
    let carols_view = carol.group(id).unwrap();
    assert_eq!(carols_view.my_wrapped_keys.len(), 2);
    carol
        .upload(&carols_view, "nuevo.txt", b"despues de bob")
        .unwrap();
    let files = carol.files(&carols_view).unwrap();
    let nuevo = files.iter().find(|f| f.name == "nuevo.txt").unwrap();
    assert_eq!(nuevo.key_epoch, 1);
    // Bob's old key doesn't open it.
    let msg = common::download_message(id, "nuevo.txt");
    let proof = zk::membership_proof(&carol.identity, &carols_view.members, &msg).unwrap();
    let (epoch, blob) = api.download(id, "nuevo.txt", proof).unwrap();
    assert_eq!(epoch, 1);
    let old_key = bob.group_key(&bobs_view, 0).unwrap();
    assert!(crypto::decrypt_file(&old_key, id, "nuevo.txt", &blob).is_err());

    // Old files still open (with the epoch 0 key), new ones with epoch 1.
    assert_eq!(carol.download(&carols_view, "hola.txt").unwrap(), content);
    assert_eq!(
        alice.download(&carols_view, "nuevo.txt").unwrap(),
        b"despues de bob"
    );

    // A member added after the rotation gets every key and can read everything.
    let mut dave = user("dave");
    let group = alice.add_member(&carols_view, dave.me()).unwrap();
    let daves_view = dave.group(id).unwrap();
    assert_eq!(daves_view.my_wrapped_keys.len(), 2);
    assert_eq!(dave.download(&daves_view, "hola.txt").unwrap(), content);
    assert_eq!(
        dave.download(&daves_view, "nuevo.txt").unwrap(),
        b"despues de bob"
    );

    // ---- Deleting files ----
    dave.delete_file(&daves_view, "hola.txt").unwrap();
    let names: Vec<String> = alice
        .files(&group)
        .unwrap()
        .into_iter()
        .map(|f| f.name)
        .collect();
    assert_eq!(names, vec!["nuevo.txt".to_string()]);
    assert!(alice.download(&group, "hola.txt").is_err());
    assert!(dave.delete_file(&daves_view, "hola.txt").is_err());
}
