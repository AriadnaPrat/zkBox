use cli::state::*;

#[test]
fn survives_a_reload() {
    let dir = std::env::temp_dir().join(format!(
        "zkbox-state-test-{}",
        hex::encode(rand::random::<[u8; 8]>())
    ));
    let path = dir.join("state.json");
    let mut state = LocalState::load(path.clone()).unwrap();
    state.set_owner("s", 1, "owner").unwrap();
    state
        .set_members("s", 1, vec!["a".into(), "b".into()])
        .unwrap();
    state.uploaded("s", 1, "f.txt", 3, "tok").unwrap();
    state.note_version("s", 1, "f.txt", 2).unwrap(); // older: ignored

    let state = LocalState::load(path).unwrap();
    assert_eq!(state.owner("s", 1), Some("owner"));
    assert_eq!(state.owner("other-server", 1), None);
    assert_eq!(state.members("s", 1).unwrap(), ["a", "b"]);
    assert_eq!(state.write_token("s", 1, "f.txt"), Some("tok"));
    assert_eq!(state.seen_version("s", 1, "f.txt"), Some(3));
    std::fs::remove_dir_all(dir).unwrap();
}
