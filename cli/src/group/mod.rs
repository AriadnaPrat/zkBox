use semaphore::group::{Element, Group};

pub struct GroupGen {
    group: Group,
    group_name: String,
    merkle_root: [u8; 32],
}

impl GroupGen {
    fn new(group_name: String, commitment: Element) -> Self {
        let group = Group::new(&[
            commitment
        ]).unwrap();

        let merkle_root = group.root().unwrap();

        GroupGen {
            group,
            group_name,
            merkle_root,
        }
    }

    pub fn insert_member(&mut self, root: &str, commitment: Element) {
        self.group.add_member(commitment);

        self.merkle_root = self.group.root().unwrap();

        // TODO: Send member/root to backend
    }
}