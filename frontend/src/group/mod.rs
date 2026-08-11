use semaphore::group::{Element, Group};
use semaphore::identity::{Identity, Commitment};
use semaphore::utils::to_element;

struct GroupGen {
    group: Group,
    group_name: String,
    merkle_root: [u8; 32],
}

impl GroupGen {
    fn new(group_name: String, commitment: Commitment) -> Self {

        let group = Group::new(&[
            to_element(*commitment.as_bytes())
        ]).unwrap();

        let merkle_root = group.root().unwrap();

        GroupGen { 
            group, 
            group_name, 
            merkle_root 
        }
    }

    pub fn insert_member(&self, root: &str, commitment: Commitment) -> () {
        self.group.add_member(commitment.as_bytes())?;
        
        // TODO: Sent member to backend for storage


        ()
    }

}