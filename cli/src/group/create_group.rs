
use semaphore::group::{Element, Group};
use semaphore::identity::Identity;

pub fn create_group(commitment: String) -> () {
    let group = Group::new(&[
        to_element(*commitment.as_bytes());
    ]).unwrap();
    
    // TODO: Sent group to backend for storage

    

    ()
}

pub fn insert_member(root: String, member: String) -> () {
    group.add_member(commitment)?;
    
    // TODO: Sent member to backend for storage

    ()
}