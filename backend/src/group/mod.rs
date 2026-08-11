use crate::database::Database;

struct Group {
    name: &str,
    merkle_root: &str,
    owner_pk: &str,
}

impl Group { 

    fn store_group(name: &str, merkle_root: &str, owner_pk: &str, db: &mut Database) -> () {
        let group = Group { 
                                    name, 
                                    merkle_root,
                                    owner_pk
                                };

        
        // Insert the group into the database
        db.insert_group(name, merkle_root, owner_pk);

        ()  
    }

    pub fn insert_member(root: &str, member: &str, db: &mut Database) -> () {

        // Modify group's root to include the new member
        


        // Insert the member into the database
        db.insert_member(root, member);

        ()
    }

}