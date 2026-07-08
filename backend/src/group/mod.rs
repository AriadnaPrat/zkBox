
struct Group {
    name: String,
    merkle_root: String,
}

impl Group { 

    fn create_group(name: String, merkle_root: String) -> Self {
        let group = Group { 
                                    name, 
                                    merkle_root
                                };

        
        // Insert the group into the database
        Database.insert_group( name, merkle_root);
    }

}