-- Identities registered in the CLI. Only the Semaphore identity commitment
-- and its public key are stored; the secret never leaves the user's machine.
-- (The public key's Poseidon hash is the commitment; owners use it to
-- encrypt the group key for new members.)
CREATE TABLE IF NOT EXISTS identity (
    id SERIAL PRIMARY KEY,
    commitment TEXT NOT NULL UNIQUE
);
ALTER TABLE identity ADD COLUMN IF NOT EXISTS public_key_x TEXT;
ALTER TABLE identity ADD COLUMN IF NOT EXISTS public_key_y TEXT;

-- Groups are identified by a stable id. The Merkle root changes every time
-- a member is added or removed, so it is NOT used as a key.
CREATE TABLE IF NOT EXISTS group_ (
    id SERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    merkle_root TEXT,
    owner_commitment TEXT NOT NULL REFERENCES identity(commitment)
);

-- Leaves of each group's Merkle tree, in order (0, 1, 2...).
-- Needed to rebuild the tree and generate membership proofs.
-- (wrapped_key: the single group key of the first version; see group_key.)
CREATE TABLE IF NOT EXISTS group_member (
    group_id INTEGER NOT NULL REFERENCES group_(id) ON DELETE CASCADE,
    commitment TEXT NOT NULL,
    leaf_index INTEGER NOT NULL,
    PRIMARY KEY (group_id, commitment),
    UNIQUE (group_id, leaf_index)
);
ALTER TABLE group_member ADD COLUMN IF NOT EXISTS wrapped_key TEXT;

CREATE TABLE IF NOT EXISTS file (
    id SERIAL PRIMARY KEY,
    file_name TEXT NOT NULL,
    group_id INTEGER NOT NULL REFERENCES group_(id) ON DELETE CASCADE,
    UNIQUE (group_id, file_name)
);

-- Nullifiers of every Semaphore proof already accepted.
-- A proof can only be used once, so a captured proof can't be replayed.
CREATE TABLE IF NOT EXISTS used_nullifier (
    nullifier TEXT PRIMARY KEY
);
