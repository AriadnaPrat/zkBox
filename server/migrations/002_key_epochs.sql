-- Epoch of the group's current key: +1 every time a member is removed.
ALTER TABLE group_ ADD COLUMN IF NOT EXISTS key_epoch INTEGER NOT NULL DEFAULT 0;

-- Each group key (one per epoch) encrypted for each member.
-- The server can't read them.
CREATE TABLE IF NOT EXISTS group_key (
    group_id INTEGER NOT NULL REFERENCES group_(id) ON DELETE CASCADE,
    commitment TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    wrapped_key TEXT NOT NULL,
    PRIMARY KEY (group_id, commitment, epoch)
);
INSERT INTO group_key (group_id, commitment, epoch, wrapped_key)
    SELECT group_id, commitment, 0, wrapped_key FROM group_member
    WHERE wrapped_key IS NOT NULL
    ON CONFLICT DO NOTHING;

-- Size (for the group quota) and key epoch of each file.
ALTER TABLE file ADD COLUMN IF NOT EXISTS size BIGINT NOT NULL DEFAULT 0;
ALTER TABLE file ADD COLUMN IF NOT EXISTS key_epoch INTEGER NOT NULL DEFAULT 0;
