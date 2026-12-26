-- Version of each file (+1 on every replace; 0 = before versions) and the
-- hash of the write token needed to replace or delete it (NULL for files
-- from before tokens: any member may replace those).
ALTER TABLE file ADD COLUMN IF NOT EXISTS version INTEGER NOT NULL DEFAULT 0;
ALTER TABLE file ADD COLUMN IF NOT EXISTS write_token_hash TEXT;
