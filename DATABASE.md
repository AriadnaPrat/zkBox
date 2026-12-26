# Database

zkBox stores its data in PostgreSQL. The server creates (and upgrades) every table itself when it
starts, so you only need an empty database and its credentials in `.env`.

## Option A: Docker (recommended)

```bash
cp .env.example .env    # fill in DB_USER, DB_PASSWORD, DB_NAME
docker compose up -d db
```

Docker creates the user and the database from `.env` the first time. See the
[README](README.md#useful-docker-commands) for more Docker commands.

## Option B: PostgreSQL installed on your machine

On Ubuntu / WSL:

```bash
sudo apt update
sudo apt install postgresql
sudo service postgresql start
```

Create a user and a database for zkBox (pick your own password):

```bash
sudo -u postgres psql -c "CREATE USER zkbox WITH PASSWORD 'change-me';"
sudo -u postgres psql -c "CREATE DATABASE zkbox OWNER zkbox;"
```

And put the same values in `.env`:

```bash
DB_HOST=localhost
DB_PORT=5432
DB_USER=zkbox
DB_PASSWORD=change-me
DB_NAME=zkbox
```

Check that it works:

```bash
psql -h localhost -U zkbox -d zkbox -c "SELECT 1;"
```

To browse the data with a GUI, [pgAdmin](https://www.pgadmin.org/download/) or
[DBeaver](https://dbeaver.io/) can connect with those same values.

## Tables

| Table | What it holds |
|-------|---------------|
| `identity` | Identity commitments and their public keys. Private keys never reach the server. |
| `group_` | Groups: name, owner commitment, current Merkle root and current key epoch. |
| `group_member` | Tree leaves of each group, in order (`leaf_index` 0, 1, 2...; renumbered when a member is removed). |
| `group_key` | Each group key (one per epoch) wrapped for each member. The server can't open them. |
| `file` | File names, sizes, key epochs, versions and write-token hashes per group. The encrypted contents live on disk, in `FILES_DIR`. |
| `used_nullifier` | Nullifiers of every accepted proof, so none can be used twice. |
| `zkbox_schema` | Version of the schema. The server upgrades older databases on start. |

The schema is defined in [server/migrations/](server/migrations/), one file per version; the server runs the ones a database is missing when it starts.

## Starting from scratch

To delete every table (all groups, members and file records):

```bash
# Docker
docker compose down -v && docker compose up -d db

# Local PostgreSQL
psql -h localhost -U zkbox -d zkbox -c \
  "DROP TABLE IF EXISTS used_nullifier, file, group_key, group_member, group_, identity, zkbox_schema CASCADE;"
```

Uploaded files are kept in `FILES_DIR` (default `data/files/`): delete that folder too.
