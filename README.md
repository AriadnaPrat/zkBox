# zkBox

**Shared folders where the server doesn't know who you are and can't read your files.**

zkBox is a terminal app for sharing files in groups. Every upload and download carries a
[Semaphore](https://semaphore.pse.dev/) zero-knowledge proof: it shows the server that the request
comes from *a* member of the group, without revealing *which* one. Files are encrypted on your
machine with a key only the group's members have, so the server only ever stores ciphertext.

- **Anonymous within the group:** the server can check you're a member, but not tell members apart.
- **End-to-end encrypted:** files are encrypted before they leave the CLI; the server can't read them.
- **No passwords:** your identity is a secret key that never leaves your machine.

Built in Rust: a [ratatui](https://ratatui.rs) terminal client, an [axum](https://github.com/tokio-rs/axum)
server and PostgreSQL.

### How it works

```mermaid
flowchart TD
    A([zkbox start]) --> B[Load or create your identity\nsecret stays on this machine]:::teal
    B --> C[Publish your public key\none-leaf proof: I own this identity]:::teal
    C --> D{Create or join?}:::purple

    D -->|Create| E[Generate a random group key\nwrap it for yourself]:::teal
    E --> F[Create the group\nproof: I own this identity]:::teal
    F --> G[Add members by commitment\nwrap the group key for each one]:::teal
    G -.-> H

    D -->|Join| I[Give your commitment to the owner]:::coral
    I --> J[The owner adds you\nyou receive the wrapped group key]:::coral
    J -.-> H

    H[Inside the group]:::blue
    H --> K[Upload: encrypt with the group key\n+ anonymous membership proof]:::blue
    H --> L[Download: anonymous membership proof\n+ decrypt with the group key]:::blue

    classDef purple fill:#CECBF6,stroke:#534AB7,color:#26215C
    classDef teal   fill:#9FE1CB,stroke:#0F6E56,color:#04342C
    classDef coral  fill:#F5C4B3,stroke:#993C1D,color:#4A1B0C
    classDef blue   fill:#B5D4F4,stroke:#185FA5,color:#042C53
```

Details: [How the ZK proofs are used](#how-the-zk-proofs-are-used) ·
[How the files are encrypted](#how-the-files-are-encrypted) ·
[Security model and limitations](#security-model-and-limitations)

## Project structure

```
zkBox/
├── cli/                 # Terminal app (ratatui TUI) → `zkbox` binary
├── server/              # HTTP API (axum) + PostgreSQL
├── common/              # Types shared by cli and server, zkey hashes
├── docker-compose.yml   # PostgreSQL (+ server, for deployment)
└── .env.example         # Environment variables template
```

## Getting started

### Requirements

- [Rust](https://rustup.rs/) to build and run the CLI, the server and the tests
- `semaphore-protocol` also needs **Perl**, **protoc** and **libclang** to compile.
  On Linux/WSL: `sudo apt install build-essential perl protobuf-compiler libclang-dev`.
  On Windows, build from WSL.
- PostgreSQL: the easiest way is [Docker Desktop](https://www.docker.com/products/docker-desktop/)
  (keep it open while you use it). To use a PostgreSQL installed on your machine instead,
  see [DATABASE.md](DATABASE.md).

> **Build times.** `semaphore-protocol` is heavy: the first build takes several minutes. After that,
> only your own crates rebuild. Dependencies are always compiled optimized (see `Cargo.toml`), so
> proofs are fast even with plain `cargo run`. On WSL, keep the repo inside the Linux filesystem
> (e.g. `~/zkBox`), not under `/mnt/c`: reading files there is much slower.
### 1. Set up the environment variables

```bash
cp .env.example .env
```

Fill in the values (for local development, e.g. user `postgres`, password `postgres`, database `zkbox`).
Docker creates the database with those values the first time it starts.

### 2. Start the database (Docker) and the server (cargo)

```bash
docker compose up -d db
cargo run -p server
```

Check that it works:

```bash
curl http://localhost:3000/health          # → ok
```

The server listens on `http://127.0.0.1:3000`. To change the address: `API_ADDR=0.0.0.0:8080 cargo run -p server`.
Uploaded files are stored in `data/files/<group_id>/` (change it with `FILES_DIR`). They are
encrypted by the CLI, so the server only stores ciphertext.

> The server and the CLI need internet access the first time they use a proof of a given size:
> they download the Semaphore circuit *zkey* (a few MB) and cache it in the temp directory.
> Every zkey is checked against the SHA-256 pinned in [common/src/zkey.rs](common/src/zkey.rs)
> before use, and deleted if it doesn't match.

#### HTTPS

Without TLS, everything (proofs, encrypted files, commitments) travels in plain HTTP. That's fine
on your own machine, but use HTTPS as soon as the server is reachable from other machines.
Give the server a certificate and its key (PEM). With a real domain, use one from
[Let's Encrypt](https://letsencrypt.org/). For testing, create your own small CA and sign a
certificate for `localhost` with it (the CLI rejects a bare self-signed certificate):

```bash
mkdir -p tls && cd tls
# 1. A development CA
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=zkBox dev CA" \
  -keyout ca-key.pem -out ca.pem
# 2. A server certificate for localhost, signed by that CA
openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout key.pem -out server.csr
printf "subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n" > ext.cnf
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca-key.pem -CAcreateserial -days 825 \
  -extfile ext.cnf -out cert.pem
cd ..

TLS_CERT_FILE=tls/cert.pem TLS_KEY_FILE=tls/key.pem cargo run -p server
```

Then point the CLI to `https://...`. With your own CA, also tell it to trust it:

```bash
ZKBOX_SERVER=https://localhost:3000 ZKBOX_CA_CERT=tls/ca.pem cargo run -p cli
```

The CLI warns when it talks plain HTTP to a server that isn't on this machine.

### 3. Run the CLI

```bash
cargo run -p cli
```

The CLI doesn't need a `.env`: it generates your identity the first time and stores it in the
system credential store (Credential Manager on Windows, Keychain on macOS, Secret Service on Linux).
If there's no credential store available (e.g. on WSL), it stores it in `~/.config/zkbox/<user>.secret`.
On start it publishes your public key to the server (once), so group owners can share keys with you.
To connect to another server: `ZKBOX_SERVER=http://other-machine:3000 cargo run -p cli`.

To simulate two people on the same machine, change the `user` variable
(each value gets its own identity):

```bash
user=alice cargo run -p cli
user=bob   cargo run -p cli
```

### Usage

| Screen     | Keys |
|------------|------|
| Home       | `1` my groups · `2` groups I was added to · `3` create group · `q` quit |
| Group list | `↑↓` move · `Enter` open · `r` refresh · `Esc` back |
| Group      | `↑↓` select file · `d` download · `u` upload · `a` add member (owner only) · `r` refresh · `Esc` back |

To join a group, start the CLI once (so your public key is published) and give the owner the
*commitment* shown on your home screen; they add you with `a`.
Downloads are decrypted and saved to `Downloads/zkbox/<group_id>/`.

### How the ZK proofs are used

Each group is a Semaphore Merkle tree whose leaves are its members' *commitments*.

- **Upload / download / list files:** the CLI generates a proof that it knows the secret of *one*
  of the tree's leaves, without revealing which. The server learns that a member did it, but not who.
- **Create group / add member / list my groups / publish my key:** the user makes the same kind of
  proof over a one-leaf tree (their own commitment), which proves they hold that identity without
  ever sending their private key.
- Each proof's `message` is a digest of the exact action (group, file and content),
  so a proof can't be reused for a different action.
- The server stores the *nullifier* of every accepted proof, so a captured proof can't be replayed.

### How the files are encrypted

- Each group has a random 256-bit **group key**, created by the owner's CLI. Files are encrypted
  with it (XChaCha20-Poly1305, authenticated together with the group id and file name) before upload.
- The owner shares the group key with each member **wrapped** under a key they both derive with
  Diffie-Hellman on Baby Jubjub, the curve of Semaphore identities. The server stores the wrapped
  keys but can't open them.
- Public keys come from the server, so the CLI checks that each one hashes to the expected
  commitment. A malicious server can make a download fail, but can't read or swap files.
- The server still sees file **names**, sizes and when they change.

See [cli/src/crypto/mod.rs](cli/src/crypto/mod.rs) for the details.

### Tests

The server tests need the database running:

```bash
docker compose up -d db
cargo test --workspace
```

The end-to-end test (real ZK proofs and encryption, attacks included) also needs the server:

```bash
cargo run -p server                                   # in another terminal
cargo test -p cli --test e2e -- --ignored --nocapture
```

CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs `cargo fmt`, `clippy`, all the tests
(end-to-end included, against PostgreSQL as a service container) and `cargo doc` on Linux.

### API

Commitments, public keys and roots are decimal strings. `proof` is the JSON from `SemaphoreProof::export()`.
*Identity proof* = one-leaf proof of the commitment in the request (or of the group owner);
*member proof* = anonymous proof over the group's tree. Errors return `{"error": "..."}`.

| Method | Path | Body | Response |
|--------|------|------|----------|
| GET  | `/health` | — | `ok` |
| POST | `/identity` | `{"commitment", "public_key": {"x", "y"}, "proof"}` (identity proof) | `201` |
| GET  | `/identity/{commitment}` | — | `{"commitment", "public_key"}` |
| POST | `/groups` | `{"name", "owner_commitment", "wrapped_key", "proof"}` (identity proof) | `201` group |
| POST | `/groups/query` | `{"commitment", "proof"}` (identity proof) | groups the caller is in |
| POST | `/groups/{id}/members` | `{"commitment", "wrapped_key", "proof"}` (owner's identity proof) | updated group |
| POST | `/groups/{id}/files/list` | `{"proof"}` (member proof) | `["name", ...]` |
| POST | `/groups/{id}/files` | `{"name", "content" (base64 ciphertext), "proof"}` (member proof) | `201` |
| POST | `/groups/{id}/files/download` | `{"name", "proof"}` (member proof) | `{"name", "content" (base64 ciphertext)}` |

A group is `{"id", "name", "merkle_root", "owner_commitment", "members", "my_wrapped_key"}`.

Error codes: `400` malformed request · `401` invalid proof · `403` not the owner · `404` not found ·
`409` proof already used or duplicate member.

### Useful Docker commands

```bash
docker compose ps                 # see what's running
docker compose logs -f db         # database logs
docker compose down               # stop everything (data is kept)
docker compose down -v            # stop and DELETE the database
docker exec -it zkbox-db psql -U postgres -d zkbox   # open a SQL console
```

> If port 5432 is already taken (e.g. by a PostgreSQL installed on your machine),
> change `DB_PORT` in `.env` or stop that PostgreSQL.

## Security model and limitations

zkBox is a learning project and hasn't been audited. What it protects against, and what it doesn't:

**The server can't:**
- read files or group keys (only ciphertext and wrapped keys reach it);
- tell which member uploaded or downloaded a file;
- act for someone without their secret (every action needs a proof);
- replay a proof, or reuse it for another action or file;
- swap files or public keys without the clients noticing.

**The server can still:**
- see file names and sizes, when they change, group names and member lists
  (commitments are pseudonymous, but stable);
- see which identity lists its own groups, and the IP address of every request
  (use HTTPS, and Tor or a VPN if that matters);
- refuse requests, delete files or hand out stale data (availability isn't protected).

**Not implemented yet:**
- removing members, deleting files or groups (removing a member would also need a new group key);
- invitations: you have to pass your commitment to the owner by hand;
- backing up or restoring your identity: if you lose the credential store, you lose access.
  On systems without one (e.g. WSL) the secret is stored unencrypted in `~/.config/zkbox/`;
- if the owner adds a member while someone else is uploading, the Merkle root changes and that
  upload fails; it has to be retried.

The zkey hashes in [common/src/zkey.rs](common/src/zkey.rs) were computed from the official
artifacts when they were added; they detect any later change, not a file that was already tampered with.
