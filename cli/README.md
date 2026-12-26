# zkBox CLI

The terminal client of zkBox (binary `zkbox`). See the [main README](../README.md) for how to run it
and how it works.

## Code map

| Module | What it does |
|--------|--------------|
| [`identity`](src/identity.rs) | Loads or creates your Semaphore identity and keeps its secret in the system credential store. |
| [`zk`](src/zk.rs) | Generates the proofs: membership (anonymous, over a group's tree) and identity (one-leaf tree). |
| [`crypto`](src/crypto.rs) | Group keys, Diffie-Hellman key wrapping on Baby Jubjub, and file encryption. |
| [`api`](src/api.rs) | HTTP client for the server, with optional custom CA for HTTPS. |
| [`session`](src/session.rs) | Every user action (create group, add / remove member, upload, download, delete...) with its proofs and encryption. |
| [`state`](src/state.rs) | What the CLI knows without trusting the server: verified owners, members you added, write tokens, versions seen. |
| [`tui`](src/tui/mod.rs) | The terminal interface ([ratatui](https://ratatui.rs)). |
| [`file`](src/file.rs) | Reading local files to upload and saving downloads. |

The end-to-end test, [tests/e2e.rs](tests/e2e.rs), runs the whole flow against a real server,
including the attacks that must fail.

## Environment variables

| Variable | Default | Meaning |
|----------|---------|---------|
| `ZKBOX_SERVER` | `http://127.0.0.1:3000` | Server address. |
| `ZKBOX_CA_CERT` | — | PEM certificate of a CA to trust (for a server with your own certificate). |
| `user` | your OS user | Which identity to use; change it to simulate several people. |
| `service` | `zkbox` | Name of the entry in the credential store. |

## License

Copyright (c) ariadna

This project is licensed under the MIT license ([LICENSE] or <http://opensource.org/licenses/MIT>)

[LICENSE]: ./LICENSE
