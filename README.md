# CLI-monitor
A basic CLI monitor where you can create groups and join others using zk-proof with Merkle Tree.

### Flow Diagram

```mermaid
flowchart TD
    A([$ cli start\nTerminal entry point]) --> B1

    B1[The cli generates you an address]:::teal --> B2

    B2[Create or join a group?\nUser selects action]:::purple

    B2 -->|Create| C
    B2 -->|Join| D

    C[Create group\nSet name & params]:::teal
    C --> E[Generate ZK proof\nProve ownership]:::teal
    E --> F[Publish group\nAnchor Merkle root]:::teal
    F -.-> G

    D[Find group\nBy ID or name]:::coral
    D --> H[Generate ZK proof\nProve membership]:::coral
    H --> I[Verify proof\nOn-chain / local check]:::coral
    I -.-> G

    G[Inside group session\nAuthenticated & private]:::blue
    G --> J[Download file\n$ get filename]:::blue
    G --> K[Upload file\n$ put filename]:::blue

    classDef gray   fill:#D3D1C7,stroke:#5F5E5A,color:#2C2C2A
    classDef purple fill:#CECBF6,stroke:#534AB7,color:#26215C
    classDef teal   fill:#9FE1CB,stroke:#0F6E56,color:#04342C
    classDef coral  fill:#F5C4B3,stroke:#993C1D,color:#4A1B0C
    classDef blue   fill:#B5D4F4,stroke:#185FA5,color:#042C53
```

