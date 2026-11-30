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


## Estructura del proyecto

```
zkBox/
├── cli/                 # Aplicación de terminal (TUI con ratatui) → binario `zkbox`
├── server/              # API HTTP (axum) + PostgreSQL
├── common/              # Tipos compartidos entre cli y server (peticiones/respuestas JSON)
├── docker-compose.yml   # PostgreSQL + server
└── .env.example         # Plantilla de variables de entorno
```

## Guía de ejecución

### Requisitos

- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (abierto mientras lo uses)
- [Rust](https://rustup.rs/) para compilar y ejecutar el CLI y los tests
- Para compilar fuera de Docker, `semaphore-protocol` necesita además **Perl**, **protoc** y **libclang**.
  En Linux/WSL: `sudo apt install build-essential perl protobuf-compiler libclang-dev`

### 1. Configurar las variables de entorno

```bash
cp .env.example .env
```

Los valores por defecto (`postgres` / `postgres`, base de datos `zkbox`) sirven para desarrollo local.
Docker crea la base de datos con esos valores la primera vez que se arranca.

### 2. Arrancar la base de datos (Docker) y el servidor (cargo)

```bash
docker compose up -d db
cargo run -p server
```

Comprueba que funciona:

```bash
curl http://localhost:3000/health          # → ok
```

El servidor escucha en `http://127.0.0.1:3000`. Para cambiar la dirección: `API_ADDR=0.0.0.0:8080 cargo run -p server`.

### 3. Ejecutar el CLI

```bash
cargo run -p cli
```

El CLI no necesita `.env`: genera tu identidad la primera vez y la guarda en el almacén de
credenciales del sistema (Credential Manager en Windows, Keychain en macOS, Secret Service en Linux).

### Tests

Los tests del servidor necesitan la base de datos levantada:

```bash
docker compose up -d db
cargo test --workspace
```

### API

| Método | Ruta        | Cuerpo                       | Respuesta                                |
|--------|-------------|------------------------------|------------------------------------------|
| GET    | `/health`   | —                            | `ok`                                     |
| POST   | `/identity` | `{"commitment": "<decimal>"}`| `201` `{"commitment": "..."}` · `400` si el commitment no es válido |

### Comandos útiles de Docker

```bash
docker compose ps                 # ver qué está corriendo
docker compose logs -f server     # ver los logs del servidor
docker compose down               # parar todo (los datos se conservan)
docker compose down -v            # parar y BORRAR la base de datos
docker exec -it zkbox-db psql -U postgres -d zkbox   # abrir una consola SQL
```

> Si el puerto 5432 ya está ocupado (por ejemplo, por un PostgreSQL instalado en tu máquina),
> cambia `DB_PORT` en `.env` o para ese PostgreSQL.
