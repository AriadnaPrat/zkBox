# Built from the workspace root:
#   docker build -f server/Dockerfile .

# ---------- build ----------
FROM rust:1-bookworm AS builder
# protoc and libclang are needed by semaphore-protocol (circom-witnesscalc, bindgen).
# perl and make (to build OpenSSL) already come with the image.
RUN apt-get update \
 && apt-get install -y --no-install-recommends protobuf-compiler libclang-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . .
RUN cargo build --release -p server

# ---------- runtime ----------
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/server /usr/local/bin/server
EXPOSE 3000
CMD ["server"]
