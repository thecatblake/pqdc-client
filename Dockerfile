# The pq-dc consensus client, built for the minimal preset.
#
# The build targets the CPU it runs on (`target-cpu=native`), as leanVM
# expects: without the CPU's hashing and carry-less multiplication
# instructions, key generation and proving are many times slower. The image
# is therefore for the machine that built it, not for distribution.
FROM rust:1-bookworm AS build
WORKDIR /src
ENV RUSTFLAGS="-C target-cpu=native"
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p pqdc --features minimal \
    && cp target/release/pqdc /usr/local/bin/pqdc

FROM debian:bookworm-slim
COPY --from=build /usr/local/bin/pqdc /usr/local/bin/pqdc
EXPOSE 9000
ENTRYPOINT ["pqdc"]
