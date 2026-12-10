# A local pq-dc network: `nodes` pairs of Geth and pqdc. pq-dc is live from
# genesis, and the validators are split evenly between the nodes.
#
# The validator keys are leanXMSS keys derived from a public test mnemonic
# (ERC-8517) and handed to the nodes as ERC-8519 keystores. Signatures are
# verified; `proof` chooses what `body.proof` is.
#
# The execution clients are not peered with each other: each one receives the
# chain from its consensus client through the Engine API.

GETH_IMAGE = "ethereum/client-go:latest"
GENESIS_GENERATOR_IMAGE = "ethpandaops/ethereum-genesis-generator:master"
CHAIN_ID = "3151908"

# Public: for local test networks only.
TEST_MNEMONIC = "test test test test test test test test test test test junk"
TEST_PASSWORD = "local-test-network"

VALUES_ENV = """export PRESET_BASE="minimal"
export CHAIN_ID="{chain_id}"
export GENESIS_TIMESTAMP=__GENESIS_TIMESTAMP__
export GENESIS_DELAY=0
export ALTAIR_FORK_EPOCH=0
export BELLATRIX_FORK_EPOCH=0
export CAPELLA_FORK_EPOCH=0
export DENEB_FORK_EPOCH=0
export ELECTRA_FORK_EPOCH=0
export FULU_FORK_EPOCH=0
export GLOAS_FORK_EPOCH=0
export NUMBER_OF_VALIDATORS={validators}
"""

def run(plan, nodes = 4, validators = 64, cl_image = "pqdc:local", genesis_delay = 150, proof = "signatures"):
    """
    Args:
        nodes: how many Geth + pqdc pairs to start.
        validators: validators in the genesis state, split between the nodes.
        cl_image: the pqdc image (build it with `docker build -t pqdc:local .`).
        genesis_delay: seconds from the creation of the execution genesis to
            the beacon genesis; the services must be up and their keys loaded
            by then (a few seconds of CPU time per key).
        proof: what `body.proof` is: "signatures", the spec's reference
            stand-in, or "leanvm", a leanVM STARK.
    """

    # Keystores for all validators and the list of what they register.
    secrets = plan.render_templates(
        name = "key-secrets",
        config = {
            "mnemonic.txt": struct(template = TEST_MNEMONIC, data = {}),
            "password.txt": struct(template = TEST_PASSWORD, data = {}),
        },
    )
    plan.run_sh(
        name = "validator-keys",
        description = "Deriving validator keys and writing keystores",
        image = cl_image,
        files = {"/secrets": secrets},
        run = "pqdc keygen --mnemonic-file /secrets/mnemonic.txt --password-file /secrets/password.txt --chain-id {} --count {} --out /keys --test-kdf".format(CHAIN_ID, validators),
        store = [StoreSpec(src = "/keys", name = "validator-keys")],
        wait = "10m",
    )
    values = plan.render_templates(
        name = "genesis-values",
        config = {
            "values.env": struct(
                template = VALUES_ENV.format(chain_id = CHAIN_ID, validators = validators),
                data = {},
            ),
        },
    )

    # The execution genesis and the JWT secret. The step prints the beacon
    # genesis time, which is all the consensus clients need besides the
    # validator count: they read the execution genesis hash from Geth.
    genesis = plan.run_sh(
        name = "execution-genesis",
        description = "Generating the execution genesis",
        image = GENESIS_GENERATOR_IMAGE,
        files = {"/input": values},
        run = " && ".join([
            "NOW=$(date +%s)",
            "mkdir -p /config /data /jwt",
            "sed \"s/__GENESIS_TIMESTAMP__/$NOW/\" /input/values.env > /config/values.env",
            "/work/entrypoint.sh el > /tmp/generator.log 2>&1",
            "head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \\n' > /jwt/jwt.hex",
            "echo -n $((NOW + {}))".format(genesis_delay),
        ]),
        store = [
            StoreSpec(src = "/data/metadata/genesis.json", name = "execution-genesis"),
            StoreSpec(src = "/jwt/jwt.hex", name = "jwt"),
        ],
    )
    genesis_time = genesis.output

    per_node = validators // nodes
    peers = []
    for index in range(nodes):
        number = index + 1
        el = plan.add_service(
            name = "el-{}".format(number),
            config = ServiceConfig(
                image = GETH_IMAGE,
                files = {"/genesis": "execution-genesis", "/jwt": "jwt"},
                entrypoint = ["sh", "-c"],
                cmd = [" ".join([
                    "geth init --datadir /data /genesis/genesis.json &&",
                    "exec geth --datadir /data --networkid " + CHAIN_ID,
                    "--syncmode full --nodiscover --maxpeers 0",
                    "--authrpc.addr 0.0.0.0 --authrpc.port 8551 --authrpc.vhosts '*'",
                    "--authrpc.jwtsecret /jwt/jwt.hex",
                    "--http --http.addr 0.0.0.0 --http.vhosts '*' --http.api eth,net,web3",
                ])],
                ports = {
                    "engine": PortSpec(number = 8551, transport_protocol = "TCP", wait = "1m"),
                    "rpc": PortSpec(number = 8545, transport_protocol = "TCP", application_protocol = "http", wait = "1m"),
                },
            ),
        )

        # The last node takes the validators that the division leaves over.
        first_key = index * per_node
        end_key = validators if number == nodes else first_key + per_node
        cmd = [
            "--genesis-time",
            genesis_time,
            "--validators",
            "/keys/validators.json",
            "--keystores",
            "/keys",
            "--password-file",
            "/secrets/password.txt",
            "--proof",
            proof,
            "--keys",
            "{}..{}".format(first_key, end_key),
            "--engine-url",
            "http://{}:8551".format(el.ip_address),
            "--jwt-secret",
            "/jwt/jwt.hex",
            "--listen",
            "/ip4/0.0.0.0/tcp/9000",
            "--datadir",
            "/data",
        ]
        for peer in peers:
            cmd += ["--peer", peer]
        cl = plan.add_service(
            name = "cl-{}".format(number),
            config = ServiceConfig(
                image = cl_image,
                files = {"/jwt": "jwt", "/keys": "validator-keys", "/secrets": secrets},
                cmd = cmd,
                ports = {"p2p": PortSpec(number = 9000, transport_protocol = "TCP", wait = "1m")},
            ),
        )
        peers.append("/ip4/{}/tcp/9000".format(cl.ip_address))

    return struct(genesis_time = genesis_time, nodes = nodes)
