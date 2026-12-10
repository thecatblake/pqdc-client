//! The pq-dc consensus client: one node over libp2p, an execution client and
//! a database on disk.

use std::{
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use pqdc_crypto::{AggregateVerifier, Aggregator, ConcatenatedSignatures};
use pqdc_engine::{Engine, HttpEngine, MockEngine};
use pqdc_keys::{derivation, Kdf, Keystore, LeanSigner, ValidatorKey};
use pqdc_leanvm::LeanVmProofs;
use pqdc_leanxmss::LeanXmss;
use pqdc_network::Network;
use pqdc_node::{
    genesis::{stub_validators, GenesisParams, GenesisValidator},
    Crypto, Node, Options,
};
use pqdc_p2p::Libp2pNetwork;
use pqdc_state_transition::helpers::{compute_round_at_slot, compute_xmss_attestation_leaf_index, compute_xmss_leaf_index};
use pqdc_store::{Database, MemoryDb, RedbDb};
use pqdc_types::{
    constants::{PAYLOAD_STATUS_FULL, VRF_TREE_DEPTH, XMSS_SIGNATURE_SIZE},
    preset::SLOTS_PER_EPOCH,
    Config, FixedBytes,
};

const USAGE: &str = "\
pqdc: a pq-dc consensus client

USAGE:
    pqdc --genesis-time <unix seconds> [OPTIONS]
    pqdc keygen --mnemonic-file <file> --chain-id <n> --count <n> --password-file <file> --out <dir>

OPTIONS:
    --genesis-time <seconds>   Genesis time of the beacon chain (required)
    --validators <file>        The genesis validators, as `pqdc keygen` writes them (validators.json).
                               Signatures are leanXMSS and are verified.
    --keystores <dir>          ERC-8519 keystores (keystore-<account>.json); with --keys and --password-file
    --password-file <file>     The password of the keystores
    --keys <a..b>              Accounts of the validators this node runs [default: none]
    --proof <kind>             What body.proof is: `signatures`, the spec's reference stand-in (the
                               signatures themselves), or `leanvm`, a leanVM STARK [default: signatures]
    --validator-count <n>      Without --validators: a network of this many validators with public
                               stub keys and NO signature verification [default: 64]
    --engine-url <url>         Engine API of the execution client, e.g. http://127.0.0.1:8551
    --jwt-secret <file>        File with the hex JWT secret shared with the execution client
    --mock-engine              Run without an execution client (empty payloads built in memory)
    --listen <multiaddr>       Where to listen [default: /ip4/0.0.0.0/tcp/9000]
    --peer <multiaddr>         A peer to stay connected to (repeatable), e.g. /dns4/node-1/tcp/9000
    --datadir <dir>            Where the databases live [default: in memory]. Required with
                               --keystores: it holds the record of every signed leaf.
    --target-gas-limit <n>     Gas limit asked of the execution client [default: 60000000]
    --quiet                    Only print the summary of each slot

KEYGEN (ERC-8517 derivation, ERC-8519 keystores):
    --mnemonic-file <file>     File with the BIP-39 mnemonic
    --passphrase <text>        BIP-39 passphrase [default: empty]
    --chain-id <n>             Chain ID of the network: keys of different networks differ
    --first <n>                First account [default: 0]
    --count <n>                Number of accounts
    --password-file <file>     The password that encrypts the keystores
    --out <dir>                Receives keystore-<account>.json and validators.json
    --test-kdf                 Weak key derivation for keystores of test networks (fast to open)
";

type Error = Box<dyn std::error::Error>;

struct Args {
    genesis_time: u64,
    validator_count: u64,
    validators: Option<PathBuf>,
    keystores: Option<PathBuf>,
    password_file: Option<PathBuf>,
    proof: String,
    keys: Vec<u64>,
    engine_url: Option<String>,
    jwt_secret: Option<PathBuf>,
    mock_engine: bool,
    listen: String,
    peers: Vec<String>,
    datadir: Option<PathBuf>,
    target_gas_limit: u64,
    quiet: bool,
}

fn parse_args() -> Result<Args, Error> {
    let mut args = Args {
        genesis_time: 0,
        validator_count: 64,
        validators: None,
        keystores: None,
        password_file: None,
        proof: "signatures".into(),
        keys: Vec::new(),
        engine_url: None,
        jwt_secret: None,
        mock_engine: false,
        listen: "/ip4/0.0.0.0/tcp/9000".into(),
        peers: Vec::new(),
        datadir: None,
        target_gas_limit: 60_000_000,
        quiet: false,
    };
    let mut genesis_time = None;
    let mut input = std::env::args().skip(1);
    while let Some(flag) = input.next() {
        let mut value = || input.next().ok_or(format!("{flag} needs a value"));
        match flag.as_str() {
            "--genesis-time" => genesis_time = Some(value()?.parse()?),
            "--validator-count" => args.validator_count = value()?.parse()?,
            "--keys" => {
                let text = value()?;
                args.keys = pqdc_node::parse_key_range(&text).ok_or(format!("--keys: not a range: {text}"))?;
            }
            "--validators" => args.validators = Some(value()?.into()),
            "--keystores" => args.keystores = Some(value()?.into()),
            "--password-file" => args.password_file = Some(value()?.into()),
            "--proof" => args.proof = value()?,
            "--engine-url" => args.engine_url = Some(value()?),
            "--jwt-secret" => args.jwt_secret = Some(value()?.into()),
            "--mock-engine" => args.mock_engine = true,
            "--listen" => args.listen = value()?,
            "--peer" => args.peers.push(value()?),
            "--datadir" => args.datadir = Some(value()?.into()),
            "--target-gas-limit" => args.target_gas_limit = value()?.parse()?,
            "--quiet" => args.quiet = true,
            "--help" | "-h" => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            _ => return Err(format!("unknown option {flag}\n\n{USAGE}").into()),
        }
    }
    args.genesis_time = genesis_time.ok_or(format!("--genesis-time is required\n\n{USAGE}"))?;
    if !matches!(args.proof.as_str(), "signatures" | "leanvm") {
        return Err("--proof is `signatures` or `leanvm`".into());
    }
    if args.keystores.is_some() && (args.validators.is_none() || args.password_file.is_none() || args.datadir.is_none()) {
        return Err("--keystores needs --validators, --password-file and --datadir".into());
    }
    if args.mock_engine == args.engine_url.is_some() {
        return Err("give either --engine-url (with --jwt-secret) or --mock-engine".into());
    }
    Ok(args)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex32(text: &str) -> Result<[u8; 32], Error> {
    let text = text.strip_prefix("0x").unwrap_or(text);
    if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("not 32 bytes of hexadecimal: {text}").into());
    }
    Ok(std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("checked")))
}

fn read_secret(path: &PathBuf) -> Result<String, Error> {
    let text = std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(text.trim_end_matches(['\r', '\n']).to_owned())
}

/// Run `work` for each item on its own thread: generating a key takes seconds.
fn in_parallel<T: Send, R: Send>(items: Vec<T>, work: impl Fn(T) -> R + Sync) -> Vec<R> {
    std::thread::scope(|scope| {
        let handles: Vec<_> = items.into_iter().map(|item| scope.spawn(|| work(item))).collect();
        handles.into_iter().map(|handle| handle.join().expect("a worker panicked")).collect()
    })
}

/// `pqdc keygen`: derive accounts from a mnemonic and write their keystores
/// and the list of what they register.
fn keygen(mut input: impl Iterator<Item = String>) -> Result<(), Error> {
    let (mut mnemonic_file, mut password_file, mut out) = (None::<PathBuf>, None::<PathBuf>, None::<PathBuf>);
    let (mut passphrase, mut chain_id, mut first, mut count, mut kdf) = (String::new(), None, 0u32, None, Kdf::SCRYPT);
    while let Some(flag) = input.next() {
        let mut value = || input.next().ok_or(format!("{flag} needs a value"));
        match flag.as_str() {
            "--mnemonic-file" => mnemonic_file = Some(value()?.into()),
            "--passphrase" => passphrase = value()?,
            "--chain-id" => chain_id = Some(value()?.parse::<u32>()?),
            "--first" => first = value()?.parse()?,
            "--count" => count = Some(value()?.parse::<u32>()?),
            "--password-file" => password_file = Some(value()?.into()),
            "--out" => out = Some(value()?.into()),
            "--test-kdf" => kdf = Kdf::Scrypt { n: 1 << 12, r: 8, p: 1 },
            _ => return Err(format!("unknown option {flag}\n\n{USAGE}").into()),
        }
    }
    let missing = |name: &str| format!("keygen: {name} is required\n\n{USAGE}");
    let mnemonic = read_secret(&mnemonic_file.ok_or(missing("--mnemonic-file"))?)?;
    let password = read_secret(&password_file.ok_or(missing("--password-file"))?)?;
    let (chain_id, count) = (chain_id.ok_or(missing("--chain-id"))?, count.ok_or(missing("--count"))?);
    let out = out.ok_or(missing("--out"))?;
    let last = first.checked_add(count).ok_or("too many accounts")?;
    let seed = derivation::mnemonic_to_seed(mnemonic.trim(), &passphrase);
    std::fs::create_dir_all(&out)?;

    let results = in_parallel((first..last).collect(), |account| -> Result<_, String> {
        let account_seed = derivation::derive_account_seed(&seed, chain_id, derivation::Role::Validator, account)
            .map_err(|error| error.to_string())?;
        let key = ValidatorKey::from_account_seed(&account_seed);
        let path = derivation::path(chain_id, derivation::Role::Validator, account);
        let keystore = Keystore::encrypt_random(&account_seed, &password, kdf.clone(), key.pubkey(), path)
            .map_err(|error| error.to_string())?;
        Ok((account, keystore.to_json(), key.pubkey(), key.vrf_root(VRF_TREE_DEPTH as usize)))
    });
    let mut validators = Vec::new();
    for result in results {
        let (account, keystore, pubkey, vrf_root) = result?;
        std::fs::write(out.join(format!("keystore-{account}.json")), keystore)?;
        validators.push(serde_json::json!({ "pubkey": hex(&pubkey), "vrf_root": hex(&vrf_root) }));
    }
    std::fs::write(out.join("validators.json"), serde_json::to_string_pretty(&validators)?)?;
    eprintln!("pqdc keygen: {count} keystores and validators.json in {}", out.display());
    Ok(())
}

fn read_validators(path: &PathBuf) -> Result<Vec<GenesisValidator>, Error> {
    let text = std::fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let list: Vec<serde_json::Value> = serde_json::from_str(&text)?;
    list.iter()
        .map(|entry| {
            let field = |name: &str| unhex32(entry[name].as_str().ok_or(format!("validators: no \"{name}\""))?);
            Ok(GenesisValidator { pubkey: FixedBytes(field("pubkey")?), vrf_root: FixedBytes(field("vrf_root")?) })
        })
        .collect()
}

/// How this node signs, proves and verifies, and its genesis validators.
fn crypto(args: &Args, config: &Config) -> Result<(Crypto, Vec<GenesisValidator>), Error> {
    let Some(validators_file) = &args.validators else {
        eprintln!("pqdc: DEVELOPMENT NETWORK: public stub keys, signatures and proofs NOT verified");
        return Ok((Crypto::insecure(args.keys.iter().copied()), stub_validators(args.validator_count)));
    };
    let validators = read_validators(validators_file)?;
    let mut keys = Vec::new();
    if let (Some(dir), Some(password_file), Some(datadir)) = (&args.keystores, &args.password_file, &args.datadir) {
        let password = read_secret(password_file)?;
        let started = std::time::Instant::now();
        // The leaves in use now: the first signature in a part of a key builds that part.
        let now = now_ms() / 1000;
        let slot = now.saturating_sub(args.genesis_time) * 1000 / config.slot_duration_ms;
        let leaves = [compute_xmss_attestation_leaf_index(compute_round_at_slot(slot)), compute_xmss_leaf_index(slot, 0)];
        let loaded = in_parallel(args.keys.clone(), |account| -> Result<ValidatorKey, String> {
            let path = dir.join(format!("keystore-{account}.json"));
            let text = std::fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
            let keystore = Keystore::from_json(&text).map_err(|error| format!("{}: {error}", path.display()))?;
            // Decrypts, and checks that the seed gives the keystore's public key.
            let key = ValidatorKey::from_keystore(&keystore, &password)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            leaves.iter().for_each(|leaf| key.prepare(*leaf));
            Ok(key)
        });
        for key in loaded {
            let key = key?;
            if !validators.iter().any(|validator| validator.pubkey.0 == key.pubkey()) {
                return Err(format!("the key {} is not a validator of this network", hex(&key.pubkey())).into());
            }
            keys.push(key);
        }
        eprintln!("pqdc: loaded {} keystores in {:.1?}", keys.len(), started.elapsed());
        std::fs::create_dir_all(datadir)?;
    }
    // The record of signed leaves lives beside the chain database.
    let signer_db: Box<dyn Database> = match &args.datadir {
        Some(dir) => {
            std::fs::create_dir_all(dir)?;
            Box::new(RedbDb::open(&dir.join("signer.redb"))?)
        }
        None => Box::new(MemoryDb::new()),
    };
    let signatures = || ConcatenatedSignatures { xmss: LeanXmss, signature_size: XMSS_SIGNATURE_SIZE };
    let (aggregates, aggregator): (Box<dyn AggregateVerifier>, Box<dyn Aggregator>) = if args.proof == "leanvm" {
        pqdc_leanvm::warm_up();
        (Box::new(LeanVmProofs::default()), Box::new(LeanVmProofs::default()))
    } else {
        (Box::new(signatures()), Box::new(signatures()))
    };
    eprintln!("pqdc: leanXMSS signatures verified; body.proof: {}", args.proof);
    let signer = LeanSigner::new(keys, signer_db, VRF_TREE_DEPTH as usize);
    Ok((Crypto { xmss: Box::new(LeanXmss), aggregates, aggregator, signer: Box::new(signer) }, validators))
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_millis() as u64)
}

/// The execution genesis hash, waiting for the execution client to answer.
fn execution_genesis(engine: &impl Engine) -> Result<pqdc_types::Hash32, Error> {
    let mut last_error = None;
    for _ in 0..120 {
        match engine.genesis_block_hash() {
            Ok(hash) => return Ok(hash),
            Err(error) => last_error = Some(error),
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    Err(format!("the execution client does not answer: {}", last_error.expect("at least one attempt")).into())
}

fn run<E: Engine>(args: Args, engine: E) -> Result<(), Error> {
    let execution_block_hash = execution_genesis(&engine)?;
    let config = Config { pq_fork_epoch: 0, gloas_fork_epoch: 0, ..Config::for_preset() };
    let slot_ms = config.slot_duration_ms;
    let db: Box<dyn Database> = match &args.datadir {
        Some(dir) => {
            std::fs::create_dir_all(dir)?;
            Box::new(RedbDb::open(&dir.join("pqdc.redb"))?)
        }
        None => Box::new(MemoryDb::new()),
    };
    let network = Libp2pNetwork::new(pqdc_p2p::Options {
        listen: args.listen.parse()?,
        peers: args.peers.iter().map(|peer| peer.parse()).collect::<Result<_, _>>()?,
    })?;
    let (crypto, validators) = crypto(&args, &config)?;
    let validator_count = validators.len();
    let options = Options {
        config,
        genesis: GenesisParams {
            genesis_time: args.genesis_time,
            execution_block_hash,
            validators,
            builder_count: 0,
        },
        crypto,
        fee_recipient: pqdc_node::default_fee_recipient(),
        target_gas_limit: args.target_gas_limit,
        verbose: !args.quiet,
    };
    eprintln!(
        "pqdc: genesis time {}, {} validators ({} here), {} slots per epoch, {} ms slots, execution genesis {}",
        args.genesis_time,
        validator_count,
        args.keys.len(),
        SLOTS_PER_EPOCH,
        slot_ms,
        execution_block_hash
    );
    let mut node = Node::new(options, network, engine, db, now_ms())?;
    eprintln!("pqdc: libp2p peer id {}", node.network().libp2p_peer_id());

    let genesis_ms = args.genesis_time * 1000;
    let mut reported_slot = None;
    loop {
        let now = now_ms();
        node.advance(now);
        // Summarize each slot once its payload attestations are out.
        if now >= genesis_ms {
            let slot = (now - genesis_ms) / slot_ms;
            let into_slot = (now - genesis_ms) % slot_ms;
            if into_slot >= slot_ms * 8 / 10 && reported_slot != Some(slot) {
                reported_slot = Some(slot);
                let peers = node.network().peers().len();
                let stats = node.stats();
                match node.head() {
                    Ok((head, head_slot)) => eprintln!(
                        "slot {slot}: head slot {head_slot} {} root {} | justified {} finalized {} | peers {peers} | blocks {} payloads {} proposed {} | rejected {} duty errors {}",
                        if head.payload_status == PAYLOAD_STATUS_FULL { "full" } else { "empty" },
                        head.root,
                        node.store().justified_checkpoint.height,
                        node.store().finalized_checkpoint.height,
                        stats.blocks_imported,
                        stats.payloads_imported,
                        stats.blocks_proposed,
                        stats.rejected,
                        stats.duty_errors,
                    ),
                    Err(error) => eprintln!("slot {slot}: no head: {error}"),
                }
            }
        }
        let next = node.next_grid_time(now);
        std::thread::sleep(Duration::from_millis(next.saturating_sub(now_ms()).clamp(1, 20)));
    }
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("keygen") {
        if let Err(error) = keygen(std::env::args().skip(2)) {
            eprintln!("pqdc: {error}");
            std::process::exit(1);
        }
        return;
    }
    let result = parse_args().and_then(|args| match (&args.engine_url, &args.jwt_secret) {
        (Some(url), Some(secret)) => {
            let secret = std::fs::read_to_string(secret).map_err(|e| format!("{}: {e}", secret.display()))?;
            let engine = HttpEngine::new(url, &secret)?;
            run(args, engine)
        }
        (Some(_), None) => Err("--engine-url needs --jwt-secret".into()),
        // Any hash will do as the genesis of an execution chain that is not there.
        _ => run(args, MockEngine::new(FixedBytes([0x77; 32]))),
    });
    if let Err(error) = result {
        eprintln!("pqdc: {error}");
        std::process::exit(1);
    }
}
