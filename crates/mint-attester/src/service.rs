//! The attest endpoint: DLC transcript, Midnight policy, lock proof, signed receipt.

use crate::{
    midnight::{self, Liquidator, OracleKeys, REFUND_GAP_SECS, RequestId, Terms},
    receipt::{Domain, Receipt, sign_digest},
    spv::{Lock, LockProof, verify_lock},
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, FromRequest, Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use bitcoin::absolute::LOCK_TIME_THRESHOLD;
use bitcoin::{
    Network, ScriptBuf, Txid, consensus::encode::deserialize_hex, hashes::Hash,
    secp256k1::PublicKey,
};
use p256::ecdsa::SigningKey;
use serde::{Deserialize, de::IgnoredAny};
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
use tokio::sync::Semaphore;
use tower_http::timeout::TimeoutLayer;
use verifier_core::{
    OfferAnnouncement, funding_summary, offer_announcement, verify_dlc_compatibility,
};
use verifier_schema::{DlcVerifyResult, VerificationStatus};

/// What the enclave pins. All of it comes from launch arguments the QOS manifest measures, except
/// the key, which QOS provisions.
pub struct Config {
    /// Bitcoin network the locks are on.
    pub network: Network,
    /// The Lygos funding key: the Fordefi vault key Lygos co-signs every Midnight DLC with, one
    /// per environment. Every DLC's accepter must be this key. The transcript check verifies the
    /// accepter's CET adaptor and refund signatures under it, so a DLC passes only if the vault
    /// signed its exact CETs and refund; that is Lygos's approval of the DLC.
    pub lygos_funding_pubkey: PublicKey,
    /// The Midnight oracle's keys, one per calendar quarter. An announcement must be signed by
    /// the key of its market's maturity quarter.
    pub oracle_keys: OracleKeys,
    /// The quorum signing key the `Verifier` contract trusts.
    pub key: SigningKey,
    /// Sign receipts for a network whose proof of work is free to forge. Test deployments only.
    pub allow_insecure_network: bool,
    /// Fewest headers that must confirm the funding block before a receipt is signed. The SPV
    /// check proves work, not membership in the real chain, so this is the enclave's own floor on
    /// how much work a forged lock costs; the `Verifier` contract may require more.
    pub min_confirmations: u32,
    /// The `Verifier` contract receipts are signed for. When set, a request naming any other
    /// address is refused, so a caller cannot get a new digest for the same lock by making up a
    /// Verifier address. The caller still picks how many confirming headers to send, and
    /// `confirmations` is signed, so one lock can get one receipt per real block mined on top of
    /// it. Mainnet requires it (`main.rs`).
    pub verifier: Option<[u8; 20]>,
}

/// Body of `POST /v1/attest`. Hex throughout; EVM values may carry a `0x` prefix.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AttestRequest {
    /// DLC offer message.
    pub offer: String,
    /// DLC accept message.
    pub accept: String,
    /// DLC sign message.
    pub sign: String,
    /// The confirmed funding transaction.
    pub tx: String,
    /// Position of `tx` in its block.
    pub tx_index: u32,
    /// Merkle siblings from leaf to root, as block explorers print them (reversed byte order).
    pub merkle_branch: Vec<String>,
    /// The 80-byte header of the funding block, then each confirming header, in chain order.
    pub headers: Vec<String>,
    /// `abi.encode(Market)` of the Midnight market.
    pub market: String,
    /// EVM chain id of the Originator.
    pub chain_id: u64,
    /// Originator address.
    pub originator: String,
    /// The borrower's EVM key.
    pub controller: String,
    /// Mint deadline from the announcement request; 0 on a successor.
    pub mint_deadline: u64,
    /// Timestamp of the block the oracle froze the liquidator set at.
    pub announced_at: u64,
    /// orange-grove's request id for the announcement, a lowercase hyphenated UUID.
    pub request_id: String,
    /// Every liquidator the outcome list names, in its order, with the payout script hash the
    /// registry held when the oracle froze the set and that hash's salt.
    pub liquidators: Vec<LiquidatorEntry>,
    /// `Verifier` address the receipt is signed for.
    pub verifier: String,
    /// Ignored. The retired Midnight authorizer's signature, still accepted in the body so a
    /// client that sends it keeps working until it stops.
    #[serde(default)]
    pub authorization: Option<IgnoredAny>,
}

/// One liquidator in the attest body. Hex; may carry a `0x` prefix.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LiquidatorEntry {
    /// The liquidator's EVM address.
    pub address: String,
    /// The salted payout script hash the Originator's registry holds for it.
    pub script_hash: String,
    /// The 32-byte salt in that hash.
    pub salt: String,
}

/// The request's EVM-side terms, decoded.
#[derive(Clone, Debug)]
pub struct LoanTerms {
    /// `abi.encode(Market)`.
    pub market: Vec<u8>,
    /// EVM chain id of the Originator.
    pub chain_id: u64,
    /// Originator address.
    pub originator: [u8; 20],
    /// The borrower's EVM key.
    pub controller: [u8; 20],
    /// Mint deadline; 0 on a successor.
    pub mint_deadline: u64,
    /// Timestamp of the block the oracle froze the liquidator set at.
    pub announced_at: u64,
    /// orange-grove's request id for the announcement.
    pub request_id: RequestId,
    /// The liquidators and their registered payout script hashes, in the outcome list's order.
    pub liquidators: Vec<Liquidator>,
}

/// Check a request end to end and return the signed receipt as JSON.
///
/// # Errors
///
/// Returns why the request was refused.
pub fn attest(config: &Config, request: &AttestRequest) -> Result<Value, String> {
    if request.liquidators.len() > midnight::MAX_LIQUIDATORS {
        return Err(format!(
            "more than {} liquidators",
            midnight::MAX_LIQUIDATORS
        ));
    }
    let terms = LoanTerms {
        market: bytes("market", &request.market)?,
        chain_id: request.chain_id,
        originator: fixed("originator", &request.originator)?,
        controller: fixed("controller", &request.controller)?,
        mint_deadline: request.mint_deadline,
        announced_at: request.announced_at,
        request_id: request.request_id.parse()?,
        liquidators: request
            .liquidators
            .iter()
            .map(|entry| {
                Ok(Liquidator {
                    address: format!(
                        "0x{}",
                        hex::encode(fixed::<20>("liquidator address", &entry.address)?)
                    ),
                    script_hash: fixed("liquidator scriptHash", &entry.script_hash)?,
                    salt: fixed("liquidator salt", &entry.salt)?,
                })
            })
            .collect::<Result<_, String>>()?,
    };
    let verifier = fixed("verifier", &request.verifier)?;
    if config.verifier.is_some_and(|pinned| pinned != verifier) {
        return Err("the receipt is for a Verifier other than the pinned one".to_owned());
    }

    // The cheap checks first. Reconstruction allocates per outcome and hashes the funding
    // transaction per input, and a Midnight DLC has a handful of each, so an oversized one is
    // refused before any signature work. So is a DLC whose Lygos side is not the pinned key; the
    // key is public, so this only saves work, and the signatures under it are checked below.
    for (field, message) in [
        ("offer", &request.offer),
        ("accept", &request.accept),
        ("sign", &request.sign),
    ] {
        if message.strip_prefix("0x").unwrap_or(message).len() > 2 * MAX_MESSAGE_BYTES {
            return Err(format!(
                "the {field} is larger than {MAX_MESSAGE_BYTES} bytes"
            ));
        }
    }
    let funding =
        funding_summary(&request.offer, &request.accept).map_err(|error| error.to_string())?;
    if funding.accepter_funding_pubkey != config.lygos_funding_pubkey.serialize() {
        return Err(NOT_PINNED.to_owned());
    }
    if funding.inputs > MAX_FUNDING_INPUTS {
        return Err(format!("more than {MAX_FUNDING_INPUTS} funding inputs"));
    }
    let announcement = offer_announcement(&request.offer).map_err(|error| error.to_string())?;
    if announcement.outcomes.len() > MAX_OUTCOMES {
        return Err(format!("more than {MAX_OUTCOMES} outcomes"));
    }
    // The announcement's signature is checked under its own key here; which key may sign it
    // depends on the market, so `receipt_for` pins the key.
    let dlc = verify_dlc_compatibility(
        &request.offer,
        &request.accept,
        Some(&request.sign),
        None,
        Some(network_name(config.network)),
    );

    let proof = LockProof {
        tx: deserialize_hex(&request.tx).map_err(|error| format!("invalid tx: {error}"))?,
        // No funding output means the transcript did not rebuild; say why.
        vout: dlc
            .fund_output_index
            .and_then(|index| u32::try_from(index).ok())
            .ok_or_else(|| {
                format!(
                    "the DLC does not rebuild: {}",
                    dlc.error.as_deref().unwrap_or("no funding output")
                )
            })?,
        tx_index: request.tx_index,
        merkle_branch: request
            .merkle_branch
            .iter()
            .map(|node| {
                let mut node: [u8; 32] = fixed("merkleBranch", node)?;
                node.reverse();
                Ok(node)
            })
            .collect::<Result<_, String>>()?,
        headers: request
            .headers
            .iter()
            .map(|header| {
                deserialize_hex(header).map_err(|error| format!("invalid header: {error}"))
            })
            .collect::<Result<_, _>>()?,
    };
    let lock = verify_lock(config.network, &proof)
        .map_err(|error| format!("lock proof refused: {error}"))?;

    let receipt = receipt_for(config, &dlc, &announcement, &lock, &terms)?;
    let digest = receipt.digest(&Domain {
        chain_id: receipt.chain_id,
        verifier,
    });
    let signature =
        sign_digest(&config.key, &digest).map_err(|error| format!("signing failed: {error}"))?;
    let hex0x = |value: &[u8]| format!("0x{}", hex::encode(value));
    Ok(json!({
        "claimId": hex0x(&receipt.claim_id),
        "termsHash": hex0x(&receipt.terms_hash),
        "eventId": hex0x(&receipt.event_id),
        "marketId": hex0x(&receipt.market_id),
        "controller": hex0x(&receipt.controller),
        "sats": receipt.sats,
        "confirmations": receipt.confirmations,
        "announcedAt": receipt.announced_at,
        "expiresAt": receipt.expires_at,
        "inputClaimIds": receipt.input_claim_ids.iter().map(|id| hex0x(id)).collect::<Vec<_>>(),
        "chainId": receipt.chain_id,
        "originator": hex0x(&receipt.originator),
        "verifier": hex0x(&verifier),
        "digest": hex0x(&digest),
        "signature": hex0x(&signature),
    }))
}

/// Apply the Midnight policy to a verified transcript and a proven lock.
///
/// # Errors
///
/// Returns the first policy check that fails.
pub fn receipt_for(
    config: &Config,
    dlc: &DlcVerifyResult,
    announcement: &OfferAnnouncement,
    lock: &Lock,
    terms: &LoanTerms,
) -> Result<Receipt, String> {
    if dlc.verification_status != VerificationStatus::Pass {
        return Err(format!(
            "the DLC transcript did not verify: {}",
            [
                dlc.verification_failures.join(", "),
                dlc.verification_incomplete.join(", ")
            ]
            .join(" ")
        ));
    }
    if config.network != Network::Bitcoin && !config.allow_insecure_network {
        return Err("this network's proof of work is free to forge; pass --allow-insecure-network for a test deployment".to_owned());
    }
    if &announcement.chain_hash != config.network.chain_hash().as_bytes() {
        return Err("the DLC is for another Bitcoin network".to_owned());
    }
    if lock.confirmations < config.min_confirmations {
        return Err(format!(
            "the funding transaction has {} confirmation(s); at least {} are required",
            lock.confirmations, config.min_confirmations
        ));
    }

    // The accepter is Lygos, and its key must be the pinned Fordefi key. The transcript passed
    // only if the accepter's CET adaptor and refund signatures verify under that key, so the vault
    // signed these exact CETs and refund, which spend this funding output: that is Lygos agreeing
    // to this DLC. The refund is the trusted last resort and must pay the Lygos side: the whole
    // funding output to the accepter.
    let offerer = dlc.offerer_funding_pubkey.as_deref().unwrap_or_default();
    let lygos = dlc.accepter_funding_pubkey.as_deref().unwrap_or_default();
    if lygos.is_empty() || offerer == lygos {
        return Err("the DLC's two funding keys must be distinct".to_owned());
    }
    check_lygos_key(config, lygos)?;
    if announcement.contract_flags != REFUND_TO_ACCEPTER_FLAG {
        return Err("the DLC must refund to the accepter (contract flags 0x01)".to_owned());
    }
    let borrower = offerer;

    let market = midnight::market(&terms.market)?;
    if market.chain_id != terms.chain_id {
        return Err("the market is on another chain".to_owned());
    }
    config
        .oracle_keys
        .check_signer(market.maturity, dlc.extracted_oracle_pubkey.as_deref())?;
    let refund_locktime = u64::from(
        dlc.refund_locktime
            .ok_or("the DLC has no refund locktime")?,
    );
    if refund_locktime < market.maturity.saturating_add(REFUND_GAP_SECS) {
        return Err("the refund locktime is less than two weeks after maturity".to_owned());
    }

    let liquidators = midnight::liquidators(&announcement.outcomes, terms.mint_deadline != 0)?;
    if !terms
        .liquidators
        .iter()
        .map(|liquidator| liquidator.address.as_str())
        .eq(liquidators)
    {
        return Err("the request's liquidators are not the outcome list's".to_owned());
    }
    // Each liquidation CET must pay the script its liquidator registered. The CET pays the
    // borrower nothing, so it has one output, and that output's script is the payout whether it
    // came from a payout script override or is Lygos's own accepter script (the backup
    // liquidator). The registry's hash is in the event id below, under the oracle's signature,
    // so a request cannot swap in a hash of its own.
    for liquidator in &terms.liquidators {
        let outcome = format!("liquidated-by-{}", liquidator.address);
        let outputs = dlc
            .cets
            .iter()
            .find(|cet| cet.outcome == outcome)
            .map(|cet| cet.outputs.as_slice());
        let script = match outputs {
            Some([output]) => bytes("CET output script", &output.script_pub_key)?,
            _ => return Err(format!("the {outcome} CET must have exactly one output")),
        };
        let hash = midnight::payout_script_hash(
            &announcement.chain_hash,
            &liquidator.address,
            &script,
            &liquidator.salt,
        );
        if hash != liquidator.script_hash {
            return Err(format!(
                "the {outcome} CET does not pay the liquidator's registered payout script"
            ));
        }
    }
    let event_id = midnight::event_id(
        terms.chain_id,
        &terms.originator,
        &market.id,
        &terms.request_id,
        &terms.liquidators,
        &terms.controller,
        terms.mint_deadline,
        terms.announced_at,
    );
    if announcement.event_id != midnight::event_name(market.maturity, &event_id) {
        return Err("the announcement's event id does not commit to these terms".to_owned());
    }

    if dlc.fund_tx_id.as_deref() != Some(lock.txid.to_string().as_str())
        || dlc.funding_value_sats.as_deref() != Some(lock.sats.to_string().as_str())
    {
        return Err("the proven transaction is not the DLC's funding transaction".to_owned());
    }
    let funding_script = dlc
        .witness_script
        .as_deref()
        .and_then(|script| hex::decode(script).ok())
        .map(|script| ScriptBuf::from_bytes(script).to_p2wsh());
    if funding_script.as_ref() != Some(&lock.script_pubkey) {
        return Err("the proven output is not the DLC's funding output".to_owned());
    }

    // The borrower checks the script it is paid to when it co-signs, and each liquidation CET's
    // script was checked against the registry above, so only the split is checked here: Lygos
    // stakes nothing, the borrower takes the whole collateral unless the loan is liquidated, and
    // the Lygos side takes it all when it is. That side's output may pay the liquidator's script
    // instead (a payout script override), and the Lygos key's adaptor signatures cover every CET.
    if dlc.accept_collateral.as_deref() != Some("0") {
        return Err("Lygos must stake no collateral".to_owned());
    }
    let total = dlc.total_collateral.as_deref().unwrap_or_default();
    for outcome in &announcement.outcomes {
        let payout = dlc.outcomes.iter().find(|payout| &payout.label == outcome);
        let split = payout.map(|payout| {
            let (lygos, borrower) = (payout.accepter_sats.as_str(), payout.offerer_sats.as_str());
            if outcome.starts_with("liquidated-by-") {
                (lygos, borrower)
            } else {
                (borrower, lygos)
            }
        });
        if split != Some((total, "0")) {
            return Err(format!(
                "the {outcome} payout is not the whole collateral to one side"
            ));
        }
        // Only a liquidation may pay someone in Lygos's place: every other outcome pays the
        // borrower, and an override there would send it elsewhere. The verifier already refuses
        // one on a CET paying Lygos nothing; this keeps the rule in Midnight's own policy.
        if !outcome.starts_with("liquidated-by-")
            && payout.is_some_and(|payout| payout.accepter_payout_override.is_some())
        {
            return Err(format!(
                "the {outcome} payout must not be redirected by a payout script override"
            ));
        }
    }
    // A CET must be spendable as soon as the lock exists: no locktime, or a time the funding
    // block has already passed. A block-height locktime cannot be checked without the height.
    let cet_locktime = dlc.cet_locktime.ok_or("the DLC has no CET locktime")?;
    if cet_locktime != 0 && !(LOCK_TIME_THRESHOLD..=lock.block_time).contains(&cet_locktime) {
        return Err("the CET locktime is not a time before the funding block".to_owned());
    }

    let txid = |value: Option<&str>| -> Result<[u8; 32], String> {
        value
            .and_then(|value| value.parse::<Txid>().ok())
            .map(Txid::to_byte_array)
            .ok_or_else(|| "the DLC is missing a CET or its refund".to_owned())
    };
    let cet_txids = announcement
        .outcomes
        .iter()
        .map(|outcome| {
            txid(
                dlc.cets
                    .iter()
                    .find(|cet| &cet.outcome == outcome)
                    .map(|cet| cet.txid.as_str()),
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let terms_hash = Terms {
        claim_id: &lock.claim_id,
        event_id: &event_id,
        lygos_funding_pubkey: &bytes("funding key", lygos)?,
        borrower_funding_pubkey: &bytes("funding key", borrower)?,
        announcement: &announcement.bytes,
        cet_txids: &cet_txids,
        refund_txid: &txid(dlc.refund_tx_id.as_deref())?,
    }
    .hash();

    Ok(Receipt {
        claim_id: lock.claim_id,
        terms_hash,
        event_id,
        market_id: market.id,
        controller: terms.controller,
        // The CETs pay out the collateral; the funding output also holds their fees. Minting the
        // collateral keeps every unit deliverable.
        sats: dlc
            .total_collateral
            .as_deref()
            .and_then(|sats| sats.parse().ok())
            .ok_or("the DLC has no collateral")?,
        confirmations: lock.confirmations,
        announced_at: terms.announced_at,
        expires_at: terms.mint_deadline,
        input_claim_ids: lock.input_claim_ids.clone(),
        chain_id: terms.chain_id,
        originator: terms.originator,
    })
}

/// The accepter's key must be the pinned Lygos key.
fn check_lygos_key(config: &Config, lygos: &str) -> Result<(), String> {
    let lygos: PublicKey = lygos
        .parse()
        .map_err(|_| "the DLC's Lygos funding key is not a public key".to_owned())?;
    if lygos != config.lygos_funding_pubkey {
        return Err(NOT_PINNED.to_owned());
    }
    Ok(())
}

/// Parse the `--network` launch argument.
///
/// # Errors
///
/// Fails for an unknown network.
pub fn parse_network(name: &str) -> Result<Network, String> {
    match name {
        "mainnet" => Ok(Network::Bitcoin),
        "testnet" => Ok(Network::Testnet),
        "testnet4" => Ok(Network::Testnet4),
        // Mutinynet is a custom signet: same genesis block and chain hash, its own block signers.
        "signet" | "mutinynet" => Ok(Network::Signet),
        "regtest" => Ok(Network::Regtest),
        other => Err(format!("unsupported network {other:?}")),
    }
}

/// `verifier-core` uses the network only to render addresses, so every test network is "testnet".
fn network_name(network: Network) -> &'static str {
    match network {
        Network::Bitcoin => "mainnet",
        Network::Regtest => "regtest",
        _ => "testnet",
    }
}

fn bytes(field: &str, value: &str) -> Result<Vec<u8>, String> {
    hex::decode(value.strip_prefix("0x").unwrap_or(value))
        .map_err(|error| format!("invalid {field}: {error}"))
}

fn fixed<const N: usize>(field: &str, value: &str) -> Result<[u8; N], String> {
    bytes(field, value)?
        .try_into()
        .map_err(|_| format!("invalid {field}: expected {N} bytes"))
}

/// Attestations in flight, timed-out ones included. `/health` is not subject to it.
static ATTEST_SLOTS: Semaphore = Semaphore::const_new(8);
/// DDK's refund-to-accepter contract flag.
const REFUND_TO_ACCEPTER_FLAG: u8 = 0x01;
/// A Midnight outcome list is `not-minted`, `released`, and one entry per liquidator.
const MAX_OUTCOMES: usize = 2 + midnight::MAX_LIQUIDATORS;
/// A Midnight DLC is funded by the borrower's few coins; Lygos stakes nothing.
const MAX_FUNDING_INPUTS: usize = 64;
/// The largest DLC message: an accept or sign carries one adaptor signature per outcome (about
/// 17 KiB at 102), and an offer the borrower's coins with their previous transactions.
const MAX_MESSAGE_BYTES: usize = 256 * 1024;
const NOT_PINNED: &str = "the DLC's Lygos funding key is not the pinned Midnight key";
/// How long a request may take to deliver its body once it holds a slot.
const BODY_READ_LIMIT: Duration = Duration::from_secs(5);

/// Build the attester's router.
pub fn router(config: Config) -> Router {
    Router::new()
        .route("/health", get(async || Json(json!({"status": "healthy"}))))
        .route("/v1/attest", post(handle))
        .layer(DefaultBodyLimit::max(7 * 1024 * 1024))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ))
        .with_state(Arc::new(config))
}

async fn handle(State(config): State<Arc<Config>>, request: Request) -> Response {
    // ponytail: the permit rides inside the blocking task, so a request that times out keeps its
    // slot until the work actually ends; tower's ConcurrencyLimitLayer released it at the timeout.
    // It is taken before the body is read, so a request waiting for a slot holds no buffer, and
    // the body read is capped so a stalled sender cannot sit on a slot for the whole 30s window.
    let Ok(permit) = ATTEST_SLOTS.acquire().await else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let body = Bytes::from_request(request, &());
    let body = match tokio::time::timeout(BODY_READ_LIMIT, body).await {
        Ok(Ok(body)) => body,
        Ok(Err(rejection)) => return rejection.into_response(),
        Err(_) => return StatusCode::REQUEST_TIMEOUT.into_response(),
    };
    // Request bodies and loan terms are never logged. Parsing happens off the async runtime
    // too: a 7 MiB body is a measurable stall for /health.
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let request: AttestRequest =
            serde_json::from_slice(&body).map_err(|error| format!("invalid request: {error}"))?;
        attest(&config, &request)
    })
    .await
    {
        Ok(Ok(receipt)) => Json(receipt).into_response(),
        Ok(Err(error)) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"error": error})),
        )
            .into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": format!("attester task failed: {error}")})),
        )
            .into_response(),
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use verifier_schema::{CetTransactionInfo, OutcomeInfo, TransactionOutputInfo};

    // The generator and twice the generator: real points, so the typed config parses them.
    const LYGOS: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const BORROWER: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    /// The 2026Q4 oracle key, the quarter `MATURITY` falls in, and the next quarter's.
    const ORACLE: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const NEXT_ORACLE: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    const REQUEST_ID: &str = "0f8b7c2e-4d1a-4e6b-9c3f-2a5d8e7b1c40";
    /// Stand-in funding witness script; the lock's output is its P2WSH.
    const WITNESS_SCRIPT: [u8; 1] = [0x51];
    const LIQUIDATOR: &str = "liquidated-by-0x00000000000000000000000000000000000000aa";
    /// The script the liquidation CET pays, and the one registered for its liquidator.
    const PAYOUT_SCRIPT: &str = "00141111111111111111111111111111111111111111";
    const SALT: [u8; 32] = [0x5a; 32];
    // The market in `midnight::tests`: chain 8453, maturing at 1798156800.
    const MARKET: &str = "0000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000210500000000000000000000000000000000000000000000000000000000000000a100000000000000000000000000000000000000000000000000000000000000b20000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000006b2db200000000000000000000000000000000000000000000000000000000000000000700000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000c30000000000000000000000000000000000000000000000000bef55718ad6000000000000000000000000000000000000000000000000000003782dace9d9000000000000000000000000000000000000000000000000000000000000000000d4";
    const MATURITY: u32 = 1_798_156_800;
    const BLOCK_TIME: u32 = 1_790_000_000;

    fn config() -> Config {
        Config {
            network: Network::Bitcoin,
            lygos_funding_pubkey: LYGOS.parse().expect("key"),
            oracle_keys: format!(
                "midnight-2026Q4-test-v1:{ORACLE},midnight-2027Q1-test-v1:{NEXT_ORACLE}"
            )
            .parse()
            .expect("keys"),
            key: SigningKey::from_slice(&[7; 32]).expect("key"),
            allow_insecure_network: false,
            min_confirmations: 1,
            verifier: None,
        }
    }

    fn terms() -> LoanTerms {
        LoanTerms {
            market: hex::decode(MARKET).expect("market"),
            chain_id: 8453,
            originator: [0x56; 20],
            controller: [0xc0; 20],
            mint_deadline: 1_790_000_000,
            announced_at: 1_789_000_000,
            request_id: REQUEST_ID.parse().expect("request id"),
            liquidators: vec![registered(PAYOUT_SCRIPT)],
        }
    }

    /// `LIQUIDATOR` as the registry holds it after registering `script` on mainnet.
    fn registered(script: &str) -> Liquidator {
        let address = LIQUIDATOR["liquidated-by-".len()..].to_owned();
        Liquidator {
            script_hash: midnight::payout_script_hash(
                Network::Bitcoin.chain_hash().as_bytes(),
                &address,
                &hex::decode(script).expect("script"),
                &SALT,
            ),
            address,
            salt: SALT,
        }
    }

    /// The fixture's `termsHash`, built by hand from the values `dlc`, `lock` and `announcement`
    /// carry.
    fn terms_hash(terms: &LoanTerms) -> [u8; 32] {
        let market = midnight::market(&terms.market).expect("market");
        let event_id = midnight::event_id(
            terms.chain_id,
            &terms.originator,
            &market.id,
            &terms.request_id,
            &terms.liquidators,
            &terms.controller,
            terms.mint_deadline,
            terms.announced_at,
        );
        Terms {
            claim_id: &[2; 32],
            event_id: &event_id,
            lygos_funding_pubkey: &hex::decode(LYGOS).expect("key"),
            borrower_funding_pubkey: &hex::decode(BORROWER).expect("key"),
            announcement: &[9; 100],
            cet_txids: &[[4; 32], [5; 32], [6; 32]],
            refund_txid: &[7; 32],
        }
        .hash()
    }

    fn lock() -> Lock {
        Lock {
            txid: Txid::from_byte_array([1; 32]),
            script_pubkey: ScriptBuf::from_bytes(WITNESS_SCRIPT.to_vec()).to_p2wsh(),
            claim_id: [2; 32],
            input_claim_ids: vec![[3; 32]],
            sats: 50_010_000,
            confirmations: 1,
            block_time: BLOCK_TIME,
        }
    }

    fn announcement(terms: &LoanTerms) -> OfferAnnouncement {
        let market = midnight::market(&terms.market).expect("market");
        let event_id = midnight::event_id(
            terms.chain_id,
            &terms.originator,
            &market.id,
            &terms.request_id,
            &terms.liquidators,
            &terms.controller,
            terms.mint_deadline,
            terms.announced_at,
        );
        OfferAnnouncement {
            bytes: vec![9; 100],
            event_id: midnight::event_name(market.maturity, &event_id),
            chain_hash: *Network::Bitcoin.chain_hash().as_bytes(),
            contract_flags: REFUND_TO_ACCEPTER_FLAG,
            outcomes: ["not-minted".to_owned(), "released".to_owned()]
                .into_iter()
                .chain(
                    terms
                        .liquidators
                        .iter()
                        .map(|liquidator| format!("liquidated-by-{}", liquidator.address)),
                )
                .collect(),
        }
    }

    fn dlc() -> DlcVerifyResult {
        let cet = |outcome: &str, byte: u8| CetTransactionInfo {
            outcome: outcome.to_owned(),
            txid: Txid::from_byte_array([byte; 32]).to_string(),
            locktime: 0,
            outputs: vec![TransactionOutputInfo {
                index: 0,
                sats: "50000000".to_owned(),
                script_pub_key: PAYOUT_SCRIPT.to_owned(),
                address: None,
            }],
        };
        DlcVerifyResult {
            verification_status: VerificationStatus::Pass,
            extracted_oracle_pubkey: Some(ORACLE.to_owned()),
            offerer_funding_pubkey: Some(BORROWER.to_owned()),
            accepter_funding_pubkey: Some(LYGOS.to_owned()),
            refund_locktime: Some(MATURITY + 14 * 24 * 60 * 60),
            fund_tx_id: Some(lock().txid.to_string()),
            funding_value_sats: Some("50010000".to_owned()),
            witness_script: Some(hex::encode(WITNESS_SCRIPT)),
            total_collateral: Some("50000000".to_owned()),
            offer_collateral: Some("50000000".to_owned()),
            accept_collateral: Some("0".to_owned()),
            outcomes: [
                ("not-minted", false),
                ("released", false),
                (LIQUIDATOR, true),
            ]
            .map(|(label, liquidated)| {
                let (lygos, borrower) = if liquidated {
                    ("50000000", "0")
                } else {
                    ("0", "50000000")
                };
                OutcomeInfo {
                    label: label.to_owned(),
                    offerer_sats: borrower.to_owned(),
                    accepter_sats: lygos.to_owned(),
                    accepter_payout_override: None,
                }
            })
            .to_vec(),
            cet_locktime: Some(BLOCK_TIME),
            // Deliberately not in outcome order: the hash must follow the oracle's order.
            cets: vec![cet(LIQUIDATOR, 6), cet("not-minted", 4), cet("released", 5)],
            refund_tx_id: Some(Txid::from_byte_array([7; 32]).to_string()),
            ..DlcVerifyResult::default()
        }
    }

    #[test]
    fn issues_a_receipt_for_a_midnight_dlc() {
        let terms = terms();
        let receipt = receipt_for(&config(), &dlc(), &announcement(&terms), &lock(), &terms)
            .expect("receipt");
        assert_eq!(receipt.sats, 50_000_000);
        assert_eq!(receipt.expires_at, terms.mint_deadline);
        assert_eq!(receipt.claim_id, [2; 32]);
        assert_eq!(
            hex::encode(receipt.market_id),
            "e7d2aa696b1fa2e75e4afc253f5b8ee8b2ca0b0103328d248f8bd5572a56a353"
        );
        assert_eq!(receipt.terms_hash, terms_hash(&terms));
    }

    /// A liquidation CET that pays its liquidator directly, through a payout script override, is
    /// still the Lygos side's whole payout.
    #[test]
    fn issues_a_receipt_when_the_liquidator_is_paid_directly() {
        let script = format!("5120{}", "ab".repeat(32));
        let mut terms = terms();
        terms.liquidators = vec![registered(&script)];
        let mut dlc = dlc();
        for outcome in &mut dlc.outcomes {
            if outcome.label == LIQUIDATOR {
                outcome.accepter_payout_override = Some(script.clone());
            }
        }
        liquidation_cet(&mut dlc).outputs[0].script_pub_key = script;
        let receipt =
            receipt_for(&config(), &dlc, &announcement(&terms), &lock(), &terms).expect("receipt");
        assert_eq!(receipt.terms_hash, terms_hash(&terms));
    }

    /// A borrower outcome is never redirected, whatever its split says.
    #[test]
    fn refuses_an_override_on_a_borrower_outcome() {
        let terms = terms();
        for label in ["not-minted", "released"] {
            let mut dlc = dlc();
            for outcome in &mut dlc.outcomes {
                if outcome.label == label {
                    outcome.accepter_payout_override = Some(format!("5120{}", "ab".repeat(32)));
                }
            }
            let error = receipt_for(&config(), &dlc, &announcement(&terms), &lock(), &terms)
                .expect_err("an override on a borrower outcome");
            assert!(error.contains("must not be redirected"), "{label}: {error}");
        }
    }

    fn liquidation_cet(dlc: &mut DlcVerifyResult) -> &mut CetTransactionInfo {
        dlc.cets
            .iter_mut()
            .find(|cet| cet.outcome == LIQUIDATOR)
            .expect("liquidation CET")
    }

    /// The registry, the announcement and the request agree, but the liquidation CET pays some
    /// other script: no receipt, whether the script came from an override or the Lygos side.
    #[test]
    fn refuses_a_liquidation_cet_that_pays_another_script() {
        let terms = terms();
        for other in [
            format!("5120{}", "ab".repeat(32)),
            "00142222222222222222222222222222222222222222".to_owned(),
        ] {
            let mut dlc = dlc();
            liquidation_cet(&mut dlc).outputs[0].script_pub_key = other;
            let error = receipt_for(&config(), &dlc, &announcement(&terms), &lock(), &terms)
                .expect_err("the CET pays another script");
            assert!(error.contains("registered payout script"), "{error}");
        }
    }

    /// The hash is checked with the request's salt and the DLC's Bitcoin network, so the same
    /// script under another salt or on another network is not the registered one.
    #[test]
    fn refuses_a_payout_script_hash_with_another_salt_or_network() {
        let announcement = announcement(&terms());
        let mut other_salt = terms();
        other_salt.liquidators[0].salt = [0x5b; 32];
        let error = receipt_for(&config(), &dlc(), &announcement, &lock(), &other_salt)
            .expect_err("another salt");
        assert!(error.contains("registered payout script"), "{error}");

        let mut signet = terms();
        signet.liquidators[0].script_hash = midnight::payout_script_hash(
            Network::Signet.chain_hash().as_bytes(),
            &signet.liquidators[0].address,
            &hex::decode(PAYOUT_SCRIPT).expect("script"),
            &SALT,
        );
        let error = receipt_for(&config(), &dlc(), &announcement, &lock(), &signet)
            .expect_err("a signet hash on mainnet");
        assert!(error.contains("registered payout script"), "{error}");
    }

    /// A request that brings its own hash for the script the CET pays still fails: the oracle
    /// signed the registry's hash into the event id.
    #[test]
    fn refuses_a_script_hash_the_oracle_did_not_announce() {
        let announcement = announcement(&terms());
        let other = "00142222222222222222222222222222222222222222";
        let mut terms = terms();
        terms.liquidators = vec![registered(other)];
        let mut dlc = dlc();
        liquidation_cet(&mut dlc).outputs[0].script_pub_key = other.to_owned();
        let error = receipt_for(&config(), &dlc, &announcement, &lock(), &terms)
            .expect_err("the announced hash is the registry's");
        assert!(error.contains("event id"), "{error}");
    }

    /// Every liquidator's CET is checked, not just the first: with two registered liquidators,
    /// the second's CET paying another script is refused.
    #[test]
    fn checks_every_liquidators_cet() {
        const SECOND: &str = "liquidated-by-0x00000000000000000000000000000000000000bb";
        let second_script = format!("5120{}", "cd".repeat(32));
        let mut terms = terms();
        terms.liquidators.push(Liquidator {
            address: SECOND["liquidated-by-".len()..].to_owned(),
            script_hash: midnight::payout_script_hash(
                Network::Bitcoin.chain_hash().as_bytes(),
                &SECOND["liquidated-by-".len()..],
                &hex::decode(&second_script).expect("script"),
                &SALT,
            ),
            salt: SALT,
        });
        let announcement = announcement(&terms);
        let with_second = |script: &str| {
            let mut dlc = dlc();
            let mut outcome = dlc.outcomes[2].clone();
            outcome.label = SECOND.to_owned();
            dlc.outcomes.push(outcome);
            let mut cet = liquidation_cet(&mut dlc).clone();
            cet.outcome = SECOND.to_owned();
            cet.txid = Txid::from_byte_array([8; 32]).to_string();
            cet.outputs[0].script_pub_key = script.to_owned();
            dlc.cets.push(cet);
            receipt_for(&config(), &dlc, &announcement, &lock(), &terms)
        };
        assert!(with_second(&second_script).is_ok());
        let error = with_second(PAYOUT_SCRIPT).expect_err("the second CET pays the first's script");
        assert!(
            error.contains(&format!("the {SECOND} CET does not pay")),
            "{error}"
        );
    }

    #[test]
    fn refuses_liquidators_that_are_not_the_outcome_lists() {
        let announcement = announcement(&terms());
        let mut missing = terms();
        missing.liquidators.clear();
        let mut extra = terms();
        extra.liquidators.push(Liquidator {
            address: format!("0x{}", "bb".repeat(20)),
            ..registered(PAYOUT_SCRIPT)
        });
        let mut renamed = terms();
        renamed.liquidators[0].address = format!("0x{}", "bb".repeat(20));
        for terms in [missing, extra, renamed] {
            let error = receipt_for(&config(), &dlc(), &announcement, &lock(), &terms)
                .expect_err("not the outcome list's liquidators");
            assert!(error.contains("not the outcome list's"), "{error}");
        }
    }

    #[test]
    fn refuses_a_liquidation_cet_without_exactly_one_output() {
        let terms = terms();
        let mut none = dlc();
        liquidation_cet(&mut none).outputs.clear();
        let mut two = dlc();
        let output = liquidation_cet(&mut two).outputs[0].clone();
        liquidation_cet(&mut two).outputs.push(output);
        let mut absent = dlc();
        absent.cets.retain(|cet| cet.outcome != LIQUIDATOR);
        for dlc in [none, two, absent] {
            let error = receipt_for(&config(), &dlc, &announcement(&terms), &lock(), &terms)
                .expect_err("a liquidation CET has one output");
            assert!(error.contains("exactly one output"), "{error}");
        }
    }

    #[test]
    fn refuses_anything_else() {
        let refused = |edit: fn(&mut DlcVerifyResult, &mut LoanTerms, &mut Lock)| {
            let (mut dlc, mut terms, mut lock) = (dlc(), terms(), lock());
            // The announcement is fixed before the edit, as the oracle signs it before the request.
            let announcement = announcement(&terms);
            edit(&mut dlc, &mut terms, &mut lock);
            receipt_for(&config(), &dlc, &announcement, &lock, &terms).expect_err("must be refused")
        };
        assert!(
            refused(|d, _, _| d.verification_status = VerificationStatus::Incomplete)
                .contains("did not verify")
        );
        assert!(
            refused(|d, _, _| d.offerer_funding_pubkey = Some(LYGOS.to_owned()))
                .contains("funding keys")
        );
        assert!(refused(|d, _, _| d.accepter_funding_pubkey = None).contains("funding keys"));
        // Swapping the sides puts the borrower's key where the pinned Lygos key must be.
        assert!(
            refused(|d, _, _| {
                d.accepter_funding_pubkey = Some(BORROWER.to_owned());
                d.offerer_funding_pubkey = Some(LYGOS.to_owned());
            })
            .contains("pinned Midnight key")
        );
        assert!(
            refused(|d, _, _| d.refund_locktime = Some(MATURITY + 14 * 24 * 60 * 60 - 1))
                .contains("refund locktime")
        );
        assert!(refused(|_, t, _| t.chain_id = 1).contains("another chain"));
        assert!(refused(|_, _, l| l.confirmations = 0).contains("confirmation"));
        let strict = Config {
            min_confirmations: 6,
            ..config()
        };
        assert!(
            receipt_for(&strict, &dlc(), &announcement(&terms()), &lock(), &terms())
                .expect_err("one confirmation is below the floor")
                .contains("at least 6")
        );
        assert!(refused(|_, t, _| t.controller = [0xbd; 20]).contains("event id"));
        assert!(refused(|_, t, _| t.originator = [0xbd; 20]).contains("event id"));
        assert!(refused(|_, t, _| t.mint_deadline += 1).contains("event id"));
        assert!(
            refused(
                |_, t, _| t.request_id = "0f8b7c2e-4d1a-4e6b-9c3f-2a5d8e7b1c41"
                    .parse()
                    .expect("request id")
            )
            .contains("event id")
        );
        assert!(refused(|_, t, _| t.mint_deadline = 0).contains("released"));
        assert!(
            refused(|_, _, l| l.txid = Txid::from_byte_array([8; 32]))
                .contains("funding transaction")
        );
        assert!(refused(|_, _, l| l.sats += 1).contains("funding transaction"));
        assert!(refused(|_, _, l| l.script_pubkey = ScriptBuf::new()).contains("funding output"));
        assert!(refused(|d, _, _| d.witness_script = None).contains("funding output"));
        assert!(refused(|d, _, _| drop(d.cets.pop())).contains("missing a CET"));
        let mut each_party = announcement(&terms());
        each_party.contract_flags = 0;
        assert!(
            receipt_for(&config(), &dlc(), &each_party, &lock(), &terms())
                .expect_err("must be refused")
                .contains("refund to the accepter")
        );
        assert!(refused(|d, _, _| d.accept_collateral = Some("1".to_owned())).contains("stake"));
        // A liquidation that pays the borrower, a release that pays Lygos, and a short payout.
        assert!(refused(|d, _, _| d.outcomes[2].accepter_sats = "0".to_owned()).contains("payout"));
        assert!(
            refused(|d, _, _| d.outcomes[1].offerer_sats = "49999999".to_owned())
                .contains("payout")
        );
        assert!(refused(|d, _, _| drop(d.outcomes.pop())).contains("payout"));
        assert!(refused(|d, _, _| d.cet_locktime = Some(BLOCK_TIME + 1)).contains("CET locktime"));
        assert!(refused(|d, _, _| d.cet_locktime = Some(900_000)).contains("CET locktime"));
    }

    /// `termsHash` names the refund: a DLC with another refund carries other terms, so the
    /// Verifier's binding of the receipt to the refund holds.
    #[test]
    fn terms_hash_names_the_refund() {
        let terms = terms();
        let mut dlc = dlc();
        dlc.refund_tx_id = Some(Txid::from_byte_array([8; 32]).to_string());
        let receipt =
            receipt_for(&config(), &dlc, &announcement(&terms), &lock(), &terms).expect("receipt");
        assert_ne!(receipt.terms_hash, terms_hash(&terms));
    }

    #[test]
    fn refuses_a_forged_announced_at() {
        let mut terms = terms();
        let announcement = announcement(&terms);
        terms.announced_at += 1;
        let error = receipt_for(&config(), &dlc(), &announcement, &lock(), &terms)
            .expect_err("announcedAt is under the oracle's signature");
        assert!(error.contains("event id"), "{error}");
    }

    /// The quarter's key, and only it, may sign: not another quarter's pinned key, and nothing
    /// for a quarter whose key ceremony has not happened.
    #[test]
    fn only_the_maturity_quarters_oracle_key_may_sign() {
        let terms = terms();
        let attempt = |config: &Config, dlc: &DlcVerifyResult| {
            receipt_for(config, dlc, &announcement(&terms), &lock(), &terms)
        };
        assert!(attempt(&config(), &dlc()).is_ok());
        let mut next_quarters = dlc();
        next_quarters.extracted_oracle_pubkey = Some(NEXT_ORACLE.to_owned());
        let error = attempt(&config(), &next_quarters).expect_err("2027Q1 key on a 2026Q4 market");
        assert!(
            error.contains("not signed by the 2026Q4 oracle key"),
            "{error}"
        );
        let unpinned = Config {
            oracle_keys: format!("midnight-2027Q1-test-v1:{ORACLE}")
                .parse()
                .expect("keys"),
            ..config()
        };
        let error = attempt(&unpinned, &dlc()).expect_err("no 2026Q4 key");
        assert!(
            error.contains("no oracle key is pinned for 2026Q4"),
            "{error}"
        );
    }

    #[test]
    fn refuses_a_lygos_key_other_than_the_pinned_one() {
        let terms = terms();
        let pinned = Config {
            lygos_funding_pubkey: BORROWER.parse().expect("key"),
            ..config()
        };
        let error = receipt_for(&pinned, &dlc(), &announcement(&terms), &lock(), &terms)
            .expect_err("the accepter is not the pinned key");
        assert!(error.contains("pinned Midnight key"), "{error}");
    }

    #[test]
    fn refuses_a_forgeable_network_unless_allowed() {
        let terms = terms();
        let regtest = Config {
            network: Network::Regtest,
            ..config()
        };
        let error = receipt_for(&regtest, &dlc(), &announcement(&terms), &lock(), &terms)
            .expect_err("regtest proofs are free");
        assert!(error.contains("--allow-insecure-network"), "{error}");
        let allowed = Config {
            allow_insecure_network: true,
            ..regtest
        };
        let error = receipt_for(&allowed, &dlc(), &announcement(&terms), &lock(), &terms)
            .expect_err("the fixture announcement is for mainnet");
        assert!(error.contains("another Bitcoin network"), "{error}");
    }

    #[test]
    fn refuses_a_real_dlc_from_another_product() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../verifier-core/tests/fixtures/testnet-loan-118c9fc9.json"
        ))
        .expect("fixture");
        let field = |name: &str| fixture[name].as_str().expect("field");
        let dlc = verify_dlc_compatibility(
            field("offer"),
            field("accept"),
            Some(field("sign")),
            Some(field("oraclePubkey")),
            Some("testnet"),
        );
        assert_eq!(dlc.verification_status, VerificationStatus::Pass);
        let announcement = offer_announcement(field("offer")).expect("announcement");
        assert_eq!(Some(&announcement.event_id), dlc.oracle_event_id.as_ref());

        let mut config = config();
        let attempt = |config: &Config| {
            receipt_for(config, &dlc, &announcement, &lock(), &terms()).expect_err("refused")
        };
        assert!(attempt(&config).contains("network"));
        config.network = Network::Regtest;
        assert!(attempt(&config).contains("--allow-insecure-network"));
        config.allow_insecure_network = true;
        config.lygos_funding_pubkey = dlc
            .accepter_funding_pubkey
            .as_deref()
            .expect("accepter key")
            .parse()
            .expect("key");
        // Even with its own key pinned, it does not refund to the accepter, so it is not a
        // Midnight DLC.
        assert!(
            attempt(&config).contains("refund to the accepter"),
            "{}",
            attempt(&config)
        );
    }

    /// The real testnet transcript with the real mainnet lock proof in explorer byte order, and
    /// a config pinning the transcript's oracle and its accepter's funding key.
    fn fixture_request() -> (Config, AttestRequest) {
        use crate::spv::fixture::{BRANCH, HEADERS, TX, TX_INDEX};
        let fixture: Value = serde_json::from_str(include_str!(
            "../../verifier-core/tests/fixtures/testnet-loan-118c9fc9.json"
        ))
        .expect("fixture");
        let field = |name: &str| fixture[name].as_str().expect("field").to_owned();
        let accepter = funding_summary(&field("offer"), &field("accept"))
            .expect("funding")
            .accepter_funding_pubkey;
        let config = Config {
            lygos_funding_pubkey: PublicKey::from_slice(&accepter).expect("key"),
            ..config()
        };
        let hex0x = |bytes: &[u8]| format!("0x{}", hex::encode(bytes));
        let request = AttestRequest {
            offer: field("offer"),
            accept: field("accept"),
            sign: field("sign"),
            tx: TX.to_owned(),
            tx_index: TX_INDEX,
            merkle_branch: BRANCH.iter().map(|node| (*node).to_owned()).collect(),
            headers: HEADERS.iter().map(|header| (*header).to_owned()).collect(),
            market: MARKET.to_owned(),
            chain_id: 8453,
            originator: hex0x(&[0x56; 20]),
            controller: hex0x(&[0xc0; 20]),
            mint_deadline: 1_790_000_000,
            announced_at: 1_789_000_000,
            request_id: REQUEST_ID.to_owned(),
            liquidators: vec![LiquidatorEntry {
                address: LIQUIDATOR["liquidated-by-".len()..].to_owned(),
                script_hash: hex0x(&registered(PAYOUT_SCRIPT).script_hash),
                salt: hex::encode(SALT),
            }],
            verifier: hex0x(&[0x11; 20]),
            authorization: None,
        };
        (config, request)
    }

    /// `attest` end to end up to the policy: the real mainnet lock proof in explorer byte order
    /// passes SPV, and the real testnet transcript is then refused for being on another network.
    #[test]
    fn attest_reaches_the_policy_with_an_explorer_order_proof() {
        let (config, request) = fixture_request();
        let error = attest(&config, &request).expect_err("a testnet DLC is refused on mainnet");
        assert!(error.contains("another Bitcoin network"), "{error}");

        let mut unreversed = request;
        unreversed.merkle_branch = unreversed
            .merkle_branch
            .iter()
            .map(|node| {
                let mut bytes = hex::decode(node).expect("hex");
                bytes.reverse();
                hex::encode(bytes)
            })
            .collect();
        let error = attest(&config, &unreversed).expect_err("internal byte order is wrong");
        assert!(error.contains("lock proof refused: NotInBlock"), "{error}");

        let mut uppercase = unreversed;
        uppercase.request_id = REQUEST_ID.to_uppercase();
        let error = attest(&config, &uppercase).expect_err("not the canonical spelling");
        assert!(error.contains("invalid requestId"), "{error}");
    }

    /// With a Verifier pinned, a request for another address is refused before any DLC or SPV check;
    /// the pinned one gets through to the policy.
    #[test]
    fn refuses_a_verifier_other_than_the_pinned_one() {
        let (config, request) = fixture_request();
        let other = Config {
            verifier: Some([0x22; 20]),
            ..config
        };
        let error = attest(&other, &request).expect_err("another verifier");
        assert!(error.contains("other than the pinned one"), "{error}");
        let pinned = Config {
            verifier: Some([0x11; 20]),
            ..other
        };
        let error = attest(&pinned, &request).expect_err("a testnet DLC is refused on mainnet");
        assert!(error.contains("another Bitcoin network"), "{error}");
    }

    /// A DLC whose Lygos side is not the pinned key, or whose messages are larger than a Midnight
    /// DLC needs, is refused before any reconstruction.
    #[test]
    fn refuses_an_unpinned_or_oversized_dlc_before_reconstruction() {
        // An unparseable tx would be refused right after reconstruction, so this error shows the
        // pin was checked before it.
        let mut request = fixture_request().1;
        request.tx = "zz".to_owned();
        let error = attest(&config(), &request).expect_err("the fixture's accepter is not LYGOS");
        assert_eq!(error, NOT_PINNED);

        let (config, request) = fixture_request();
        for field in ["offer", "accept", "sign"] {
            let mut oversized = fixture_request().1;
            let message = "00".repeat(MAX_MESSAGE_BYTES + 1);
            match field {
                "offer" => oversized.offer = message,
                "accept" => oversized.accept = message,
                _ => oversized.sign = message,
            }
            let error = attest(&config, &oversized).expect_err("oversized");
            assert_eq!(
                error,
                format!("the {field} is larger than {MAX_MESSAGE_BYTES} bytes")
            );
        }
        assert!(attest(&config, &request).is_err_and(|error| !error.contains("larger")));
    }

    /// An offer naming every liquidator the Originator can register gets past the outcome cap;
    /// one outcome more is refused before any signature work.
    #[test]
    fn a_full_liquidator_set_fits_under_the_outcome_cap() {
        use ddk_messages::{
            OfferDlc,
            contract_msgs::ContractInfo,
            oracle_msgs::{EventDescriptor, OracleInfo},
        };
        use lightning::util::ser::{Readable, Writeable};
        let (config, request) = fixture_request();
        let with_outcomes = |count: usize| {
            let bytes = hex::decode(&request.offer).expect("hex");
            let mut offer: OfferDlc =
                Readable::read(&mut std::io::Cursor::new(bytes)).expect("offer");
            if let ContractInfo::SingleContractInfo(single) = &mut offer.contract_info
                && let OracleInfo::Single(oracle) = &mut single.contract_info.oracle_info
                && let EventDescriptor::EnumEvent(descriptor) =
                    &mut oracle.oracle_announcement.oracle_event.event_descriptor
            {
                descriptor.outcomes = ["not-minted".to_owned(), "released".to_owned()]
                    .into_iter()
                    .chain((1..count - 1).map(|i| format!("liquidated-by-0x{i:040x}")))
                    .collect();
            }
            let offer = hex::encode(offer.encode());
            let parsed = offer_announcement(&offer).expect("announcement");
            assert_eq!(parsed.outcomes.len(), count);
            AttestRequest {
                offer,
                ..fixture_request().1
            }
        };
        let full = 2 + midnight::MAX_LIQUIDATORS;
        // The edited offer no longer rebuilds, so it is refused, but past the cap.
        let error = attest(&config, &with_outcomes(full)).expect_err("refused later");
        assert!(!error.starts_with("more than"), "{error}");
        let error = attest(&config, &with_outcomes(full + 1)).expect_err("one too many");
        assert_eq!(error, format!("more than {full} outcomes"));
    }

    /// The request's liquidator list is capped before anything is decoded, and its addresses are
    /// read as bytes, so a checksummed or unprefixed address names the same liquidator.
    #[test]
    fn caps_and_canonicalises_the_request_liquidators() {
        let (config, request) = fixture_request();
        let entry = &request.liquidators[0];
        let too_many = AttestRequest {
            liquidators: (0..=midnight::MAX_LIQUIDATORS)
                .map(|_| LiquidatorEntry {
                    address: entry.address.clone(),
                    script_hash: entry.script_hash.clone(),
                    salt: entry.salt.clone(),
                })
                .collect(),
            ..fixture_request().1
        };
        assert_eq!(
            attest(&config, &too_many).expect_err("one too many"),
            format!("more than {} liquidators", midnight::MAX_LIQUIDATORS)
        );
        let terms = terms();
        let liquidator = &terms.liquidators[0];
        let spelled = |address: String| {
            let request = AttestRequest {
                liquidators: vec![LiquidatorEntry {
                    address,
                    script_hash: hex::encode(liquidator.script_hash),
                    salt: format!("0x{}", hex::encode(liquidator.salt)),
                }],
                ..fixture_request().1
            };
            // Refused later, for the testnet transcript's network, so the entry parsed.
            attest(&config, &request).expect_err("a testnet DLC on mainnet")
        };
        for address in [
            liquidator.address.to_uppercase().replacen("0X", "0x", 1),
            liquidator.address["0x".len()..].to_owned(),
        ] {
            assert!(spelled(address).contains("another Bitcoin network"));
        }
        assert!(spelled("0xaa".to_owned()).contains("liquidator address"));
    }

    /// More funding inputs than a Midnight DLC needs are refused before any signature work.
    #[test]
    fn caps_the_funding_inputs() {
        use ddk_messages::OfferDlc;
        use lightning::util::ser::{Readable, Writeable};
        let (config, request) = fixture_request();
        let with_inputs = |count: usize| {
            let bytes = hex::decode(&request.offer).expect("hex");
            let mut offer: OfferDlc =
                Readable::read(&mut std::io::Cursor::new(bytes)).expect("offer");
            let input = offer.funding_inputs[0].clone();
            offer.funding_inputs = vec![input; count];
            AttestRequest {
                offer: hex::encode(offer.encode()),
                ..fixture_request().1
            }
        };
        let unfunded = with_inputs(0);
        let accept_inputs = funding_summary(&unfunded.offer, &unfunded.accept)
            .expect("inputs")
            .inputs;
        let full = MAX_FUNDING_INPUTS - accept_inputs;
        // The edited offer no longer rebuilds, so it is refused, but past the cap.
        let error = attest(&config, &with_inputs(full)).expect_err("refused later");
        assert!(!error.starts_with("more than"), "{error}");
        let error = attest(&config, &with_inputs(full + 1)).expect_err("one too many");
        assert_eq!(
            error,
            format!("more than {MAX_FUNDING_INPUTS} funding inputs")
        );
    }

    #[tokio::test]
    async fn the_endpoint_refuses_unknown_fields_and_bad_json() {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;
        let app = router(config());
        let post = |body: &'static str| {
            Request::post("/v1/attest")
                .header("content-type", "application/json")
                .body(Body::from(body))
                .expect("request")
        };
        let response = app
            .clone()
            .oneshot(post(r#"{"nope":1}"#))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let response = app.oneshot(post("{")).await.expect("response");
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    /// A Midnight splice-in (orange-grove ENG-2155), end to end: the borrower offers with the
    /// loan's funding output as a DLC input beside a new coin, Lygos accepts staking nothing, and
    /// the DLC binds a successor announcement (no `not-minted`, mint deadline 0). The transcript
    /// is the one orange-grove's wallet builds (`tests/fixtures/midnight-splice-in.json`, from its
    /// DLC testkit; `tests/fixtures/midnight-splice-in.md` says how to make it again), proven in a
    /// regtest block of its own with one block on top. The receipt is a
    /// successor's: it never expires, and it names the old funding output among its inputs, which
    /// is what `Originator.splice` requires (`NotSuccessor` otherwise).
    #[test]
    fn issues_a_successor_receipt_for_a_midnight_splice_in() {
        use bitcoin::block::{Header, Version};
        use bitcoin::consensus::encode::serialize_hex;
        use bitcoin::hashes::Hash;
        use bitcoin::{BlockHash, CompactTarget, OutPoint, Transaction, TxMerkleNode};

        let fixture: Value =
            serde_json::from_str(include_str!("../tests/fixtures/midnight-splice-in.json"))
                .expect("fixture");
        let text = |name: &str| fixture[name].as_str().expect(name).to_owned();
        let number = |name: &str| fixture[name].as_u64().expect(name);
        let config = Config {
            network: Network::Regtest,
            allow_insecure_network: true,
            lygos_funding_pubkey: text("lygosFundingPubkey").parse().expect("key"),
            oracle_keys: text("oracleKey").parse().expect("oracle key"),
            ..config()
        };

        // The splice alone in a mined regtest block, and one block on top.
        let tx: Transaction = deserialize_hex(&text("fundTx")).expect("tx");
        let mine = |prev: BlockHash, root: TxMerkleNode| {
            let mut header = Header {
                version: Version::TWO,
                prev_blockhash: prev,
                merkle_root: root,
                // A block time after the announcement's `announcedAt` (1_789_000_000).
                time: 1_789_100_000,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            };
            while header.validate_pow(header.target()).is_err() {
                header.nonce += 1;
            }
            header
        };
        let lock_block = mine(
            BlockHash::all_zeros(),
            TxMerkleNode::from_raw_hash(tx.compute_txid().to_raw_hash()),
        );
        let on_top = mine(lock_block.block_hash(), TxMerkleNode::all_zeros());
        let liquidator = &fixture["liquidators"][0];
        let request = AttestRequest {
            offer: text("offer"),
            accept: text("accept"),
            sign: text("sign"),
            tx: text("fundTx"),
            tx_index: 0,
            merkle_branch: Vec::new(),
            headers: vec![serialize_hex(&lock_block), serialize_hex(&on_top)],
            market: text("market"),
            chain_id: number("chainId"),
            originator: text("originator"),
            controller: text("controller"),
            mint_deadline: number("mintDeadline"),
            announced_at: number("announcedAt"),
            request_id: text("requestId"),
            liquidators: vec![LiquidatorEntry {
                address: liquidator["address"].as_str().expect("address").to_owned(),
                script_hash: liquidator["scriptHash"].as_str().expect("hash").to_owned(),
                salt: liquidator["salt"]
                    .as_str()
                    .expect("salt")
                    .trim_start_matches("0x")
                    .to_owned(),
            }],
            verifier: format!("0x{}", hex::encode([0x11; 20])),
            authorization: None,
        };
        assert_eq!(request.mint_deadline, 0, "a successor's request");

        let answer = attest(&config, &request).expect("a successor receipt");
        let hex0x = |bytes: &[u8]| format!("0x{}", hex::encode(bytes));
        let vout = u32::try_from(number("fundVout")).expect("vout");
        let predecessor: OutPoint = text("predecessor").parse().expect("outpoint");
        assert_eq!(answer["expiresAt"], 0, "a successor receipt never expires");
        assert_eq!(answer["sats"], number("totalCollateral"));
        // One block on top of the lock's.
        assert_eq!(answer["confirmations"], 1);
        assert_eq!(
            answer["claimId"],
            hex0x(&crate::spv::claim_id(
                Network::Regtest,
                &OutPoint::new(tx.compute_txid(), vout)
            ))
        );
        let inputs: Vec<String> = answer["inputClaimIds"]
            .as_array()
            .expect("input claim ids")
            .iter()
            .map(|id| id.as_str().expect("id").to_owned())
            .collect();
        assert_eq!(inputs.len(), 2, "the old funding output and the new coin");
        assert!(
            inputs.contains(&hex0x(&crate::spv::claim_id(
                Network::Regtest,
                &predecessor
            ))),
            "{inputs:?}"
        );

        // The same transcript is no first mint: a first mint's outcome list must open with
        // `not-minted`, and a successor's has none.
        let mut first_mint = request;
        first_mint.mint_deadline = 1_790_000_000;
        let error = attest(&config, &first_mint).expect_err("not a first mint");
        assert!(
            error.contains("first outcome must be not-minted"),
            "{error}"
        );
    }

    /// An older client still sends the retired authorizer's signature; it is read and ignored.
    #[test]
    fn a_request_may_still_carry_the_retired_authorization() {
        let mut body = json!({
            "offer": "", "accept": "", "sign": "", "tx": "", "txIndex": 0,
            "merkleBranch": [], "headers": [], "market": "", "chainId": 1,
            "originator": "", "controller": "", "mintDeadline": 0, "announcedAt": 0,
            "requestId": "", "liquidators": [], "verifier": "",
        });
        assert!(serde_json::from_value::<AttestRequest>(body.clone()).is_ok());
        body["authorization"] = json!(format!("0x{}", "00".repeat(65)));
        assert!(serde_json::from_value::<AttestRequest>(body.clone()).is_ok());
        body["lygosAuthorizer"] = json!("0x00");
        assert!(serde_json::from_value::<AttestRequest>(body).is_err());
    }

    #[test]
    fn mutinynet_is_signet_and_shares_its_chain_hash() {
        assert_eq!(parse_network("mutinynet"), Ok(Network::Signet));
        assert_eq!(parse_network("signet"), Ok(Network::Signet));
        assert_eq!(network_name(Network::Signet), "testnet");
        assert!(parse_network("liquid").is_err());
    }
}
