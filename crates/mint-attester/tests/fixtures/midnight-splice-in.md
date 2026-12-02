# `midnight-splice-in.json`

A real Midnight splice-in transcript for
`service::tests::issues_a_successor_receipt_for_a_midnight_splice_in` (orange-grove
ENG-2155): the borrower offers with the loan's funding output as a DLC input beside a new
coin, Lygos accepts staking nothing, and the DLC binds a successor announcement (no
`not-minted`, mint deadline 0). It is the splice the borrower's wallet builds: orange-grove's
DLC testkit (`lygos_utils::dlc::testkit`: `Parties`, `midnight_terms_with_payouts`, `enter`)
and its Midnight testkit (`MockOracle`, the test market and deployment).

## Making it again

1. Check out orange-grove at `b2a8b53f1` (LygosLabs/orange-grove#946) or later, as long as
   those testkits are unchanged.
2. Save the program below as `crates/lygos-application/tests/zz_gen_splice_fixture.rs`.
3. Run it and keep the JSON after the `FIXTURE` marker:

   ```sh
   cargo test -p lygos-application --test zz_gen_splice_fixture -- --nocapture \
     | sed -n '/^FIXTURE/,/^}/p' | sed 's/^FIXTURE//' > midnight-splice-in.json
   ```

4. Delete the program again; it is not part of orange-grove.

Every field comes out the same on every run except the CET adaptor signatures inside `accept`
and `sign`, which use fresh nonces. A transcript from any run passes the test: the attester
checks those signatures, it does not pin them.

Fields the test reads: `offer`, `accept`, `sign`, `fundTx`, `fundVout`, `predecessor` (the
spliced loan's funding output), `lygosFundingPubkey`, `oracleKey`, `market`, `chainId`,
`originator`, `controller`, `requestId`, `mintDeadline`, `announcedAt`, `liquidators`,
`totalCollateral`. The rest (`eventId`, `borrowerFundingPubkey`, `liquidatorPayoutScript`,
`network`) are there for a person reading the transcript.

## The program

```rust
//! Prints a Midnight splice-in transcript for the dlc-verify-tvc mint-attester
//! successor test (`crates/mint-attester/tests/fixtures/midnight-splice-in.json`).
use alloy::sol_types::SolValue;
use bitcoin::{Amount, Network, OutPoint};
use lygos_application::testkit::midnight::{announcement, liquidator_commitment, KEY_VERSION};
use lygos_application::testkit::midnight_lender::market;
use lygos_application::testkit::oracle::MockOracle;
use lygos_types::oracle::midnight::MidnightEventTerms;
use lygos_utils::dlc::parse_announcement_hex;
use lygos_utils::dlc::testkit as dlc_kit;
use serde_json::json;
use uuid::Uuid;

#[test]
fn print_splice_fixture() {
    let oracle = MockOracle::new();
    let parties = dlc_kit::Parties::new();
    let liquidator = "0x00000000000000000000000000000000000000aa".to_string();
    let commitment = liquidator_commitment(&liquidator);
    let m = market();
    let base = |request: &str, successor: bool| MidnightEventTerms {
        chain_id: lygos_application::testkit::midnight_lender::deployment().chain_id,
        originator: format!("0x{}", "56".repeat(20)),
        market_id: format!("0x{}", hex::encode(m.id())),
        request_id: request.parse::<Uuid>().unwrap(),
        liquidators: vec![liquidator.clone()],
        script_hashes: vec![format!("{:#x}", commitment.script_hash)],
        controller: format!("0x{}", "c0".repeat(20)),
        mint_deadline: if successor { 0 } else { 1_790_000_000 },
        announced_at: 1_789_000_000,
        successor,
        maturity: 1_798_210_800,
    };
    let payouts: std::collections::BTreeMap<_, _> =
        [(liquidator.clone(), dlc_kit::liquidator_payout(&liquidator))].into();

    // The first mint, then its splice-in on a successor announcement.
    let first_terms = base("0f8b7c2e-4d1a-4e6b-9c3f-2a5d8e7b1c40", false);
    let first_ann = announcement(&oracle, first_terms);
    let first = dlc_kit::enter(
        &parties,
        &dlc_kit::midnight_terms_with_payouts(
            &parse_announcement_hex(&first_ann.announcement_hex).unwrap(),
            Amount::from_sat(50_000_000),
            &payouts,
        ),
        vec![parties.coin(&parties.borrower_coin, Amount::from_sat(60_000_000))],
        7,
    );
    let succ_terms = base("5a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d", true);
    let succ_ann = announcement(&oracle, succ_terms.clone());
    let mut terms = dlc_kit::midnight_terms_with_payouts(
        &parse_announcement_hex(&succ_ann.announcement_hex).unwrap(),
        Amount::from_sat(60_000_000),
        &payouts,
    );
    let splice = first.splice_input();
    terms.splice_contract_id = Some(splice.contract_id.clone());
    terms.fee_headroom_sats = Some(Amount::ZERO);
    terms.splice_input = Some(splice);
    let spliced = dlc_kit::enter(
        &parties,
        &terms,
        vec![parties.coin(&parties.borrower_coin, Amount::from_sat(11_000_000))],
        8,
    );
    let (vout, _) = spliced.funding_output();
    let (first_vout, _) = first.funding_output();
    let fixture = json!({
        "generatedBy": "orange-grove lygos_utils::dlc::testkit (Parties, midnight_terms_with_payouts, enter) and lygos_application::testkit (MockOracle, midnight market), ENG-2155",
        "network": "regtest",
        "offer": spliced.offer_hex,
        "accept": spliced.accept_hex,
        "sign": spliced.sign_hex,
        "fundTx": bitcoin::consensus::encode::serialize_hex(&spliced.funding),
        "fundVout": vout,
        "predecessor": OutPoint::new(first.funding.compute_txid(), first_vout).to_string(),
        "lygosFundingPubkey": parties.pubkey_hex(&parties.lender_contract),
        "borrowerFundingPubkey": parties.pubkey_hex(&parties.borrower_contract),
        "oracleKey": format!("{KEY_VERSION}:{}", oracle.public_key()),
        "market": hex::encode(m.abi_encode()),
        "chainId": succ_terms.chain_id,
        "originator": succ_terms.originator,
        "controller": succ_terms.controller,
        "requestId": succ_terms.request_id.to_string(),
        "mintDeadline": 0,
        "announcedAt": succ_terms.announced_at,
        "eventId": succ_ann.event_id,
        "liquidators": [{
            "address": liquidator,
            "scriptHash": format!("{:#x}", commitment.script_hash),
            "salt": format!("{:#x}", commitment.salt),
        }],
        "liquidatorPayoutScript": hex::encode(dlc_kit::liquidator_payout(&liquidator).as_bytes()),
        "totalCollateral": 60_000_000u64,
    });
    println!("FIXTURE{}", serde_json::to_string_pretty(&fixture).unwrap());
    let _ = Network::Regtest;
}
```
