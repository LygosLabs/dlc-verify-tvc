# Mainnet mint-attester deploy

This is the one-time run that brings up the mainnet mint attester. Phase A creates the TVC app, and with it the quorum key the lygos-contracts `Verifier` pins. Phase B starts the enclave. Phase B can wait: starting the enclave later, or with different arguments, does not change the quorum key.

The background is in the README under [Creating an environment](README.md#creating-an-environment). Operator YubiKey setup is in [OPERATOR_YUBIKEY.md](OPERATOR_YUBIKEY.md).

## Inputs

| Value | Where it comes from | Needed for |
|---|---|---|
| 3 operator IDs | Turnkey dashboard → Verifiable Cloud → Operators, `Lygos - production` org | A |
| Quorum public key | Step A2 | A |
| App ID | Step A3 output | B |
| Fordefi funding pubkey | `public_key_compressed` of the Midnight DLC Signer vault, Lygos Midnight Mainnet workspace | B |
| Oracle keys | The x-only pubkey from each CRE keygen ceremony (chainlink-oracle `packages/workflows-go/keygen`) | B |
| Image and executable digests | The `stagex` run on `master` | B |

The oracle keys need one ceremony per quarter that a market matures in. The December ladder (25DEC26, 29JAN27, 26MAR27, 25JUN27) spans three quarters: 2026Q4, 2027Q1 and 2027Q2 (ENG-2166). The enclave refuses any announcement whose maturity quarter has no key, so a quarter you leave out cannot be attested until you redeploy.

## Rules

- Keep `quorum_key.json` and `quorum_key_metadata.json` out of every repository. Back up the metadata file in three agreed places. It holds the encrypted shares, and losing it means a new app and a new `Verifier`.
- An app cannot be edited after `tvc app create`, and a deleted app name stays reserved. Have a second person check the app config before you run it.
- Every `tvc` command runs against the production org. Log in first with `tvc login --org e66cb998-fcf8-4ff0-8339-58e54fab4309`.

## Phase A: create the app (this unblocks the contracts deploy)

**A1. Operators.** Matt, Jay and Benny each create a YubiKey operator, with the YubiKey plugged in:

```bash
tvc keys refresh-yubikey   # caches serial and public_key under [[yubikeys]] in ~/.config/turnkey/tvc.config.toml
tvc operator create --kind yubikey --serial <hex serial>
```

`create` prints the operator ID, which is not the Turnkey user ID. The dashboard has no operator list; the Activity Log records each `Create TVC Operator`. Under the 2/3 root quorum, the activity may wait under Activity Log → Pending for a second root user's approval. Collect each operator's ID and YubiKey `public_key`.

**A2. Quorum key.** On one machine, outside the repository. Write the template, then set `"shares": 3`, keep `"threshold": 2`, and list all three YubiKey public keys in `operatorPublicKeys`:

```bash
tvc keys init-local-quorum-key -o ~/lygos-quorum/quorum_key.json
tvc keys generate-local-quorum-key -c ~/lygos-quorum/quorum_key.json \
  --quorum-key-metadata-out ~/lygos-quorum/quorum_key_metadata.json
```

Back up `quorum_key_metadata.json` in the three agreed places before going on, and give each operator a copy: they need it to provision (B3).

**A3. App config.** In `tvc-configs/app.mint-attester.mainnet.json`, set `quorumPublicKey` and put the three operator IDs in both `manifestSetParams.existingOperatorIds` and `shareSetParams.existingOperatorIds`. Both thresholds stay 2. A second person checks the file, then:

```bash
tvc app create --config-file tvc-configs/app.mint-attester.mainnet.json
```

Record the app ID it prints.

**A4. Contract inputs.** The `Verifier` takes the signing half of the quorum key, which is the second 65-byte point of the 130-byte key:

```bash
k=<quorumPublicKey hex, 260 characters, no 0x>
echo "ENCLAVE_X=0x${k:132:64}"
echo "ENCLAVE_Y=0x${k:196:64}"
```

Give these to the lygos-contracts Base deploy.

**A5. Commit the app config.** Open a PR with the filled app config. It holds only public keys and IDs.

## Phase B: start the enclave (after the ceremonies)

**B1. Deploy config.** Fill in `tvc-configs/deploy.mint-attester.mainnet.json`:

- `appId`: from A3.
- `--lygos-funding-pubkey`: the vault's compressed key in hex. Fordefi shows it in base64: `echo <base64> | base64 -d | xxd -p -c 33`. Expect 66 hex characters beginning `02` or `03`.
- `--midnight-oracle-keys`: `midnight-2026Q4-v1:<xonly>,midnight-2027Q1-v1:<xonly>,midnight-2027Q2-v1:<xonly>`. Each label must name its quarter.
- `--min-confirmations` stays `1`.
- Leave the image and executable digest placeholders. The release overrides them.

Merge it to `dev`, then release `dev` to `master` (README, [Opening a production release PR](README.md#opening-a-production-release-pr)).

**B2. Create the deployment.** The `stagex` run on `master` creates the deployment and posts its IDs to Slack. If the GitHub `production` environment has no `TVC_*` secrets yet, run it locally with the production profile and the digests from that run:

```bash
scripts/tvc-release.sh mainnet ghcr.io/lygoslabs/mint-attester@sha256:<image digest> <executable digest>
```

It stops after `deploy create` and prints the commands for B3.

**B3. Approve and provision (2 of 3 operators).** Each of the two operators, with their YubiKey plugged in:

```bash
tvc deploy approve --deploy-id <id> --serial <yubikey serial>
tvc deploy provisioning-details --deploy-id <id> --provision-bundle-out provision-bundle.json
tvc keys re-encrypt-local-share --quorum-key-metadata <quorum_key_metadata.json> \
  --provision-bundle provision-bundle.json --serial <yubikey serial> \
  --re-encrypted-out re-encrypted-share.json
tvc deploy post-share --re-encrypted-share re-encrypted-share.json --share-operator-id <your operator ID>
```

Before approving, each operator checks that the manifest's image digest and arguments match the ones the release announced.

**B4. Go live.** One operator:

```bash
tvc app set-live-deploy --deploy-id <id>
```

Then confirm `GET /health` answers.

## Afterwards

- A new quarter's oracle key needs a new deployment under the same app (B1 to B4). The quorum key, and so the `Verifier`, stay the same.
- With one replica there is no failover. A replacement enclave needs two operators to provision their shares again (B3), and mainnet attests nothing until they do.
