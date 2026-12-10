# Mainnet mint-attester deploy

Run `just`. It reads the live state and prints the next step and who runs it. Every recipe logs in to the production org itself, checks what it can, and ends by printing what comes next. You never edit a JSON file or copy an ID by hand.

`just --list` shows every recipe. The facts they use (org, app, operator IDs, 1Password item) are in [`tvc-configs/mainnet.env`](tvc-configs/mainnet.env).

## One-time setup per person

You need `just`, `jq`, `tvc`, the 1Password CLI (`op`), and your YubiKey.

```bash
tvc login --org e66cb998-fcf8-4ff0-8339-58e54fab4309   # once, so the recipes can log in on their own
op signin
just fetch-metadata                                    # your copy of the encrypted quorum key shares
just verify-config                                     # expect only ✅
```

## A release

| Step | Who | Command |
|---|---|---|
| 1 | Matt | `just set-image <image sha256> <executable sha256>`, from the `stagex` job summary of the build staging runs |
| 2 | Matt | `just set-oracle-key <YYYYQn> <xonly>`, once per keygen ceremony, and `just set-funding-key <base64>` and `just set-verifier <checksummed address>` the first time |
| 3 | Jay or Benny | Review the PR with the deploy config, then merge it, and the `dev` → `master` release PR |
| 4 | CI | `stagex` on `master` creates the deployment and posts its ID to Slack. If it can't, Matt runs `just release` |
| 5 | Two of Matt, Jay, Benny | `just approve <id>`. It runs `just check <id>` first and stops on any ❌, then approves with your YubiKey, then posts your share once two have approved. The first approver runs `just provision <id>` after the second has approved |
| 6 | Any operator | `just live <id>`. It switches traffic, checks `/health`, and prints the rollback command |

**Terminal or dashboard.** Two kinds of signing, and they don't substitute for each other:

- **Terminal, with the YubiKey PIN:** each of the two operators runs `just approve <id>` and `just provision <id>` once. The YubiKey signs the manifest and decrypts that operator's share locally to re-encrypt it to the enclave; the Turnkey dashboard can do neither. When tvc asks for the PIV PIN, type it and press Enter, then touch the key.
- **Dashboard, with a root-user login:** the production org needs a second root user for every activity, so each approval and each share the terminal sends waits as a pending activity. Another of Matt, Jay or Benny approves it at app.turnkey.com → Activity Log → Pending.

**Run each command once.** A pending activity isn't visible in the deployment's status until it's approved, so a rerun used to send a duplicate (the first release ended with three approvals and several share activities). The recipes now remember what you sent, in `~/lygos-quorum/sent/`, and refuse to send it again; they also skip an approval Turnkey already counts and a share for a deployment that's already provisioned. If a pending activity was denied and you need to resend, run the command with `FORCE=1`.

Turnkey makes an app's first deployment live by itself once it's provisioned; `just live` then only checks health.

A new quarter's oracle key is a release with only step 2 changed. The app, its quorum key and the `Verifier` stay the same.

## What `just` won't do for you

- **Back up the shares.** `just backup-metadata` puts `~/lygos-quorum/quorum_key_metadata.json` in 1Password and refuses to overwrite a different copy. The shares are encrypted to the YubiKeys, but losing the file means a new app and a new `Verifier`.
- **Decide what to ship.** `check` proves a deployment matches the reviewed config. The review in step 3 is where the image and keys are decided.

## How the app was created (2026-12-04, done once)

1. Each operator's YubiKey public key was collected (`grep -A2 '\[\[yubikeys\]\]' ~/.config/turnkey/tvc.config.toml`). `tvc operator create --kind yubikey` only records a YubiKey locally; Turnkey registers the operators during `app create`.
2. Matt generated the quorum key, split 2-of-3 to the three YubiKeys: `tvc keys init-local-quorum-key`, then `generate-local-quorum-key` with `"shares": 3`.
3. `tvc app create` with the three keys as `newOperators` in both the manifest set and the share set. A dry run on the staging org confirmed this registers each operator once and uses the same operator in both sets. A second root user approved the activity.
4. The operator IDs came from the app (`get_tvc_app`) and are in `mainnet.env`. `just enclave-key` prints `ENCLAVE_X` / `ENCLAVE_Y` for the `Verifier`.

Creating another environment repeats these steps by hand. There's no recipe for it, because it happens once per environment.
