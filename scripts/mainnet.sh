#!/usr/bin/env bash
# Mainnet mint attester operations. Run through `just` (see the justfile); `just` alone prints the
# next step and who runs it. Facts (org, app, operators, 1Password item) are in tvc-configs/mainnet.env.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
source tvc-configs/mainnet.env

DEPLOY_CFG=tvc-configs/deploy.mint-attester.mainnet.json
APP_CFG=tvc-configs/app.mint-attester.mainnet.json
METADATA="$QUORUM_DIR/quorum_key_metadata.json"
HEALTH_URL="https://app-${APP_ID}.app.turnkey.cloud/health"

ok()   { echo "  ✅ $*"; }
bad()  { echo "  ❌ $*"; FAILED=1; }
die()  { echo "❌ $*" >&2; exit 1; }
next() { echo; echo "👉 $*"; }
tvcj() { tvc "$@" --message-format json; }

# Every command acts on the production org, whatever the CLI last used.
login() {
  tvc login --org "$ORG_ID" --non-interactive >/dev/null 2>&1 \
    || die "can't log in to the production org. Run once: tvc login --org $ORG_ID"
}

# Root-quorum activities wait for a second root user. Say who does what instead of failing.
# $1 is the command's output; $2, optional, is what to run once the activity is approved.
approval_hint() {
  grep -qE 'approval_required|requires extra approvals' <<<"$1" || return 1
  local uuid='[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}' activity
  # The output also names the deployment and manifest; take the id that follows "activity".
  activity=$(grep -oiE "activity[^0-9a-f]{0,4}$uuid" <<<"$1" | grep -oE "$uuid" | tail -1)
  [ -n "$activity" ] || activity=$(grep -oE "$uuid" <<<"$1" | tail -1)
  ACTIVITY=${activity:--}
  next "Sent, and waiting for a second root user. Don't run it again: that makes a second pending activity.
   Another of Matt, Jay or Benny approves activity $activity:
   app.turnkey.com → org \"Lygos - production\" → Activity Log → Pending → Approve.
   Then: ${2:-just}"
}

# An interactive tvc command (manifest prompts, YubiKey PIN). script(1) keeps the terminal a TTY and
# keeps a copy of the output, so a root-quorum refusal becomes the next step instead of an error.
# Each approval or share is sent once per operator and deployment. A pending one isn't visible in
# deploy status until the second root user approves it, so remember locally what was sent; a rerun
# would only make a duplicate activity. FORCE=1 sends again (say, after a pending one was denied).
SENT_DIR="$QUORUM_DIR/sent"
sent_file() { echo "$SENT_DIR/$1.$2.$3"; }  # deployment, approve|share, serial
# Records "pending <activity id>" when it waits for a second root user, "done -" when it completed.
mark_sent() { mkdir -p "$SENT_DIR"; echo "$4 ${ACTIVITY:--} $(date -u +%FT%TZ)" >"$(sent_file "$1" "$2" "$3")"; }
already_sent() {
  local f; f=$(sent_file "$@")
  [ -z "${FORCE:-}" ] && [ -f "$f" ] || return 1
  local state activity at again
  read -r state activity at <"$f"
  again="FORCE=1 just $([ "$2" = share ] && echo provision || echo approve) $1"
  if [ "$state" = done ]; then
    next "You already sent this ($2 for $1, at $at) and Turnkey completed it. Nothing to send."
    return 0
  fi
  if [ "$activity" = - ]; then activity="(id not captured: look for your $2 under Pending)"; fi
  next "You already sent this ($2 for $1, at $at). Not sending a duplicate.
   If it's waiting: another root user approves activity $activity at app.turnkey.com → Activity Log → Pending.
   If it was denied and you need to send it again: $again"
}
replicas_ready() {
  local ready desired
  read -r ready desired < <(tvcj app status --app-id "$APP_ID" | jq -r --arg id "$1" '.deployments[]? | select(.deploymentId == $id) | "\(.replicas.ready) \(.replicas.desired)"') || true
  [ "${ready:-0}" -ge "${desired:-1}" ] && [ "${ready:-0}" -gt 0 ]
}

# Said before each tvc step that signs with the YubiKey: tvc's prompt is easy to read as "touch the key".
pin_notice() {
  echo
  echo "🔑 $1 signs with your YubiKey. When it shows \"YubiKey PIV PIN\":"
  echo "   1. TYPE your PIV PIN and press Enter (nothing shows as you type). Touching alone does nothing."
  echo "   2. Then touch the key each time it blinks."
  echo "   Three wrong PINs lock the key's PIV applet; unlocking it needs the PUK."
  echo
}

# Returns 2 when the activity is waiting for a second root user. The copy holds output only: the PIN
# is not echoed.
interactive() {
  local hint=$1 log rc=0; shift
  log=$(mktemp); chmod 600 "$log"
  if [ "$(uname)" = Darwin ]; then script -q "$log" "$@" || rc=$?
  else script -qec "$(printf '%q ' "$@")" "$log" || rc=$?; fi
  if [ "$rc" -ne 0 ] && approval_hint "$(cat "$log")" "$hint"; then rc=2; fi
  rm -f "$log"
  return "$rc"
}
root_activity() {
  local out
  if out=$(tvcj "$@" 2>&1); then echo "$out"; return; fi
  approval_hint "$out" >&2 && exit 0  # stderr: callers discard stdout
  die "$out"
}

operator_line() { grep -m1 "^$1:" <<<"$OPERATORS"; }
op_id()   { operator_line "$1" | cut -d: -f2; }
op_name() { operator_line "$1" | cut -d: -f3; }
name_of_id() { grep -m1 ":$1:" <<<"$OPERATORS" | cut -d: -f3; }

# The plugged-in operator: the first YubiKey in the local tvc registry that is a mainnet operator.
my_serial() {
  local s
  for s in $(grep -A1 '^\[\[yubikeys\]\]' ~/.config/turnkey/tvc.config.toml | sed -n 's/^serial = "\(.*\)"/\1/p'); do
    if operator_line "$s" >/dev/null; then echo "$s"; return; fi
  done
  die "none of your YubiKeys is a mainnet operator. Plug yours in and run: tvc keys refresh-yubikey"
}

placeholders() { jq -r '.pivotArgs | to_entries[] | select(.value | test("REPLACE_WITH")) | .key' "$DEPLOY_CFG"; }
set_arg() { # flag value
  local tmp; tmp=$(mktemp)
  jq --arg f "$1" --arg v "$2" '(.pivotArgs | index($f) // error("\($f) missing from pivotArgs")) as $i | .pivotArgs[$i + 1] = $v' "$DEPLOY_CFG" >"$tmp"
  mv "$tmp" "$DEPLOY_CFG"
}
arg() { jq -r --arg f "$1" '(.pivotArgs | index($f) // error("\($f) missing from pivotArgs")) as $i | .pivotArgs[$i + 1]' "$DEPLOY_CFG"; }

live_id() { tvcj app list | jq -r --arg id "$APP_ID" '.apps[] | select(.id == $id) | .liveDeploymentId // empty'; }

cmd_next() {
  login
  if grep -q REPLACE_WITH "$DEPLOY_CFG"; then
    echo "The deploy config still needs:"
    grep -q 'REPLACE_WITH.*FUNDING' "$DEPLOY_CFG" && echo "  - Matt: just set-funding-key <base64>   (Fordefi → Midnight DLC Signer → public_key_compressed)"
    grep -q 'REPLACE_WITH.*VERIFIER' "$DEPLOY_CFG" && echo "  - Matt: just set-verifier <0x address>   (lygos-contracts deployments/production.json → verifier)"
    grep -q 'REPLACE_WITH.*ORACLE' "$DEPLOY_CFG" && echo "  - Matt: just set-oracle-key <YYYYQn> <xonly>   (once per CRE keygen ceremony: 2026Q4, 2027Q1, 2027Q2)"
    next "Run those, then open a PR with $DEPLOY_CFG for Jay or Benny to review."
    return
  fi

  local live deployments pending=0
  live=$(live_id)
  # Turnkey answers 404 for an app that has never had a deployment.
  deployments=$(tvcj app status --app-id "$APP_ID" 2>/dev/null | jq -r '.deployments[]?.deploymentId' || true)
  for id in $deployments; do
    local st valid threshold approved ready desired
    st=$(tvcj deploy status --deploy-id "$id")
    [ "$(jq -r .markedForDeletion <<<"$st")" = true ] && continue
    # Only a deployment of the committed config is pending. Older ones (the previous live one after
    # a release) don't match it, so just never points at them and never suggests a rollback.
    [ "$(jq -r .pivotContainer.url <<<"$st")" = "$(jq -r .pivotContainerImageUrl "$DEPLOY_CFG")" ] || continue
    [ "$(jq -c .pivotContainer.args <<<"$st")" = "$(jq -c .pivotArgs "$DEPLOY_CFG")" ] || continue
    valid=$(jq -r '.manifestApprovals.validCount // 0' <<<"$st")
    threshold=$(jq -r '.manifestApprovals.threshold // 2' <<<"$st")
    approved=$(jq -r '[.manifestApprovals.approvals[]? | select(.verdict == "valid") | .operatorId] | join(" ")' <<<"$st")
    ready=0; desired=1
    read -r ready desired < <(tvcj app status --app-id "$APP_ID" | jq -r --arg id "$id" '.deployments[] | select(.deploymentId == $id) | "\(.replicas.ready) \(.replicas.desired)"') || true
    # Turnkey makes an app's first deployment live at once, before approvals: live alone isn't done.
    [ "$id" = "$live" ] && [ "$valid" -ge "$threshold" ] && [ "${ready:-0}" -ge "${desired:-1}" ] && continue
    pending=1
    echo "Deployment $id: $valid of $threshold approvals"
    if [ "$valid" -lt "$threshold" ]; then
      local waiting=""
      while IFS=: read -r _ oid name; do
        [ -n "$oid" ] && ! grep -q "$oid" <<<"$approved" && waiting="$waiting $name"
      done <<<"$OPERATORS"
      next "One of:$waiting runs: just approve $id"
    elif [ "${ready:-0}" -lt "${desired:-1}" ]; then
      echo "  approved; the enclave needs two shares (${ready:-0}/${desired:-?} replicas ready)"
      next "Each approver who hasn't yet runs: just provision $id"
    else
      next "Any operator runs: just live $id"
    fi
  done
  [ "$pending" = 1 ] && return

  if [ -n "$live" ]; then
    if curl -fsS --max-time 10 "$HEALTH_URL" >/dev/null; then ok "live deployment $live is healthy"
    else bad "live deployment $live fails $HEALTH_URL"; fi
    next "Nothing pending. To ship: merge the dev → master release PR (CI creates the deployment), or Matt runs: just release"
  else
    # Turnkey lists no deployments for an app until one is provisioned, so a fresh, unapproved
    # deployment of a first release is invisible here. Don't send anyone to create a second one.
    next "Turnkey lists no provisioned deployment yet. If CI already made one (the Slack release notice and
   the stagex run's \"Create mainnet mint-attester deployment\" job print its id), start with: just approve <id>
   Otherwise Matt runs: just release"
  fi
}

cmd_set_funding_key() {
  local v=${1:?usage: just set-funding-key <base64 or hex compressed key>}
  [[ "$v" =~ ^0[23][0-9a-fA-F]{64}$ ]] || v=$(base64 -d <<<"$v" 2>/dev/null | xxd -p -c 33)
  [[ "$v" =~ ^0[23][0-9a-f]{64}$ ]] || die "not a compressed public key (want 33 bytes, 02/03 prefix): $1"
  set_arg --lygos-funding-pubkey "$v"
  ok "--lygos-funding-pubkey $v"
  cmd_next_hint
}

cmd_set_oracle_key() {
  local q=${1:?usage: just set-oracle-key <YYYYQn> <xonly hex>} x=${2:?usage: just set-oracle-key <YYYYQn> <xonly hex>}
  [[ "$q" =~ ^20[0-9]{2}Q[1-4]$ ]] || die "quarter must look like 2026Q4: $q"
  x=$(tr 'A-F' 'a-f' <<<"${x#0x}")
  [[ "$x" =~ ^[0-9a-f]{64}$ ]] || die "x-only key must be 64 hex characters"
  local cur; cur=$(arg --midnight-oracle-keys)
  [[ "$cur" == REPLACE_WITH* ]] && cur=""
  # One key per quarter: replace this quarter's entry, keep the others, sorted by quarter.
  local keys
  keys=$(tr ',' '\n' <<<"$cur" | grep -v "^midnight-$q-" | grep . ; echo "midnight-$q-v1:$x")
  set_arg --midnight-oracle-keys "$(sort <<<"$keys" | paste -sd, -)"
  ok "--midnight-oracle-keys $(arg --midnight-oracle-keys | sed -E 's/:([0-9a-f]{8})[0-9a-f]{56}/:\1…/g')"
  cmd_next_hint
}

cmd_set_verifier() {
  local v=${1:?usage: just set-verifier <0x checksummed address>}
  [[ "$v" =~ ^0x[0-9a-fA-F]{40}$ ]] || die "not an address (want 0x and 40 hex characters): $1"
  # A typo here pins a dead address and costs a new 2-of-3 deployment, so insist on the EIP-55
  # checksum as the deploy log prints it, not a lowercased copy.
  command -v cast >/dev/null || die "cast (Foundry) is needed to check the address checksum"
  [[ "$(cast to-check-sum-address "$v")" == "$v" ]] \
    || die "checksum mismatch: paste the Verifier address exactly as the deploy log prints it ($(cast to-check-sum-address "$v") if this one is right)"
  v=$(tr 'A-F' 'a-f' <<<"$v")
  [[ "$v" != 0x0000000000000000000000000000000000000000 ]] || die "the zero address is not a Verifier"
  set_arg --verifier "$v"
  ok "--verifier $v"
  cmd_next_hint
}

# The image CI built and staging runs. The release reproduces it on master, and check compares to it.
cmd_set_image() {
  local img=${1:?usage: just set-image <image sha256> <executable sha256>} exe=${2:?usage: just set-image <image sha256> <executable sha256>}
  img=${img#sha256:}; exe=${exe#sha256:}
  [[ "$img" =~ ^[0-9a-f]{64}$ && "$exe" =~ ^[0-9a-f]{64}$ ]] || die "both digests must be 64 hex characters (from the stagex job summary)"
  local tmp; tmp=$(mktemp)
  jq --arg i "ghcr.io/lygoslabs/mint-attester@sha256:$img" --arg e "$exe" '.pivotContainerImageUrl = $i | .expectedPivotDigest = $e' "$DEPLOY_CFG" >"$tmp"
  mv "$tmp" "$DEPLOY_CFG"
  ok "image sha256:$img, executable $exe"
  cmd_next_hint
}

cmd_next_hint() {
  if grep -q REPLACE_WITH "$DEPLOY_CFG"; then next "Still to fill: run just to see what"
  else next "Config complete. Open a PR with $DEPLOY_CFG; Jay or Benny reviews it, then release."; fi
}

# Is this deployment exactly the reviewed config? Approvers run it (approve runs it first).
cmd_check() {
  local id=${1:?usage: just check <deployment id>} st
  login
  st=$(tvcj deploy status --deploy-id "$id") || die "$st"
  FAILED=0
  echo "Deployment $id against $DEPLOY_CFG ($(git rev-parse --short HEAD)):"
  [ "$(jq -r .appId <<<"$st")" = "$APP_ID" ] && ok "app $APP_ID" || bad "app is $(jq -r .appId <<<"$st"), want $APP_ID"
  [ "$(jq -r .pivotContainer.url <<<"$st")" = "$(jq -r .pivotContainerImageUrl "$DEPLOY_CFG")" ] \
    && ok "image $(jq -r .pivotContainer.url <<<"$st" | sed 's/.*@//')" \
    || bad "image is $(jq -r .pivotContainer.url <<<"$st"), config says $(jq -r .pivotContainerImageUrl "$DEPLOY_CFG")"
  [ "$(jq -c .pivotContainer.args <<<"$st")" = "$(jq -c .pivotArgs "$DEPLOY_CFG")" ] && ok "launch args match" \
    || { bad "launch args differ:"; diff <(jq -r '.pivotContainer.args[]' <<<"$st") <(jq -r '.pivotArgs[]' "$DEPLOY_CFG") | sed 's/^/     /'; }
  [ "$(jq -r .debugMode <<<"$st")" = false ] && ok "debug mode off" || bad "debug mode is ON"
  [ "$(jq -r .egressEnabled <<<"$st")" = false ] && ok "egress off" || bad "egress is ON"
  echo "  oracle keys: $(arg --midnight-oracle-keys | tr ',' '\n' | cut -d: -f1 | paste -sd' ' -)"
  [ "$FAILED" = 0 ] || die "don't approve this deployment"
}

cmd_approve() {
  local id=${1:?usage: just approve <deployment id>} s st
  cmd_check "$id"
  s=$(my_serial)
  st=$(tvcj deploy status --deploy-id "$id")
  if [ -z "${FORCE:-}" ] && jq -e --arg op "$(op_id "$s")" '[.manifestApprovals.approvals[]? | select(.verdict == "valid" and .operatorId == $op)] | length > 0' <<<"$st" >/dev/null; then
    ok "$(op_name "$s") already approved $id"
    if [ "$(jq -r .manifestApprovals.quorumReached <<<"$st")" = true ]; then cmd_provision "$id"
    else next "One more operator runs: just approve $id"; fi
    return
  fi
  already_sent "$id" approve "$s" && return
  echo; echo "Approving as $(op_name "$s") (YubiKey $s). Answer each manifest section; the PIN comes last."
  pin_notice "Approving"
  local rc=0
  # tvc rejects --operator-id together with --serial
  interactive "if you were the second approver, just provision $id; otherwise one more operator runs just approve $id" \
    tvc deploy approve --deploy-id "$id" --serial "$s" || rc=$?
  [ "$rc" -eq 2 ] && { mark_sent "$id" approve "$s" pending; return; }
  # script(1) already showed tvc's error on the terminal; say which step it was.
  [ "$rc" -eq 0 ] || die "tvc deploy approve failed (exit $rc): its error is above. Nothing was approved."
  ACTIVITY=- mark_sent "$id" approve "$s" done
  if [ "$(tvcj deploy status --deploy-id "$id" | jq -r '.manifestApprovals.quorumReached')" = true ]; then
    cmd_provision "$id"
  else
    next "One more operator runs: just approve $id
   Then you run: just provision $id"
  fi
}

cmd_provision() {
  local id=${1:?usage: just provision <deployment id>} s
  login
  s=$(my_serial)
  # Ready replicas mean the quorum key is already reconstructed: QOS starts the app, and so its
  # /health, only after enough shares are posted. Before that Turnkey doesn't even list the
  # deployment in app status. (Being the live deployment is different: a first one is live at once.)
  if replicas_ready "$id"; then
    ok "$id is already provisioned (its replicas are up): no share needed"
    next "If it isn't live yet: just live $id"
    return
  fi
  already_sent "$id" share "$s" && return
  ensure_metadata
  # The re-encrypted share lands here: remove it however this ends (refusal, die, Ctrl-C). Global, not
  # local, so the EXIT trap still sees it after the function returns.
  SHARE_TMP=$(mktemp -d); trap 'rm -rf "$SHARE_TMP"' EXIT; trap 'exit 130' INT TERM HUP
  local tmp=$SHARE_TMP
  echo "Waiting for the enclave to boot and post its attestation (up to 10 minutes)..."
  for _ in $(seq 1 30); do
    tvcj deploy provisioning-details --deploy-id "$id" --provision-bundle-out "$tmp/bundle.json" >/dev/null 2>&1 && break
    sleep 20
  done
  [ -s "$tmp/bundle.json" ] || die "no provisioning bundle after 10 minutes. Is the deployment approved by two operators? Run: just"
  echo "Re-encrypting your share to the enclave."
  pin_notice "Re-encrypting your share"
  tvc keys re-encrypt-local-share --quorum-key-metadata "$METADATA" --provision-bundle "$tmp/bundle.json" \
    --serial "$s" --re-encrypted-out "$tmp/share.json"
  local out
  if ! out=$(tvcj deploy post-share --re-encrypted-share "$tmp/share.json" --share-operator-id "$(op_id "$s")" 2>&1); then
    approval_hint "$out" "when two shares are posted, just live $id" && { mark_sent "$id" share "$s" pending; return; }
    die "$out"
  fi
  ACTIVITY=- mark_sent "$id" share "$s" done
  rm -rf "$tmp"
  ok "$(op_name "$s")'s share posted to $id"
  next "When two shares are posted, any operator runs: just live $id   (just shows where it stands)"
}

cmd_live() {
  local id=${1:?usage: just live <deployment id>} prev ready desired
  login
  read -r ready desired < <(tvcj app status --app-id "$APP_ID" | jq -r --arg id "$id" '.deployments[] | select(.deploymentId == $id) | "\(.replicas.ready) \(.replicas.desired)"') || true
  [ "${ready:-0}" -ge "${desired:-1}" ] || die "$id has ${ready:-0}/${desired:-?} replicas ready; it needs two shares first (just provision $id)"
  prev=$(live_id)
  # Turnkey makes an app's first deployment live by itself and refuses to set it live again.
  if [ "$prev" = "$id" ]; then prev=""; else root_activity app set-live-deploy --deploy-id "$id" >/dev/null; fi
  for _ in $(seq 1 18); do curl -fsS --max-time 10 "$HEALTH_URL" >/dev/null 2>&1 && break; sleep 10; done
  curl -fsS --max-time 10 "$HEALTH_URL" >/dev/null || die "$id is live but $HEALTH_URL fails.${prev:+ Roll back: just live $prev}"
  ok "$id is live and healthy"
  [ -n "$prev" ] && echo "  previous: $prev (roll back with: just live $prev)"
  next "Announce it in #turnkey-deploys with the image digest: $(jq -r .pivotContainerImageUrl "$DEPLOY_CFG" | sed 's/.*@//')"
}

cmd_release() {
  grep -q REPLACE_WITH "$DEPLOY_CFG" && die "the deploy config isn't complete. Run: just"
  login
  local out
  out=$(scripts/tvc-release.sh mainnet "$(jq -r .pivotContainerImageUrl "$DEPLOY_CFG")" "$(jq -r .expectedPivotDigest "$DEPLOY_CFG")" 2>&1) || {
    approval_hint "$out" && exit 0
    die "$out"
  }
  echo "$out" | grep -E '^created deployment'
  local id; id=$(sed -n 's/^created deployment \([^ ]*\).*/\1/p' <<<"$out")
  next "Two of Matt, Jay, Benny each run: just approve $id"
}

# The metadata must match the app's quorum key, or provisioning fails after the approvals.
check_metadata() {
  [ "$(jq -r .quorumKeyPublic "$1")" = "$(jq -r .quorumPublicKey "$APP_CFG")" ] \
    || die "$1 is not this app's quorum key metadata"
}

ensure_metadata() {
  [ -f "$METADATA" ] || cmd_fetch_metadata
  check_metadata "$METADATA"
}

cmd_fetch_metadata() {
  mkdir -p "$QUORUM_DIR"
  local tmp; tmp=$(mktemp)
  op document get "$OP_ITEM" --vault "$OP_VAULT" --out-file "$tmp" --force >/dev/null \
    || die "couldn't read \"$OP_ITEM\" from 1Password vault \"$OP_VAULT\". Run: op signin (and check you can see that vault)"
  ( check_metadata "$tmp" ) || { rm -f "$tmp"; die "the 1Password copy isn't this app's quorum key metadata. Not installing it"; }
  if [ -f "$METADATA" ] && ! cmp -s "$tmp" "$METADATA"; then
    rm -f "$tmp"; die "$METADATA already exists and differs from 1Password. Not overwriting it"
  fi
  mv "$tmp" "$METADATA"; chmod 600 "$METADATA"
  ok "quorum key metadata at $METADATA"
}

cmd_backup_metadata() {
  [ -f "$METADATA" ] || die "no $METADATA on this machine"
  check_metadata "$METADATA"
  chmod 600 "$METADATA"
  local items id
  # Global (not local) so the trap can still see it after the function returns; unique name, not $TMP.
  BACKUP_TMP=$(mktemp); trap 'rm -f "$BACKUP_TMP"' EXIT; trap 'exit 130' INT TERM HUP  # a signal exits, which runs the cleanup
  # A failed lookup (signed out, locked, offline) must stop here, not read as "absent" and duplicate.
  items=$(op item list --vault "$OP_VAULT" --categories Document --format json) \
    || die "couldn't list 1Password vault \"$OP_VAULT\". Run: op signin"
  if [ "$(jq --arg t "$OP_ITEM" '[.[] | select(.title == $t)] | length' <<<"$items")" -gt 0 ]; then
    op document get "$OP_ITEM" --vault "$OP_VAULT" --out-file "$BACKUP_TMP" --force >/dev/null || die "couldn't read \"$OP_ITEM\" from 1Password"
    cmp -s "$BACKUP_TMP" "$METADATA" && { ok "already in 1Password ($OP_VAULT / $OP_ITEM)"; return; }
    die "1Password already holds a DIFFERENT \"$OP_ITEM\". Not overwriting it; sort out which is right first"
  fi
  id=$(op document create "$METADATA" --title "$OP_ITEM" --vault "$OP_VAULT" --format json) \
    || die "couldn't create \"$OP_ITEM\" in vault \"$OP_VAULT\". Run: op signin"
  id=$(jq -r '.uuid // .id // empty' <<<"$id")
  [ -n "$id" ] || die "op created \"$OP_ITEM\" but returned no item id. Check the vault by hand"
  op document get "$id" --vault "$OP_VAULT" --out-file "$BACKUP_TMP" --force >/dev/null \
    || die "created item $id but couldn't read it back to verify it. Rerun just backup-metadata: \"already in 1Password\" means it's good; \"DIFFERENT\" means delete it (op item delete $id --vault \"$OP_VAULT\") and rerun"
  cmp -s "$BACKUP_TMP" "$METADATA" \
    || die "item $id doesn't match $METADATA. Delete it (op item delete $id --vault \"$OP_VAULT\") and run just backup-metadata again"
  ok "backed up to 1Password ($OP_VAULT / $OP_ITEM)"
  next "Jay and Benny each run: just fetch-metadata"
}

# The app config check for a second person: their own key, the shape, and the quorum key.
cmd_verify_config() {
  local me
  FAILED=0
  me=$(grep -A2 '^\[\[yubikeys\]\]' ~/.config/turnkey/tvc.config.toml | sed -n 's/^public_key = "\(.*\)"/\1/p' | head -1)
  jq -e --arg k "$me" 'any(.manifestSetParams.newOperators[]; .publicKey == $k)' "$APP_CFG" >/dev/null && ok "your YubiKey is in the manifest set" || bad "your YubiKey is NOT in the manifest set"
  jq -e --arg k "$me" 'any(.shareSetParams.newOperators[]; .publicKey == $k)' "$APP_CFG" >/dev/null && ok "your YubiKey is in the share set" || bad "your YubiKey is NOT in the share set"
  jq -e '(.manifestSetParams.newOperators | length) == 3 and .manifestSetParams.threshold == 2 and .shareSetParams.threshold == 2 and .manifestSetParams.newOperators == .shareSetParams.newOperators' "$APP_CFG" >/dev/null \
    && ok "3 operators, 2-of-3, same set for approving and holding shares" || bad "operator sets or thresholds are wrong"
  jq -e '.dangerousEnableDebugModeDeployments == false and .enableEgress == false' "$APP_CFG" >/dev/null && ok "debug and egress off" || bad "debug or egress is on"
  if [ -f "$METADATA" ]; then
    [ "$(jq -r .quorumKeyPublic "$METADATA")" = "$(jq -r .quorumPublicKey "$APP_CFG")" ] && ok "quorum key matches your metadata copy" || bad "quorum key does NOT match $METADATA"
    jq -e --arg k "$me" 'any(.shares[]; .operatorPublicKey == $k)' "$METADATA" >/dev/null && ok "the metadata holds a share for you" || bad "no share for you in $METADATA"
  else
    echo "  (no $METADATA yet; run just fetch-metadata to check the quorum key too)"
  fi
  [ "$FAILED" = 0 ] || die "don't use this config"
}

cmd_enclave_key() {
  local k; k=$(jq -r .quorumPublicKey "$APP_CFG")
  echo "ENCLAVE_X=0x${k:132:64}"
  echo "ENCLAVE_Y=0x${k:196:64}"
}

c=${1:-next}; shift || true
case "$c" in
  next|check|approve|provision|live|release|verify-config|backup-metadata|fetch-metadata|enclave-key|set-funding-key|set-oracle-key|set-verifier|set-image)
    "cmd_${c//-/_}" "$@" ;;
  *) die "unknown command $c" ;;
esac
