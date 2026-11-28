#!/usr/bin/env bash
# Roll one mint attester environment forward to a freshly built image.
#
#   scripts/tvc-release.sh <env> <image url with @sha256 digest> <executable sha256>
#
# Reads tvc-configs/release.mint-attester.<env>.json. The deploy config named there is a template:
# its image and executable digest are overridden here and never committed back. Dev environments
# (autoLive: true) are approved and provisioned by the hosted operators listed in the release file
# and switched live; production stops after `deploy create` so YubiKey operators approve by hand.
#
# Auth: TVC_ORG_ID, TVC_API_KEY_PUBLIC, TVC_API_KEY_PRIVATE, or a logged-in ~/.config/turnkey.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/tvc-wait-live.sh"

env_name=${1:?environment}
image=${2:?image url}
exec_digest=${3:?executable digest}

release_cfg="tvc-configs/release.mint-attester.${env_name}.json"
deploy_cfg=$(jq -r '.deployConfig' "${release_cfg}")
auto_live=$(jq -r '.autoLive' "${release_cfg}")
app_id=$(jq -r '.appId' "${deploy_cfg}")
health_url="https://app-${app_id}.app.turnkey.cloud/health"

if grep -q 'REPLACE_WITH' "${deploy_cfg}"; then
  echo "::warning::${deploy_cfg} still has placeholders; nothing deployed for ${env_name}"
  exit 0
fi

# CI auth: the TVC_* secrets become a normal tvc login. Env-var auth alone cannot act as a hosted
# operator, so the config template with the operator list is installed and the env vars are unset.
if [ -n "${TVC_ORG_ID:-}" ]; then
  : "${TVC_API_KEY_PUBLIC:?set with TVC_ORG_ID}" "${TVC_API_KEY_PRIVATE:?set with TVC_ORG_ID}"
  tk_dir="${HOME}/.config/turnkey"
  key_path="${tk_dir}/orgs/ci/api_key.json"
  # Remove the materialized key however the script exits. Secrets are read by jq from the
  # environment, never passed as arguments, so they do not appear in /proc/*/cmdline.
  trap 'rm -f "${key_path}"' EXIT
  (umask 077 && mkdir -p "${tk_dir}/orgs/ci" \
    && jq -n '{public_key: env.TVC_API_KEY_PUBLIC, private_key: env.TVC_API_KEY_PRIVATE, curve: "p256"}' >"${key_path}" \
    && sed -e "s|__API_KEY_PATH__|${key_path}|" -e "s|__ORG_ID__|${TVC_ORG_ID}|" \
         tvc-configs/tvc.config.ci.toml >"${tk_dir}/tvc.config.toml")
  unset TVC_ORG_ID TVC_API_KEY_PUBLIC TVC_API_KEY_PRIVATE
elif [ ! -f "${HOME}/.config/turnkey/tvc.config.toml" ]; then
  echo "::error::no Turnkey credentials: run tvc login, or set TVC_ORG_ID, TVC_API_KEY_PUBLIC and TVC_API_KEY_PRIVATE on the ${env_name} GitHub environment"
  exit 1
fi

# Every call is bounded, and killed if it ignores SIGTERM, so a hung request fails the step instead
# of running out the job's clock. Polling calls inside retry loops get a shorter bound (tvc_poll).
tvc_json() { timeout -k 10 "${TVC_CALL_TIMEOUT:-120}" tvc "$@" --non-interactive --message-format json; }
tvc_poll() { TVC_CALL_TIMEOUT="${TVC_POLL_TIMEOUT:-30}" tvc_json "$@"; }

# Like tvc_json but discards output on success and prints it on failure, so errors reach the log.
tvc_quiet() {
  local out rc=0
  out=$(tvc_json "$@" 2>&1) || rc=$?
  if [ "${rc}" -ne 0 ]; then
    if [ "${rc}" -eq 124 ] || [ "${rc}" -eq 137 ]; then
      echo "tvc $1 $2 timed out after ${TVC_CALL_TIMEOUT:-120}s" >&2
    else
      echo "tvc $1 $2 failed:" >&2
    fi
    [ -z "${out}" ] || echo "${out}" >&2
    return 1
  fi
}

current_live() {
  tvc_poll app list | jq -er --arg id "${app_id}" 'first(.apps[] | select(.id == $id) | .liveDeploymentId // "none")'
}

# Wall-clock budgets. Pre-switch stages are safe to abandon (the previous deployment stays live),
# but once traffic moves the script must keep enough of the job to verify and, if needed, roll
# back and verify again. The switch deadline is derived from the same limits the post-switch path
# uses, so raising a timeout or budget moves the deadline earlier instead of eating the margin.
# RELEASE_JOB_SECONDS must match the release job's timeout-minutes in .github/workflows/stagex.yml.
provision_budget=${TVC_PROVISION_BUDGET:-600}
replicas_budget=${TVC_REPLICAS_BUDGET:-600}
verify_budget=${TVC_VERIFY_BUDGET:-330}
call_max=$(( ${TVC_CALL_TIMEOUT:-120} + 10 ))                   # timeout -k 10
poll_max=$(( ${TVC_POLL_TIMEOUT:-30} + 10 ))
verify_max=$(( verify_budget + 2 * poll_max + 10 + 10 ))       # budget + one attempt's overrun
#            live read  switch      3 rechecks         verify        rollback     verify again
post_switch=$(( poll_max + call_max + 3 * poll_max + 20 + verify_max + call_max + verify_max ))
# 300s covers the job's steps before this script (checkout, tvc install, artifact download).
switch_deadline=${RELEASE_SWITCH_DEADLINE:-$(( ${RELEASE_JOB_SECONDS:-3600} - 300 - post_switch ))}

# The live deployment comes from `app list`, not `app status`: Turnkey answers app status with a 500
# for an app that has never had a deployment, which can't be told apart from a real failure. Any
# failure here stops the release, so a redeploy never mistakes itself for a first deploy and skips
# the rollback and cleanup below.
if ! apps=$(tvc_json app list 2>&1); then
  echo "::error::could not list TVC apps:" >&2
  echo "${apps}" >&2
  exit 1
fi
if ! jq -e --arg id "${app_id}" 'any(.apps[]; .id == $id)' <<<"${apps}" >/dev/null; then
  echo "::error::TVC app ${app_id} not found" >&2
  exit 1
fi
previous=$(jq -r --arg id "${app_id}" '.apps[] | select(.id == $id) | .liveDeploymentId // empty' <<<"${apps}")

# In JSON mode tvc reports errors on stdout, so a failure's output is printed rather than swallowed.
if ! created=$(tvc_json deploy create \
  --config-file "${deploy_cfg}" \
  --pivot-image-url "${image}" \
  --expected-pivot-digest "${exec_digest}"); then
  echo "::error::tvc deploy create failed for ${env_name}:" >&2
  echo "${created}" >&2
  exit 1
fi
deploy_id=$(jq -r '.deploymentId' <<<"${created}")
if ! status=$(tvc_json deploy status --deploy-id "${deploy_id}"); then
  echo "::error::tvc deploy status failed for ${deploy_id}:" >&2
  echo "${status}" >&2
  exit 1
fi
manifest_id=$(jq -r '.manifestId' <<<"${status}")
echo "created deployment ${deploy_id} (manifest ${manifest_id}) on app ${app_id}"

summary() {
  [ -n "${GITHUB_STEP_SUMMARY:-}" ] || return 0
  {
    echo "## ${env_name}: $1"
    echo
    echo "- app \`${app_id}\`"
    echo "- deployment \`${deploy_id}\`"
    echo "- manifest \`${manifest_id}\`"
    echo "- image \`${image}\`"
    echo "- executable \`${exec_digest}\`"
  } >>"${GITHUB_STEP_SUMMARY}"
}

if [ "${auto_live}" != "true" ]; then
  echo "approve with two manifest-set operators, provision, then set live:"
  echo "  tvc deploy approve --deploy-id ${deploy_id} --serial <yubikey serial>"
  echo "  tvc deploy provisioning-details --deploy-id ${deploy_id} --provision-bundle-out provision-bundle.json"
  echo "  tvc keys re-encrypt-local-share --quorum-key-metadata <metadata.json> --provision-bundle provision-bundle.json --serial <yubikey serial> --re-encrypted-out re-encrypted-share.json"
  echo "  tvc deploy post-share --re-encrypted-share re-encrypted-share.json --share-operator-id <share-set operator>"
  echo "  tvc app set-live-deploy --deploy-id ${deploy_id}"
  summary "created, awaiting operator approval"
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    {
      echo "deployment_id=${deploy_id}"
      echo "app_id=${app_id}"
      echo "manifest_id=${manifest_id}"
      echo "image=${image}"
      echo "executable_digest=${exec_digest}"
    } >>"${GITHUB_OUTPUT}"
  fi
  exit 0
fi

for op in $(jq -r '.approvers[]' "${release_cfg}"); do
  tvc_quiet deploy approve --deploy-id "${deploy_id}" --operator-id "${op}" --dangerous-skip-interactive
  echo "approved by ${op}"
done

# The enclave must boot and post its attestation before a share can be provisioned.
for op in $(jq -r '.provisioners[]' "${release_cfg}"); do
  deadline=$((SECONDS + provision_budget))
  for attempt in $(seq 1 30); do
    if tvc_quiet deploy provision --deploy-id "${deploy_id}" --operator-id "${op}" 2>"${TMPDIR:-/tmp}/provision.err"; then
      echo "provisioned by ${op}"
      break
    fi
    if [ "${attempt}" -eq 30 ] || [ "${SECONDS}" -ge "${deadline}" ]; then
      cat "${TMPDIR:-/tmp}/provision.err"
      echo "provisioning by ${op} did not succeed (${attempt} attempts); live deployment ${previous:-none} untouched"
      summary "provisioning failed"
      exit 1
    fi
    sleep 20
  done
done

# Only switch traffic once every replica of the new deployment is up; an unhealthy enclave must
# never become live. The public health endpoint reflects the live deployment, so it is checked
# after the switch and the previous deployment is re-targeted if it fails.
replicas() {
  tvc_poll app status --app-id "${app_id}" \
    | jq -r --arg id "${deploy_id}" '.deployments[] | select(.deploymentId == $id) | "\(.replicas.ready)/\(.replicas.desired)"'
}

# The deploy config pins the replica count; a config without one gets Turnkey's default (three at last check).
want=$(jq -r '.replicas // 3' "${deploy_cfg}")
deadline=$((SECONDS + replicas_budget))
for attempt in $(seq 1 60); do
  ready=$(replicas) || ready=""
  if [ "${ready}" = "${want}/${want}" ]; then
    echo "${deploy_id} replicas ready (${ready})"
    break
  fi
  if [ "${attempt}" -eq 60 ] || [ "${SECONDS}" -ge "${deadline}" ]; then
    echo "${deploy_id} replicas not ready after ${attempt} checks (${ready:-none}); live deployment ${previous:-none} untouched"
    summary "replicas not ready"
    exit 1
  fi
  sleep 10
done

if [ "${SECONDS}" -ge "${switch_deadline}" ]; then
  echo "::error::${SECONDS}s elapsed, past the ${switch_deadline}s switch deadline; not switching traffic so verification and rollback fit in the job. Live deployment ${previous:-none} untouched"
  summary "not switched: ran past the switch deadline"
  exit 1
fi

# Turnkey makes an app's first deployment live by itself, and refuses to set it live again.
live=$(current_live) || live=""
if [ "${live}" != "${deploy_id}" ]; then
  if ! tvc_quiet app set-live-deploy --deploy-id "${deploy_id}"; then
    # A timed-out or failed call may land server-side after it returns, so sample a few times
    # before giving up. A request that lands even later can't be seen from here, so the error
    # says how to undo it rather than promising the previous deployment is untouched.
    for check in 1 2 3; do
      live=$(current_live) || live=""
      [ "${live}" != "${deploy_id}" ] || break
      [ "${check}" -eq 3 ] || sleep 10
    done
    if [ -n "${live}" ] && [ "${live}" != "${deploy_id}" ]; then
      if [ -n "${previous}" ]; then
        restore="restore with tvc app set-live-deploy --deploy-id ${previous}"
      else
        restore="there is no previous deployment to restore"
      fi
      echo "::error::set-live-deploy for ${deploy_id} failed and Turnkey still reported ${live} live after 3 checks over 20s. If the request lands later, ${deploy_id} goes live unverified: check tvc app list; ${restore}"
      summary "failed to switch traffic"
      exit 1
    fi
    echo "set-live-deploy for ${deploy_id} reported failure, but the live deployment is ${live:-unknown}; verifying and rolling back if needed"
  else
    echo "live deployment set to ${deploy_id}"
  fi
else
  echo "${deploy_id} is already the live deployment"
fi

if ! TVC_CALL_TIMEOUT="${TVC_POLL_TIMEOUT:-30}" wait_for_live_deployment "${app_id}" "${deploy_id}" "${health_url}" "${verify_budget}"; then
  echo "${deploy_id} did not become live and healthy within the routing verification window"
  if [ -n "${previous}" ] && [ "${previous}" != "${deploy_id}" ]; then
    # A failed rollback must still reach the summary and exit below, not stop under set -e.
    if ! tvc_quiet app set-live-deploy --deploy-id "${previous}"; then
      live=$(current_live) || live="unknown"
      echo "::error::rollback to ${previous} failed; Turnkey reports live deployment ${live}; manual attention required"
    else
      echo "rollback to ${previous} accepted; ${deploy_id} left for inspection"
      if ! TVC_CALL_TIMEOUT="${TVC_POLL_TIMEOUT:-30}" wait_for_live_deployment "${app_id}" "${previous}" "${health_url}" "${verify_budget}"; then
        echo "::error::rollback health could not be verified; manual attention required"
      fi
    fi
  else
    echo "::warning::no previous deployment to roll back to; ${deploy_id} needs manual attention"
  fi
  summary "failed live routing/health verification"
  exit 1
fi

# The release has succeeded by now, so a failed cleanup is a warning, not a failed job.
if [ -n "${previous}" ] && [ "${previous}" != "${deploy_id}" ]; then
  if tvc_quiet deploy delete --deploy-id "${previous}"; then
    echo "deleted previous deployment ${previous} (restorable with tvc deploy restore)"
  else
    echo "::warning::${deploy_id} is live, but deleting the previous deployment ${previous} failed; delete it by hand with tvc deploy delete --deploy-id ${previous}"
    summary "live (previous deployment ${previous} not deleted)"
    exit 0
  fi
fi
summary "live"
