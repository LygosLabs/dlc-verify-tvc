# Mainnet mint attester. Run `just` first: it reads the live state and prints the next step and who
# runs it. Every recipe logs in to the production org itself and ends by printing what comes next.
# Org, app, operators and the 1Password item are in tvc-configs/mainnet.env.

m := "scripts/mainnet.sh"

[private]
default: next

# Show where the mainnet deployment stands and the one next step
next:
    @{{m}} next

# --- Fill the deploy config (Matt, then a PR reviewed by Jay or Benny) ---

# Fordefi Midnight DLC Signer public_key_compressed, base64 as Fordefi shows it (or hex)
set-funding-key key:
    @{{m}} set-funding-key {{quote(key)}}

# One quarter's oracle key from its CRE keygen ceremony, e.g. just set-oracle-key 2027Q1 <xonly>
set-oracle-key quarter xonly:
    @{{m}} set-oracle-key {{quote(quarter)}} {{quote(xonly)}}

# The Base Verifier contract address, checksummed, from lygos-contracts deployments/production.json
set-verifier address:
    @{{m}} set-verifier {{quote(address)}}

# Image and executable digests from the stagex job summary (the build staging runs)
set-image image exe:
    @{{m}} set-image {{quote(image)}} {{quote(exe)}}

# --- Release (Matt, only if CI didn't create the deployment) ---

# Create a mainnet deployment from the committed deploy config
release:
    @{{m}} release

# --- Approve and provision (two of Matt, Jay, Benny, each with their YubiKey) ---

# Compare a deployment with the reviewed config: ✅ or ❌, nothing to read
check id:
    @{{m}} check {{quote(id)}}

# check, then approve with your YubiKey, then provision your share once two have approved
approve id:
    @{{m}} approve {{quote(id)}}

# Post your share to an approved deployment (approve does this for the second approver)
provision id:
    @{{m}} provision {{quote(id)}}

# Switch traffic to a provisioned deployment and health-check it (also the rollback command)
live id:
    @{{m}} live {{quote(id)}}

# --- Quorum key metadata (the encrypted shares) ---

# Back up ~/lygos-quorum/quorum_key_metadata.json to 1Password (refuses to overwrite a different one)
backup-metadata:
    @{{m}} backup-metadata

# Download the metadata from 1Password to ~/lygos-quorum (every operator needs it to provision)
fetch-metadata:
    @{{m}} fetch-metadata

# --- Checks ---

# Second-person check of the app config against your own YubiKey and the metadata
verify-config:
    @{{m}} verify-config

# ENCLAVE_X / ENCLAVE_Y for the lygos-contracts Verifier
enclave-key:
    @{{m}} enclave-key
