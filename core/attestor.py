import os
import time
from typing import Dict, Any
from eth_account import Account
from eth_account.messages import encode_defunct
from web3 import Web3

ATTESTOR_PRIVATE_KEY = os.getenv("CERA_ATTESTOR_KEY")
if not ATTESTOR_PRIVATE_KEY:
    raise RuntimeError("CERA_ATTESTOR_KEY is required. Refusing to start without attestor key.")
if not ATTESTOR_PRIVATE_KEY.startswith("0x") or len(ATTESTOR_PRIVATE_KEY) != 66:
    raise RuntimeError("CERA_ATTESTOR_KEY must be a 0x-prefixed 32-byte hex string.")

ATTESTATION_TTL_SECONDS = 60

def generate_attestation(permit_data: Dict[str, Any], verdict: str) -> Dict[str, Any]:
    if verdict != "ALLOW":
        return {"attested": False, "reason": "Attestation is only issued for ALLOW verdicts."}

    account = Account.from_key(ATTESTOR_PRIVATE_KEY)
    issued_at = int(time.time())
    expires_at = issued_at + ATTESTATION_TTL_SECONDS

    try:
        verifying_contract = Web3.to_checksum_address(permit_data["verifying_contract"])
        owner = Web3.to_checksum_address(permit_data["owner"])
        spender = Web3.to_checksum_address(permit_data["spender"])
    except Exception as e:
        return {"attested": False, "reason": f"Invalid address format: {str(e)}"}

    attestation_hash = Web3.solidity_keccak(
        ["string", "uint256", "address", "address", "address", "uint256", "uint256", "uint256", "uint256"],
        [
            "CERA_ATTESTATION_V1",
            int(permit_data.get("chain_id", 0)),
            verifying_contract,
            owner,
            spender,
            int(permit_data["value"]),
            int(permit_data["nonce"]),
            int(permit_data["deadline"]),
            expires_at,
        ],
    )

    signable_message = encode_defunct(primitive=attestation_hash)
    signed = account.sign_message(signable_message)

    return {
        "attested": True,
        "attestor_address": account.address,
        "attestation_hash": "0x" + attestation_hash.hex(),
        "issued_at": issued_at,
        "expires_at": expires_at,
        "attestation_signature": "0x" + signed.signature.hex(),
    }