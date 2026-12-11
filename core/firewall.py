import time

TRUSTED_REGISTRY = {
    1: { # Ethereum Mainnet
        "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48": "USDC",
        "0xdac17f958d2ee523a2206206994597c13d831ec7": "USDT"
    },
    8453: { # Base Mainnet
        "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913": "USDC"
    }
}

def evaluate_intent(decoded_data: dict):
    if decoded_data.get("status") != "SUCCESS":
        return {"verdict": "BLOCK", "reason": "Failed to decode signature."}

    reasons = []

    if not decoded_data.get("is_signature_valid"):
        reasons.append("Invalid cryptographic signature.")

    chain_id = decoded_data.get("chain_id")
    verifying_contract = str(decoded_data.get("verifying_contract", "")).lower()
    
    if chain_id not in TRUSTED_REGISTRY:
        reasons.append(f"Untrusted Chain ID: {chain_id}")
    else:
        if verifying_contract not in TRUSTED_REGISTRY[chain_id]:
            reasons.append(f"Untrusted Contract Address: {verifying_contract}")

    if decoded_data.get("is_unlimited"):
        reasons.append("Unlimited Approval (MAX_UINT256).")

    current_time = int(time.time())
    deadline = decoded_data.get("deadline", 0)
    if deadline < current_time:
        reasons.append("Deadline expired.")
    elif deadline > current_time + 86400:
        reasons.append("Deadline exceeds 24h.")

    trusted_spenders = [
        "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad", # Base Uniswap
        "0x7a250d5630b4cf539739df2c5dacb4c659f2488d"  # Mainnet Uniswap V2
    ]
    if str(decoded_data.get("spender", "")).lower() not in trusted_spenders:
        reasons.append(f"Spender not whitelisted.")

    if reasons:
        return {"verdict": "BLOCK", "reason": " | ".join(reasons)}
    
    return {"verdict": "ALLOW", "reason": "All checks passed. Attestation granted."}