import time

def evaluate_intent(decoded_data: dict):
    if decoded_data.get("status") != "SUCCESS":
        return {"verdict": "BLOCK", "reason": "Failed to decode signature or unsupported type."}

    reasons = []

    # Rule 0: Cryptographic Signature Check (Fail-Closed)
    if not decoded_data.get("is_signature_valid"):
        reasons.append("Cryptographic signature is invalid or missing.")

    # Rule 1: Unlimited Approval
    if decoded_data.get("is_unlimited"):
        reasons.append("Unlimited Approval (MAX_UINT256)")

    # Rule 2: Deadline Check
    current_time = int(time.time())
    deadline = decoded_data.get("deadline", 0)
    
    if deadline < current_time:
        reasons.append("Deadline has already expired.")
    elif deadline > current_time + 86400:
        reasons.append("Deadline exceeds 24 hours from now.")

    # Rule 3: Spender Whitelist
    trusted_spenders = [
        "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad", # Uniswap
    ]
    spender = decoded_data.get("spender")
    if not spender or spender.lower() not in trusted_spenders:
        reasons.append(f"Spender ({spender}) is not in the whitelist.")

    # Final Verdict
    if len(reasons) > 0:
        return {"verdict": "BLOCK", "reason": " | ".join(reasons)}
    
    return {"verdict": "ALLOW", "reason": "Signature is cryptographically verified and safe."}