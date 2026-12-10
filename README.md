# 🛡 Cera — Cryptographic Intent Firewall for AI Agents & Web3

**Cera** is a non-custodial, fail-closed security middleware designed to eliminate **Blind Signing** and protect **Autonomous AI Agents (DeFAI)** and smart wallets from malicious off-chain `EIP-712` / `ERC-2612 Permit` signatures.

- **Live API Base URL:** `https://cera-wfd5.onrender.com`
- **Interactive Swagger UI (Try in Browser):** `https://cera-wfd5.onrender.com/docs`

---

## 🚨 The Problem
Autonomous AI agents and Web3 users are increasingly targeted through **Prompt Injection** and deceptive `EIP-712` signature requests. Instead of stealing private keys, attackers trick signers into approving unlimited token allowances (`MAX_UINT256`), long-lived permits, or unverified spenders—draining `USDC`, `USDT`, and wallet balances without an on-chain approval transaction.

## ⚡️ How Cera Works (Hexagonal Architecture)
Cera acts as a deterministic policy and cryptographic verification layer before an intent is accepted or relayed:

1. **Cryptographic Verification (`ECDSA` / `EIP-712`):** Recovers the actual signer via `eth_account` and verifies it matches the declared `owner` in the permit message.
2. **Deterministic Policy Engine:**
   - **Allowance Guard:** Blocks unlimited (`MAX_UINT256`) token approvals.
   - **Deadline Policy:** Rejects stale or overly long-lived permits exceeding 24 hours (`86400s`).
   - **Spender Whitelist:** Allows only explicitly trusted spender contracts.
3. **Fail-Closed Verdict:** Returns a structured `ALLOW` or `BLOCK` verdict with an explicit reason—defaulting to `BLOCK` on any invalid signature, malformed payload, or verification error.

---

## 🚀 Quick Integration (Python Fail-Closed Example)

```python
import requests

CERA_API_URL = "https://cera-wfd5.onrender.com/scan"

payload = {
    "typed_data": {
        # Your EIP-712 Permit JSON payload
    },
    "signature": "0x..."  # 65-byte ECDSA signature
}

try:
    response = requests.post(CERA_API_URL, json=payload, timeout=20)
    response.raise_for_status()
    result = response.json()

    verdict = result.get("security_verdict", {}).get("verdict", "BLOCK")
    reason = result.get("security_verdict", {}).get("reason", "Unknown policy block")

    if verdict != "ALLOW":
        print(f"🛑 Blocked (Fail-Closed): {reason}")
    else:
        print("✅ Verified & Safe to proceed!")

except Exception as exc:
    print(f"🛑 Blocked (Fail-Closed Network/API Error): {exc}")