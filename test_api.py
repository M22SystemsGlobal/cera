# test_api.py
import urllib.request
import json
import time
from eth_account import Account
from eth_account.messages import encode_typed_data

url = "http://127.0.0.1:8000/scan"
current_time = int(time.time())

TEST_PRIVATE_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
TEST_OWNER = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"

def sign_payload(typed_data):
    encoded_data = encode_typed_data(full_message=typed_data)
    signed_message = Account.sign_message(encoded_data, private_key=TEST_PRIVATE_KEY)
    return signed_message.signature.hex()

def send_request(payload, test_name):
    print(f"\n[{test_name}] Sending request to Cera API...")
    data = json.dumps(payload).encode('utf-8')
    req = urllib.request.Request(url, data=data, headers={'Content-Type': 'application/json'}, method='POST')
    try:
        with urllib.request.urlopen(req) as response:
            result = json.loads(response.read().decode())
            verdict = result.get("security_verdict", {})
            print(f"Verdict: {verdict.get('verdict')}")
            print(f"Reason: {verdict.get('reason')}")
    except Exception as e:
        print(f"Error: {e}")

# ==========================================
# 1. SAFE TEST (Should be ALLOW)
# ==========================================
safe_typed_data = {
  "domain": {"name": "USD Coin", "version": "2", "chainId": 8453, "verifyingContract": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"},
  "primaryType": "Permit",
  "types": {
    "EIP712Domain": [{"name": "name", "type": "string"}, {"name": "version", "type": "string"}, {"name": "chainId", "type": "uint256"}, {"name": "verifyingContract", "type": "address"}],
    "Permit": [{"name": "owner", "type": "address"}, {"name": "spender", "type": "address"}, {"name": "value", "type": "uint256"}, {"name": "nonce", "type": "uint256"}, {"name": "deadline", "type": "uint256"}]
  },
  "message": {
    "owner": TEST_OWNER,
    "spender": "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD",
    "value": "50000000",
    "nonce": 5,
    "deadline": current_time + 3600
  }
}
safe_signature = sign_payload(safe_typed_data)
safe_payload = {"typed_data": safe_typed_data, "signature": safe_signature}

# ==========================================
# 2. TAMPERED TEST (Should be BLOCK)
# ==========================================
# نأخذ الرسالة الآمنة، ونغير المبلغ بعد توقيعها (محاكاة هجوم)
tampered_typed_data = json.loads(json.dumps(safe_typed_data))
tampered_typed_data["message"]["value"] = "999999999" # تغيير المبلغ
tampered_payload = {"typed_data": tampered_typed_data, "signature": safe_signature}

# ==========================================
# 3. MALICIOUS TEST (Should be BLOCK)
# ==========================================
malicious_typed_data = json.loads(json.dumps(safe_typed_data))
malicious_typed_data["message"]["value"] = "115792089237316195423570985008687907853269984665640564039457584007913129639935" # MAX
malicious_typed_data["message"]["spender"] = "0x999999cf1046e68e36E1aA2E0E07105eDDD1f08E" # Hacker
malicious_typed_data["message"]["deadline"] = current_time + 99999999 # Years
malicious_signature = sign_payload(malicious_typed_data)
malicious_payload = {"typed_data": malicious_typed_data, "signature": malicious_signature}

if __name__ == "__main__":
    send_request(safe_payload, "1. SAFE TEST (Valid Signature)")
    send_request(tampered_payload, "2. TAMPERED TEST (Modified Data)")
    send_request(malicious_payload, "3. MALICIOUS TEST (Unlimited & Unknown Spender)")