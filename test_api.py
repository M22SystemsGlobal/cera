# test_api.py
import urllib.request
import json
import time
from eth_account import Account
from eth_account.messages import encode_typed_data

# ضع رابط Render الخاص بك هنا
url = "https://cera-wfd5.onrender.com/scan"
current_time = int(time.time())

TEST_PRIVATE_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
TEST_OWNER = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"

# يجب أن يطابق هذا المفتاح القيمة التي ستضعها في Render
API_KEY = "cera-secret-key-2026"

def sign_payload(typed_data):
    encoded_data = encode_typed_data(full_message=typed_data)
    signed_message = Account.sign_message(encoded_data, private_key=TEST_PRIVATE_KEY)
    return signed_message.signature.hex()

def send_request(payload, test_name):
    print(f"\n[{test_name}] Sending request to Cera API...")
    data = json.dumps(payload).encode('utf-8')
    
    # إضافة المفتاح إلى الترويسات (Headers)
    req = urllib.request.Request(
        url, 
        data=data, 
        headers={
            'Content-Type': 'application/json',
            'X-API-Key': API_KEY
        }, 
        method='POST'
    )
    
    try:
        with urllib.request.urlopen(req) as response:
            result = json.loads(response.read().decode())
            verdict = result.get("security_verdict", {})
            print(f"Verdict: {verdict.get('verdict')}")
            print(f"Reason: {verdict.get('reason')}")
    except urllib.error.HTTPError as e:
        print(f"HTTP Error: {e.code} - {e.reason}")
        print(f"Details: {e.read().decode()}")
    except Exception as e:
        print(f"Error: {e}")

# ==========================================
# 1. SAFE TEST (Mainnet USDC Contract)
# ==========================================
safe_typed_data = {
  "domain": {"name": "USD Coin", "version": "2", "chainId": 1, "verifyingContract": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"},
  "primaryType": "Permit",
  "types": {
    "EIP712Domain": [{"name": "name", "type": "string"}, {"name": "version", "type": "string"}, {"name": "chainId", "type": "uint256"}, {"name": "verifyingContract", "type": "address"}],
    "Permit": [{"name": "owner", "type": "address"}, {"name": "spender", "type": "address"}, {"name": "value", "type": "uint256"}, {"name": "nonce", "type": "uint256"}, {"name": "deadline", "type": "uint256"}]
  },
  "message": {
    "owner": TEST_OWNER,
    "spender": "0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D",
    "value": "50000000",
    "nonce": 1,
    "deadline": current_time + 3600
  }
}
safe_signature = sign_payload(safe_typed_data)
safe_payload = {"typed_data": safe_typed_data, "signature": safe_signature}

# ==========================================
# 2. TAMPERED TEST (Should be BLOCK)
# ==========================================
tampered_typed_data = json.loads(json.dumps(safe_typed_data))
tampered_typed_data["message"]["value"] = "999999999"
tampered_payload = {"typed_data": tampered_typed_data, "signature": safe_signature}

if __name__ == "__main__":
    send_request(safe_payload, "1. SAFE TEST (Valid Signature)")
    send_request(tampered_payload, "2. TAMPERED TEST (Modified Data)")