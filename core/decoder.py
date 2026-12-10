from eth_account.messages import encode_typed_data
from eth_account import Account
from hexbytes import HexBytes

def decode_eip712_permit(typed_data: dict, signature: str = None):
    try:
        domain = typed_data.get("domain", {})
        message = typed_data.get("message", {})
        
        if typed_data.get("primaryType") != "Permit":
            return {"error": "Not a Permit type", "status": "REJECT_UNKNOWN_TYPE"}

        owner = message.get("owner")
        spender = message.get("spender")
        raw_value = int(message.get("value", 0))
        deadline = int(message.get("deadline", 0))
        
        is_signature_valid = False
        if signature:
            try:
                if not signature.startswith("0x"):
                    signature = "0x" + signature

                encoded_data = encode_typed_data(full_message=typed_data)
                recovered_address = Account.recover_message(encoded_data, signature=HexBytes(signature))
                
                print(f"DEBUG - Recovered: {recovered_address} | Expected Owner: {owner}")
                
                if recovered_address.lower() == owner.lower():
                    is_signature_valid = True
            except Exception as e:
                print(f"DEBUG - Signature Error: {e}")
                return {"status": "REJECT_ERROR", "error": f"Signature verification failed: {str(e)}"}
        
        decimals = 6 if domain.get("name") == "USD Coin" else 18
        real_value = raw_value / (10 ** decimals)
        
        MAX_UINT256 = 115792089237316195423570985008687907853269984665640564039457584007913129639935
        is_unlimited = raw_value >= MAX_UINT256

        return {
            "status": "SUCCESS",
            "domain_name": domain.get("name", "Unknown"),
            "chain_id": domain.get("chainId", "Unknown"),
            "owner": owner,
            "spender": spender,
            "raw_value": raw_value,
            "real_value": real_value,
            "deadline": deadline,
            "is_unlimited": is_unlimited,
            "is_signature_valid": is_signature_valid
        }

    except Exception as e:
        return {"status": "REJECT_ERROR", "error": str(e)}