from eth_account.messages import encode_typed_data
from eth_account import Account
from hexbytes import HexBytes

def decode_eip712_permit(typed_data: dict, signature: str = None):
    try:
        domain = typed_data.get("domain", {})
        message = typed_data.get("message", {})
        
        if typed_data.get("primaryType") != "Permit":
            return {"status": "REJECT_UNKNOWN_TYPE"}

        owner = message.get("owner")
        spender = message.get("spender")
        raw_value = int(message.get("value", 0))
        nonce = int(message.get("nonce", 0))
        deadline = int(message.get("deadline", 0))
        
        is_signature_valid = False
        if signature and owner:
            try:
                sig_bytes = HexBytes(signature if signature.startswith("0x") else "0x" + signature)
                encoded_data = encode_typed_data(full_message=typed_data)
                recovered = Account.recover_message(encoded_data, signature=sig_bytes)
                if recovered.lower() == owner.lower():
                    is_signature_valid = True
            except Exception as e:
                return {"status": "REJECT_ERROR", "error": str(e)}
        
        MAX_UINT256 = 115792089237316195423570985008687907853269984665640564039457584007913129639935

        return {
            "status": "SUCCESS",
            "chain_id": domain.get("chainId"),
            "verifying_contract": domain.get("verifyingContract"),
            "domain_name": domain.get("name"),
            "owner": owner,
            "spender": spender,
            "value": raw_value,
            "nonce": nonce,
            "deadline": deadline,
            "is_unlimited": raw_value >= MAX_UINT256,
            "is_signature_valid": is_signature_valid
        }
    except Exception as e:
        return {"status": "REJECT_ERROR", "error": str(e)}