from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Dict, Any, Optional
import sys
import os

# تأمين مسار الاستيراد للمجلد الرئيسي
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.decoder import decode_eip712_permit
from core.firewall import evaluate_intent

app = FastAPI(title="Cera Security API")

class SignaturePayload(BaseModel):
    typed_data: Dict[str, Any]
    signature: Optional[str] = None

@app.get("/")
def read_root():
    return {"status": "Cera is running"}

@app.post("/scan")
def scan_signature(payload: SignaturePayload):
    try:
        # تمرير التوقيع إلى العقل المدبر
        decoded = decode_eip712_permit(payload.typed_data, signature=payload.signature)
        # اتخاذ القرار
        verdict = evaluate_intent(decoded)
        return {"decoded_data": decoded, "security_verdict": verdict}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))