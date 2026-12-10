# adapters/api.py
from fastapi import FastAPI, HTTPException, Header, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from typing import Dict, Any, Optional, List
import sys
import os
import time

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.decoder import decode_eip712_permit
from core.firewall import evaluate_intent

app = FastAPI(title="Cera Security API")

# --- Security Configuration ---
CERA_API_KEY = os.getenv("CERA_API_KEY", "cera-secret-key-2026")

# Rate Limiting
RATE_LIMIT_REQUESTS = 10
RATE_LIMIT_WINDOW = 60
request_history: Dict[str, List[float]] = {}

class SignaturePayload(BaseModel):
    typed_data: Dict[str, Any]
    signature: Optional[str] = None

def get_client_identifier(request: Request) -> str:
    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        return forwarded_for.split(",")[0].strip()
    if request.client and request.client.host:
        return request.client.host
    return "unknown-client"

def check_rate_limit(client_id: str) -> None:
    current_time = time.time()
    recent_requests = [
        t for t in request_history.get(client_id, [])
        if current_time - t < RATE_LIMIT_WINDOW
    ]
    if len(recent_requests) >= RATE_LIMIT_REQUESTS:
        raise HTTPException(
            status_code=429,
            detail="Too Many Requests. Please wait a minute."
        )
    recent_requests.append(current_time)
    request_history[client_id] = recent_requests

@app.get("/")
def read_root():
    return {"status": "Cera is running", "security": "active", "ui": "/ui"}

@app.get("/ui", response_class=HTMLResponse)
def playground_ui():
    return """<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Cera — Intent Firewall Playground</title>
  <script src="https://cdn.ethers.io/lib/ethers-5.7.2.umd.min.js" type="application/javascript"></script>
  <style>
    * { box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; }
    body { margin: 0; background: #0b0f17; color: #e5e7eb; padding: 24px; }
    .container { max-width: 900px; margin: 0 auto; }
    .card { background: #131a26; border: 1px solid #243044; border-radius: 14px; padding: 20px; margin-bottom: 18px; }
    h1 { margin: 0 0 6px; font-size: 24px; color: #f9fafb; }
    .sub { color: #9ca3af; font-size: 14px; margin-bottom: 16px; }
    label { display: block; font-size: 13px; color: #cbd5e1; margin-bottom: 6px; font-weight: 600; }
    input, textarea {
      width: 100%; background: #0b0f17; color: #f3f4f6;
      border: 1px solid #2b3950; border-radius: 10px; padding: 10px 12px;
      font-size: 13px; direction: ltr; text-align: left;
    }
    textarea { min-height: 210px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    .row { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 12px; }
    button {
      border: none; border-radius: 10px; padding: 10px 16px;
      font-weight: 700; cursor: pointer; font-size: 13px;
    }
    .btn-primary { background: #2563eb; color: #fff; }
    .btn-secondary { background: #1f2937; color: #e5e7eb; border: 1px solid #374151; }
    .verdict {
      display: none; border-radius: 12px; padding: 16px; margin-top: 14px;
      border: 1px solid transparent;
    }
    .allow { background: rgba(16, 185, 129, 0.12); border-color: #10b981; color: #a7f3d0; }
    .block { background: rgba(239, 68, 68, 0.12); border-color: #ef4444; color: #fecaca; }
    .badge { display: inline-block; padding: 4px 10px; border-radius: 999px; font-weight: 800; font-size: 12px; margin-bottom: 8px; }
    .allow .badge { background: #10b981; color: #06281e; }
    .block .badge { background: #ef4444; color: #fff; }
    pre { direction: ltr; text-align: left; overflow-x: auto; font-size: 12px; margin: 10px 0 0; }
  </style>
</head>
<body>
  <div class="container">
    <div class="card">
      <h1>🛡 Cera Intent Firewall</h1>
      <div class="sub">Paste or load an EIP-712 payload to inspect (Fail-Closed)</div>

      <label for="apiKey">X-API-Key (Demo Key: cera-secret-key-2026)</label>
      <input id="apiKey" type="password" placeholder="Enter your API Key" value="cera-secret-key-2026" />

      <div class="row">
        <button type="button" class="btn-secondary" onclick="loadSample('safe')">Load Safe Example</button>
        <button type="button" class="btn-secondary" onclick="loadSample('tampered')">Load Malicious Example</button>
      </div>

      <div style="margin-top: 14px;">
        <label for="typedData">EIP-712 Typed Data (JSON)</label>
        <textarea id="typedData"></textarea>
      </div>

      <div style="margin-top: 14px;">
        <label for="signature">Signature (0x...)</label>
        <input id="signature" type="text" placeholder="0x..." />
      </div>

      <div class="row">
        <button type="button" class="btn-primary" onclick="runScan()">Inspect Signature (/scan)</button>
      </div>

      <div id="resultBox" class="verdict">
        <div id="verdictBadge" class="badge"></div>
        <div id="verdictReason"></div>
        <pre id="rawJson"></pre>
      </div>
    </div>
  </div>

  <script>
    // Hardhat Account #0 for demo
    const DEMO_PRIVATE_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    let DEMO_WALLET = null;

    async function loadSample(mode) {
      document.getElementById("resultBox").style.display = "none";

      if (!window.ethers) {
        alert("ethers.js failed to load. Please refresh the page.");
        return;
      }

      if (!DEMO_WALLET) {
        DEMO_WALLET = new ethers.Wallet(DEMO_PRIVATE_KEY);
      }

      const domain = {
        name: "USD Coin",
        version: "2",
        chainId: 1,
        verifyingContract: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
      };

      const typesForSigning = {
        Permit: [
          { name: "owner", type: "address" },
          { name: "spender", type: "address" },
          { name: "value", type: "uint256" },
          { name: "nonce", type: "uint256" },
          { name: "deadline", type: "uint256" }
        ]
      };

      const typesForPayload = {
        EIP712Domain: [
          { name: "name", type: "string" },
          { name: "version", type: "string" },
          { name: "chainId", type: "uint256" },
          { name: "verifyingContract", type: "address" }
        ],
        ...typesForSigning
      };

      let spender = "0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D"; // Uniswap (Whitelisted)
      let value = "50000000"; // 50 USDC
      let deadline = Math.floor(Date.now() / 1000) + 3600; // 1 hour

      if (mode === "tampered") {
        spender = "0x999999cf1046e68e36E1aA2E0E07105eDDD1f08E"; // Hacker
        value = "115792089237316195423570985008687907853269984665640564039457584007913129639935"; // MAX_UINT
        deadline = Math.floor(Date.now() / 1000) + 99999999; // Far future
      }

      const message = {
        owner: DEMO_WALLET.address,
        spender: spender,
        value: value,
        nonce: 1,
        deadline: deadline
      };

      const typedDataForUI = {
        types: typesForPayload,
        primaryType: "Permit",
        domain: domain,
        message: message
      };

      document.getElementById("typedData").value = JSON.stringify(typedDataForUI, null, 2);
      
      // توليد توقيع حقيقي للبيانات (سواء الآمنة أو الخبيثة)
      const signature = await DEMO_WALLET._signTypedData(domain, typesForSigning, message);
      document.getElementById("signature").value = signature;
    }

    async function runScan() {
      const box = document.getElementById("resultBox");
      const badge = document.getElementById("verdictBadge");
      const reasonEl = document.getElementById("verdictReason");
      const rawEl = document.getElementById("rawJson");
      const apiKey = document.getElementById("apiKey").value.trim();
      const sig = document.getElementById("signature").value.trim() || null;

      box.style.display = "block";
      box.className = "verdict block";
      badge.textContent = "CHECKING";
      reasonEl.textContent = "Inspecting...";
      rawEl.textContent = "";

      try {
        const parsed = JSON.parse(document.getElementById("typedData").value);
        const res = await fetch("/scan", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-API-Key": apiKey
          },
          body: JSON.stringify({ typed_data: parsed, signature: sig })
        });
        const json = await res.json();
        const verdict = json?.security_verdict?.verdict || "BLOCK";
        const reason = json?.security_verdict?.reason || json?.detail || "Blocked by policy or API";

        if (res.ok && verdict === "ALLOW") {
          box.className = "verdict allow";
          badge.textContent = "ALLOW";
        } else {
          box.className = "verdict block";
          badge.textContent = "BLOCK";
        }
        reasonEl.textContent = reason;
        rawEl.textContent = JSON.stringify(json, null, 2);
      } catch (err) {
        box.className = "verdict block";
        badge.textContent = "BLOCK";
        reasonEl.textContent = "Fail-Closed Error: " + err.message;
      }
    }

    // Load safe example on page load
    window.onload = () => loadSample('safe');
  </script>
</body>
</html>"""

@app.post("/scan")
def scan_signature(
    request: Request,
    payload: SignaturePayload,
    x_api_key: Optional[str] = Header(None, alias="X-API-Key")
):
    if not x_api_key or x_api_key != CERA_API_KEY:
        raise HTTPException(status_code=403, detail="Forbidden: Invalid or missing API Key.")

    client_id = get_client_identifier(request)
    check_rate_limit(client_id)

    try:
        decoded = decode_eip712_permit(payload.typed_data, signature=payload.signature)
        verdict = evaluate_intent(decoded)
        return {"decoded_data": decoded, "security_verdict": verdict}
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Blocked (Fail-Closed): {str(e)}")