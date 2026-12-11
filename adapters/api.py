from fastapi import FastAPI, HTTPException, Header, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from typing import Dict, Any, Optional, List
import sys
import os
import time
import logging
import secrets
import json
import uuid

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.decoder import decode_eip712_permit
from core.firewall import evaluate_intent
from core.attestor import generate_attestation

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("cera")

app = FastAPI(title="Cera Security API")

CERA_API_KEY = os.getenv("CERA_API_KEY")
if not CERA_API_KEY:
    raise RuntimeError("CERA_API_KEY is required.")

RATE_LIMIT_REQUESTS = 10
RATE_LIMIT_WINDOW = 60
request_history: Dict[str, List[float]] = {}
_MAX_PAYLOAD_BYTES = 65_536

class SignaturePayload(BaseModel):
    typed_data: Dict[str, Any]
    signature: Optional[str] = None

def get_client_identifier(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        parts = [p.strip() for p in xff.split(",") if p.strip()]
        if parts:
            return parts[-1]
    if request.client and request.client.host:
        return request.client.host
    return "unknown-client"

def check_rate_limit(client_id: str) -> None:
    current_time = time.time()
    recent_requests = [t for t in request_history.get(client_id, []) if current_time - t < RATE_LIMIT_WINDOW]
    if len(recent_requests) >= RATE_LIMIT_REQUESTS:
        raise HTTPException(status_code=429, detail="Too Many Requests.")
    recent_requests.append(current_time)
    request_history[client_id] = recent_requests

@app.get("/healthz")
def health_check():
    return {"status": "healthy"}

@app.get("/")
def read_root():
    return {
        "status": "Cera is running", 
        "product": "Permit Firewall for AI Agents (Advisory Validator)", 
        "ui": "/ui", 
        "supported": ["EOA only"], 
        "unsupported": ["EIP-1271 (Safe/AA) - planned for v2.2"]
    }

@app.get("/ui", response_class=HTMLResponse)
def playground_ui():
    return """<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Cera - Permit Firewall</title>
  <script>
    (function loadEthersWithFallback() {
      const cdns = ["https://cdn.jsdelivr.net/npm/ethers@5.7.2/dist/ethers.umd.min.js","https://unpkg.com/ethers@5.7.2/dist/ethers.umd.min.js"];
      let idx = 0;
      function tryNext() {
        if (window.ethers || idx >= cdns.length) return;
        const s = document.createElement("script"); s.src = cdns[idx++]; s.async = true;
        s.onload = () => { if (typeof window.onEthersReady === "function") window.onEthersReady(); };
        s.onerror = tryNext; document.head.appendChild(s);
      } tryNext();
    })();
  </script>
  <style>
    * { box-sizing: border-box; font-family: system-ui, sans-serif; }
    body { margin: 0; background: #0b0f17; color: #e5e7eb; padding: 24px; }
    .container { max-width: 900px; margin: 0 auto; }
    .card { background: #131a26; border: 1px solid #243044; border-radius: 14px; padding: 20px; margin-bottom: 18px; }
    h1 { margin: 0 0 6px; font-size: 24px; color: #f9fafb; }
    .sub { color: #9ca3af; font-size: 14px; margin-bottom: 16px; }
    .warning { background: rgba(239, 68, 68, 0.2); color: #fca5a5; padding: 10px; border-radius: 8px; margin-bottom: 16px; font-weight: bold; }
    label { display: block; font-size: 13px; color: #cbd5e1; margin-bottom: 6px; font-weight: 600; }
    input, textarea { width: 100%; background: #0b0f17; color: #f3f4f6; border: 1px solid #2b3950; border-radius: 10px; padding: 10px 12px; font-size: 13px; }
    textarea { min-height: 210px; font-family: monospace; }
    .row { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 12px; }
    button { border: none; border-radius: 10px; padding: 10px 16px; font-weight: 700; cursor: pointer; font-size: 13px; }
    .btn-primary { background: #2563eb; color: #fff; }
    .btn-secondary { background: #1f2937; color: #e5e7eb; border: 1px solid #374151; }
    .verdict { display: none; border-radius: 12px; padding: 16px; margin-top: 14px; border: 1px solid transparent; }
    .allow { background: rgba(16, 185, 129, 0.12); border-color: #10b981; color: #a7f3d0; }
    .block { background: rgba(239, 68, 68, 0.12); border-color: #ef4444; color: #fecaca; }
    .badge { display: inline-block; padding: 4px 10px; border-radius: 999px; font-weight: 800; font-size: 12px; margin-bottom: 8px; }
    .allow .badge { background: #10b981; color: #06281e; }
    .block .badge { background: #ef4444; color: #fff; }
    pre { overflow-x: auto; font-size: 12px; margin: 10px 0 0; }
  </style>
</head>
<body>
  <div class="container">
    <div class="card">
      <h1>🛡 Cera - Permit Firewall</h1>
      <div class="warning">⚠️ DEMO ONLY: This playground uses a public test key. NEVER send real funds. EIP-1271 is not supported yet.</div>
      <label for="apiKey">X-API-Key</label>
      <input id="apiKey" type="password" placeholder="Enter your API Key" value="" />
      <div class="row">
        <button class="btn-secondary" onclick="loadSample('safe')">Load Safe Example</button>
        <button class="btn-secondary" onclick="loadSample('tampered')">Load Malicious Example</button>
      </div>
      <div style="margin-top: 14px;">
        <label for="typedData">EIP-712 Typed Data (JSON)</label>
        <textarea id="typedData"></textarea>
      </div>
      <div style="margin-top: 14px;">
        <label for="signature">Signature</label>
        <input id="signature" type="text" placeholder="0x..." />
      </div>
      <div class="row">
        <button class="btn-primary" onclick="runScan()">Inspect Signature (/scan)</button>
      </div>
      <div id="resultBox" class="verdict">
        <div id="verdictBadge" class="badge"></div>
        <div id="verdictReason"></div>
        <pre id="rawJson"></pre>
      </div>
    </div>
  </div>
  <script>
    const DEMO_PRIVATE_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    let DEMO_WALLET = null;
    const domain = { name: "USD Coin", version: "2", chainId: 1, verifyingContract: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48" };
    const typesForSigning = { Permit: [{ name: "owner", type: "address" }, { name: "spender", type: "address" }, { name: "value", type: "uint256" }, { name: "nonce", type: "uint256" }, { name: "deadline", type: "uint256" }] };
    const typesForPayload = { EIP712Domain: [{ name: "name", type: "string" }, { name: "version", type: "string" }, { name: "chainId", type: "uint256" }, { name: "verifyingContract", type: "address" }], ...typesForSigning };

    async function loadSample(mode) {
      document.getElementById("resultBox").style.display = "none";
      let spender = "0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D", value = "50000000", deadline = Math.floor(Date.now() / 1000) + 3600;
      if (mode === "tampered") { spender = "0x999999cf1046e68e36E1aA2E0E07105eDDD1f08E"; value = "115792089237316195423570985008687907853269984665640564039457584007913129639935"; deadline = Math.floor(Date.now() / 1000) + 99999999; }
      const ownerAddr = window.ethers ? (DEMO_WALLET || (DEMO_WALLET = new ethers.Wallet(DEMO_PRIVATE_KEY))).address : "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
      const message = { owner: ownerAddr, spender, value, nonce: 1, deadline };
      document.getElementById("typedData").value = JSON.stringify({ types: typesForPayload, primaryType: "Permit", domain, message }, null, 2);
      document.getElementById("signature").value = (window.ethers && DEMO_WALLET) ? await DEMO_WALLET._signTypedData(domain, typesForSigning, message) : "0x";
    }
    window.onEthersReady = () => { DEMO_WALLET = new ethers.Wallet(DEMO_PRIVATE_KEY); loadSample("safe"); };
    async function runScan() {
      const box = document.getElementById("resultBox"), badge = document.getElementById("verdictBadge"), reasonEl = document.getElementById("verdictReason"), rawEl = document.getElementById("rawJson");
      const apiKey = document.getElementById("apiKey").value.trim(), sig = document.getElementById("signature").value.trim() || null;
      box.style.display = "block"; box.className = "verdict block"; badge.textContent = "CHECKING"; reasonEl.textContent = "Inspecting..."; rawEl.textContent = "";
      try {
        const parsed = JSON.parse(document.getElementById("typedData").value);
        const res = await fetch("/scan", { method: "POST", headers: { "Content-Type": "application/json", "X-API-Key": apiKey }, body: JSON.stringify({ typed_data: parsed, signature: sig }) });
        const json = await res.json();
        const verdict = json?.security_verdict?.verdict || "BLOCK", reason = json?.security_verdict?.reason || json?.detail || "Blocked by policy";
        box.className = (res.ok && verdict === "ALLOW") ? "verdict allow" : "verdict block";
        badge.textContent = (res.ok && verdict === "ALLOW") ? "ALLOW" : "BLOCK";
        reasonEl.textContent = reason; rawEl.textContent = JSON.stringify(json, null, 2);
      } catch (err) { box.className = "verdict block"; badge.textContent = "BLOCK"; reasonEl.textContent = "Fail-Closed Error: " + err.message; }
    }
    window.onload = () => loadSample("safe");
  </script>
</body>
</html>"""

@app.post("/scan")
def scan_signature(request: Request, payload: SignaturePayload, x_api_key: Optional[str] = Header(None, alias="X-API-Key")):
    req_id = str(uuid.uuid4())
    
    if not x_api_key or not secrets.compare_digest(x_api_key, CERA_API_KEY):
        logger.warning(f"[{req_id}] Unauthorized attempt.")
        raise HTTPException(status_code=403, detail="Forbidden.")
        
    client_id = get_client_identifier(request)
    check_rate_limit(client_id)
    
    if len(json.dumps(payload.typed_data)) > _MAX_PAYLOAD_BYTES:
        logger.warning(f"[{req_id}] Payload too large.")
        raise HTTPException(status_code=413, detail="Payload too large.")
        
    try:
        decoded = decode_eip712_permit(payload.typed_data, signature=payload.signature)
        verdict = evaluate_intent(decoded)
        response_data = {"decoded_data": decoded, "security_verdict": verdict}
        
        if verdict["verdict"] == "ALLOW":
            attestation = generate_attestation(decoded, verdict["verdict"])
            if not attestation.get("attested"):
                logger.error(f"[{req_id}] Attestation failed: {attestation.get('reason')}")
                return {"decoded_data": decoded, "security_verdict": {"verdict": "BLOCK", "reason": "Attestation generation failed."}}
            response_data["attestation"] = attestation
            
        logger.info(f"[{req_id}] Verdict: {verdict['verdict']}")
        return response_data
        
    except Exception as e:
        logger.error(f"[{req_id}] Internal Error: {str(e)}", exc_info=True)
        raise HTTPException(status_code=400, detail=f"Blocked. Reference: {req_id}")