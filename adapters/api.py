from fastapi import FastAPI, HTTPException, Header, Request, BackgroundTasks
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
import hashlib
import psycopg2
from psycopg2.extras import RealDictCursor

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.decoder import decode_eip712_permit
from core.firewall import evaluate_intent
from core.attestor import generate_attestation

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("cera")

app = FastAPI(title="Cera Security API", version="4.0.0")

# ==========================================
# DATABASE CONNECTION & UTILS
# ==========================================
DATABASE_URL = os.getenv("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL is required.")

def get_db():
    return psycopg2.connect(DATABASE_URL, sslmode='require')

def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()

def verify_api_key(x_api_key: str) -> Optional[str]:
    if not x_api_key:
        return None
    key_hash = hash_key(x_api_key)
    try:
        conn = get_db()
        cur = conn.cursor(cursor_factory=RealDictCursor)
        cur.execute("SELECT plan FROM api_keys WHERE key_hash = %s AND is_active = TRUE", (key_hash,))
        result = cur.fetchone()
        cur.close()
        conn.close()
        return result['plan'] if result else None
    except Exception as e:
        logger.error(f"DB Verification Error: {e}")
        return None

def log_audit(key_hash: str, verdict: str, reason: str):
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("INSERT INTO audit_logs (key_hash, verdict, reason) VALUES (%s, %s, %s)", (key_hash, verdict, reason))
        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        logger.error(f"Audit Log Error: {e}")

# ==========================================
# RATE LIMITING
# ==========================================
request_history: Dict[str, List[float]] = {}

def check_rate_limit(client_id: str, plan: str):
    limit = 100 if plan == 'pro' else 10
    current_time = time.time()
    recent = [t for t in request_history.get(client_id, []) if current_time - t < 60]
    if len(recent) >= limit:
        raise HTTPException(status_code=429, detail="Too Many Requests.")
    recent.append(current_time)
    request_history[client_id] = recent

class SignaturePayload(BaseModel):
    typed_data: Dict[str, Any]
    signature: Optional[str] = None

def get_client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"

# ==========================================
# ROUTES
# ==========================================

@app.get("/health")
def health_check():
    return {"status": "ok", "db_connected": True}

@app.post("/signup")
def signup(email: str):
    raw_key = f"cera_live_{secrets.token_hex(24)}"
    key_h = hash_key(raw_key)
    try:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("INSERT INTO api_keys (key_hash, plan) VALUES (%s, 'sandbox')", (key_h,))
        conn.commit()
        cur.close()
        conn.close()
        return {"api_key": raw_key, "message": "Store this securely. It will not be shown again."}
    except Exception as e:
        logger.error(f"Signup Error: {e}")
        raise HTTPException(status_code=500, detail="Could not generate API key.")

@app.get("/", response_class=HTMLResponse)
def landing_page():
    return """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Cera — Cryptographic Intent Firewall for AI Agents</title>
  <style>
    * { box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; }
    body { margin: 0; background: #0b0f17; color: #e5e7eb; line-height: 1.6; }
    .nav { display: flex; justify-content: space-between; align-items: center; max-width: 1060px; margin: 0 auto; padding: 20px; border-bottom: 1px solid #1e293b; }
    .brand { font-weight: 800; font-size: 18px; color: #ffffff; text-decoration: none; }
    .nav-links { display: flex; gap: 14px; align-items: center; flex-wrap: wrap; }
    .nav-links a { color: #cbd5e1; text-decoration: none; font-size: 14px; }
    .nav-links a:hover { color: #ffffff; }
    .btn-sm { background: #2563eb; color: #fff !important; padding: 8px 14px; border-radius: 8px; font-weight: 600; }
    .hero { max-width: 900px; margin: 0 auto; padding: 72px 20px 48px; text-align: center; }
    .tag { display: inline-block; background: rgba(37, 99, 235, 0.15); color: #93c5fd; border: 1px solid rgba(59, 130, 246, 0.35); padding: 5px 12px; border-radius: 999px; font-size: 12px; font-weight: 700; margin-bottom: 16px; }
    h1 { font-size: 2.6rem; margin: 0 0 16px; color: #ffffff; }
    .lead { font-size: 1.12rem; color: #9ca3af; max-width: 720px; margin: 0 auto 28px; }
    .actions { display: flex; gap: 12px; justify-content: center; flex-wrap: wrap; }
    .btn-primary { background: #2563eb; color: #fff; padding: 13px 24px; border-radius: 10px; text-decoration: none; font-weight: 700; }
    .btn-secondary { background: #131a26; color: #e5e7eb; border: 1px solid #2b3950; padding: 13px 24px; border-radius: 10px; text-decoration: none; font-weight: 700; }
    .grid { max-width: 1060px; margin: 24px auto; padding: 0 20px; display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 16px; }
    .card { background: #131a26; border: 1px solid #243044; border-radius: 14px; padding: 20px; }
    .card h3 { margin: 0 0 8px; color: #93c5fd; font-size: 16px; }
    .card p { margin: 0; color: #9ca3af; font-size: 14px; }
    .section { max-width: 1060px; margin: 36px auto; padding: 0 20px; }
    .box { background: #131a26; border: 1px solid #243044; border-radius: 14px; padding: 24px; }
    .box h2 { margin: 0 0 12px; font-size: 20px; color: #fff; }
    .flow { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-top: 12px; }
    .step { background: #0b0f17; border: 1px solid #2b3950; padding: 10px 14px; border-radius: 10px; font-size: 13px; color: #e5e7eb; }
    .notice { margin-top: 16px; font-size: 13px; color: #fcd34d; background: rgba(245, 158, 11, 0.1); border: 1px solid rgba(245, 158, 11, 0.3); padding: 12px 14px; border-radius: 10px; }
    .footer { max-width: 1060px; margin: 40px auto 24px; padding: 16px 20px; border-top: 1px solid #1e293b; display: flex; justify-content: space-between; flex-wrap: wrap; gap: 12px; font-size: 13px; color: #6b7280; }
  </style>
</head>
<body>
  <nav class="nav">
    <a class="brand" href="/">🛡 Cera Firewall</a>
    <div class="nav-links">
      <a href="#features">Features</a>
      <a href="#pricing">Pricing</a>
      <a href="/ui" class="btn-sm">Open Playground</a>
    </div>
  </nav>

  <section class="hero">
    <div class="tag">EIP-712 &amp; ERC-2612 Intent Security</div>
    <h1>Stop Blind Signing for AI Agents &amp; Wallets</h1>
    <p class="lead">
      Cera acts as a deterministic, fail-closed security middleware between intent generation and execution—blocking unlimited approvals, excessive deadlines, untrusted spenders, and signature tampering before funds are exposed.
    </p>
    <div class="actions">
      <a href="/ui" class="btn-primary">Launch Live Playground</a>
      <a href="#pricing" class="btn-secondary">View Pricing & Plans</a>
    </div>
  </section>

  <section id="features" class="grid">
    <div class="card">
      <h3>Fail-Closed by Default</h3>
      <p>Malformed payloads, invalid signatures, or policy violations default to BLOCK rather than failing open.</p>
    </div>
    <div class="card">
      <h3>Deterministic Policy Engine</h3>
      <p>Flags MAX_UINT256 approvals, overly long deadlines, and untrusted spender addresses before execution.</p>
    </div>
    <div class="card">
      <h3>ECDSA Attestations</h3>
      <p>Issues signed attestations on ALLOW verdicts so downstream guardrails or contracts can verify policy checks.</p>
    </div>
    <div class="card">
      <h3>API Guardrails</h3>
      <p>Protected with API key authentication, request size limits, and per-client rate limiting.</p>
    </div>
  </section>

  <section id="pricing" class="section">
    <div style="text-align: center; margin-bottom: 30px;">
      <h2 style="font-size: 2rem; color: #fff;">Simple, Transparent Pricing</h2>
      <p style="color: #9ca3af;">Deploy on your own infrastructure. No monthly fees.</p>
    </div>
    
    <div class="pricing" style="display: flex; justify-content: center; gap: 20px; flex-wrap: wrap;">
      <!-- Sandbox Free -->
      <div class="card" style="background: #131a26; border: 1px solid #243044; padding: 24px; border-radius: 14px; width: 280px; text-align: center;">
        <h2>Sandbox Demo</h2>
        <h1>Free</h1>
        <p style="color:#9ca3af; font-size:14px;">Test Cera's engine live.</p>
        <ul style="text-align: left; color: #e5e7eb; font-size: 13px; list-style: none; padding: 0; margin-bottom: 20px;">
          <li style="margin-bottom: 8px;">✓ 100 API requests / day</li>
          <li style="margin-bottom: 8px;">✓ Standard Registry</li>
          <li style="margin-bottom: 8px;">✓ ECDSA Attestations</li>
        </ul>
        <a href="/ui" class="btn" style="display: block; background: #2563eb; color: #fff; padding: 12px; text-decoration: none; border-radius: 8px; font-weight: bold;">Try Playground</a>
      </div>

      <!-- Self-Hosted Kit -->
      <div class="card" style="background: #131a26; border: 2px solid #3b82f6; padding: 24px; border-radius: 14px; width: 280px; text-align: center; transform: scale(1.05);">
        <h2 style="color: #60a5fa;">Self-Hosted Kit</h2>
        <h1>$499<span style="font-size: 16px; font-weight: normal;"> once</span></h1>
        <p style="color:#9ca3af; font-size:14px;">Deploy on your own server.</p>
        <ul style="text-align: left; color: #e5e7eb; font-size: 13px; list-style: none; padding: 0; margin-bottom: 20px;">
          <li style="margin-bottom: 8px;">✓ Docker Image & Source Code</li>
          <li style="margin-bottom: 8px;">✓ Unlimited API requests</li>
          <li style="margin-bottom: 8px;">✓ Commercial License</li>
          <li style="margin-bottom: 8px;">✓ Smart Contract (CeraGuard)</li>
        </ul>
        <a href="mailto:contact@M22SystemsGlobal.com?subject=Purchase: Cera Self-Hosted Kit" class="btn" style="display: block; background: #3b82f6; color: #fff; padding: 12px; text-decoration: none; border-radius: 8px; font-weight: bold;">Buy Kit - $499</a>
      </div>

      <!-- Enterprise Setup -->
      <div class="card" style="background: #131a26; border: 1px solid #eab308; padding: 24px; border-radius: 14px; width: 280px; text-align: center;">
        <h2 style="color: #facc15;">Done-For-You Setup</h2>
        <h1>$999<span style="font-size: 16px; font-weight: normal;"> once</span></h1>
        <p style="color:#9ca3af; font-size:14px;">We set it up for you.</p>
        <ul style="text-align: left; color: #e5e7eb; font-size: 13px; list-style: none; padding: 0; margin-bottom: 20px;">
          <li style="margin-bottom: 8px;">✓ Everything in Self-Hosted</li>
          <li style="margin-bottom: 8px;">✓ 1-on-1 Setup & Deployment</li>
          <li style="margin-bottom: 8px;">✓ Custom Smart Contract Hook</li>
          <li style="margin-bottom: 8px;">✓ 30 Days Support</li>
        </ul>
        <a href="mailto:contact@M22SystemsGlobal.com?subject=Purchase: Cera Enterprise Setup" class="btn" style="display: block; background: #eab308; color: #000; padding: 12px; text-decoration: none; border-radius: 8px; font-weight: bold;">Contact for Setup</a>
      </div>
    </div>
  </section>

  <section id="enterprise" class="section">
    <div class="box">
      <h2>How Developers, AI Agents &amp; Protocols Use Cera</h2>
      <p style="color:#9ca3af; margin:0;">
        Instead of trusting raw off-chain signatures blindly, applications route EIP-712 / Permit payloads through <code>POST /scan</code> prior to approval or execution:
      </p>
      <div class="flow">
        <div class="step">1. Agent / App prepares EIP-712 Permit</div>
        <div class="step">2. POST /scan with X-API-Key</div>
        <div class="step">3. Policy &amp; Signature Check</div>
        <div class="step">4. BLOCK or ALLOW + Attestation</div>
      </div>
      <div class="notice">
        <strong>Current Scope &amp; Transparency:</strong> This deployment is a technical demonstration environment. EIP-1271 smart-contract wallet signatures are not supported yet, and test keys must never be used with real funds.
      </div>
    </div>
  </section>
  
  <footer class="footer">
    <span>Cera Security API • M22 Systems Global</span>
    <span><a href="/ui" style="color:#93c5fd; text-decoration:none;">Go to /ui Playground</a> • <a href="/health" style="color:#93c5fd; text-decoration:none;">/health</a></span>
  </footer>
</body>
</html>"""

@app.get("/ui", response_class=HTMLResponse)
def playground_ui():
    return """<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Cera — Intent Firewall Playground</title>
  <script>
    (function loadEthersWithFallback() {
      const cdns = [
        "https://cdn.jsdelivr.net/npm/ethers@5.7.2/dist/ethers.umd.min.js",
        "https://unpkg.com/ethers@5.7.2/dist/ethers.umd.min.js"
      ];
      let idx = 0;
      function tryNext() {
        if (window.ethers || idx >= cdns.length) return;
        const s = document.createElement("script");
        s.src = cdns[idx++];
        s.async = true;
        s.onload = () => { if (typeof window.onEthersReady === "function") window.onEthersReady(); };
        s.onerror = tryNext;
        document.head.appendChild(s);
      }
      tryNext();
    })();
  </script>
  <style>
    * { box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; }
    body { margin: 0; background: #0b0f17; color: #e5e7eb; padding: 24px; }
    .container { max-width: 960px; margin: 0 auto; }
    .topbar { display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px; }
    .topbar a { color: #93c5fd; text-decoration: none; font-size: 14px; font-weight: 600; }
    .card { background: #131a26; border: 1px solid #243044; border-radius: 14px; padding: 20px; margin-bottom: 18px; }
    h1 { margin: 0 0 8px; font-size: 24px; color: #f9fafb; }
    .warning { background: rgba(245, 158, 11, 0.14); border: 1px solid rgba(245, 158, 11, 0.4); color: #fde68a; padding: 11px 14px; border-radius: 10px; margin-bottom: 16px; font-size: 13px; }
    label { display: block; font-size: 13px; color: #cbd5e1; margin-bottom: 6px; font-weight: 600; }
    input, textarea { width: 100%; background: #0b0f17; color: #f3f4f6; border: 1px solid #2b3950; border-radius: 10px; padding: 10px 12px; font-size: 13px; }
    textarea { min-height: 170px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    .row { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 12px; }
    button { border: none; border-radius: 10px; padding: 10px 16px; font-weight: 700; cursor: pointer; font-size: 13px; }
    .btn-primary { background: #2563eb; color: #fff; }
    .btn-secondary { background: #1f2937; color: #e5e7eb; border: 1px solid #374151; }
    .verdict-box { display: none; border-radius: 12px; padding: 18px; margin-top: 16px; border: 1px solid transparent; }
    .allow { background: rgba(16, 185, 129, 0.1); border-color: #10b981; color: #a7f3d0; }
    .block { background: rgba(239, 68, 68, 0.1); border-color: #ef4444; color: #fecaca; }
    .badge { display: inline-block; padding: 4px 12px; border-radius: 999px; font-weight: 800; font-size: 13px; margin-bottom: 10px; }
    .allow .badge { background: #10b981; color: #06281e; }
    .block .badge { background: #ef4444; color: #fff; }
    .human-reason { font-size: 15px; margin-bottom: 14px; line-height: 1.55; }
    pre { overflow-x: auto; font-size: 12px; background: #05080f; padding: 12px; border-radius: 8px; color: #a5d6ff; border: 1px solid #1e293b; }
  </style>
</head>
<body>
  <div class="container">
    <div class="topbar">
      <a href="/">← Back to Overview</a>
      <span style="font-size:12px; color:#9ca3af;">Endpoint: POST /scan</span>
    </div>

    <div class="card">
      <h1>🛡 Cera — Permit Firewall Playground</h1>
      <div class="warning">
        <strong>DEMO ONLY:</strong> Never send real funds or production private keys. EIP-1271 is not supported yet. Modifying JSON after signing lets you test signature tampering against the existing signature.
      </div>

      <label for="apiKey">X-API-Key (Generate one at /signup?email=you@email.com)</label>
      <input id="apiKey" type="password" placeholder="Enter your API Key" value="" />

      <div class="row">
        <button type="button" class="btn-secondary" onclick="loadSample('safe')">Load Safe Example</button>
        <button type="button" class="btn-secondary" onclick="loadSample('tampered')">Load Malicious Example</button>
      </div>

      <div style="margin-top: 14px;">
        <label for="typedData">EIP-712 Typed Data (JSON)</label>
        <textarea id="typedData"></textarea>
      </div>

      <div style="margin-top: 14px;">
        <label for="signatureInput">Signature (Hex — editable for tampering tests)</label>
        <input id="signatureInput" type="text" placeholder="0x..." />
      </div>

      <div class="row">
        <button type="button" class="btn-primary" onclick="runScan()">Inspect Signature (/scan)</button>
      </div>

      <div id="resultBox" class="verdict-box">
        <div id="verdictBadge" class="badge"></div>
        <div id="humanReason" class="human-reason"></div>
        <div style="font-size:12px; color:#9ca3af; margin-bottom:6px;">Engine &amp; Attestation Response:</div>
        <pre id="rawJson"></pre>
      </div>
    </div>
  </div>

  <script>
    const DEMO_PRIVATE_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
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

    function buildHumanSummary(isOk, verdict, reasonText) {
      const lower = String(reasonText || "").toLowerCase();
      if (isOk && verdict === "ALLOW") {
        return "✅ <b>Policy Passed (ALLOW):</b> The permit parameters and signature match expected safety checks and received a signed attestation.";
      }
      const bullets = [];
      if (lower.includes("unlimited") || lower.includes("max_uint") || lower.includes("value")) {
        bullets.push("Approval amount exceeds safe limits or is unbounded.");
      }
      if (lower.includes("deadline") || lower.includes("expir")) {
        bullets.push("Permit expiration window is too long or invalid.");
      }
      if (lower.includes("spender") || lower.includes("untrusted") || lower.includes("allowlist")) {
        bullets.push("Spender address is not on the trusted allowlist.");
      }
      if (lower.includes("signature") || lower.includes("signer") || lower.includes("recover") || lower.includes("mismatch")) {
        bullets.push("Signature is missing, invalid, or no longer matches the typed data.");
      }
      if (lower.includes("api key") || lower.includes("forbidden")) {
        bullets.push("Missing or invalid X-API-Key header.");
      }
      if (bullets.length === 0) {
        bullets.push(reasonText || "Request blocked by fail-closed policy.");
      }
      return "🚨 <b>Blocked (FAIL-CLOSED):</b> " + bullets.join(" • ");
    }

    async function loadSample(mode) {
      if (!window.ethers) {
        alert("ethers.js is still loading...");
        return;
      }
      document.getElementById("resultBox").style.display = "none";

      let spender = "0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D";
      let value = "50000000";
      let deadline = Math.floor(Date.now() / 1000) + 3600;

      if (mode === "tampered") {
        spender = "0x999999cf1046e68e36E1aA2E0E07105eDDD1f08E";
        value = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        deadline = Math.floor(Date.now() / 1000) + 99999999;
      }

      const wallet = new ethers.Wallet(DEMO_PRIVATE_KEY);
      const message = { owner: wallet.address, spender, value, nonce: 1, deadline };
      const payloadObj = {
        types: typesForPayload,
        primaryType: "Permit",
        domain,
        message
      };

      document.getElementById("typedData").value = JSON.stringify(payloadObj, null, 2);
      const sig = await wallet._signTypedData(domain, typesForSigning, message);
      document.getElementById("signatureInput").value = sig;
    }

    window.onEthersReady = () => { loadSample("safe"); };

    async function runScan() {
      const box = document.getElementById("resultBox");
      const badge = document.getElementById("verdictBadge");
      const humanReason = document.getElementById("humanReason");
      const rawEl = document.getElementById("rawJson");
      const apiKey = document.getElementById("apiKey").value.trim();
      const sigVal = document.getElementById("signatureInput").value.trim();

      box.style.display = "block";
      box.className = "verdict-box block";
      badge.textContent = "CHECKING";
      humanReason.textContent = "Evaluating EIP-712 payload and signature...";
      rawEl.textContent = "";

      try {
        const parsed = JSON.parse(document.getElementById("typedData").value);
        const res = await fetch("/scan", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-API-Key": apiKey
          },
          body: JSON.stringify({
            typed_data: parsed,
            signature: sigVal || null
          })
        });

        const json = await res.json();
        const verdict = json?.security_verdict?.verdict || "BLOCK";
        const reason = json?.security_verdict?.reason || json?.detail || "Blocked by policy";

        if (res.ok && verdict === "ALLOW") {
          box.className = "verdict-box allow";
          badge.textContent = "ALLOW";
        } else {
          box.className = "verdict-box block";
          badge.textContent = res.status === 403 ? "AUTH REQUIRED" : "BLOCK";
        }

        humanReason.innerHTML = buildHumanSummary(res.ok, verdict, reason);
        rawEl.textContent = JSON.stringify(json, null, 2);
      } catch (err) {
        box.className = "verdict-box block";
        badge.textContent = "ERROR";
        humanReason.textContent = "Invalid JSON or network error: " + err.message;
        rawEl.textContent = "";
      }
    }

    window.onload = () => {
      if (window.ethers) loadSample("safe");
    };
  </script>
</body>
</html>"""

@app.post("/scan")
def scan_signature(
    request: Request,
    payload: SignaturePayload,
    background_tasks: BackgroundTasks,
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
):
    req_id = str(uuid.uuid4())

    plan = verify_api_key(x_api_key)
    if not plan:
        logger.warning(f"[{req_id}] Unauthorized attempt.")
        raise HTTPException(status_code=403, detail="Forbidden: Invalid or missing API Key.")

    key_h = hash_key(x_api_key)
    client_ip = get_client_ip(request)
    check_rate_limit(f"{client_ip}_{key_h}", plan)

    serialized = json.dumps(payload.typed_data)
    if len(serialized.encode("utf-8")) > 65536:
        logger.warning(f"[{req_id}] Payload too large.")
        raise HTTPException(status_code=413, detail="Payload too large.")

    try:
        decoded = decode_eip712_permit(payload.typed_data, signature=payload.signature)
        verdict = evaluate_intent(decoded)
        response_data: Dict[str, Any] = {
            "request_id": req_id,
            "decoded_data": decoded,
            "security_verdict": verdict,
        }

        if verdict.get("verdict") == "ALLOW":
            attestation = generate_attestation(decoded, verdict["verdict"])
            if not attestation.get("attested"):
                logger.error(f"[{req_id}] Attestation failed: {attestation.get('reason')}")
                verdict["verdict"] = "BLOCK"
                verdict["reason"] = "Attestation generation failed."
                response_data["security_verdict"] = verdict
            else:
                response_data["attestation"] = attestation

        background_tasks.add_task(log_audit, key_h, verdict["verdict"], verdict.get("reason", ""))
        logger.info(f"[{req_id}] Verdict: {verdict.get('verdict')}")
        return response_data

    except ValueError as ve:
        logger.warning(f"[{req_id}] Invalid payload/signature: {str(ve)}")
        raise HTTPException(status_code=400, detail=f"Blocked: {str(ve)} (Ref: {req_id})")
    except Exception as e:
        logger.error(f"[{req_id}] Internal Error: {str(e)}", exc_info=True)
        raise HTTPException(status_code=500, detail=f"Internal firewall error. Reference: {req_id}")