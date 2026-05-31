"""
server.py

Run with:
    uvicorn examples.server:app --reload
"""

from fastapi import FastAPI, Request
from proveyouragent.middleware import AgentIDMiddleware, verify_agent
from proveyouragent.keypair import generate_keypair, save_keypair, load_keypair, public_key_to_b64
from pathlib import Path

app = FastAPI(title="agentid example server")

KEY_PATH = ".agentid-server"

# Load existing key or generate a new one
if Path(f"{KEY_PATH}/private.key").exists():
    TRUSTED_OPERATOR_KEY = load_keypair(KEY_PATH)
    print(f"\nServer started (loaded existing key)")
else:
    TRUSTED_OPERATOR_KEY = generate_keypair()
    save_keypair(TRUSTED_OPERATOR_KEY, KEY_PATH)
    print(f"\nServer started (generated new key)")

TRUSTED_PUBLIC_KEY = TRUSTED_OPERATOR_KEY.public_key()
print(f"Trusted operator public key: {public_key_to_b64(TRUSTED_PUBLIC_KEY)}\n")


def get_public_key(operator_domain: str):
    return {"acme.com": TRUSTED_PUBLIC_KEY}.get(operator_domain)


app.add_middleware(
    AgentIDMiddleware,
    get_public_key=get_public_key,
    exclude_paths=["/health", "/docs", "/openapi.json", "/redoc"],
)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/invoices")
def list_invoices(request: Request):
    agent = verify_agent(request, required_scope="invoices:read")
    return {
        "agent": agent.agent_name,
        "operator": agent.operator_domain,
        "invoices": [
            {"id": "inv-001", "amount": 1000},
            {"id": "inv-002", "amount": 2500},
        ]
    }


@app.get("/reports")
def get_reports(request: Request):
    agent = verify_agent(request, required_scope="reports:read")
    return {
        "agent": agent.agent_name,
        "reports": ["q1-2026.pdf", "q2-2026.pdf"],
    }


@app.post("/payments")
def make_payment(request: Request):
    agent = verify_agent(request, required_scope="payments:write")
    return {
        "agent": agent.agent_name,
        "status": "payment authorised",
    }
