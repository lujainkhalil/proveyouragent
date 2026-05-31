"""
middleware.py

FastAPI middleware for agentid.
"""

from typing import Callable, Optional
from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp

from proveyouragent.verify import verify_agent_request, VerifiedAgent, VerificationError
from proveyouragent.cache import ReplayCache, MemoryCache


class AgentIDMiddleware(BaseHTTPMiddleware):
    def __init__(
        self,
        app: ASGIApp,
        get_public_key: Callable,
        required_scope: Optional[str] = None,
        max_age_seconds: int = 60,
        cache: Optional[ReplayCache] = None,
        exclude_paths: Optional[list[str]] = None,
    ):
        super().__init__(app)
        self.get_public_key = get_public_key
        self.required_scope = required_scope
        self.max_age_seconds = max_age_seconds
        self.cache = cache or MemoryCache()
        self.exclude_paths = exclude_paths or [
            "/health", "/docs", "/openapi.json", "/redoc",
        ]

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        if request.url.path in self.exclude_paths:
            return await call_next(request)

        statement = request.headers.get("X-Agent-Statement")
        dpop_proof = request.headers.get("X-Agent-DPoP")

        if not statement:
            return _error(401, "Missing X-Agent-Statement header")
        if not dpop_proof:
            return _error(401, "Missing X-Agent-DPoP header")

        uri = str(request.url)

        operator_domain = _extract_issuer(statement)
        if not operator_domain:
            return _error(401, "Could not extract operator domain from statement")

        public_key = self.get_public_key(operator_domain)
        if public_key is None:
            return _error(401, f"Unknown operator: {operator_domain}")

        result = verify_agent_request(
            software_statement=statement,
            dpop_proof=dpop_proof,
            method=request.method,
            uri=uri,
            operator_public_key=public_key,
            required_scope=self.required_scope,
            max_age_seconds=self.max_age_seconds,
            cache=self.cache,
        )

        if isinstance(result, VerificationError):
            return _error(401, result.reason)

        request.state.agent = result
        return await call_next(request)


def verify_agent(
    request: Request,
    required_scope: Optional[str] = None,
) -> VerifiedAgent:
    from fastapi import HTTPException

    agent = getattr(request.state, "agent", None)
    if agent is None:
        raise HTTPException(
            status_code=401,
            detail="Request was not verified by AgentIDMiddleware"
        )

    if required_scope and required_scope not in agent.scopes:
        raise HTTPException(
            status_code=403,
            detail=f"Agent lacks required scope: {required_scope}"
        )

    return agent


def _extract_issuer(token: str) -> Optional[str]:
    import json, base64
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        padding = 4 - len(parts[1]) % 4
        payload = json.loads(
            base64.urlsafe_b64decode(parts[1] + "=" * (padding % 4))
        )
        return payload.get("iss")
    except Exception:
        return None


def _error(status_code: int, detail: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"error": detail},
    )
