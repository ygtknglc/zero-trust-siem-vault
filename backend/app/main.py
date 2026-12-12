"""FastAPI entry point for the Zero-Trust Data Vault API."""
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import uuid4

from fastapi import Depends, FastAPI, Request, Response

from app.api.vault import router as vault_router
from app.core.crypto import init_key_provider, set_key_provider
from app.core.db import close_pool, get_pool, init_pool
from app.core.security import Principal, authenticate_principal
from app.siem.chain_hash import init_row_signing_key, set_row_signing_key


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    # Validate KEKs and the API Ed25519 row-signing key before accepting traffic.
    init_key_provider()
    init_row_signing_key()
    await init_pool()
    try:
        yield
    finally:
        await close_pool()
        set_row_signing_key(None)
        set_key_provider(None)


app = FastAPI(
    title="Zero-Trust Data Vault & Active SIEM",
    version="0.4.0",
    lifespan=lifespan,
)


@app.middleware("http")
async def attach_request_id(request: Request, call_next) -> Response:
    req_id = uuid4()
    request.state.request_id = req_id
    response = await call_next(request)
    response.headers["X-Request-ID"] = str(req_id)
    return response


app.include_router(vault_router)


@app.get("/health")
async def health() -> dict[str, str]:
    async with get_pool().connection() as conn:
        await conn.execute("SELECT 1")
    return {"status": "ok"}


@app.get("/v1/whoami", response_model=Principal)
async def whoami(principal: Principal = Depends(authenticate_principal)) -> Principal:
    return principal
