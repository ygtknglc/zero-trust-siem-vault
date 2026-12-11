"""FastAPI entry point for the Zero-Trust Data Vault API."""
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI

from app.api.vault import router as vault_router
from app.core.crypto import init_key_provider, set_key_provider
from app.core.db import close_pool, get_pool, init_pool
from app.core.security import Principal, authenticate_principal


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    # Validate KEK presence & 32-byte lengths before accepting any traffic.
    init_key_provider()
    await init_pool()
    try:
        yield
    finally:
        await close_pool()
        set_key_provider(None)


app = FastAPI(
    title="Zero-Trust Data Vault & Active SIEM",
    version="0.3.0",
    lifespan=lifespan,
)
app.include_router(vault_router)


@app.get("/health")
async def health() -> dict[str, str]:
    async with get_pool().connection() as conn:
        await conn.execute("SELECT 1")
    return {"status": "ok"}


@app.get("/v1/whoami", response_model=Principal)
async def whoami(principal: Principal = Depends(authenticate_principal)) -> Principal:
    return principal
