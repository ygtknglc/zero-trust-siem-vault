"""FastAPI entry point for the Zero-Trust Data Vault API (Phase F2 skeleton)."""
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI

from app.core.db import close_pool, get_pool, init_pool
from app.core.security import Principal, authenticate_principal


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    await init_pool()
    try:
        yield
    finally:
        await close_pool()


app = FastAPI(
    title="Zero-Trust Data Vault & Active SIEM",
    version="0.2.0",
    lifespan=lifespan,
)


@app.get("/health")
async def health() -> dict[str, str]:
    async with get_pool().connection() as conn:
        await conn.execute("SELECT 1")
    return {"status": "ok"}


@app.get("/v1/whoami", response_model=Principal)
async def whoami(principal: Principal = Depends(authenticate_principal)) -> Principal:
    return principal
