"""Async PostgreSQL connection pool and RLS-scoped tenant transaction context."""
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import UUID

import psycopg
from psycopg_pool import AsyncConnectionPool

from app.core.config import Settings, get_settings

_pool: AsyncConnectionPool | None = None


def build_pool(
    settings: Settings | None = None,
    *,
    min_size: int | None = None,
    max_size: int | None = None,
) -> AsyncConnectionPool:
    cfg = settings or get_settings()
    return AsyncConnectionPool(
        conninfo=cfg.conninfo,
        min_size=cfg.db_pool_min_size if min_size is None else min_size,
        max_size=cfg.db_pool_max_size if max_size is None else max_size,
        open=False,
    )


async def init_pool(
    settings: Settings | None = None,
    *,
    min_size: int | None = None,
    max_size: int | None = None,
) -> AsyncConnectionPool:
    global _pool
    if _pool is not None:
        await _pool.close()
    _pool = build_pool(settings, min_size=min_size, max_size=max_size)
    await _pool.open(wait=True)
    return _pool


async def close_pool() -> None:
    global _pool
    if _pool is not None:
        await _pool.close()
        _pool = None


def get_pool() -> AsyncConnectionPool:
    if _pool is None:
        raise RuntimeError("Database connection pool is not initialized")
    return _pool


@asynccontextmanager
async def tenant_transaction(
    tenant_id: UUID,
    *,
    pool: AsyncConnectionPool | None = None,
) -> AsyncIterator[psycopg.AsyncConnection]:
    """Run statements inside a transaction bound to `tenant_id` for PostgreSQL RLS.

    Uses parameterized `set_config(..., is_local => true)` (equivalent to SET LOCAL
    without any string interpolation). PostgreSQL automatically clears the setting
    when the transaction ends, preventing cross-request context leaks in the pool.
    """
    active_pool = pool if pool is not None else get_pool()
    async with active_pool.connection() as conn:
        async with conn.transaction():
            await conn.execute(
                "SELECT set_config('app.current_tenant_id', %s, true)",
                (str(tenant_id),),
            )
            yield conn
