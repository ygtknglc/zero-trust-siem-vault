"""F4 hash-chain concurrency tests: 20 parallel connections / 1000 inserts + rollback safety."""
from concurrent.futures import ThreadPoolExecutor
import uuid

from app.siem.chain_hash import compute_entry_hash, compute_genesis_hash
from conftest import SUPERUSER, _connect


def _verify_full_chain(chain_id: uuid.UUID, expected_count: int) -> None:
    with _connect(SUPERUSER) as su:
        cur = su.execute(
            """
            SELECT chain_id, chain_seq, tenant_id, actor_id, api_key_id,
                   action_type, target_resource, ip_address, user_agent, request_id,
                   created_at, prev_hash, curr_hash
            FROM audit_logs
            WHERE chain_id = %s
            ORDER BY chain_seq ASC
            """,
            (chain_id,),
        )
        rows = cur.fetchall()
        head = su.execute(
            "SELECT last_seq, last_hash FROM chain_head WHERE chain_id = %s",
            (chain_id,),
        ).fetchone()

    assert len(rows) == expected_count
    assert [row[1] for row in rows] == list(range(1, expected_count + 1))

    # Every curr_hash must be unique (no forks sharing prev_hash!).
    prev_hashes = [bytes(row[11]) for row in rows]
    assert len(set(prev_hashes)) == expected_count

    expected_prev = compute_genesis_hash(chain_id)
    for (
        c_id,
        c_seq,
        t_id,
        actor_id,
        key_id,
        action,
        target,
        ip_addr,
        ua,
        req_id,
        created_at,
        prev_h,
        curr_h,
    ) in rows:
        assert bytes(prev_h) == expected_prev
        recomputed = compute_entry_hash(
            chain_id=c_id,
            chain_seq=c_seq,
            tenant_id=t_id,
            actor_id=actor_id,
            api_key_id=key_id,
            action_type=action,
            target_resource=target,
            ip_address=ip_addr,
            user_agent=ua,
            request_id=req_id,
            created_at=created_at,
            prev_hash=bytes(prev_h),
        )
        assert bytes(curr_h) == recomputed
        expected_prev = bytes(curr_h)

    assert head[0] == expected_count
    assert bytes(head[1]) == expected_prev


def test_20_parallel_connections_1000_inserts_same_tenant_no_forks_or_gaps():
    tenant_id = uuid.uuid4()
    workers = 20
    inserts_per_worker = 50
    total_inserts = workers * inserts_per_worker  # 1000

    def _worker(worker_idx: int) -> None:
        conn = _connect("vault_app_role")
        try:
            for seq_local in range(inserts_per_worker):
                with conn.transaction():
                    conn.execute(
                        "SELECT set_config('app.current_tenant_id', %s, true)",
                        (str(tenant_id),),
                    )
                    conn.execute(
                        """
                        INSERT INTO audit_logs (
                            tenant_id, action_type, target_resource, ip_address, user_agent, request_id
                        )
                        VALUES (%s, 'READ', %s, '10.20.30.40', %s, %s)
                        """,
                        (
                            tenant_id,
                            f"w{worker_idx}-item{seq_local}",
                            f"worker-{worker_idx}|parallel",
                            uuid.uuid4(),
                        ),
                    )
        finally:
            conn.close()

    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(_worker, idx) for idx in range(workers)]
            for fut in futures:
                fut.result()

        _verify_full_chain(tenant_id, total_inserts)
    finally:
        with _connect(SUPERUSER) as su:
            su.execute("DELETE FROM audit_logs WHERE tenant_id = %s", (tenant_id,))
            su.execute("DELETE FROM chain_head WHERE chain_id = %s", (tenant_id,))


def test_5_tenants_parallel_inserts_maintain_independent_valid_chains():
    tenants = [uuid.uuid4() for _ in range(5)]
    workers_per_tenant = 4  # 20 total concurrent threads across 5 chains
    inserts_per_worker = 25  # 100 inserts per tenant = 500 total

    def _tenant_worker(tid: uuid.UUID, worker_idx: int) -> None:
        conn = _connect("vault_app_role")
        try:
            for i in range(inserts_per_worker):
                with conn.transaction():
                    conn.execute(
                        "SELECT set_config('app.current_tenant_id', %s, true)",
                        (str(tid),),
                    )
                    conn.execute(
                        """
                        INSERT INTO audit_logs (tenant_id, action_type, target_resource, ip_address)
                        VALUES (%s, 'WRITE', %s, '10.99.0.1')
                        """,
                        (tid, f"t-{tid}-w{worker_idx}-{i}"),
                    )
        finally:
            conn.close()

    try:
        with ThreadPoolExecutor(max_workers=len(tenants) * workers_per_tenant) as pool:
            futures = [
                pool.submit(_tenant_worker, tid, w)
                for tid in tenants
                for w in range(workers_per_tenant)
            ]
            for fut in futures:
                fut.result()

        for tid in tenants:
            _verify_full_chain(tid, workers_per_tenant * inserts_per_worker)
    finally:
        with _connect(SUPERUSER) as su:
            su.execute("DELETE FROM audit_logs WHERE tenant_id = ANY(%s)", (tenants,))
            su.execute("DELETE FROM chain_head WHERE chain_id = ANY(%s)", (tenants,))


def test_rolled_back_insert_rolls_back_chain_head_and_leaves_no_sequence_gap():
    tenant_id = uuid.uuid4()
    conn = _connect("vault_app_role")
    try:
        # 1. Commit seq = 1.
        with conn.transaction():
            conn.execute(
                "SELECT set_config('app.current_tenant_id', %s, true)", (str(tenant_id),)
            )
            conn.execute(
                "INSERT INTO audit_logs (tenant_id, action_type, target_resource, ip_address) "
                "VALUES (%s, 'WRITE', 'committed-1', '10.0.0.1')",
                (tenant_id,),
            )

        # 2. Insert inside a transaction and explicitly abort it -> chain_head MUST roll back too.
        conn.execute("SELECT set_config('app.current_tenant_id', %s, true)", (str(tenant_id),))
        aborted_seq = conn.execute(
            "INSERT INTO audit_logs (tenant_id, action_type, target_resource, ip_address) "
            "VALUES (%s, 'WRITE', 'aborted-2', '10.0.0.1') RETURNING chain_seq",
            (tenant_id,),
        ).fetchone()[0]
        assert aborted_seq == 2
        conn.rollback()

        # 3. Commit the next insert -> must receive seq = 2 (no gap!) and link cleanly to seq = 1.
        with conn.transaction():
            conn.execute(
                "SELECT set_config('app.current_tenant_id', %s, true)", (str(tenant_id),)
            )
            conn.execute(
                "INSERT INTO audit_logs (tenant_id, action_type, target_resource, ip_address) "
                "VALUES (%s, 'WRITE', 'committed-2', '10.0.0.1')",
                (tenant_id,),
            )

        _verify_full_chain(tenant_id, 2)
    finally:
        conn.close()
        with _connect(SUPERUSER) as su:
            su.execute("DELETE FROM audit_logs WHERE tenant_id = %s", (tenant_id,))
            su.execute("DELETE FROM chain_head WHERE chain_id = %s", (tenant_id,))
