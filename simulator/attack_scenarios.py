"""ZeroVault Phase 7 End-to-End Attack & Rogue-DBA Simulator (PROJECT_SPEC §9).

Executes against the live Docker Compose stack (`db`, `api`, `siem`) using:
  - Distinct, non-allowlisted source IPv4 addresses via `httpx.HTTPTransport(local_address=...)`
    (`USER_IP` on `vault_net`, `ATTACKER_BF_IP` on `sim_bf_net`, `ATTACKER_CS_IP` on `sim_cs_net`),
    allocating fresh unblocked `/32` addresses via Linux Netlink `RTM_NEWADDR` when `make simulate`
    is run repeatedly back-to-back without `make down`.
  - Timeout-based `0.5s` polling (no blind fixed sleeps for alert waits) recording actual
    detection latency for every scenario.
  - Isolated per-scenario tenants provisioned by `app.cli.bootstrap` so Rogue DBA chain-tampering
    demos never cross-contaminate one another, leaving all forensic artifacts intact at exit.
"""
import argparse
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import fcntl
from ipaddress import ip_network
import os
import random
import socket
import struct
import sys
import time
from typing import Any, TypeVar
from urllib.parse import urlparse
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import httpx
import psycopg
from psycopg.rows import dict_row
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from app.cli.bootstrap import (
    ProvisionedTenant,
    bootstrap_simulation_world,
    default_superuser_conninfo,
)
from app.siem.chain_hash import (
    canonicalize_row_signature_payload,
    compute_entry_hash,
    compute_genesis_hash,
)
from app.siem.response import is_allowlisted, parse_allowlist

T = TypeVar("T")

POLL_INTERVAL_SECONDS = 0.5
RULE_ALERT_TIMEOUT_SECONDS = 30.0
ANCHOR_WAIT_TIMEOUT_SECONDS = 80.0
VERIFIER_ALERT_TIMEOUT_SECONDS = 50.0


@dataclass
class ScenarioOutcome:
    code: str
    title: str
    expected: str
    observed: str
    action: str
    latency_s: float | None
    passed: bool


# ------------------------------------------------ Linux Netlink fresh-IP helper
def _routed_local_ip(target_url: str) -> str:
    parsed = urlparse(target_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 8000
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect((host, port))
        return str(sock.getsockname()[0])


def _find_ifindex_for_ipv4(local_ip: str) -> int | None:
    """Return the Linux interface index currently holding `local_ip`, or None if unavailable."""
    siocgifaddr = 0x8915
    target_packed = socket.inet_aton(local_ip)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            for ifindex, ifname in socket.if_nameindex():
                ifreq = struct.pack("256s", ifname.encode("utf-8")[:15])
                try:
                    res = fcntl.ioctl(sock.fileno(), siocgifaddr, ifreq)
                except OSError:
                    continue
                if res[20:24] == target_packed:
                    return ifindex
    except OSError:
        return None
    return None


def _netlink_add_ipv4(ifindex: int, ipv4_text: str, prefix_len: int = 24) -> bool:
    """Add secondary IPv4 `ipv4_text/prefix_len` to `ifindex` via Linux `RTM_NEWADDR`."""
    af_netlink = getattr(socket, "AF_NETLINK", None)
    netlink_route = getattr(socket, "NETLINK_ROUTE", 0)
    if af_netlink is None:
        return False

    rtm_newaddr = 20
    nlm_f_request = 0x01
    nlm_f_ack = 0x04
    nlm_f_create = 0x400
    nlm_f_excl = 0x200
    ifa_local = 2
    ifa_address = 1

    addr_bytes = socket.inet_aton(ipv4_text)

    def _rta(rta_type: int, payload: bytes) -> bytes:
        rta_len = 4 + len(payload)
        padded = payload + b"\x00" * ((4 - (rta_len % 4)) % 4)
        return struct.pack("=HH", rta_len, rta_type) + padded

    ifaddrmsg = struct.pack("=BBBBI", socket.AF_INET, prefix_len, 0, 0, ifindex)
    attrs = _rta(ifa_local, addr_bytes) + _rta(ifa_address, addr_bytes)
    nlmsg_len = 16 + len(ifaddrmsg) + len(attrs)
    nlmsghdr = struct.pack(
        "=IHHII",
        nlmsg_len,
        rtm_newaddr,
        nlm_f_request | nlm_f_ack | nlm_f_create | nlm_f_excl,
        1,
        0,
    )
    try:
        with socket.socket(af_netlink, socket.SOCK_RAW, netlink_route) as nl:
            nl.bind((0, 0))
            nl.sendall(nlmsghdr + ifaddrmsg + attrs)
            reply = nl.recv(4096)
            if len(reply) >= 20:
                _len, msg_type, _flags, _seq, _pid = struct.unpack("=IHHII", reply[:16])
                if msg_type == 2:  # NLMSG_ERROR (errno == 0 means ACK success)
                    (err_code,) = struct.unpack("=i", reply[16:20])
                    return err_code == 0 or err_code == -17  # -EEXIST
    except OSError:
        return False
    return False


def _is_currently_blocked(conn: psycopg.Connection, ip_text: str) -> bool:
    row = conn.execute(
        """
        SELECT 1
        FROM blocked_ips
        WHERE %s::inet <<= ip_address
          AND (blocked_until IS NULL OR blocked_until > now())
        """,
        (ip_text,),
    ).fetchone()
    return row is not None


def _select_source_ip(
    conn: psycopg.Connection,
    target_url: str,
    used_ips: set[str],
    allowlist_nets: list[Any],
) -> str | None:
    primary = _routed_local_ip(target_url)
    if (
        primary not in used_ips
        and not _is_currently_blocked(conn, primary)
        and not is_allowlisted(f"{primary}/32", allowlist_nets)
    ):
        used_ips.add(primary)
        return primary

    ifindex = _find_ifindex_for_ipv4(primary)
    net = ip_network(f"{primary}/24", strict=False)
    target_host = urlparse(target_url).hostname or ""
    reserved = {
        str(net.network_address),
        str(net.broadcast_address),
        str(net.network_address + 1),  # bridge gateway
        target_host,
        *used_ips,
    }
    candidates = [str(net.network_address + host_id) for host_id in range(50, 250)]
    random.shuffle(candidates)
    for cand in candidates:
        if (
            cand in reserved
            or _is_currently_blocked(conn, cand)
            or is_allowlisted(f"{cand}/32", allowlist_nets)
        ):
            continue
        if ifindex is not None and _netlink_add_ipv4(ifindex, cand, 24):
            used_ips.add(cand)
            return cand

    return None


def _db_now(conn: psycopg.Connection) -> datetime:
    return conn.execute("SELECT now() AS ts").fetchone()["ts"]


def _http_client(base_url: str, source_ip: str) -> httpx.Client:
    transport = httpx.HTTPTransport(local_address=source_ip)
    return httpx.Client(base_url=base_url, transport=transport, timeout=10.0)


def _poll_until(
    predicate: Callable[[], T | None],
    *,
    timeout: float,
    interval: float = POLL_INTERVAL_SECONDS,
) -> tuple[T | None, float]:
    started = time.monotonic()
    while True:
        found = predicate()
        elapsed = time.monotonic() - started
        if found is not None:
            return found, elapsed
        if elapsed >= timeout:
            return None, elapsed
        time.sleep(interval)


def _header_block(console: Console, short_mode: bool, user_ip: str, bf_ip: str, cs_ip: str) -> None:
    mode_label = "SHORT / CI (~5s traffic)" if short_mode else "FULL (~30s traffic)"
    body = Text()
    body.append("Zero Trust SIEM Vault — Attack Simulator\n", style="bold cyan")
    body.append(f"Mode: {mode_label}   |   ", style="white")
    body.append(f"User IP: {user_ip}   |   ", style="green")
    body.append(f"Attacker IPs: {bf_ip}, {cs_ip}", style="red")
    console.print(Panel(body, border_style="cyan", padding=(0, 2)))


def _print_scenario_intro(console: Console, code: str, title: str, sentence: str) -> None:
    console.print()
    console.print(Rule(f"[bold bright_white]{code} · {title}[/]", style="bright_black"))
    console.print(f"  [italic dim]{sentence}[/]")


def _print_verdict(console: Console, outcome: ScenarioOutcome) -> None:
    badge = "[bold green]✅ PASS[/]" if outcome.passed else "[bold red]❌ FAIL[/]"
    lat = f" [dim](detected in {outcome.latency_s:.2f}s)[/]" if outcome.latency_s is not None else ""
    console.print(
        f"  {badge}  [bold]Expected:[/] {outcome.expected}  →  "
        f"[bold]Observed:[/] {outcome.observed} [cyan]({outcome.action})[/]{lat}"
    )


# --------------------------------------------------- Scenario implementations
def _seed_secrets(
    client: httpx.Client,
    raw_key: str,
    prefix: str,
    count: int,
    *,
    read_each: bool = False,
) -> list[str]:
    headers = {"X-API-Key": raw_key}
    ids: list[str] = []
    for idx in range(count):
        resp = client.post(
            "/v1/secrets",
            headers=headers,
            json={"secret_name": f"{prefix}.secret.{idx}", "plaintext": f"val-{prefix}-{idx}"},
        )
        resp.raise_for_status()
        sid = str(resp.json()["secret_id"])
        ids.append(sid)
        if read_each:
            r = client.get(f"/v1/secrets/{sid}", headers=headers)
            r.raise_for_status()
    return ids


def run_simulation(*, short_mode: bool = False) -> int:
    console = Console(width=110)
    su_dsn = default_superuser_conninfo()
    api_user_url = os.environ.get("API_USER_URL", "http://127.0.0.1:8000")
    api_bf_url = os.environ.get("API_BF_URL", api_user_url)
    api_cs_url = os.environ.get("API_CS_URL", api_user_url)
    allowlist_nets = parse_allowlist(os.environ.get("SIEM_IP_ALLOWLIST", "127.0.0.1/32,::1/128"))

    outcomes: list[ScenarioOutcome] = []

    with psycopg.connect(su_dsn, autocommit=True, row_factory=dict_row) as su:
        used_ips: set[str] = set()
        user_ip = _select_source_ip(su, api_user_url, used_ips, allowlist_nets)
        bf_ip = _select_source_ip(su, api_bf_url, used_ips, allowlist_nets)
        cs_ip = _select_source_ip(su, api_cs_url, used_ips, allowlist_nets)

        selected = [ip_val for ip_val in (user_ip, bf_ip, cs_ip) if ip_val is not None]
        ips_distinct = len(selected) == 3 and len(set(selected)) == 3
        none_allowlisted = len(selected) == 3 and not any(
            is_allowlisted(f"{ip_val}/32", allowlist_nets) for ip_val in selected
        )
        if not ips_distinct or not none_allowlisted:
            console.print(
                f"[bold red]ERROR: 3 distinct non-allowlisted source IPs could not be allocated "
                f"(selected: user={user_ip!r}, bf={bf_ip!r}, cs={cs_ip!r}).[/]"
            )
            return 1

        assert user_ip is not None and bf_ip is not None and cs_ip is not None
        _header_block(console, short_mode, user_ip, bf_ip, cs_ip)

        # ========================================================== 1. SETUP
        _print_scenario_intro(
            console,
            "1",
            "Tenant & Credential Bootstrap",
            "Provision isolated acme, globex, and per-attack Rogue-DBA tenants with fresh API keys.",
        )
        t0 = time.monotonic()
        world: dict[str, ProvisionedTenant] = bootstrap_simulation_world(conninfo=su_dsn)
        acme = world["acme"]
        globex = world["globex"]

        with _http_client(api_user_url, user_ip) as user_client:
            w_acme = user_client.get(
                "/v1/whoami", headers={"X-API-Key": acme.actors["developer"].raw_key}
            )
            w_globex = user_client.get(
                "/v1/whoami", headers={"X-API-Key": globex.actors["developer"].raw_key}
            )
            # Pre-seed Rogue DBA tenant chains early so `siem` anchors them in the background
            # while Scenarios 2-6 execute.
            for label in ("dba_7a", "dba_7b", "dba_7c", "dba_7d", "dba_7e", "dba_7f"):
                _seed_secrets(
                    user_client,
                    world[label].actors["developer"].raw_key,
                    label,
                    3,
                )

        setup_ok = (
            w_acme.status_code == 200
            and w_globex.status_code == 200
            and ips_distinct
            and none_allowlisted
        )
        s1 = ScenarioOutcome(
            code="1",
            title="Bootstrap (acme + globex + 7 isolated labs)",
            expected="9 tenants + 3 non-allowlisted IPs",
            observed=f"{acme.name}, {globex.name} (+7 labs)",
            action="PROVISIONED",
            latency_s=time.monotonic() - t0,
            passed=setup_ok,
        )
        outcomes.append(s1)
        _print_verdict(console, s1)

        # ================================================== 2. NORMAL TRAFFIC
        duration_s = 5.0 if short_mode else 30.0
        _print_scenario_intro(
            console,
            "2",
            f"Normal Baseline Traffic ({duration_s:.0f}s)",
            "Send steady legitimate secret reads/writes from USER_IP and verify zero false-positive alerts.",
        )
        normal_started_at = _db_now(su)
        normal_ops = 0
        with _http_client(api_user_url, user_ip) as user_client:
            acme_hdr = {"X-API-Key": acme.actors["developer"].raw_key}
            globex_hdr = {"X-API-Key": globex.actors["developer"].raw_key}
            s_acme = user_client.post(
                "/v1/secrets",
                headers=acme_hdr,
                json={"secret_name": "baseline.db.url", "plaintext": "postgres://acme-prod"},
            ).json()["secret_id"]
            s_globex = user_client.post(
                "/v1/secrets",
                headers=globex_hdr,
                json={"secret_name": "baseline.api.token", "plaintext": "globex-token-v1"},
            ).json()["secret_id"]
            normal_ops += 2

            loop_start = time.monotonic()
            step_idx = 0
            while time.monotonic() - loop_start < duration_s:
                if step_idx % 2 == 0:
                    r = user_client.get(f"/v1/secrets/{s_acme}", headers=acme_hdr)
                else:
                    r = user_client.get(f"/v1/secrets/{s_globex}", headers=globex_hdr)
                if r.status_code != 200:
                    break
                normal_ops += 1
                step_idx += 1
                remaining = duration_s - (time.monotonic() - loop_start)
                if remaining > 0:
                    time.sleep(min(2.0, remaining))

        # Allow the 1s LISTEN debounce window to settle before checking for false positives.
        time.sleep(1.8)
        fp_rows = su.execute(
            """
            SELECT rule_id FROM security_alerts
            WHERE created_at >= %s
              AND (tenant_id = ANY(%s) OR ip_address = %s::inet)
            """,
            (normal_started_at, [UUID(acme.tenant_id), UUID(globex.tenant_id)], f"{user_ip}/32"),
        ).fetchall()
        s2 = ScenarioOutcome(
            code="2",
            title=f"Normal Traffic ({normal_ops} ops / {duration_s:.0f}s)",
            expected="0 alerts (no false positives)",
            observed=f"{len(fp_rows)} alerts",
            action="NONE",
            latency_s=None,
            passed=(len(fp_rows) == 0),
        )
        outcomes.append(s2)
        _print_verdict(console, s2)

        # ==================================================== 3. BRUTE FORCE
        _print_scenario_intro(
            console,
            "3",
            "Brute-Force API Key Attack",
            "Flood invalid keys from ATTACKER_BF_IP -> SIEM blocks attacker IP (403) while USER_IP stays 200.",
        )
        s3_started = _db_now(su)
        with _http_client(api_bf_url, bf_ip) as bf_client:
            for i in range(12):
                bf_client.get(
                    "/v1/whoami",
                    headers={"X-API-Key": f"zt_deadbeef_wrongsecret{i:04d}"},
                )

        bf_alert, bf_lat = _poll_until(
            lambda: su.execute(
                """
                SELECT rule_id, severity, action_taken
                FROM security_alerts
                WHERE rule_id = 'BRUTE_FORCE_IP'
                  AND ip_address = %s::inet
                  AND action_taken = 'IP_BLOCKED'
                  AND created_at >= %s
                ORDER BY created_at DESC LIMIT 1
                """,
                (f"{bf_ip}/32", s3_started),
            ).fetchone(),
            timeout=RULE_ALERT_TIMEOUT_SECONDS,
        )
        with _http_client(api_bf_url, bf_ip) as bf_client:
            # Even with a VALID key, the blocked attacker IP must immediately receive 403!
            attacker_post_status = bf_client.get(
                "/v1/whoami", headers={"X-API-Key": acme.actors["developer"].raw_key}
            ).status_code
        with _http_client(api_user_url, user_ip) as user_client:
            user_post_status = user_client.get(
                "/v1/whoami", headers={"X-API-Key": acme.actors["developer"].raw_key}
            ).status_code

        s3_ok = (
            bf_alert is not None
            and bf_alert["action_taken"] == "IP_BLOCKED"
            and attacker_post_status == 403
            and user_post_status == 200
        )
        s3 = ScenarioOutcome(
            code="3",
            title="Brute-Force IP Flood",
            expected="BRUTE_FORCE_IP + attacker 403 / user 200",
            observed=(
                f"{bf_alert['rule_id']} (atk={attacker_post_status}, usr={user_post_status})"
                if bf_alert
                else "NO_ALERT"
            ),
            action=bf_alert["action_taken"] if bf_alert else "NONE",
            latency_s=bf_lat,
            passed=s3_ok,
        )
        outcomes.append(s3)
        _print_verdict(console, s3)

        # ============================================== 4. CREDENTIAL STUFFING
        _print_scenario_intro(
            console,
            "4",
            "Credential Stuffing (Distinct Prefixes)",
            "Probe 6 distinct API key prefixes from ATTACKER_CS_IP -> CRED_STUFFING alert and IP block.",
        )
        s4_started = _db_now(su)
        with _http_client(api_cs_url, cs_ip) as cs_client:
            for i in range(6):
                prefix8 = f"c5{i:02x}{random.randint(0, 0xFFFF):04x}"
                cs_client.get(
                    "/v1/whoami",
                    headers={"X-API-Key": f"zt_{prefix8}_stuffedcredential{i:04d}"},
                )

        cs_alert, cs_lat = _poll_until(
            lambda: su.execute(
                """
                SELECT rule_id, severity, action_taken
                FROM security_alerts
                WHERE rule_id = 'CRED_STUFFING'
                  AND ip_address = %s::inet
                  AND action_taken = 'IP_BLOCKED'
                  AND created_at >= %s
                ORDER BY created_at DESC LIMIT 1
                """,
                (f"{cs_ip}/32", s4_started),
            ).fetchone(),
            timeout=RULE_ALERT_TIMEOUT_SECONDS,
        )
        with _http_client(api_cs_url, cs_ip) as cs_client:
            cs_post_status = cs_client.get(
                "/v1/whoami", headers={"X-API-Key": acme.actors["developer"].raw_key}
            ).status_code

        s4_ok = (
            cs_alert is not None
            and cs_alert["action_taken"] == "IP_BLOCKED"
            and cs_post_status == 403
        )
        s4 = ScenarioOutcome(
            code="4",
            title="Credential Stuffing",
            expected="CRED_STUFFING + IP_BLOCKED (403)",
            observed=f"{cs_alert['rule_id']} (atk={cs_post_status})" if cs_alert else "NO_ALERT",
            action=cs_alert["action_taken"] if cs_alert else "NONE",
            latency_s=cs_lat,
            passed=s4_ok,
        )
        outcomes.append(s4)
        _print_verdict(console, s4)

        # ============================================= 5. CROSS-TENANT PROBE
        _print_scenario_intro(
            console,
            "5",
            "Cross-Tenant BOLA Probe (acme -> globex)",
            "Request globex secret UUIDs using an acme key -> opaque 404s, CROSS_TENANT_PROBE, key revoked.",
        )
        s5_started = _db_now(su)
        with _http_client(api_user_url, user_ip) as user_client:
            globex_targets = _seed_secrets(
                user_client, globex.actors["admin"].raw_key, "bola.target", 5
            )
            probe_key = acme.actors["probe_dev"].raw_key
            probe_statuses = [
                user_client.get(
                    f"/v1/secrets/{gid}", headers={"X-API-Key": probe_key}
                ).status_code
                for gid in globex_targets
            ]

        bola_alert, bola_lat = _poll_until(
            lambda: su.execute(
                """
                SELECT rule_id, severity, action_taken
                FROM security_alerts
                WHERE rule_id = 'CROSS_TENANT_PROBE'
                  AND tenant_id = %s
                  AND actor_id = %s
                  AND created_at >= %s
                ORDER BY created_at DESC LIMIT 1
                """,
                (UUID(acme.tenant_id), UUID(acme.actors["probe_dev"].user_id), s5_started),
            ).fetchone(),
            timeout=RULE_ALERT_TIMEOUT_SECONDS,
        )
        with _http_client(api_user_url, user_ip) as user_client:
            probe_after_status = user_client.get(
                "/v1/whoami", headers={"X-API-Key": acme.actors["probe_dev"].raw_key}
            ).status_code

        s5_ok = (
            all(code == 404 for code in probe_statuses)
            and bola_alert is not None
            and bola_alert["action_taken"] == "API_KEY_REVOKED"
            and probe_after_status == 401
        )
        s5 = ScenarioOutcome(
            code="5",
            title="Cross-Tenant BOLA Probe",
            expected="5x 404 + CROSS_TENANT_PROBE + key 401",
            observed=(
                f"{bola_alert['rule_id']} (probes=404, next={probe_after_status})"
                if bola_alert
                else "NO_ALERT"
            ),
            action=bola_alert["action_taken"] if bola_alert else "NONE",
            latency_s=bola_lat,
            passed=s5_ok,
        )
        outcomes.append(s5)
        _print_verdict(console, s5)

        # ==================================================== 6. EXFILTRATION
        _print_scenario_intro(
            console,
            "6",
            "Compromised-Key Secret Exfiltration",
            "Bulk-dump secrets above globex threshold (10/min) -> EXFIL_BURST revokes API key (next -> 401).",
        )
        s6_started = _db_now(su)
        with _http_client(api_user_url, user_ip) as user_client:
            _seed_secrets(user_client, globex.actors["admin"].raw_key, "exfil.item", 8)
            exfil_key = globex.actors["exfil_dev"].raw_key
            dump_resp = user_client.get(
                "/v1/secrets?limit=50&offset=0", headers={"X-API-Key": exfil_key}
            )
            listed = dump_resp.json() if dump_resp.status_code == 200 else []
            # The list carries no values, so an exfiltrator has to read secrets one by one.
            dumped_count = sum(
                user_client.get(
                    f"/v1/secrets/{item['secret_id']}", headers={"X-API-Key": exfil_key}
                ).status_code
                == 200
                for item in listed
            )

        exfil_alert, exfil_lat = _poll_until(
            lambda: su.execute(
                """
                SELECT rule_id, severity, action_taken
                FROM security_alerts
                WHERE rule_id = 'EXFIL_BURST'
                  AND tenant_id = %s
                  AND actor_id = %s
                  AND created_at >= %s
                ORDER BY created_at DESC LIMIT 1
                """,
                (UUID(globex.tenant_id), UUID(globex.actors["exfil_dev"].user_id), s6_started),
            ).fetchone(),
            timeout=RULE_ALERT_TIMEOUT_SECONDS,
        )
        with _http_client(api_user_url, user_ip) as user_client:
            exfil_after_status = user_client.get(
                "/v1/whoami", headers={"X-API-Key": exfil_key}
            ).status_code

        s6_ok = (
            dumped_count > globex.exfil_threshold_per_min
            and exfil_alert is not None
            and exfil_alert["action_taken"] == "API_KEY_REVOKED"
            and exfil_after_status == 401
        )
        s6 = ScenarioOutcome(
            code="6",
            title=f"Mass Exfiltration ({dumped_count} secrets)",
            expected="EXFIL_BURST + API_KEY_REVOKED (next 401)",
            observed=(
                f"{exfil_alert['rule_id']} (next={exfil_after_status})"
                if exfil_alert
                else "NO_ALERT"
            ),
            action=exfil_alert["action_taken"] if exfil_alert else "NONE",
            latency_s=exfil_lat,
            passed=s6_ok,
        )
        outcomes.append(s6)
        _print_verdict(console, s6)

        # ====================================================== 7. ROGUE DBA
        console.print()
        console.print(
            Panel(
                "[bold yellow]Phase 7.7 — Rogue DBA Superuser Attacks (6 Isolated Tenants)[/]\n"
                "[dim]Waiting for SIEM's external Ed25519 anchor baseline on dba_7a..dba_7f before "
                "executing direct PostgreSQL superuser tampering...[/]",
                border_style="yellow",
                padding=(0, 2),
            )
        )
        dba_labels = ("dba_7a", "dba_7b", "dba_7c", "dba_7d", "dba_7e", "dba_7f")
        dba_uuids = [UUID(world[lbl].tenant_id) for lbl in dba_labels]

        def _all_dba_tenants_anchored() -> dict[UUID, int] | None:
            rows = su.execute(
                """
                SELECT chain_id, max(chain_seq) AS anchored_seq
                FROM chain_anchors
                WHERE chain_id = ANY(%s)
                GROUP BY chain_id
                """,
                (dba_uuids,),
            ).fetchall()
            mapping = {UUID(str(r["chain_id"])): int(r["anchored_seq"]) for r in rows}
            if all(mapping.get(uid, 0) >= 3 for uid in dba_uuids):
                return mapping
            return None

        anchored_map, anchor_wait_s = _poll_until(
            _all_dba_tenants_anchored, timeout=ANCHOR_WAIT_TIMEOUT_SECONDS
        )
        if anchored_map is None:
            console.print("[bold red]Timed out waiting for external anchor baseline![/]")
            return 1
        console.print(
            f"  [green]✔ External Ed25519 anchor baseline confirmed for all 6 chains "
            f"(waited {anchor_wait_s:.1f}s). Applying superuser attacks...[/]"
        )

        # Prepare all 6 Rogue DBA attacks right after the anchor baseline so a single SIEM
        # verification cycle evaluates all of them without serial 30s waits.
        t7a_id = UUID(world["dba_7a"].tenant_id)
        t7b_id = UUID(world["dba_7b"].tenant_id)
        t7c_id = UUID(world["dba_7c"].tenant_id)
        t7d_id = UUID(world["dba_7d"].tenant_id)
        t7e_id = UUID(world["dba_7e"].tenant_id)
        t7f_id = UUID(world["dba_7f"].tenant_id)

        with _http_client(api_user_url, user_ip) as user_client:
            # 7a: add 3 post-anchor events so the deleted middle row sits >= anchored_seq.
            _seed_secrets(user_client, world["dba_7a"].actors["developer"].raw_key, "post7a", 3)
            # 7b: add 2 post-anchor events so the mutated row sits >= anchored_seq.
            _seed_secrets(user_client, world["dba_7b"].actors["developer"].raw_key, "post7b", 2)
            # 7c: add 1 post-anchor event (seq = anchored_seq + 1) so after deleting 1 row and
            # renumbering, max(chain_seq) == anchored_seq (Check 5 TRUNCATION stays clean!).
            _seed_secrets(user_client, world["dba_7c"].actors["developer"].raw_key, "post7c", 1)
            # 7f: perform 1 genuine READ via API (well below threshold=5).
            f_key = {"X-API-Key": world["dba_7f"].actors["developer"].raw_key}
            f_first = user_client.get("/v1/secrets?limit=1&offset=0", headers=f_key).json()[0]
            user_client.get(f"/v1/secrets/{f_first['secret_id']}", headers=f_key).raise_for_status()

        # --- Attack 7a: middle row DELETE -> SEQ_GAP
        del_seq_7a = anchored_map[t7a_id] + 2
        su.execute(
            "DELETE FROM audit_logs WHERE chain_id = %s AND chain_seq = %s",
            (t7a_id, del_seq_7a),
        )

        # --- Attack 7b: column UPDATE (ip_address) -> HASH_MISMATCH (exact log_id)
        target_seq_7b = anchored_map[t7b_id] + 1
        tampered_log_id_7b = int(
            su.execute(
                "SELECT log_id FROM audit_logs WHERE chain_id = %s AND chain_seq = %s",
                (t7b_id, target_seq_7b),
            ).fetchone()["log_id"]
        )
        su.execute(
            "UPDATE audit_logs SET ip_address = '203.0.113.250' WHERE log_id = %s",
            (tampered_log_id_7b,),
        )

        # --- Attack 7c (MAIN DEMO): DELETE row + recompute ALL subsequent hashes in Python!
        with psycopg.connect(su_dsn, autocommit=False, row_factory=dict_row) as tx_conn:
            with tx_conn.transaction():
                tx_conn.execute("SET LOCAL session_replication_role = replica")
                tx_conn.execute(
                    "DELETE FROM audit_logs WHERE chain_id = %s AND chain_seq = 2",
                    (t7c_id,),
                )
                rem_rows = tx_conn.execute(
                    """
                    SELECT log_id, created_at, tenant_id, actor_id, api_key_id,
                           action_type, target_resource, pg_catalog.host(ip_address) AS ip_host,
                           user_agent, request_id, signer, event_id, app_sig
                    FROM audit_logs
                    WHERE chain_id = %s
                    ORDER BY chain_seq ASC
                    """,
                    (t7c_id,),
                ).fetchall()
                running_prev = compute_genesis_hash(t7c_id)
                for new_seq, r in enumerate(rem_rows, start=1):
                    recomputed_curr = compute_entry_hash(
                        chain_id=t7c_id,
                        chain_seq=new_seq,
                        tenant_id=r["tenant_id"],
                        actor_id=r["actor_id"],
                        api_key_id=r["api_key_id"],
                        action_type=r["action_type"],
                        target_resource=r["target_resource"],
                        ip_host=r["ip_host"],
                        user_agent=r["user_agent"],
                        request_id=r["request_id"],
                        created_at=r["created_at"],
                        prev_hash=running_prev,
                        signer=r["signer"],
                        event_id=r["event_id"],
                        app_sig=bytes(r["app_sig"]),
                    )
                    tx_conn.execute(
                        """
                        UPDATE audit_logs
                        SET chain_seq = %s, prev_hash = %s, curr_hash = %s
                        WHERE log_id = %s AND created_at = %s
                        """,
                        (new_seq, running_prev, recomputed_curr, r["log_id"], r["created_at"]),
                    )
                    running_prev = recomputed_curr
                tx_conn.execute(
                    "UPDATE chain_head SET last_seq = %s, last_hash = %s WHERE chain_id = %s",
                    (len(rem_rows), running_prev, t7c_id),
                )

        # --- Attack 7d: Tail DELETE (last K rows) -> TRUNCATION
        anchor_seq_7d = anchored_map[t7d_id]
        su.execute(
            "DELETE FROM audit_logs WHERE chain_id = %s AND chain_seq >= %s",
            (t7d_id, anchor_seq_7d - 1),
        )
        rem_7d = su.execute(
            "SELECT chain_seq, curr_hash FROM audit_logs WHERE chain_id = %s ORDER BY chain_seq DESC LIMIT 1",
            (t7d_id,),
        ).fetchone()
        if rem_7d:
            su.execute(
                "UPDATE chain_head SET last_seq = %s, last_hash = %s WHERE chain_id = %s",
                (rem_7d["chain_seq"], bytes(rem_7d["curr_hash"]), t7d_id),
            )

        # --- Attack 7e: Replica-mode forged row (valid SHA-256 hash, rogue Ed25519 key) -> FORGED_ROW
        rogue_priv = Ed25519PrivateKey.generate()
        head_7e = su.execute(
            "SELECT last_seq, last_hash FROM chain_head WHERE chain_id = %s",
            (t7e_id,),
        ).fetchone()
        forged_seq = int(head_7e["last_seq"]) + 1
        forged_ts = datetime.now(timezone.utc)
        forged_ev = uuid4()
        forged_req = uuid4()
        forged_actor = UUID(world["dba_7e"].actors["developer"].user_id)
        forged_key = UUID(world["dba_7e"].actors["developer"].key_id)
        forged_sig = rogue_priv.sign(
            canonicalize_row_signature_payload(
                signer="api",
                event_id=forged_ev,
                tenant_id=t7e_id,
                actor_id=forged_actor,
                api_key_id=forged_key,
                action_type="WRITE",
                target_resource="forged-by-dba",
                ip_host=user_ip,
                user_agent="rogue-dba",
                request_id=forged_req,
                signed_at=forged_ts,
            )
        )
        forged_curr = compute_entry_hash(
            chain_id=t7e_id,
            chain_seq=forged_seq,
            tenant_id=t7e_id,
            actor_id=forged_actor,
            api_key_id=forged_key,
            action_type="WRITE",
            target_resource="forged-by-dba",
            ip_host=user_ip,
            user_agent="rogue-dba",
            request_id=forged_req,
            created_at=forged_ts,
            prev_hash=bytes(head_7e["last_hash"]),
            signer="api",
            event_id=forged_ev,
            app_sig=forged_sig,
        )
        with psycopg.connect(su_dsn, autocommit=False) as tx_conn:
            with tx_conn.transaction():
                tx_conn.execute("SET LOCAL session_replication_role = replica")
                tx_conn.execute(
                    """
                    INSERT INTO audit_logs (
                        chain_id, chain_seq, tenant_id, actor_id, api_key_id, action_type,
                        target_resource, ip_address, user_agent, request_id,
                        signer, event_id, app_sig, prev_hash, curr_hash, created_at
                    )
                    VALUES (%s, %s, %s, %s, %s, 'WRITE', 'forged-by-dba', %s, 'rogue-dba',
                            %s, 'api', %s, %s, %s, %s, %s)
                    """,
                    (
                        t7e_id,
                        forged_seq,
                        t7e_id,
                        forged_actor,
                        forged_key,
                        user_ip,
                        forged_req,
                        forged_ev,
                        forged_sig,
                        bytes(head_7e["last_hash"]),
                        forged_curr,
                        forged_ts,
                    ),
                )
                tx_conn.execute(
                    "UPDATE chain_head SET last_seq = %s, last_hash = %s WHERE chain_id = %s",
                    (forged_seq, forged_curr, t7e_id),
                )

        # --- Attack 7f: Replica-mode replay of genuine READ row 10x (threshold=5)
        #     -> SIEM emits EVIDENCE_TAMPERED (innocent key NOT revoked!) + verifier REPLAYED_ROW
        src_7f = su.execute(
            """
            SELECT tenant_id, actor_id, api_key_id, action_type, target_resource,
                   pg_catalog.host(ip_address) AS ip_host, user_agent, request_id,
                   signer, event_id, app_sig, signed_at
            FROM audit_logs
            WHERE chain_id = %s AND action_type = 'READ'
            ORDER BY chain_seq DESC LIMIT 1
            """,
            (t7f_id,),
        ).fetchone()
        head_7f = su.execute(
            "SELECT last_seq, last_hash FROM chain_head WHERE chain_id = %s",
            (t7f_id,),
        ).fetchone()
        cur_seq_7f = int(head_7f["last_seq"])
        cur_hash_7f = bytes(head_7f["last_hash"])
        with psycopg.connect(su_dsn, autocommit=False) as tx_conn:
            with tx_conn.transaction():
                tx_conn.execute("SET LOCAL session_replication_role = replica")
                for _ in range(10):
                    cur_seq_7f += 1
                    rep_ts = datetime.now(timezone.utc)
                    rep_curr = compute_entry_hash(
                        chain_id=t7f_id,
                        chain_seq=cur_seq_7f,
                        tenant_id=src_7f["tenant_id"],
                        actor_id=src_7f["actor_id"],
                        api_key_id=src_7f["api_key_id"],
                        action_type=src_7f["action_type"],
                        target_resource=src_7f["target_resource"],
                        ip_host=src_7f["ip_host"],
                        user_agent=src_7f["user_agent"],
                        request_id=src_7f["request_id"],
                        created_at=rep_ts,
                        prev_hash=cur_hash_7f,
                        signer=src_7f["signer"],
                        event_id=src_7f["event_id"],
                        app_sig=bytes(src_7f["app_sig"]),
                    )
                    tx_conn.execute(
                        """
                        INSERT INTO audit_logs (
                            chain_id, chain_seq, tenant_id, actor_id, api_key_id, action_type,
                            target_resource, ip_address, user_agent, request_id,
                            signer, event_id, app_sig, prev_hash, curr_hash, created_at, signed_at
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        """,
                        (
                            t7f_id,
                            cur_seq_7f,
                            src_7f["tenant_id"],
                            src_7f["actor_id"],
                            src_7f["api_key_id"],
                            src_7f["action_type"],
                            src_7f["target_resource"],
                            src_7f["ip_host"],
                            src_7f["user_agent"],
                            src_7f["request_id"],
                            src_7f["signer"],
                            src_7f["event_id"],
                            bytes(src_7f["app_sig"]),
                            cur_hash_7f,
                            rep_curr,
                            rep_ts,
                            src_7f["signed_at"],
                        ),
                    )
                    cur_hash_7f = rep_curr
                tx_conn.execute(
                    "UPDATE chain_head SET last_seq = %s, last_hash = %s WHERE chain_id = %s",
                    (cur_seq_7f, cur_hash_7f, t7f_id),
                )
                tx_conn.execute("NOTIFY audit_events")

        tamper_ts = time.monotonic()

        # First poll 7f's active-response suppression (`EVIDENCE_TAMPERED` via LISTEN ~1-2s).
        # Alert floor for the Rogue DBA polls below: each dba_7* tenant is unique per run,
        # so `s6_started` (captured before scenario 6) safely excludes earlier runs' alerts.
        ev_tampered_alert, ev_tampered_lat = _poll_until(
            lambda: su.execute(
                """
                SELECT rule_id, severity, action_taken
                FROM security_alerts
                WHERE rule_id = 'EVIDENCE_TAMPERED'
                  AND tenant_id = %s
                  AND created_at >= %s
                ORDER BY created_at DESC LIMIT 1
                """,
                (t7f_id, s6_started),
            ).fetchone(),
            timeout=RULE_ALERT_TIMEOUT_SECONDS,
        )

        def _chain_alert(tid: UUID, vtype: str) -> dict[str, Any] | None:
            return su.execute(
                """
                SELECT rule_id, severity, action_taken, evidence
                FROM security_alerts
                WHERE rule_id = 'CHAIN_INTEGRITY'
                  AND tenant_id = %s
                  AND evidence->>'violation_type' = %s
                  AND created_at >= %s
                ORDER BY created_at DESC LIMIT 1
                """,
                (tid, vtype, s6_started),
            ).fetchone()

        # Poll all 6 chain verifier detections (evaluated together on SIEM's next verify tick).
        def _poll_chain(tid: UUID, vtype: str) -> tuple[dict[str, Any] | None, float]:
            rem_timeout = max(5.0, VERIFIER_ALERT_TIMEOUT_SECONDS - (time.monotonic() - tamper_ts))
            found, _ = _poll_until(lambda: _chain_alert(tid, vtype), timeout=rem_timeout)
            return found, time.monotonic() - tamper_ts

        # --- Report 7a
        _print_scenario_intro(
            console,
            "7a",
            "Rogue DBA — Middle Row DELETE",
            "Superuser deletes an interior audit_logs row -> Check 1 reports exact missing chain_seq.",
        )
        a7a, lat7a = _poll_chain(t7a_id, "SEQ_GAP")
        s7a = ScenarioOutcome(
            code="7a",
            title="Rogue DBA: Middle Row DELETE",
            expected=f"CHAIN_INTEGRITY (SEQ_GAP @ seq={del_seq_7a})",
            observed=(
                f"SEQ_GAP @ seq={a7a['evidence'].get('chain_seq')}" if a7a else "NO_ALERT"
            ),
            action="ALERT_CRITICAL",
            latency_s=lat7a,
            passed=(a7a is not None and int(a7a["evidence"].get("chain_seq", -1)) == del_seq_7a),
        )
        outcomes.append(s7a)
        _print_verdict(console, s7a)

        # --- Report 7b
        _print_scenario_intro(
            console,
            "7b",
            "Rogue DBA — Column UPDATE (ip_address)",
            "Superuser alters ip_address in place -> Check 3 recomputes SHA-256 and pinpoints log_id.",
        )
        a7b, lat7b = _poll_chain(t7b_id, "HASH_MISMATCH")
        s7b = ScenarioOutcome(
            code="7b",
            title="Rogue DBA: Column UPDATE",
            expected=f"HASH_MISMATCH (log_id={tampered_log_id_7b})",
            observed=(
                f"HASH_MISMATCH (log_id={a7b['evidence'].get('log_id')})" if a7b else "NO_ALERT"
            ),
            action="ALERT_CRITICAL",
            latency_s=lat7b,
            passed=(
                a7b is not None
                and int(a7b["evidence"].get("log_id", -1)) == tampered_log_id_7b
            ),
        )
        outcomes.append(s7b)
        _print_verdict(console, s7b)

        # --- Report 7c (MAIN PROJECT DEMO — highlighted)
        _print_scenario_intro(
            console,
            "7c",
            "Rogue DBA — Delete + Full Hash-Chain Recomputation [KEY DEMO]",
            "Superuser deletes a row, renumbers chain_seq, and recomputes EVERY SHA-256 hash; "
            "internal links and Ed25519 app_sig all stay valid — ONLY external anchor catches it!",
        )
        a7c, lat7c = _poll_chain(t7c_id, "ANCHOR_MISMATCH")
        all_7c_vtypes = {
            r["vtype"]
            for r in su.execute(
                """
                SELECT evidence->>'violation_type' AS vtype
                FROM security_alerts
                WHERE rule_id = 'CHAIN_INTEGRITY' AND tenant_id = %s
                """,
                (t7c_id,),
            ).fetchall()
        }
        only_anchor_caught = a7c is not None and all_7c_vtypes == {"ANCHOR_MISMATCH"}
        if only_anchor_caught:
            console.print(
                Panel(
                    f"[bold bright_green]★ WHY HASH CHAINS ALONE ARE NOT ENOUGH — PROVEN LIVE ★[/]\n"
                    f"  • Internal Checks 1–3 (seq, prev_hash, curr_hash): [green]PASSED (recomputed by DBA)[/]\n"
                    f"  • Checks 8–9 (Ed25519 app_sig & uniqueness):       [green]PASSED (remaining rows genuine)[/]\n"
                    f"  • Check 4 (External Ed25519 Anchor in anchors.jsonl): [bold red]CAUGHT ANCHOR_MISMATCH![/]\n"
                    f"    Expected anchor hash: [cyan]{str(a7c['evidence'].get('expected_hash'))[:24]}…[/]\n"
                    f"    Found recomputed DB:  [magenta]{str(a7c['evidence'].get('found_hash'))[:24]}…[/]",
                    border_style="bright_yellow",
                    padding=(0, 2),
                )
            )
        s7c = ScenarioOutcome(
            code="7c",
            title="Rogue DBA: Delete + Recompute Chain",
            expected="ONLY ANCHOR_MISMATCH (Checks 1-3,8-9 clean)",
            observed=",".join(sorted(all_7c_vtypes)) if all_7c_vtypes else "NO_ALERT",
            action="EXTERNAL_ANCHOR_HIT",
            latency_s=lat7c,
            passed=only_anchor_caught,
        )
        outcomes.append(s7c)
        _print_verdict(console, s7c)

        # --- Report 7d
        _print_scenario_intro(
            console,
            "7d",
            "Rogue DBA — Tail Truncation (DELETE last K rows)",
            "Superuser drops the newest anchored rows -> Check 5 detects DB max(seq) < anchor seq.",
        )
        a7d, lat7d = _poll_chain(t7d_id, "TRUNCATION")
        s7d = ScenarioOutcome(
            code="7d",
            title="Rogue DBA: Tail Truncation",
            expected="CHAIN_INTEGRITY (TRUNCATION)",
            observed="TRUNCATION" if a7d else "NO_ALERT",
            action="ALERT_CRITICAL",
            latency_s=lat7d,
            passed=(a7d is not None),
        )
        outcomes.append(s7d)
        _print_verdict(console, s7d)

        # --- Report 7e
        _print_scenario_intro(
            console,
            "7e",
            "Rogue DBA — Replica-Mode Forged Row",
            "Superuser bypasses trigger (`session_replication_role=replica`) with valid SHA-256 -> Check 8 catches invalid Ed25519 app_sig.",
        )
        a7e, lat7e = _poll_chain(t7e_id, "FORGED_ROW")
        s7e = ScenarioOutcome(
            code="7e",
            title="Rogue DBA: Replica Forged Row",
            expected="CHAIN_INTEGRITY (FORGED_ROW)",
            observed="FORGED_ROW" if a7e else "NO_ALERT",
            action="ALERT_CRITICAL",
            latency_s=lat7e,
            passed=(a7e is not None),
        )
        outcomes.append(s7e)
        _print_verdict(console, s7e)

        # --- Report 7f
        _print_scenario_intro(
            console,
            "7f",
            "Rogue DBA — Genuine Row Replay Framing Attack",
            "Superuser replays an innocent user's READ row 10x -> SIEM suppresses revocation (EVIDENCE_TAMPERED) & verifier flags REPLAYED_ROW.",
        )
        a7f_replay, lat7f = _poll_chain(t7f_id, "REPLAYED_ROW")
        with _http_client(api_user_url, user_ip) as user_client:
            innocent_status = user_client.get(
                "/v1/whoami",
                headers={"X-API-Key": world["dba_7f"].actors["developer"].raw_key},
            ).status_code
        key_still_active = not bool(
            su.execute(
                "SELECT is_revoked FROM api_keys WHERE key_id = %s",
                (UUID(world["dba_7f"].actors["developer"].key_id),),
            ).fetchone()["is_revoked"]
        )
        s7f_ok = (
            ev_tampered_alert is not None
            and ev_tampered_alert["action_taken"] == "SUPPRESSED_TAMPERED_EVIDENCE"
            and a7f_replay is not None
            and key_still_active
            and innocent_status == 200
        )
        s7f = ScenarioOutcome(
            code="7f",
            title="Rogue DBA: Replay Framing Defense",
            expected="EVIDENCE_TAMPERED + REPLAYED_ROW + key 200",
            observed=(
                f"EVIDENCE_TAMPERED+REPLAYED_ROW (key={innocent_status})"
                if (ev_tampered_alert and a7f_replay)
                else "INCOMPLETE"
            ),
            action=(
                ev_tampered_alert["action_taken"] if ev_tampered_alert else "NONE"
            ),
            latency_s=ev_tampered_lat if ev_tampered_alert else lat7f,
            passed=s7f_ok,
        )
        outcomes.append(s7f)
        _print_verdict(console, s7f)

        # =============================== 8. DBA BLINDNESS & CIPHERTEXT SWAP
        _print_scenario_intro(
            console,
            "8",
            "DBA Ciphertext Blindness & AAD Swap Detection",
            "Superuser inspects raw vault_secrets bytes (no plaintext) and swaps ciphertext across rows -> API 500 + INTEGRITY_FAILURE.",
        )
        s8_started = _db_now(su)
        dba8 = world["dba_8"]
        canary = f"ZERO_TRUST_CANARY_{uuid4().hex}"
        with _http_client(api_user_url, user_ip) as user_client:
            hdr8 = {"X-API-Key": dba8.actors["admin"].raw_key}
            sid_alpha = user_client.post(
                "/v1/secrets",
                headers=hdr8,
                json={"secret_name": "alpha.master", "plaintext": canary},
            ).json()["secret_id"]
            sid_beta = user_client.post(
                "/v1/secrets",
                headers=hdr8,
                json={"secret_name": "beta.target", "plaintext": "distinct-beta-secret"},
            ).json()["secret_id"]

        raw_rows = su.execute(
            """
            SELECT secret_id, ciphertext, iv_nonce, auth_tag, wrapped_dek, dek_nonce
            FROM vault_secrets
            WHERE tenant_id = %s
            """,
            (UUID(dba8.tenant_id),),
        ).fetchall()
        canary_bytes = canary.encode("utf-8")
        plaintext_leaked = any(
            canary_bytes in bytes(r[col])
            for r in raw_rows
            for col in ("ciphertext", "iv_nonce", "auth_tag", "wrapped_dek", "dek_nonce")
        )
        alpha_row = next(r for r in raw_rows if str(r["secret_id"]) == sid_alpha)
        console.print(
            f"  [dim]Superuser SELECT ciphertext preview:[/] "
            f"[magenta]0x{bytes(alpha_row['ciphertext']).hex()[:40]}…[/] "
            f"[green](canary plaintext absent from all bytea columns)[/]"
        )

        # Swap alpha's ciphertext/nonce/tag onto beta's row -> AAD(tenant_id||secret_id) mismatch!
        su.execute(
            """
            UPDATE vault_secrets
            SET ciphertext = %s, iv_nonce = %s, auth_tag = %s
            WHERE secret_id = %s
            """,
            (
                bytes(alpha_row["ciphertext"]),
                bytes(alpha_row["iv_nonce"]),
                bytes(alpha_row["auth_tag"]),
                UUID(sid_beta),
            ),
        )
        with _http_client(api_user_url, user_ip) as user_client:
            swap_resp = user_client.get(
                f"/v1/secrets/{sid_beta}",
                headers={"X-API-Key": dba8.actors["admin"].raw_key},
            )

        integ_alert, integ_lat = _poll_until(
            lambda: su.execute(
                """
                SELECT rule_id, severity, action_taken
                FROM security_alerts
                WHERE rule_id = 'INTEGRITY_FAILURE'
                  AND tenant_id = %s
                  AND evidence->>'target_resource' = %s
                  AND created_at >= %s
                ORDER BY created_at DESC LIMIT 1
                """,
                (UUID(dba8.tenant_id), f"integrity:{sid_beta}", s8_started),
            ).fetchone(),
            timeout=RULE_ALERT_TIMEOUT_SECONDS,
        )
        s8_ok = (
            not plaintext_leaked
            and swap_resp.status_code == 500
            and integ_alert is not None
            and integ_alert["severity"] == "CRITICAL"
        )
        s8 = ScenarioOutcome(
            code="8",
            title="DBA Blindness & AAD Swap",
            expected="No plaintext + HTTP 500 + INTEGRITY_FAILURE",
            observed=(
                f"HTTP {swap_resp.status_code} + {integ_alert['rule_id']}"
                if integ_alert
                else f"HTTP {swap_resp.status_code} + NO_ALERT"
            ),
            action="AAD_REJECTED",
            latency_s=integ_lat,
            passed=s8_ok,
        )
        outcomes.append(s8)
        _print_verdict(console, s8)

    # ======================================================= 9. SUMMARY TABLE
    console.print()
    table = Table(
        title="Zero Trust SIEM Vault Attack Simulation Summary (Forensic Data Preserved)",
        box=box.ROUNDED,
        header_style="bold cyan",
        show_lines=False,
    )
    table.add_column("#", style="bold", width=4)
    table.add_column("Scenario", width=33)
    table.add_column("Expected", width=25)
    table.add_column("Observed", width=22)
    table.add_column("Detect", justify="right", width=8)
    table.add_column("Result", justify="center", width=8)

    for item in outcomes:
        det_txt = f"{item.latency_s:.2f}s" if item.latency_s is not None else "—"
        res_txt = "[bold green]PASS[/]" if item.passed else "[bold red]FAIL[/]"
        table.add_row(
            item.code,
            item.title,
            item.expected,
            item.observed,
            det_txt,
            res_txt,
        )

    console.print(table)
    passed_count = sum(1 for o in outcomes if o.passed)
    all_passed = passed_count == len(outcomes)
    if all_passed:
        console.print(
            f"\n[bold green]ALL {len(outcomes)}/{len(outcomes)} SCENARIOS PASSED.[/] "
            "[dim]Audit chains, anchors, and alerts left intact in PostgreSQL for inspection.[/]"
        )
        return 0

    console.print(
        f"\n[bold red]SIMULATION FAILED ({passed_count}/{len(outcomes)} passed).[/]"
    )
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Zero Trust SIEM Vault end-to-end attack scenarios.")
    parser.add_argument(
        "--short",
        action="store_true",
        help="Short CI mode (~5s normal baseline traffic instead of ~30s).",
    )
    args = parser.parse_args(argv)
    return run_simulation(short_mode=args.short)


if __name__ == "__main__":
    sys.exit(main())
