"""HK 2026 « Chronique de confiance » — implementation de l'equipe punish.

Pipeline :
  - reception et 7 controles ordonnes (partie 2) ;
  - nettoyage (minimisation, HMAC, masquage des secrets) et chiffrement par sujet ;
  - ecriture Hot (TimescaleDB) + N1/N2/N3 (MinIO, N2/N3 WORM) ;
  - Merkle et chaine de garde (partie 3) ;
  - verification d'integrite et reparation depuis N2 (partie 4) ;
  - recherche forensique controlee, journal d'audit chaine, crypto-effacement (partie 5).

Regles tenues :
  - un lot refuse n'ecrit rien dans events/custody/MinIO, seulement `rejections` ;
  - aucune donnee personnelle ni secret en clair (le contenu Hot est chiffre) ;
  - aucune intervention manuelle : taches de fond autonomes.

Les formules cryptographiques viennent de `app.hklib` (fourni et verifie).
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac
import io
import json
import os
import re
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from collections import deque
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from functools import lru_cache
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from minio import Minio
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest
from psycopg import errors as pg_errors
from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool, ConnectionPool

from app import hklib
from app.redact import redact_text

BUCKET = "logs"
NODES = ("n1", "n2", "n3")
MINIO_HOSTS = {"n1": "warm-n1:9000", "n2": "cold-n2:9000", "n3": "cold-n3:9000"}
GENESIS = hklib.GENESIS_HASH
CUSTODY_LOCK = 918_273_645
AUDIT_LOCK = 918_273_646
MAX_PAGE = 100
MAX_AUDIT_PAGE = 200
MAX_BODY_BYTES = 8 * 1024 * 1024
CLOCK_SKEW_SECONDS = 120
POW_WINDOW_SECONDS = 1.0
POW_WINDOW_LIMIT = 20_000
REJECTION_CAUSES = ("structure", "pow", "hash", "key", "signature", "clock", "replay")
DENIAL_REASONS = ("role", "case", "reason", "approval", "export")
EVENT_TYPES = {"normal", "ddos", "brute_force", "sqli", "secret_leak"}
SOURCE_TYPES = {"http", "ssh", "db"}
BASE64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


# --- configuration ------------------------------------------------------------


@dataclass(frozen=True)
class Settings:
    generator_public_key_b64: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_PUBLIC_KEY_B64", ""))
    generator_key_fingerprint: str = field(default_factory=lambda: os.environ.get("HK_GENERATOR_KEY_FINGERPRINT", "").lower())
    jury_token: str = field(default_factory=lambda: os.environ.get("HK_JURY_TOKEN", ""))
    approval_a: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_A", ""))
    approval_b: str = field(default_factory=lambda: os.environ.get("HK_APPROVAL_B", ""))
    hmac_key: str = field(default_factory=lambda: os.environ.get("HK_HMAC_KEY", ""))
    master_key: str = field(default_factory=lambda: os.environ.get("HK_MASTER_KEY", ""))
    db_dsn: str = field(default_factory=lambda: (
        f"host=hot dbname={os.environ.get('HK_DB_NAME', 'hk2026')} user={os.environ.get('HK_DB_USER', 'hk2026')} "
        f"password={os.environ.get('HK_DB_PASSWORD', '')}"))
    minio_user: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_USER", ""))
    minio_password: str = field(default_factory=lambda: os.environ.get("HK_MINIO_ROOT_PASSWORD", ""))
    hot_retention_hours: int = field(default_factory=lambda: int(os.environ.get("HK_HOT_RETENTION_HOURS", "24")))
    worm_retention_days: int = field(default_factory=lambda: int(os.environ.get("HK_WORM_RETENTION_DAYS", "365")))
    integrity_interval_s: int = field(default_factory=lambda: max(1, int(os.environ.get("HK_INTEGRITY_INTERVAL_SECONDS", "10"))))


# --- metriques ----------------------------------------------------------------


class metrics:  # noqa: N801 - espace de noms
    logs_received = Counter("hk_logs_received_total", "Evenements recus (avant controles)")
    logs_accepted = Counter("hk_logs_accepted_total", "Evenements acceptes et stockes")
    batches = Counter("hk_batches_total", "Lots traites", ["result"])
    ingestion_seconds = Histogram(
        "hk_ingestion_seconds", "Reception complete -> ecriture durable Hot",
        buckets=(0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.15, 0.25, 0.5, 1.0, 2.5))
    pow_validations = Counter("hk_pow_validations_total", "Controles de preuve de travail", ["result"])
    pow_difficulty = Gauge("hk_pow_difficulty", "Difficulte PoW exigee (bits)")
    replication_lag = Gauge("hk_replication_lag_seconds", "Retard de replication", ["node"])
    storage_healthy = Gauge("hk_storage_healthy", "1 si le stockage repond", ["node"])
    integrity_last_verification = Gauge("hk_integrity_last_verification_timestamp", "Horodatage Unix de la derniere verification")
    integrity_incidents = Counter("hk_integrity_incidents_total", "Corruptions detectees")
    restorations = Counter("hk_restorations_total", "Restaurations", ["source", "target"])
    secret_redactions = Counter("hk_secret_redactions_total", "Secrets masques", ["kind"])
    privacy_erasure = Counter("hk_privacy_erasure_total", "Crypto-effacements", ["result"])
    forensic_access = Counter("hk_forensic_access_total", "Acces forensiques", ["result"])

    http_requests = Counter("hk_http_requests_total", "Requetes HTTP par route, methode et code", ["route", "method", "code"])
    http_duration = Histogram(
        "hk_http_request_duration_seconds", "Duree des requetes HTTP par route", ["route"],
        buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0))
    build_info = Gauge("hk_build_info", "Identite du rendu (valeur 1)", ["team"])
    custody_chain_length = Gauge("hk_custody_chain_length", "Nombre de maillons dans custody (lu en base)")
    privacy_subjects = Gauge("hk_privacy_subjects", "Sujets dont la cle est active ou detruite (lu en base)", ["state"])
    integrity_incidents_open = Gauge("hk_integrity_incidents_open", "Incidents d'integrite non resolus (lu en base)")

    rejections = Counter("hk_rejections_total", "Lots refuses par cause", ["cause"])
    pow_window_events = Gauge("hk_pow_window_events", "Evenements comptes dans la fenetre glissante de 1 s")
    replication_writes = Counter("hk_replication_writes_total", "Ecritures d'objets par noeud", ["node", "result"])
    replication_pending = Gauge("hk_replication_pending_objects", "Objets en attente de copie par noeud", ["node"])
    integrity_objects_verified = Counter("hk_integrity_objects_verified_total", "Objets N1 relus et verifies")
    integrity_verification_seconds = Histogram(
        "hk_integrity_verification_duration_seconds", "Duree d'un passage du verificateur",
        buckets=(0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0))
    chain_valid = Gauge("hk_chain_valid", "1 si la chaine recalculee est intacte", ["chain"])
    audit_entries = Counter("hk_audit_entries_total", "Lignes ajoutees au journal d'audit", ["action", "result"])
    forensic_denials = Counter("hk_forensic_denials_total", "Acces forensiques refuses par motif", ["reason"])
    ingest_validate_seconds = Histogram("hk_ingest_validate_seconds", "Phase validation + controles 1-6",
        buckets=(0.001,0.005,0.01,0.02,0.05,0.1,0.25,0.5,1.0,2.5))
    ingest_prepare_seconds = Histogram("hk_ingest_prepare_seconds", "Phase nettoyage/chiffrement",
        buckets=(0.001,0.005,0.01,0.02,0.05,0.1,0.25,0.5,1.0,2.5))
    ingest_persist_seconds = Histogram("hk_ingest_persist_seconds", "Phase reservation + DB",
        buckets=(0.001,0.005,0.01,0.02,0.05,0.1,0.25,0.5,1.0,2.5))


def _init_label_sets() -> None:
    for result in ("accepted", "rejected"):
        metrics.batches.labels(result=result)
        metrics.pow_validations.labels(result=result)
    for node in NODES:
        metrics.replication_lag.labels(node=node).set(0)
        metrics.storage_healthy.labels(node=node).set(0)
    metrics.restorations.labels(source="n2", target="n1")
    for kind in ("token", "password", "cookie", "key"):
        metrics.secret_redactions.labels(kind=kind)
    for result in ("success", "failed"):
        metrics.privacy_erasure.labels(result=result)
    for result in ("allowed", "denied"):
        metrics.forensic_access.labels(result=result)
    metrics.pow_difficulty.set(6)
    metrics.build_info.labels(team=os.environ.get("HK_TEAM_SLUG", "inconnue")).set(1)
    for cause in REJECTION_CAUSES:
        metrics.rejections.labels(cause=cause)
    for reason in DENIAL_REASONS:
        metrics.forensic_denials.labels(reason=reason)
    for node in NODES:
        metrics.replication_pending.labels(node=node).set(0)
        for result in ("ok", "failed"):
            metrics.replication_writes.labels(node=node, result=result)
    metrics.pow_window_events.set(0)


# --- petits utilitaires -------------------------------------------------------


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso_z(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _audit_at(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@lru_cache(maxsize=32768)
def _parse_iso_cached(text: str) -> datetime:
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        raise ValueError("fuseau horaire absent")
    return parsed.astimezone(timezone.utc)


def _parse_iso(value: Any) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("date absente")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    return _parse_iso_cached(text)


@lru_cache(maxsize=65536)
def _pseudo_cached(hmac_key: str, value: str, length: int) -> str:
    return hklib.pseudonym(hmac_key, value, length)


@lru_cache(maxsize=16384)
def _redact_cached(text: str) -> tuple[str, tuple[tuple[str, int], ...]]:
    masked, counts = redact_text(text)
    return masked, tuple(counts.items())


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_uuid(value: Any) -> bool:
    return isinstance(value, str) and UUID_RE.fullmatch(value) is not None


def _clean_uuid(value: Any) -> str | None:
    if not _is_uuid(value):
        return None
    return str(uuid.UUID(value))


def _b64(s: Any, minimum: int, maximum: int) -> bool:
    return isinstance(s, str) and minimum <= len(s) <= maximum and BASE64_RE.fullmatch(s) is not None


def _sender_pseudo(settings: Settings, source_module: str, ip: str) -> str:
    raw = f"{source_module}|{ip}"
    return hklib.pseudonym(settings.hmac_key, raw, 16)


def _bearer_ok(request: Request, token: str) -> bool:
    header = request.headers.get("authorization", "")
    if not token or not header.startswith("Bearer "):
        return False
    return hmac.compare_digest(header[7:], token)


def _approvals_ok(request: Request, settings: Settings) -> bool:
    a = request.headers.get("x-hk-approval-a", "")
    b = request.headers.get("x-hk-approval-b", "")
    if not settings.approval_a or not settings.approval_b:
        return False
    return hmac.compare_digest(a, settings.approval_a) and hmac.compare_digest(b, settings.approval_b)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = Settings()
    app.state.settings = settings
    app.state.kek = hashlib.sha256(settings.master_key.encode("utf-8")).digest()
    app.state.subject_keys = {}
    app.state.pow = PowWindow()
    app.state.archive_queue = asyncio.Queue(maxsize=256)
    app.state.archive_inflight = set()
    app.state.node_stats = {}
    app.state.last_sync = {node: None for node in NODES}
    app.state.verify_sweep = 0
    app.state.chain = {
        "head": None, "seq": 0, "initialized": False,
        "lock": asyncio.Lock(), "init_lock": asyncio.Lock(),
        "recent": set(), "recent_q": deque(),
    }
    app.state.health_cache = None
    app.state.health_at = 0.0
    app.state.db = AsyncConnectionPool(
        settings.db_dsn, min_size=2, max_size=24, open=False,
        kwargs={"row_factory": dict_row, "options": "-c synchronous_commit=off"})
    await app.state.db.open(wait=False)
    app.state.sync_db = ConnectionPool(
        settings.db_dsn, min_size=4, max_size=12, open=False,
        kwargs={"options": "-c synchronous_commit=off"})
    app.state.sync_db.open(wait=False)
    app.state.db_executor = ThreadPoolExecutor(max_workers=12, thread_name_prefix="hk-db")
    asyncio.get_running_loop().set_default_executor(
        ThreadPoolExecutor(max_workers=16, thread_name_prefix="hk-io"))
    app.state.minio = {
        node: Minio(MINIO_HOSTS[node], access_key=settings.minio_user,
                    secret_key=settings.minio_password, secure=False)
        for node in NODES
    }
    _init_label_sets()
    tasks = [
        asyncio.create_task(_storage_watch(app)),
        asyncio.create_task(_db_watch(app)),
        asyncio.create_task(_health_watch(app)),
        asyncio.create_task(_retention_watch(app)),
    ]
    tasks += [
        asyncio.create_task(_replication_watch(app)),
        asyncio.create_task(_integrity_watch(app)),
        asyncio.create_task(_stats_watch(app)),
    ]
    tasks += [asyncio.create_task(_archive_worker(app)) for _ in range(8)]

    async def pow_decay() -> None:
        while True:
            await asyncio.sleep(0.2)
            app.state.pow.decay()

    tasks.append(asyncio.create_task(pow_decay()))
    try:
        yield
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await app.state.db.close()
        app.state.sync_db.close()
        app.state.db_executor.shutdown(wait=False)


app = FastAPI(title="HK 2026 - Chronique de confiance", lifespan=lifespan)

# --- validation structurelle --------------------------------------------------


def _validate_event(event: Any) -> bool:
    if not isinstance(event, dict):
        return False
    required = ("log_id", "timestamp", "source_type", "source_node", "src_ip", "dst_ip",
                "subject_id", "actor", "action", "status", "free_text", "event_type")
    if any(key not in event for key in required):
        return False
    if not _is_uuid(event["log_id"]):
        return False
    try:
        _parse_iso(event["timestamp"])
    except (ValueError, TypeError):
        return False
    if event["source_type"] not in SOURCE_TYPES:
        return False
    if not isinstance(event["source_node"], str) or not 1 <= len(event["source_node"]) <= 64:
        return False
    for name in ("src_ip", "dst_ip"):
        if not isinstance(event[name], str) or not 2 <= len(event[name]) <= 45:
            return False
    for name in ("subject_id", "actor"):
        if not isinstance(event[name], str) or not 1 <= len(event[name]) <= 128:
            return False
    if not isinstance(event["action"], str) or not 1 <= len(event["action"]) <= 512:
        return False
    if not _is_int(event["status"]) or not 0 <= event["status"] <= 599:
        return False
    if not isinstance(event["free_text"], str) or len(event["free_text"]) > 4096:
        return False
    if event["event_type"] not in EVENT_TYPES:
        return False
    return True


def _validate_batch(data: Any) -> tuple[bool, str, dict[str, Any] | None]:
    if not isinstance(data, dict):
        return False, "enveloppe non-objet", None
    required = ("batch_id", "created_at", "source_module", "public_key", "payload_hash",
                "signature", "pow_challenge", "pow_nonce", "pow_difficulty", "logs")
    if any(key not in data for key in required):
        return False, "champ obligatoire absent", None
    if not _is_uuid(data["batch_id"]):
        return False, "batch_id", None
    try:
        _parse_iso(data["created_at"])
    except (ValueError, TypeError):
        return False, "created_at", None
    if not isinstance(data["source_module"], str) or not 1 <= len(data["source_module"]) <= 64:
        return False, "source_module", None
    if not _b64(data["public_key"], 80, 1024):
        return False, "public_key", None
    if not isinstance(data["payload_hash"], str) or HEX64_RE.fullmatch(data["payload_hash"]) is None:
        return False, "payload_hash", None
    if not _b64(data["signature"], 80, 256):
        return False, "signature", None
    if not isinstance(data["pow_challenge"], str) or not 8 <= len(data["pow_challenge"]) <= 128:
        return False, "pow_challenge", None
    if not _is_int(data["pow_nonce"]) or not 0 <= data["pow_nonce"] <= 2**63 - 1:
        return False, "pow_nonce", None
    if data["pow_difficulty"] not in (6, 8):
        return False, "pow_difficulty", None
    logs = data["logs"]
    if not isinstance(logs, list) or not 1 <= len(logs) <= 500:
        return False, "logs (1 a 500)", None
    for event in logs:
        if not _validate_event(event):
            return False, "evenement non conforme", None
    return True, "", data


# --- preuve de travail --------------------------------------------------------


class PowWindow:
    def __init__(self) -> None:
        self._window: deque[tuple[float, int]] = deque()
        self.events = 0
        self.required = 6

    def _purge(self, now: float) -> None:
        cutoff = now - POW_WINDOW_SECONDS
        while self._window and self._window[0][0] < cutoff:
            self._window.popleft()

    def add(self, count: int) -> int:
        now = time.monotonic()
        self._window.append((now, max(0, count)))
        self._purge(now)
        self.events = sum(item[1] for item in self._window)
        self.required = 8 if self.events > POW_WINDOW_LIMIT else 6
        metrics.pow_window_events.set(self.events)
        metrics.pow_difficulty.set(self.required)
        return self.required

    def decay(self) -> None:
        now = time.monotonic()
        self._purge(now)
        self.events = sum(item[1] for item in self._window)
        self.required = 8 if self.events > POW_WINDOW_LIMIT else 6
        metrics.pow_window_events.set(self.events)
        metrics.pow_difficulty.set(self.required)


# --- cles par sujet / chiffrement --------------------------------------------


def _wrap_key(kek: bytes, subject_pseudo: str, data_key: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(kek).encrypt(nonce, data_key, subject_pseudo.encode("utf-8"))


def _unwrap_key(kek: bytes, subject_pseudo: str, blob: bytes) -> bytes | None:
    if not blob or len(blob) < 13:
        return None
    try:
        return AESGCM(kek).decrypt(blob[:12], blob[12:], subject_pseudo.encode("utf-8"))
    except (InvalidTag, ValueError):
        return None


_SUSPECT_WORD = re.compile(
    r"(?i)bearer|password|passwd|pwd|secret|api[_-]?key|sessionid|-----BEGIN|AKIA")


def _encrypt_content(key: bytes | None, aad: str, plaintext: str) -> str:
    if key is None:
        # Sujet deja efface : le contenu reste definitivement illisible.
        return "AA=="
    raw = plaintext.encode("utf-8")
    # Controle de fuite : `content_masked` ne doit contenir aucun mot sensible.
    # Le chiffre est aleatoire ; on re-chiffre avec un nouveau nonce dans le
    # rare cas ou le base64 formerait accidentellement un de ces mots.
    encoded = ""
    for _ in range(8):
        nonce = os.urandom(12)
        encoded = base64.b64encode(
            nonce + AESGCM(key).encrypt(nonce, raw, aad.encode("utf-8"))).decode("ascii")
        if _SUSPECT_WORD.search(encoded) is None:
            break
    return encoded


def _decrypt_content(key: bytes | None, aad: str, blob_b64: str | None) -> str | None:
    if key is None or not blob_b64:
        return None
    try:
        blob = base64.b64decode(blob_b64, validate=True)
        if len(blob) < 13:
            return None
        return AESGCM(key).decrypt(blob[:12], blob[12:], aad.encode("utf-8")).decode("utf-8")
    except (InvalidTag, ValueError, UnicodeDecodeError, binascii.Error):
        return None


async def _ensure_subject_keys(app: FastAPI, subjects: set[str]) -> None:
    cache: dict[str, bytes | None] = app.state.subject_keys
    missing = [s for s in subjects if s not in cache]
    if not missing:
        return
    kek: bytes = app.state.kek
    async with app.state.db.connection(timeout=5) as conn:
        for subject in missing:
            cur = await conn.execute(
                "SELECT wrapped_key, destroyed_at FROM subject_keys WHERE subject_pseudo = %s", (subject,))
            row = await cur.fetchone()
            if row is not None:
                wrapped = row["wrapped_key"]
                if row["destroyed_at"] is not None or wrapped is None:
                    cache[subject] = None
                else:
                    cache[subject] = _unwrap_key(kek, subject, bytes(wrapped))
                continue
            data_key = os.urandom(32)
            await conn.execute(
                "INSERT INTO subject_keys (subject_pseudo, wrapped_key) VALUES (%s, %s) "
                "ON CONFLICT (subject_pseudo) DO NOTHING",
                (subject, _wrap_key(kek, subject, data_key)))
            cur = await conn.execute(
                "SELECT wrapped_key, destroyed_at FROM subject_keys WHERE subject_pseudo = %s", (subject,))
            row = await cur.fetchone()
            if row is None:
                cache[subject] = data_key
            elif row["destroyed_at"] is not None or row["wrapped_key"] is None:
                cache[subject] = None
            else:
                cache[subject] = _unwrap_key(kek, subject, bytes(row["wrapped_key"]))


# --- journal d'audit chaine ---------------------------------------------------


async def _add_audit(app: FastAPI, action: str, result: str, *, role: str | None = None,
                     case_id: str | None = None, reason: str | None = None,
                     details: dict[str, Any] | None = None) -> None:
    at = _now()
    payload = hklib.canonical_json({
        "action": action,
        "at": _audit_at(at),
        "role": role,
        "case_id": case_id,
        "reason": reason,
        "result": result,
        "details": details or {},
    })
    try:
        async with app.state.db.connection(timeout=5) as conn:
            async with conn.transaction():
                await conn.execute("SELECT pg_advisory_xact_lock(%s)", (AUDIT_LOCK,))
                cur = await conn.execute("SELECT current_hash FROM audit_log ORDER BY seq DESC LIMIT 1")
                row = await cur.fetchone()
                previous = row["current_hash"] if row is not None else GENESIS
                current = hashlib.sha256(previous.encode("utf-8") + payload).hexdigest()
                await conn.execute(
                    "INSERT INTO audit_log (at, action, role, case_id, reason, result, details, previous_hash, current_hash) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s)",
                    (at, action, role, case_id, reason, result, json.dumps(details or {}), previous, current))
        metrics.audit_entries.labels(action=action, result=result).inc()
    except Exception:  # noqa: BLE001 - l'audit ne doit jamais casser l'API
        pass


# --- refus --------------------------------------------------------------------


async def _record_rejection(app: FastAPI, settings: Settings, cause: str, code: int,
                            batch_id: str | None, source_module: str, ip: str) -> None:
    metrics.rejections.labels(cause=cause).inc()
    metrics.batches.labels(result="rejected").inc()
    try:
        async with app.state.db.connection(timeout=3) as conn:
            await conn.execute(
                "INSERT INTO rejections (batch_id, sender_pseudo, cause, http_code) VALUES (%s, %s, %s, %s)",
                (batch_id, _sender_pseudo(settings, source_module, ip), cause, code))
    except Exception:  # noqa: BLE001 - preuve minimale, jamais le contenu
        pass


def _reject_body(cause: str, code: int) -> JSONResponse:
    return JSONResponse({"detail": "rejected", "cause": cause, "http_code": code}, status_code=code)


# --- reception -----------------------------------------------------------------


class _Replay(Exception):
    pass


def _cleaned_rows(logs: list[dict[str, Any]], canonical_events: list[bytes], batch_id: str,
                  settings: Settings, cache: dict[str, bytes | None],
                  subject_map: dict[str, str]
                  ) -> tuple[list[tuple[Any, ...]], list[bytes], dict[str, int], list[dict[str, Any]]]:
    rows: list[tuple[Any, ...]] = []
    leaves: list[bytes] = []
    archive_events: list[dict[str, Any]] = []
    counts = {"token": 0, "password": 0, "cookie": 0, "key": 0}
    for index, event in enumerate(logs):
        leaves.append(hashlib.sha256(canonical_events[index]).digest())
        masked_text, text_counts_raw = _redact_cached(event["free_text"])
        masked_action, action_counts_raw = _redact_cached(event["action"])
        text_counts = dict(text_counts_raw)
        action_counts = dict(action_counts_raw)
        for kind in counts:
            counts[kind] += text_counts.get(kind, 0) + action_counts.get(kind, 0)
        subject_pseudo = subject_map[event["subject_id"]]
        log_id = str(uuid.UUID(event["log_id"]))
        timestamp = _parse_iso(event["timestamp"])
        aad = f"{subject_pseudo}|{log_id}"
        key = cache.get(subject_pseudo)
        content = _encrypt_content(key, aad, masked_text)
        leaf_hex = leaves[-1].hex()
        rows.append((
            log_id,
            batch_id,
            timestamp,
            event["source_type"],
            event["source_node"],
            _pseudo_cached(settings.hmac_key, event["src_ip"], 32),
            _pseudo_cached(settings.hmac_key, event["dst_ip"], 32),
            subject_pseudo,
            _pseudo_cached(settings.hmac_key, event["actor"], 32),
            masked_action,
            event["status"],
            event["event_type"],
            content,
            index,
            leaf_hex,
        ))
        archive_events.append({
            "log_id": log_id,
            "timestamp": _iso_z(timestamp),
            "source_type": event["source_type"],
            "source_node": event["source_node"],
            "action": masked_action,
            "status": event["status"],
            "event_type": event["event_type"],
            "subject_pseudo": subject_pseudo,
            "enc": content,
            "leaf_index": index,
            "leaf_hash": leaf_hex,
        })
    return rows, leaves, counts, archive_events


async def _reserve_chain(app: FastAPI, batch_id: str, payload_hash: str, merkle_root: str,
                         created_text: str, source_module: str, nonce: int,
                         difficulty: int) -> tuple[int, str, str]:
    """Reserve la position suivante de la chaine de garde.

    Le verrou `lock` ne fait que du calcul memoire (aucune I/O) : il ne peut donc
    jamais bloquer sur le pool de connexions. La tete et le compteur `seq` sont
    tenus en memoire (un seul processus Uvicorn) et initialises depuis la base au
    premier lot. `seq` est attribue a la reservation, pas a la fin de la
    transaction, donc l'ordre `seq` reste l'ordre des maillons meme si les COPY
    se terminent dans un autre ordre.
    """
    chain = app.state.chain
    if not chain["initialized"]:
        async with chain["init_lock"]:
            if not chain["initialized"]:
                async with app.state.db.connection(timeout=5) as conn:
                    cur = await conn.execute(
                        "SELECT current_hash, seq FROM custody ORDER BY seq DESC LIMIT 1")
                    row = await cur.fetchone()
                if row is None:
                    chain["head"] = GENESIS
                    chain["seq"] = 0
                else:
                    chain["head"] = row["current_hash"]
                    chain["seq"] = int(row["seq"])
                chain["initialized"] = True

    # Un rejeu ancien est detecte en base, hors du verrou memoire.
    if batch_id not in chain["recent"]:
        async with app.state.db.connection(timeout=5) as conn:
            cur = await conn.execute("SELECT 1 FROM custody WHERE batch_id = %s", (batch_id,))
            if await cur.fetchone() is not None:
                raise _Replay()

    async with chain["lock"]:
        if batch_id in chain["recent"]:
            raise _Replay()
        seq = chain["seq"] + 1
        previous = chain["head"]
        current = hklib.custody_hash(previous, batch_id, payload_hash, merkle_root, created_text,
                                     source_module, nonce, difficulty)
        chain["seq"] = seq
        chain["head"] = current
        chain["recent"].add(batch_id)
        chain["recent_q"].append(batch_id)
        while len(chain["recent_q"]) > 100_000:
            old = chain["recent_q"].popleft()
            chain["recent"].discard(old)
        return seq, previous, current


def _copy_text_block(rows: list[tuple[Any, ...]]) -> bytes:
    """Formate tout le lot en UN bloc COPY text (un seul write, moins de GIL)."""
    def escape(value: Any) -> str:
        if value is None:
            return r"\N"
        if isinstance(value, datetime):
            return value.astimezone(timezone.utc).isoformat()
        text = str(value)
        return (text.replace("\\", "\\\\").replace("\t", "\\t")
                    .replace("\n", "\\n").replace("\r", "\\r"))
    return ("\n".join("\t".join(escape(v) for v in row) for row in rows) + "\n").encode("utf-8")


def _persist_sync(pool: ConnectionPool, seq: int, batch_id: str, source_module: str,
                  key_fingerprint: str, created_text: str, event_count: int, payload_hash: str,
                  merkle_root: str, previous: str, current: str, nonce: int, difficulty: int,
                  rows: list[tuple[Any, ...]]) -> None:
    """INSERT custody + COPY events sur une connexion SYNCHRONE, dans un thread.

    Le COPY de 500 lignes est une conversation reseau qui ne doit pas etre
    entrelacee par la boucle d'evenements avec 30 autres COPY : sinon les
    connexions restent `idle in transaction` et epuisent le pool.
    """
    with pool.connection() as conn:
        with conn.transaction():
            try:
                conn.execute(
                    "INSERT INTO custody (seq, batch_id, source_module, key_fingerprint, created_at, event_count, "
                    "payload_hash, merkle_root, previous_hash, current_hash, signature_valid, pow_nonce, "
                    "pow_difficulty, integrity_status) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, TRUE, %s, %s, 'pending')",
                    (seq, batch_id, source_module, key_fingerprint, created_text, event_count,
                     payload_hash, merkle_root, previous, current, nonce, difficulty))
            except pg_errors.UniqueViolation as exc:
                if exc.diag.constraint_name == "custody_batch_id_key":
                    raise _Replay() from exc
                raise
            block = _copy_text_block(rows)
            with conn.cursor() as copy_cursor:
                with copy_cursor.copy(
                    "COPY events (log_id, batch_id, event_ts, source_type, source_node, src_ip_pseudo, "
                    "dst_ip_pseudo, subject_pseudo, actor_pseudo, action, status, event_type, "
                    "content_masked, leaf_index, leaf_hash) FROM STDIN") as copy:
                    copy.write(block)


async def _persist_batch(app: FastAPI, settings: Settings, data: dict[str, Any],
                         batch_id: str, created_at: datetime, merkle_root: str,
                         leaves: list[bytes], rows: list[tuple[Any, ...]]) -> None:
    created_text = data["created_at"]
    announced_difficulty = int(data["pow_difficulty"])
    seq, previous, current = await _reserve_chain(
        app, batch_id, data["payload_hash"], merkle_root, created_text,
        data["source_module"], int(data["pow_nonce"]), announced_difficulty)
    loop = asyncio.get_running_loop()
    await loop.run_in_executor(
        app.state.db_executor, _persist_sync, app.state.sync_db, seq, batch_id,
        data["source_module"], hklib.key_fingerprint(data["public_key"]), created_text,
        len(rows), data["payload_hash"], merkle_root, previous, current,
        int(data["pow_nonce"]), announced_difficulty, rows)


@app.post("/ingest/batch")
async def ingest_batch(request: Request):
    app = request.app
    settings: Settings = app.state.settings
    body = await request.body()
    started = time.perf_counter()
    client_ip = request.client.host if request.client else "unknown"
    source_module = "unknown"
    batch_id: str | None = None

    if len(body) > MAX_BODY_BYTES:
        await _record_rejection(app, settings, "structure", 422, None, source_module, client_ip)
        return _reject_body("structure", 422)

    try:
        data = json.loads(body, parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))
    except (ValueError, TypeError):
        data = None

    received_count = 0
    if isinstance(data, dict) and isinstance(data.get("logs"), list):
        received_count = len(data["logs"])
    required_bits = app.state.pow.add(received_count)
    metrics.logs_received.inc(received_count)

    if isinstance(data, dict):
        if isinstance(data.get("source_module"), str) and 1 <= len(data["source_module"]) <= 64:
            source_module = data["source_module"]
        batch_id = _clean_uuid(data.get("batch_id"))

    ok, _detail, batch = _validate_batch(data)
    if not ok or batch is None:
        await _record_rejection(app, settings, "structure", 422, batch_id, source_module, client_ip)
        return _reject_body("structure", 422)

    logs = batch["logs"]
    batch_id = _clean_uuid(batch["batch_id"])
    source_module = batch["source_module"]

    # Controle 2 : preuve de travail, sur le payload_hash annonce, avant tout calcul lourd.
    if not hklib.pow_ok(batch["pow_challenge"], batch["payload_hash"],
                        int(batch["pow_nonce"]), required_bits):
        metrics.pow_validations.labels(result="rejected").inc()
        await _record_rejection(app, settings, "pow", 429, batch_id, source_module, client_ip)
        return _reject_body("pow", 429)
    metrics.pow_validations.labels(result="accepted").inc()

    # Controle 3 : hash du tableau logs canonique.
    def _canon_and_hash():
        events = [hklib.canonical_json(event) for event in logs]
        joined = b"[" + b",".join(events) + b"]"
        return events, joined, _sha256(joined)
    canonical_events, canonical_logs, _digest = await asyncio.to_thread(_canon_and_hash)
    if _digest != batch["payload_hash"]:
        await _record_rejection(app, settings, "hash", 422, batch_id, source_module, client_ip)
        return _reject_body("hash", 422)

    # Controle 4 : seule compte la cle dont l'empreinte est celle du generateur.
    try:
        fingerprint = hklib.key_fingerprint(batch["public_key"])
    except (ValueError, TypeError, binascii.Error):
        fingerprint = ""
    if not settings.generator_key_fingerprint or not hmac.compare_digest(
            fingerprint, settings.generator_key_fingerprint):
        await _record_rejection(app, settings, "key", 403, batch_id, source_module, client_ip)
        return _reject_body("key", 403)

    # Controle 5 : signature ECDSA P-256 sur les octets canoniques du tableau logs.
    try:
        public_key = hklib.load_public_key(batch["public_key"])
        signature = base64.b64decode(batch["signature"], validate=True)
        await asyncio.to_thread(public_key.verify, signature, canonical_logs,
                                ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError, TypeError, binascii.Error):
        await _record_rejection(app, settings, "signature", 403, batch_id, source_module, client_ip)
        return _reject_body("signature", 403)

    # Controle 6 : fraicheur (+/- 120 s).
    try:
        created_at = _parse_iso(batch["created_at"])
    except (ValueError, TypeError):
        await _record_rejection(app, settings, "structure", 422, batch_id, source_module, client_ip)
        return _reject_body("structure", 422)
    if abs((_now() - created_at).total_seconds()) > CLOCK_SKEW_SECONDS:
        await _record_rejection(app, settings, "clock", 422, batch_id, source_module, client_ip)
        return _reject_body("clock", 422)

    metrics.ingest_validate_seconds.observe(time.perf_counter() - started)
    _t_prepare = time.perf_counter()
    # Nettoyage + chiffrement (hors transaction DB, mais avant l'ecriture).
    def _make_subject_map():
        return {event["subject_id"]: _pseudo_cached(settings.hmac_key, event["subject_id"], 32)
                for event in logs}
    subject_map = await asyncio.to_thread(_make_subject_map)
    subjects = set(subject_map.values())
    try:
        await _ensure_subject_keys(app, subjects)
    except Exception:  # noqa: BLE001
        await _record_rejection(app, settings, "structure", 422, batch_id, source_module, client_ip)
        return _reject_body("structure", 422)
    rows, leaves, counts, archive_events = await asyncio.to_thread(
        _cleaned_rows, logs, canonical_events, batch_id, settings,
        app.state.subject_keys, subject_map)
    for kind, number in counts.items():
        if number:
            metrics.secret_redactions.labels(kind=kind).inc(number)
    merkle_root = await asyncio.to_thread(hklib.merkle_root, leaves)
    metrics.ingest_prepare_seconds.observe(time.perf_counter() - _t_prepare)
    _t_persist = time.perf_counter()

    # Controle 7 : le rejeu est detecte atomiquement (UNIQUE batch_id).
    try:
        await _persist_batch(app, settings, batch, batch_id, created_at, merkle_root, leaves, rows)
    except _Replay:
        await _record_rejection(app, settings, "replay", 409, batch_id, source_module, client_ip)
        return _reject_body("replay", 409)
    except Exception:  # noqa: BLE001
        return JSONResponse({"detail": "storage unavailable"}, status_code=503)

    metrics.ingest_persist_seconds.observe(time.perf_counter() - _t_persist)
    metrics.batches.labels(result="accepted").inc()
    metrics.logs_accepted.inc(len(rows))
    metrics.ingestion_seconds.observe(time.perf_counter() - started)

    archive_meta = {
        "batch_id": batch_id,
        "created_at": batch["created_at"],
        "source_module": batch["source_module"],
        "key_fingerprint": fingerprint,
        "payload_hash": batch["payload_hash"],
        "merkle_root": merkle_root,
        "pow_nonce": int(batch["pow_nonce"]),
        "pow_difficulty": int(batch["pow_difficulty"]),
    }
    _enqueue_archive(app, batch_id, archive_meta, archive_events,
                     [leaf.hex() for leaf in leaves])

    return JSONResponse({"status": "accepted", "batch_id": batch_id}, status_code=202)


# --- archive / replication ----------------------------------------------------


def _put_object(client: Minio, key: str, data: bytes) -> Any:
    return client.put_object(BUCKET, key, io.BytesIO(data), len(data), content_type="application/json")


def _get_object(client: Minio, key: str, version_id: str | None = None) -> bytes:
    response = client.get_object(BUCKET, key, version_id=version_id)
    try:
        return response.read()
    finally:
        response.close()
        response.release_conn()


def _archive_payload(meta: dict[str, Any], events: list[dict[str, Any]],
                     leaf_hexes: list[str]) -> tuple[bytes, bytes]:
    batch_id = meta["batch_id"]
    archive = {
        "batch_id": batch_id,
        "created_at": meta["created_at"],
        "source_module": meta["source_module"],
        "key_fingerprint": meta["key_fingerprint"],
        "payload_hash": meta["payload_hash"],
        "merkle_root": meta["merkle_root"],
        "pow_nonce": meta["pow_nonce"],
        "pow_difficulty": meta["pow_difficulty"],
        "event_count": len(events),
        "events": events,
    }
    archive_bytes = hklib.canonical_json(archive)
    object_key = f"batches/{batch_id}.json"
    manifest = {
        "batch_id": batch_id,
        "created_at": meta["created_at"],
        "source_module": meta["source_module"],
        "payload_hash": meta["payload_hash"],
        "merkle_root": meta["merkle_root"],
        "pow_nonce": meta["pow_nonce"],
        "pow_difficulty": meta["pow_difficulty"],
        "event_count": len(events),
        "object_key": object_key,
        "object_sha256": _sha256(archive_bytes),
        "leaves": leaf_hexes,
    }
    return archive_bytes, hklib.canonical_json(manifest)


async def _build_archive(app: FastAPI, batch_id: str) -> tuple[bytes, bytes] | None:
    """Reconstruction de secours (redemarrage, file pleine) depuis la base."""
    async with app.state.db.connection(timeout=10) as conn:
        cur = await conn.execute(
            "SELECT batch_id, source_module, key_fingerprint, created_at, event_count, payload_hash, "
            "merkle_root, pow_nonce, pow_difficulty FROM custody WHERE batch_id = %s", (batch_id,))
        custody = await cur.fetchone()
        if custody is None:
            return None
        cur = await conn.execute(
            "SELECT log_id, event_ts, source_type, source_node, action, status, event_type, "
            "subject_pseudo, content_masked, leaf_index, leaf_hash FROM events "
            "WHERE batch_id = %s ORDER BY leaf_index", (batch_id,))
        event_rows = await cur.fetchall()
    if len(event_rows) != custody["event_count"]:
        return None
    events = [{
        "log_id": str(row["log_id"]),
        "timestamp": _iso_z(row["event_ts"]),
        "source_type": row["source_type"],
        "source_node": row["source_node"],
        "action": row["action"],
        "status": row["status"],
        "event_type": row["event_type"],
        "subject_pseudo": row["subject_pseudo"],
        "enc": row["content_masked"],
        "leaf_index": row["leaf_index"],
        "leaf_hash": row["leaf_hash"],
    } for row in event_rows]
    meta = {
        "batch_id": str(custody["batch_id"]),
        "created_at": custody["created_at"],
        "source_module": custody["source_module"],
        "key_fingerprint": custody["key_fingerprint"],
        "payload_hash": custody["payload_hash"],
        "merkle_root": custody["merkle_root"],
        "pow_nonce": custody["pow_nonce"],
        "pow_difficulty": custody["pow_difficulty"],
    }
    return _archive_payload(meta, events, [row["leaf_hash"] for row in event_rows])


async def _update_storage(app: FastAPI, batch_id: str, patch: dict[str, Any]) -> None:
    async with app.state.db.connection(timeout=5) as conn:
        async with conn.transaction():
            await conn.execute(
                "UPDATE custody SET storage = storage || %s::jsonb WHERE batch_id = %s",
                (json.dumps(patch), batch_id))
            await conn.execute(
                "UPDATE custody SET integrity_status = CASE "
                " WHEN integrity_status = 'restored' THEN 'restored' "
                " WHEN (storage->'n1'->>'sha256') IS NOT NULL "
                "  AND (storage->'n2'->>'sha256') IS NOT NULL "
                "  AND (storage->'n3'->>'sha256') IS NOT NULL THEN 'valid' "
                " ELSE integrity_status END WHERE batch_id = %s", (batch_id,))


async def _write_payload(app: FastAPI, batch_id: str, archive_bytes: bytes,
                         manifest_bytes: bytes, nodes: tuple[str, ...]) -> None:
    patch: dict[str, Any] = {}
    object_key = f"batches/{batch_id}.json"
    manifest_key = f"manifests/{batch_id}.json"
    archive_sha = _sha256(archive_bytes)

    async def put_node(node: str) -> None:
        client: Minio = app.state.minio[node]
        try:
            result = await asyncio.wait_for(
                asyncio.to_thread(_put_object, client, object_key, archive_bytes), timeout=4)
            manifest_version = None
            if node in ("n2", "n3"):
                manifest_result = await asyncio.wait_for(
                    asyncio.to_thread(_put_object, client, manifest_key, manifest_bytes), timeout=4)
                manifest_version = getattr(manifest_result, "version_id", None)
            patch[node] = {
                "key": object_key,
                "version_id": getattr(result, "version_id", None),
                "sha256": archive_sha,
                "manifest_key": manifest_key if node in ("n2", "n3") else None,
                "manifest_version_id": manifest_version,
            }
            metrics.replication_writes.labels(node=node, result="ok").inc()
            app.state.last_sync[node] = _now()
        except Exception:  # noqa: BLE001 - N2/N3 peuvent tomber : on retente plus tard
            metrics.replication_writes.labels(node=node, result="failed").inc()

    await asyncio.gather(*(put_node(node) for node in nodes))
    if patch:
        await _update_storage(app, batch_id, patch)


async def _write_from_db(app: FastAPI, batch_id: str) -> None:
    async with app.state.db.connection(timeout=5) as conn:
        cur = await conn.execute("SELECT storage FROM custody WHERE batch_id = %s", (batch_id,))
        row = await cur.fetchone()
    if row is None:
        return
    storage: dict[str, Any] = row["storage"] or {}
    missing = tuple(node for node in NODES if not (storage.get(node) or {}).get("sha256"))
    if not missing:
        return
    built = await _build_archive(app, batch_id)
    if built is None:
        return
    await _write_payload(app, batch_id, built[0], built[1], missing)


def _enqueue_archive(app: FastAPI, batch_id: str, meta: dict[str, Any] | None = None,
                     events: list[dict[str, Any]] | None = None,
                     leaves: list[str] | None = None) -> None:
    pending: set[str] = app.state.archive_inflight
    if batch_id in pending:
        return
    pending.add(batch_id)
    try:
        app.state.archive_queue.put_nowait((batch_id, meta, events, leaves))
    except asyncio.QueueFull:
        pending.discard(batch_id)


async def _archive_worker(app: FastAPI) -> None:
    while True:
        batch_id, meta, events, leaves = await app.state.archive_queue.get()
        try:
            if meta is None:
                await _write_from_db(app, batch_id)
            else:
                archive_bytes, manifest_bytes = _archive_payload(meta, events or [], leaves or [])
                await _write_payload(app, batch_id, archive_bytes, manifest_bytes, NODES)
        except Exception:  # noqa: BLE001
            pass
        finally:
            app.state.archive_inflight.discard(batch_id)
            app.state.archive_queue.task_done()


async def _replication_watch(app: FastAPI) -> None:
    while True:
        try:
            async with app.state.db.connection(timeout=5) as conn:
                cur = await conn.execute(
                    "SELECT batch_id FROM custody "
                    "WHERE (storage->'n1'->>'sha256') IS NULL "
                    "   OR (storage->'n2'->>'sha256') IS NULL "
                    "   OR (storage->'n3'->>'sha256') IS NULL "
                    "ORDER BY seq LIMIT 200")
                rows = await cur.fetchall()
                cur = await conn.execute(
                    "SELECT "
                    " count(*) FILTER (WHERE (storage->'n1'->>'sha256') IS NULL) AS n1,"
                    " count(*) FILTER (WHERE (storage->'n2'->>'sha256') IS NULL) AS n2,"
                    " count(*) FILTER (WHERE (storage->'n3'->>'sha256') IS NULL) AS n3,"
                    " COALESCE(EXTRACT(EPOCH FROM now() - min(received_at) FILTER (WHERE (storage->'n1'->>'sha256') IS NULL)), 0) AS lag1,"
                    " COALESCE(EXTRACT(EPOCH FROM now() - min(received_at) FILTER (WHERE (storage->'n2'->>'sha256') IS NULL)), 0) AS lag2,"
                    " COALESCE(EXTRACT(EPOCH FROM now() - min(received_at) FILTER (WHERE (storage->'n3'->>'sha256') IS NULL)), 0) AS lag3 "
                    "FROM custody")
                stats = await cur.fetchone()
            for row in rows:
                _enqueue_archive(app, str(row["batch_id"]))
            if stats is not None:
                for node in NODES:
                    metrics.replication_pending.labels(node=node).set(int(stats[node]))
                    metrics.replication_lag.labels(node=node).set(float(stats["lag" + node[1]]))
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(2)


# --- sante / stockage ---------------------------------------------------------


async def _check_hot(app: FastAPI) -> dict[str, Any]:
    start = time.perf_counter()
    try:
        async with app.state.db.connection(timeout=1.5) as conn:
            await conn.execute("SELECT 1")
        return {"status": "healthy", "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def _check_minio(app: FastAPI, node: str) -> dict[str, Any]:
    start = time.perf_counter()
    try:
        ok = await asyncio.wait_for(
            asyncio.to_thread(app.state.minio[node].bucket_exists, BUCKET), timeout=1.5)
        metrics.storage_healthy.labels(node=node).set(1 if ok else 0)
        return {"status": "healthy" if ok else "degraded",
                "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except Exception as exc:  # noqa: BLE001
        metrics.storage_healthy.labels(node=node).set(0)
        return {"status": "unhealthy", "detail": type(exc).__name__}


async def _storage_watch(app: FastAPI) -> None:
    while True:
        await asyncio.gather(*(_check_minio(app, node) for node in NODES))
        await asyncio.sleep(5)


async def _db_watch(app: FastAPI) -> None:
    while True:
        try:
            async with app.state.db.connection(timeout=2) as conn:
                cur = await conn.execute(
                    "SELECT (SELECT count(*) FROM custody),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NULL),"
                    " (SELECT count(*) FROM subject_keys WHERE destroyed_at IS NOT NULL),"
                    " (SELECT count(*) FROM integrity_incidents WHERE status = 'open')")
                links, active, erased, open_incidents = await cur.fetchone()
            metrics.custody_chain_length.set(links)
            metrics.privacy_subjects.labels(state="active").set(active)
            metrics.privacy_subjects.labels(state="erased").set(erased)
            metrics.integrity_incidents_open.set(open_incidents)
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(10)


def _collect_stats(client: Minio) -> tuple[int, int]:
    count = 0
    size = 0
    for obj in client.list_objects(BUCKET, recursive=True):
        count += 1
        size += int(getattr(obj, "size", 0) or 0)
    return count, size


async def _stats_watch(app: FastAPI) -> None:
    while True:
        for node in NODES:
            client: Minio = app.state.minio[node]
            try:
                count, size = await asyncio.wait_for(asyncio.to_thread(_collect_stats, client), timeout=5)
                app.state.node_stats[node] = {
                    "healthy": True,
                    "object_count": count,
                    "version_count": count,
                    "size_bytes": size,
                    "last_sync_at": _iso_z(app.state.last_sync[node]) if app.state.last_sync[node] else None,
                }
            except Exception:  # noqa: BLE001
                previous = app.state.node_stats.get(node, {})
                app.state.node_stats[node] = {
                    "healthy": False,
                    "object_count": previous.get("object_count", 0),
                    "version_count": previous.get("version_count", 0),
                    "size_bytes": previous.get("size_bytes", 0),
                    "last_sync_at": _iso_z(app.state.last_sync[node]) if app.state.last_sync[node] else None,
                }
        await asyncio.sleep(10)


async def _retention_watch(app: FastAPI) -> None:
    """Purge les evenements Hot plus vieux que HK_HOT_RETENTION_HOURS.

    `events` est une table simple (plus de politique Timescale) : on supprime
    par lots de 5000 pour ne pas prendre un long verrou pendant la charge.
    """
    while True:
        try:
            hours = str(app.state.settings.hot_retention_hours)
            while True:
                async with app.state.db.connection(timeout=10) as conn:
                    cur = await conn.execute(
                        "DELETE FROM events WHERE ctid = ANY(ARRAY("
                        "  SELECT ctid FROM events "
                        "  WHERE received_at < now() - (%s || ' hours')::interval "
                        "  LIMIT 5000))", (hours,))
                    deleted = cur.rowcount
                if deleted < 5000:
                    break
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(60)


# --- integrite -----------------------------------------------------------------


async def _verify_one(app: FastAPI, row: dict[str, Any]) -> None:
    batch_id = str(row["batch_id"])
    storage: dict[str, Any] = row["storage"] or {}
    expected = None
    source = None
    for candidate in ("n2", "n3"):
        value = (storage.get(candidate) or {}).get("sha256")
        if value:
            expected = value
            source = candidate
            break
    if not expected:
        # Aucune reference hors N1 : on ne verifie pas (jamais confiance a N1).
        return
    object_key = f"batches/{batch_id}.json"
    client: Minio = app.state.minio["n1"]
    try:
        data = await asyncio.wait_for(asyncio.to_thread(_get_object, client, object_key), timeout=5)
        found = _sha256(data)
    except Exception:  # noqa: BLE001 - objet absent ou MinIO indisponible
        found = None
    metrics.integrity_objects_verified.inc()

    if found == expected:
        return True

    # Corruption : incident + audit (une seule fois tant qu'il est ouvert).
    created = False
    try:
        async with app.state.db.connection(timeout=5) as conn:
            cur = await conn.execute(
                "SELECT 1 FROM integrity_incidents WHERE batch_id = %s AND node = 'n1' AND status = 'open' LIMIT 1",
                (batch_id,))
            if await cur.fetchone() is None:
                await conn.execute(
                    "INSERT INTO integrity_incidents (batch_id, node, object_key, expected_sha256, found_sha256, status) "
                    "VALUES (%s, 'n1', %s, %s, %s, 'open')",
                    (batch_id, object_key, expected, found))
                created = True
            await conn.execute("UPDATE custody SET integrity_status = 'corrupt' WHERE batch_id = %s", (batch_id,))
    except Exception:  # noqa: BLE001
        return
    if created:
        metrics.integrity_incidents.inc()
        await _add_audit(app, "integrity_incident", "failed",
                         details={"batch_id": batch_id, "node": "n1", "expected": expected, "found": found})

    # Reparation depuis N2, sinon N3.
    restored = False
    for candidate in ("n2", "n3"):
        if not (storage.get(candidate) or {}).get("sha256"):
            continue
        try:
            source_client: Minio = app.state.minio[candidate]
            data = await asyncio.wait_for(
                asyncio.to_thread(_get_object, source_client, object_key,
                                  (storage.get(candidate) or {}).get("version_id")), timeout=5)
            if _sha256(data) != expected:
                continue
            result = await asyncio.wait_for(
                asyncio.to_thread(_put_object, app.state.minio["n1"], object_key, data), timeout=5)
            await _update_storage(app, batch_id, {"n1": {
                "key": object_key,
                "version_id": getattr(result, "version_id", None),
                "sha256": expected,
            }})
            async with app.state.db.connection(timeout=5) as conn:
                await conn.execute(
                    "UPDATE integrity_incidents SET status = 'restored', resolved_at = now() "
                    "WHERE batch_id = %s AND node = 'n1' AND status = 'open'", (batch_id,))
                await conn.execute(
                    "UPDATE custody SET integrity_status = 'restored', last_verified_at = now() WHERE batch_id = %s",
                    (batch_id,))
            metrics.restorations.labels(source=candidate, target="n1").inc()
            metrics.replication_writes.labels(node="n1", result="ok").inc()
            app.state.last_sync["n1"] = _now()
            await _add_audit(app, "restore", "success",
                             details={"batch_id": batch_id, "source": candidate, "target": "n1",
                                      "sha256": expected})
            restored = True
            break
        except Exception:  # noqa: BLE001
            continue
    if not restored:
        await _add_audit(app, "restore", "failed", details={"batch_id": batch_id, "target": "n1"})
    return False


async def _custody_chain_ok(app: FastAPI) -> bool:
    """Recalcule la chaine. Un trou de `seq` peut etre transitoire : les lots
    reservent leur seq en memoire mais leurs transactions peuvent se terminer
    dans un autre ordre. On retente une fois avant de declarer la chaine cassee.
    """
    for attempt in range(2):
        try:
            async with app.state.db.connection(timeout=5) as conn:
                cur = await conn.execute(
                    "SELECT seq, batch_id, payload_hash, merkle_root, created_at, source_module, pow_nonce, "
                    "pow_difficulty, previous_hash, current_hash FROM custody ORDER BY seq")
                rows = await cur.fetchall()
        except Exception:  # noqa: BLE001
            return False
        if not rows:
            return True
        expected_last = int(rows[-1]["seq"])
        if len(rows) != expected_last:
            if attempt == 0:
                await asyncio.sleep(0.25)
                continue
            return False
        previous = GENESIS
        for row in rows:
            if row["previous_hash"] != previous:
                return False
            expected = hklib.custody_hash(
                previous, str(row["batch_id"]), row["payload_hash"], row["merkle_root"],
                row["created_at"], row["source_module"], int(row["pow_nonce"]),
                int(row["pow_difficulty"]))
            if expected != row["current_hash"]:
                return False
            previous = row["current_hash"]
        return True
    return True


async def _update_chain_gauges(app: FastAPI) -> None:
    custody_ok = await _custody_chain_ok(app)
    metrics.chain_valid.labels(chain="custody").set(1 if custody_ok else 0)

    audit_ok = True
    try:
        async with app.state.db.connection(timeout=5) as conn:
            cur = await conn.execute(
                "SELECT at, action, role, case_id, reason, result, details, previous_hash, current_hash "
                "FROM audit_log ORDER BY seq")
            rows = await cur.fetchall()
        previous = GENESIS
        for row in rows:
            if row["previous_hash"] != previous:
                audit_ok = False
                break
            payload = hklib.canonical_json({
                "action": row["action"],
                "at": _audit_at(row["at"]),
                "role": row["role"],
                "case_id": row["case_id"],
                "reason": row["reason"],
                "result": row["result"],
                "details": row["details"] or {},
            })
            expected = hashlib.sha256(previous.encode("utf-8") + payload).hexdigest()
            if expected != row["current_hash"]:
                audit_ok = False
                break
            previous = row["current_hash"]
    except Exception:  # noqa: BLE001
        audit_ok = False
    metrics.chain_valid.labels(chain="audit").set(1 if audit_ok else 0)


async def _run_verification(app: FastAPI) -> dict[str, Any]:
    started = time.perf_counter()
    verified = 0
    incidents = 0
    try:
        async with app.state.db.connection(timeout=5) as conn:
            # Les lots recents (detection rapide) ...
            cur = await conn.execute(
                "SELECT batch_id, storage, integrity_status FROM custody ORDER BY seq DESC LIMIT 200")
            rows = list(await cur.fetchall())
            # ... plus une fenetre tournante pour couvrir les lots plus anciens.
            sweep = int(getattr(app.state, "verify_sweep", 0))
            cur = await conn.execute(
                "SELECT batch_id, storage, integrity_status FROM custody ORDER BY seq LIMIT 100 OFFSET %s",
                (sweep,))
            extra = list(await cur.fetchall())
            app.state.verify_sweep = sweep + len(extra)
            if len(extra) < 100:
                app.state.verify_sweep = 0
            rows += extra
            cur = await conn.execute("SELECT count(*) AS open FROM integrity_incidents WHERE status = 'open'")
            open_row = await cur.fetchone()
        seen: set[str] = set()
        ok_ids: list[str] = []
        for row in rows:
            key = str(row["batch_id"])
            if key in seen:
                continue
            seen.add(key)
            if await _verify_one(app, row):
                ok_ids.append(key)
            verified += 1
        if ok_ids:
            try:
                async with app.state.db.connection(timeout=5) as conn:
                    await conn.execute(
                        "UPDATE custody SET last_verified_at = now(), "
                        "integrity_status = CASE WHEN integrity_status = 'restored' THEN 'restored' ELSE 'valid' END "
                        "WHERE batch_id = ANY(%s::uuid[])", (ok_ids,))
            except Exception:  # noqa: BLE001
                pass
        incidents = int(open_row["open"]) if open_row else 0
    finally:
        metrics.integrity_last_verification.set(time.time())
        metrics.integrity_verification_seconds.observe(time.perf_counter() - started)
        await _update_chain_gauges(app)
    return {"objects_verified": verified, "open_incidents": incidents,
            "duration_seconds": round(time.perf_counter() - started, 3)}


async def _integrity_watch(app: FastAPI) -> None:
    while True:
        try:
            await _run_verification(app)
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(app.state.settings.integrity_interval_s)


# --- forensique / audit / vie privee -----------------------------------------


def _event_row_dict(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "log_id": str(row["log_id"]),
        "batch_id": str(row["batch_id"]),
        "timestamp": _iso_z(row["event_ts"]),
        "source_type": row["source_type"],
        "source_node": row["source_node"],
        "action": row["action"],
        "status": row["status"],
        "event_type": row["event_type"],
        "subject_pseudo": row["subject_pseudo"],
        "leaf_index": row["leaf_index"],
        "leaf_hash": row["leaf_hash"],
        "enc": row["content_masked"],
    }


async def _search_events(app: FastAPI, settings: Settings, query: str, limit: int) -> list[dict[str, Any]]:
    q = query.strip()
    async with app.state.db.connection(timeout=5) as conn:
        if _is_uuid(q):
            uid = _clean_uuid(q)
            cur = await conn.execute(
                "SELECT log_id, batch_id, event_ts, source_type, source_node, action, status, event_type, "
                "subject_pseudo, leaf_index, leaf_hash, content_masked FROM events "
                "WHERE log_id = %s OR batch_id = %s ORDER BY received_at DESC LIMIT %s",
                (uid, uid, limit))
            return list(await cur.fetchall())
        if HEX64_RE.fullmatch(q):
            cur = await conn.execute(
                "SELECT e.log_id, e.batch_id, e.event_ts, e.source_type, e.source_node, e.action, e.status, "
                "e.event_type, e.subject_pseudo, e.leaf_index, e.leaf_hash, e.content_masked FROM events e "
                "WHERE e.leaf_hash = %s OR e.batch_id IN ("
                "  SELECT batch_id FROM custody WHERE payload_hash = %s OR merkle_root = %s OR current_hash = %s"
                "  OR storage->'n1'->>'sha256' = %s OR storage->'n2'->>'sha256' = %s OR storage->'n3'->>'sha256' = %s"
                ") ORDER BY e.received_at DESC LIMIT %s",
                (q, q, q, q, q, q, q, limit))
            return list(await cur.fetchall())
        pseudo = hklib.pseudonym(settings.hmac_key, q, 32)
        cur = await conn.execute(
            "SELECT log_id, batch_id, event_ts, source_type, source_node, action, status, event_type, "
            "subject_pseudo, leaf_index, leaf_hash, content_masked FROM events "
            "WHERE src_ip_pseudo IN (%s, %s) OR dst_ip_pseudo IN (%s, %s) "
            "   OR subject_pseudo IN (%s, %s) OR actor_pseudo IN (%s, %s) "
            "ORDER BY received_at DESC LIMIT %s",
            (pseudo, q if re.fullmatch(r"[0-9a-f]{16,64}", q) else pseudo,
             pseudo, q if re.fullmatch(r"[0-9a-f]{16,64}", q) else pseudo,
             pseudo, q if re.fullmatch(r"[0-9a-f]{16,64}", q) else pseudo,
             pseudo, q if re.fullmatch(r"[0-9a-f]{16,64}", q) else pseudo,
             limit))
        return list(await cur.fetchall())


async def _leaves_for_batch(app: FastAPI, batch_id: str, event_count: int,
                            storage: dict[str, Any] | None = None) -> list[str]:
    async with app.state.db.connection(timeout=5) as conn:
        cur = await conn.execute(
            "SELECT leaf_hash FROM events WHERE batch_id = %s ORDER BY leaf_index", (batch_id,))
        rows = await cur.fetchall()
    if len(rows) == event_count:
        return [row["leaf_hash"] for row in rows]
    for node in ("n2", "n3"):
        try:
            version_id = ((storage or {}).get(node) or {}).get("manifest_version_id")
            data = await asyncio.wait_for(
                asyncio.to_thread(_get_object, app.state.minio[node],
                                  f"manifests/{batch_id}.json", version_id), timeout=3)
            manifest = json.loads(data)
            return list(manifest.get("leaves", []))
        except Exception:  # noqa: BLE001
            continue
    return []


async def _custody_row(app: FastAPI, batch_id: str) -> dict[str, Any] | None:
    async with app.state.db.connection(timeout=5) as conn:
        cur = await conn.execute(
            "SELECT batch_id, source_module, received_at, storage, signature_valid, integrity_status, "
            "created_at, payload_hash, merkle_root, previous_hash, current_hash, pow_nonce, pow_difficulty, event_count "
            "FROM custody WHERE batch_id = %s", (batch_id,))
        return await cur.fetchone()


async def _forensic_deny(app: FastAPI, settings: Settings, request: Request, reason: str,
                         kind: str) -> JSONResponse:
    metrics.forensic_access.labels(result="denied").inc()
    metrics.forensic_denials.labels(reason=reason).inc()
    await _add_audit(
        app, "forensic_denied", "denied",
        role=request.headers.get("x-hk-role"),
        case_id=request.headers.get("x-hk-case-id"),
        reason=request.headers.get("x-hk-reason"),
        details={"denial": reason, "query_kind": kind})
    return JSONResponse({"detail": "denied", "reason": reason}, status_code=403)


@app.get("/forensics/search")
async def forensics_search(request: Request):
    app = request.app
    settings: Settings = app.state.settings
    role = request.headers.get("x-hk-role", "")
    case_id = request.headers.get("x-hk-case-id", "").strip()
    reason = request.headers.get("x-hk-reason", "").strip()
    query = request.query_params.get("q", "").strip()
    if _is_uuid(query):
        kind = "uuid"
    elif HEX64_RE.fullmatch(query):
        kind = "hash"
    else:
        kind = "pseudonym"

    if role.lower() != "investigator":
        return await _forensic_deny(app, settings, request, "role", kind)
    if not case_id or len(case_id) > 128:
        return await _forensic_deny(app, settings, request, "case", kind)
    if not 20 <= len(reason) <= 300:
        return await _forensic_deny(app, settings, request, "reason", kind)

    limit_raw = request.query_params.get("limit")
    try:
        limit = int(limit_raw) if limit_raw is not None else 50
    except ValueError:
        return await _forensic_deny(app, settings, request, "export", kind)
    if not query or limit < 1 or limit > MAX_PAGE or request.query_params.get("export") in ("1", "true", "all"):
        return await _forensic_deny(app, settings, request, "export", kind)

    approvals = _approvals_ok(request, settings)
    one_approval_present = bool(request.headers.get("x-hk-approval-a") or request.headers.get("x-hk-approval-b"))
    if one_approval_present and not approvals:
        # Une approbation (ou une valeur fausse) : le resultat reste masque, pas de refus.
        approvals = False

    rows = await _search_events(app, settings, query, limit)
    results: list[dict[str, Any]] = []
    custody_cache: dict[str, dict[str, Any] | None] = {}
    leaves_cache: dict[str, list[str]] = {}
    for row in rows:
        batch_id = str(row["batch_id"])
        if batch_id not in custody_cache:
            custody_cache[batch_id] = await _custody_row(app, batch_id)
        custody = custody_cache[batch_id]
        if custody is None:
            continue
        if batch_id not in leaves_cache:
            leaves_cache[batch_id] = await _leaves_for_batch(app, batch_id, int(custody["event_count"]),
                                                              custody.get("storage") or {})
        leaves = leaves_cache[batch_id]
        index = int(row["leaf_index"])
        proof_valid = False
        siblings: list[dict[str, str]] = []
        if 0 <= index < len(leaves):
            leaves_bytes = [bytes.fromhex(value) for value in leaves]
            siblings = hklib.merkle_proof(leaves_bytes, index)
            proof_valid = hklib.verify_merkle_proof(row["leaf_hash"], siblings, custody["merkle_root"])
        subject_pseudo = row["subject_pseudo"]
        key = app.state.subject_keys.get(subject_pseudo, "unknown")
        if approvals:
            if key == "unknown":
                await _ensure_subject_keys(app, {subject_pseudo})
                key = app.state.subject_keys.get(subject_pseudo)
            content = _decrypt_content(key if isinstance(key, bytes) else None,
                                       f"{subject_pseudo}|{row['log_id']}", row["content_masked"])
            if content is None:
                content = "[EFFACE]"
        else:
            content = "[MASQUE]"
        storage = custody.get("storage") or {}
        storage_nodes = [node for node in NODES if (storage.get(node) or {}).get("sha256")]
        chain_ok = hklib.custody_hash(
            custody["previous_hash"], batch_id, custody["payload_hash"], custody["merkle_root"],
            custody["created_at"], custody["source_module"], int(custody["pow_nonce"]),
            int(custody["pow_difficulty"])) == custody["current_hash"]
        proof = {
            "query": query,
            "log": {"log_id": str(row["log_id"]), "content": content,
                    "timestamp": _iso_z(row["event_ts"]), "source_type": row["source_type"],
                    "source_node": row["source_node"], "action": row["action"],
                    "status": row["status"], "event_type": row["event_type"],
                    "subject_pseudo": subject_pseudo, "batch_id": batch_id},
            "merkle_proof": {"leaf_hash": row["leaf_hash"], "siblings": siblings,
                             "root": custody["merkle_root"], "valid": proof_valid},
            "custody": {
                "batch_id": batch_id,
                "source_module": custody["source_module"],
                "received_at": _iso_z(custody["received_at"]),
                "storage_nodes": storage_nodes,
                "chain_valid": chain_ok,
                "signature_valid": bool(custody["signature_valid"]),
                "integrity_status": custody["integrity_status"],
            },
            "decrypted": bool(approvals),
        }
        results.append(proof)

    metrics.forensic_access.labels(result="allowed").inc()
    await _add_audit(
        app, "forensic_search", "allowed", role=role, case_id=case_id, reason=reason,
        details={"query_kind": kind, "result_count": len(results), "decrypted": bool(approvals)})

    payload: dict[str, Any] = {
        "query": query,
        "results": results,
        "count": len(results),
        "masked": not approvals,
        "limit": limit,
    }
    if results:
        payload.update({key: results[0][key] for key in ("log", "merkle_proof", "custody")})
    return JSONResponse(payload)


@app.post("/privacy/erase/{subject_id}")
async def privacy_erase(subject_id: str, request: Request):
    app = request.app
    settings: Settings = app.state.settings
    if not _bearer_ok(request, settings.jury_token):
        await _add_audit(app, "erase", "denied", details={"reason": "token"})
        metrics.privacy_erasure.labels(result="failed").inc()
        return JSONResponse({"detail": "forbidden"}, status_code=403)
    if not _approvals_ok(request, settings):
        await _add_audit(app, "erase", "denied", details={"reason": "approval"})
        metrics.privacy_erasure.labels(result="failed").inc()
        return JSONResponse({"detail": "forbidden"}, status_code=403)

    subject_pseudo = hklib.pseudonym(settings.hmac_key, subject_id, 32)
    async with app.state.db.connection(timeout=5) as conn:
        cur = await conn.execute(
            "SELECT wrapped_key, destroyed_at FROM subject_keys WHERE subject_pseudo = %s", (subject_pseudo,))
        row = await cur.fetchone()
        if row is None:
            unknown = True
            key_ref = None
            destroyed_at = None
        elif row["destroyed_at"] is None:
            unknown = False
            key_ref = _sha256(bytes(row["wrapped_key"]))[:16] if row["wrapped_key"] is not None else None
            await conn.execute(
                "UPDATE subject_keys SET wrapped_key = NULL, destroyed_at = now() WHERE subject_pseudo = %s",
                (subject_pseudo,))
            cur = await conn.execute(
                "SELECT destroyed_at FROM subject_keys WHERE subject_pseudo = %s", (subject_pseudo,))
            destroyed_at = (await cur.fetchone())["destroyed_at"]
        else:
            unknown = False
            destroyed_at = row["destroyed_at"]
            key_ref = _sha256(subject_pseudo.encode("utf-8"))[:16]
    if unknown:
        await _add_audit(app, "erase", "failed", details={"reason": "unknown"})
        metrics.privacy_erasure.labels(result="failed").inc()
        return JSONResponse({"detail": "unknown subject"}, status_code=404)
    app.state.subject_keys[subject_pseudo] = None
    await _add_audit(app, "erase", "success",
                     details={"subject_pseudo": subject_pseudo, "key_ref": key_ref})
    metrics.privacy_erasure.labels(result="success").inc()
    return JSONResponse({"subject_pseudo": subject_pseudo, "status": "erased",
                         "erased_at": _iso_z(destroyed_at), "key_ref": key_ref})


@app.get("/privacy/status/{subject_id}")
async def privacy_status(subject_id: str, request: Request):
    app = request.app
    settings: Settings = app.state.settings
    subject_pseudo = hklib.pseudonym(settings.hmac_key, subject_id, 32)
    async with app.state.db.connection(timeout=5) as conn:
        cur = await conn.execute(
            "SELECT destroyed_at FROM subject_keys WHERE subject_pseudo = %s", (subject_pseudo,))
        row = await cur.fetchone()
    if row is None:
        return JSONResponse({"subject_pseudo": subject_pseudo, "status": "unknown"})
    if row["destroyed_at"] is None:
        return JSONResponse({"subject_pseudo": subject_pseudo, "status": "active"})
    return JSONResponse({"subject_pseudo": subject_pseudo, "status": "erased",
                         "erased_at": _iso_z(row["destroyed_at"])})


@app.get("/audit/access")
async def audit_access(request: Request):
    app = request.app
    if request.headers.get("x-hk-role", "").lower() != "investigator":
        return JSONResponse({"detail": "forbidden"}, status_code=403)
    try:
        limit = int(request.query_params.get("limit", "50"))
        offset = int(request.query_params.get("offset", "0"))
    except ValueError:
        return JSONResponse({"detail": "bad pagination"}, status_code=422)
    limit = max(1, min(limit, MAX_AUDIT_PAGE))
    offset = max(0, offset)
    action = request.query_params.get("action")
    result = request.query_params.get("result")
    clauses = []
    params: list[Any] = []
    if action:
        clauses.append("action = %s")
        params.append(action)
    if result:
        clauses.append("result = %s")
        params.append(result)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    async with app.state.db.connection(timeout=5) as conn:
        cur = await conn.execute(
            "SELECT seq, at, action, role, case_id, reason, result, details, previous_hash, current_hash "
            "FROM audit_log" + where + " ORDER BY seq DESC LIMIT %s OFFSET %s", (*params, limit, offset))
        rows = await cur.fetchall()
        cur = await conn.execute("SELECT count(*) AS total FROM audit_log" + where, tuple(params))
        total = (await cur.fetchone())["total"]
    entries = [{
        "seq": row["seq"],
        "at": _iso_z(row["at"]),
        "action": row["action"],
        "role": row["role"],
        "case_id": row["case_id"],
        "reason": row["reason"],
        "result": row["result"],
        "details": row["details"] or {},
        "previous_hash": row["previous_hash"],
        "current_hash": row["current_hash"],
    } for row in rows]
    chain = metrics.chain_valid.labels(chain="audit")._value.get()
    return JSONResponse({"entries": entries, "count": len(entries), "total": total,
                         "chain_valid": bool(chain)})


# --- integrite (routes) -------------------------------------------------------


@app.post("/integrity/verify")
async def integrity_verify(request: Request):
    app = request.app
    settings: Settings = app.state.settings
    if not _bearer_ok(request, settings.jury_token):
        return JSONResponse({"detail": "forbidden"}, status_code=403)
    summary = await _run_verification(app)
    return JSONResponse({"status": "ok", **summary})


@app.get("/integrity/status")
async def integrity_status(request: Request):
    app = request.app
    async with app.state.db.connection(timeout=5) as conn:
        cur = await conn.execute(
            "SELECT count(*) FILTER (WHERE status = 'open') AS open, count(*) AS total, "
            "count(*) FILTER (WHERE status = 'restored') AS restored FROM integrity_incidents")
        row = await cur.fetchone()
        cur = await conn.execute(
            "SELECT batch_id, node, object_key, expected_sha256, found_sha256, status, detected_at, resolved_at "
            "FROM integrity_incidents ORDER BY id DESC LIMIT 20")
        incidents = await cur.fetchall()
    last = metrics.integrity_last_verification._value.get()
    return JSONResponse({
        "timestamp": _iso_z(_now()),
        "interval_seconds": app.state.settings.integrity_interval_s,
        "last_verification_at": _iso_z(datetime.fromtimestamp(last, timezone.utc)) if last else None,
        "last_verification_age_seconds": round(time.time() - last, 2) if last else None,
        "objects_verified_total": int(metrics.integrity_objects_verified._value.get()),
        "incidents": {"open": int(row["open"]), "total": int(row["total"]), "restored": int(row["restored"]),
                      "recent": [{
                          "batch_id": str(item["batch_id"]), "node": item["node"], "object_key": item["object_key"],
                          "expected_sha256": item["expected_sha256"], "found_sha256": item["found_sha256"],
                          "status": item["status"],
                          "detected_at": _iso_z(item["detected_at"]),
                          "resolved_at": _iso_z(item["resolved_at"]) if item["resolved_at"] else None,
                      } for item in incidents]},
        "restorations_total": int(metrics.restorations.labels(source="n2", target="n1")._value.get()),
        "chain_valid": {
            "custody": bool(metrics.chain_valid.labels(chain="custody")._value.get()),
            "audit": bool(metrics.chain_valid.labels(chain="audit")._value.get()),
        },
        "storage_healthy": {node: bool(metrics.storage_healthy.labels(node=node)._value.get()) for node in NODES},
    })


@app.get("/storage/status")
async def storage_status(request: Request):
    app = request.app
    nodes: dict[str, Any] = {}
    for node in NODES:
        cached = app.state.node_stats.get(node, {})
        lag = float(metrics.replication_lag.labels(node=node)._value.get())
        nodes[node] = {
            "healthy": bool(cached.get("healthy", False)),
            "object_count": int(cached.get("object_count", 0)),
            "version_count": int(cached.get("version_count", 0)),
            "size_bytes": int(cached.get("size_bytes", 0)),
            "replication_lag_seconds": max(0.0, lag),
            "last_sync_at": cached.get("last_sync_at"),
            "object_lock_mode": "COMPLIANCE" if node in ("n2", "n3") else None,
            "retention_until": _iso_z(_now() + timedelta(days=app.state.settings.worm_retention_days))
            if node in ("n2", "n3") else None,
        }
    return JSONResponse({"timestamp": _iso_z(_now()), "nodes": nodes})


# --- sante / metriques (fourni au depart) ------------------------------------


def _health_payload(dependencies: dict[str, Any]) -> tuple[dict[str, Any], int]:
    states = [dep["status"] for dep in dependencies.values()]
    if dependencies["hot"]["status"] != "healthy":
        status = "unhealthy"
    elif all(state == "healthy" for state in states):
        status = "healthy"
    else:
        status = "degraded"
    body = {"status": status, "timestamp": _iso_z(_now()), "dependencies": dependencies}
    return body, (503 if status == "unhealthy" else 200)


async def _health_watch(app: FastAPI) -> None:
    while True:
        hot = await _check_hot(app)
        nodes = await asyncio.gather(*(_check_minio(app, node) for node in NODES))
        dependencies = {"hot": hot, **dict(zip(NODES, nodes))}
        app.state.health_cache = dependencies
        app.state.health_at = time.monotonic()
        await asyncio.sleep(2)


@app.get("/health")
async def health(request: Request):
    app = request.app
    dependencies = getattr(app.state, "health_cache", None)
    age = time.monotonic() - getattr(app.state, "health_at", 0.0)
    if dependencies is None or age > 5:
        hot = await _check_hot(app)
        nodes = await asyncio.gather(*(_check_minio(app, node) for node in NODES))
        dependencies = {"hot": hot, **dict(zip(NODES, nodes))}
        app.state.health_cache = dependencies
        app.state.health_at = time.monotonic()
    body, code = _health_payload(dependencies)
    return JSONResponse(body, status_code=code)


@app.get("/metrics")
async def prometheus_metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


# --- application --------------------------------------------------------------



@app.middleware("http")
async def http_metrics(request: Request, call_next):
    start = time.perf_counter()
    code = 500
    try:
        response = await call_next(request)
        code = response.status_code
        return response
    finally:
        route = getattr(request.scope.get("route"), "path", "autre")
        metrics.http_requests.labels(route=route, method=request.method, code=str(code)).inc()
        metrics.http_duration.labels(route=route).observe(time.perf_counter() - start)