"""RESQNET core: incident record, role-checked state machine, atomic audit trail.

Plain Python + SQLite (requires cryptography==51.0.1 for AES-256-GCM callback encryption; see requirements.txt).
All data is synthetic. This prototype never contacts a real emergency service.
"""
import base64
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sqlite3
import threading
import time
import unicodedata

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# ---------------------------------------------------------------- states
RECEIVED, UNDER_REVIEW, COORDINATING = "RECEIVED", "UNDER_REVIEW", "COORDINATING"
ASSIGNED, EN_ROUTE, ARRIVED = "ASSIGNED", "EN_ROUTE", "ARRIVED"
ACKNOWLEDGED, CLOSED = "ACKNOWLEDGED", "CLOSED"
DECLINED, UNREACHABLE, STALLED, CANCELLED = "DECLINED", "UNREACHABLE", "STALLED", "CANCELLED"

MAIN_PATH = [RECEIVED, UNDER_REVIEW, COORDINATING, ASSIGNED, EN_ROUTE, ARRIVED, ACKNOWLEDGED]
EXCEPTIONS = {DECLINED, UNREACHABLE, STALLED}
TERMINAL = {CLOSED, CANCELLED}
SUBSTANTIVE_FOLLOWUP_ACTIONS = {"escalate", "send_task", "cancel", "close"}

INCIDENT_TYPES = {"road_crash", "pedestrian_hit", "two_wheeler_crash", "vehicle_fire", "other"}
ROLES = {"witness", "operator", "responder", "facility", "system"}

# (action, role) -> (allowed from-states, to-state)
TRANSITIONS = {
    ("start_review", "operator"): ({RECEIVED}, UNDER_REVIEW),
    ("approve", "operator"): ({UNDER_REVIEW}, COORDINATING),
    ("mark_unreachable", "operator"): ({RECEIVED, UNDER_REVIEW}, UNREACHABLE),
    ("send_task", "operator"): ({COORDINATING, DECLINED, STALLED, UNREACHABLE}, COORDINATING),
    ("accept", "responder"): ({COORDINATING}, ASSIGNED),
    ("decline", "responder"): ({COORDINATING}, DECLINED),
    ("en_route", "responder"): ({ASSIGNED}, EN_ROUTE),
    ("arrived", "responder"): ({EN_ROUTE}, ARRIVED),
    ("unable", "responder"): ({ASSIGNED, EN_ROUTE}, DECLINED),
    ("acknowledge", "facility"): ({ARRIVED}, ACKNOWLEDGED),
    ("close", "operator"): ({ACKNOWLEDGED}, CLOSED),
    ("cancel", "operator"): (
        {RECEIVED, UNDER_REVIEW, COORDINATING, ASSIGNED, EN_ROUTE, ARRIVED, DECLINED, STALLED, UNREACHABLE},
        CANCELLED,
    ),
    ("stall", "system"): ({COORDINATING, ASSIGNED, EN_ROUTE}, STALLED),
}

# Actions that record an event but do not change state
NOTES = {
    ("verify_callback", "operator"), ("confirm_location", "operator"), ("check_duplicates", "operator"),
    ("escalate", "operator"), ("send_summary", "operator"), ("merge_into", "operator"),
    ("note", "operator"), ("reassign_owner", "operator"), ("position_update", "responder"),
    ("flag_ack_overdue", "system"), ("flag_stale", "system"),
}
REASON_REQUIRED = {
    "close", "note", "decline", "unable", "cancel",
    "mark_unreachable", "escalate", "merge_into", "reassign_owner", "stall",
}
NOTE_ALLOWED_STATES = {
    "verify_callback": {UNDER_REVIEW},
    "confirm_location": {UNDER_REVIEW},
    "check_duplicates": {UNDER_REVIEW},
    "escalate": {COORDINATING, ASSIGNED, EN_ROUTE, ARRIVED, DECLINED, UNREACHABLE, STALLED},
    "send_summary": {EN_ROUTE, ARRIVED},
    "merge_into": {RECEIVED, UNDER_REVIEW},
    "note": (set(MAIN_PATH) - {ACKNOWLEDGED}) | EXCEPTIONS,
    "reassign_owner": set(MAIN_PATH) | EXCEPTIONS,
    "position_update": {ASSIGNED, EN_ROUTE},
    "flag_ack_overdue": {ARRIVED},
    "flag_stale": {ASSIGNED, EN_ROUTE},
}

DEFAULT_TIMEOUTS = {"accept": 180, "stale": 600, "ack": 300}
PHONE_RE = re.compile(r"^\+91[6-9]\d{9}$")
# Redaction patterns for free-text fields shared with facilities, exports, or audit reasons.
# Note: regex redaction is defense-in-depth, not a complete PII/clinical DLP solution.
ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
REDACT_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
REDACT_PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b", re.IGNORECASE)
REDACT_AADHAAR_RE = re.compile(r"\b\d{4}[\s\-]?\d{4}[\s\-]?\d{4}\b")
MAX_SESSIONS = 10_000
MAX_SESSIONS_PER_ACCOUNT = 20
MAX_RATE_LIMIT_KEYS = 20_000
WITNESS_TOKEN_TTL_S = 7 * 24 * 3600  # 7 days default bearer token lifetime
REDACT_SUM_ID_RE = re.compile(r"\bSUM-[0-9a-f]{12}\b", re.IGNORECASE)
REDACT_VEHICLE_RE = re.compile(
    r"\b(?:[A-Z]{2}[\s\-]?\d{1,2}[\s\-]?[A-Z]{1,3}[\s\-]?\d{4})\b"
    r"|\b(?:reg(?:istration)?(?:\s+no\.?)?|vehicle\s+(?:no\.?|number|reg)|plate(?:\s+no\.?)?|number\s*plate)"
    r"\s*[:#\-]?\s*(?=[A-Z0-9\-\s]*\d)[A-Z0-9][A-Z0-9\-\s]{3,14}\b",
    re.IGNORECASE,
)
_NON_NAME_WORDS = {
    "is", "was", "has", "had", "in", "on", "at", "needs", "need", "stable", "critical",
    "conscious", "unconscious", "unresponsive", "alert", "bleeding", "injured", "trapped",
    "breathing", "not", "unknown", "refused", "dead", "alive", "minor", "major", "severe",
    "male", "female", "child", "adult", "elderly", "found", "lying", "taken", "shifted",
}
REDACT_NAME_LABEL_RE = re.compile(
    r"\b(?:patient(?:\s+name)?|victim(?:\s+name)?|injured(?:\s+person)?|caller(?:\s+name)?|driver(?:\s+name)?|name)"
    r"(?:\s*(?:is|:|\-)\s*|\s+)([A-Z][a-zA-Z.'\-]*(?:\s+[A-Z][a-zA-Z.'\-]*){0,3})",
    re.IGNORECASE,
)
REDACT_TITLE_NAME_RE = re.compile(
    r"\b(?:mr|mrs|ms|miss|dr|shri|smt|kumari)\.?\s+[A-Z][a-zA-Z.'\-]+(?:\s+[A-Z][a-zA-Z.'\-]+){0,2}",
    re.IGNORECASE,
)
# Conservative contextual heuristic for unlabelled 2-3 word capitalized names directly preceding
# a personal/clinical predicate (e.g. "Ravi Kumar is diabetic"). Defense-in-depth only.
_NON_NAME_BIGRAM_WORDS = {
    "outer", "inner", "ring", "road", "city", "north", "south", "east", "west",
    "hospital", "trauma", "centre", "center", "clinic", "station", "police", "fire",
    "brigade", "ambulance", "highway", "patrol", "traffic", "signal", "bridge", "flyover",
    "gate", "bus", "stop", "main", "cross", "lane", "street", "block", "sector",
    "heavy", "minor", "major", "severe", "zero", "high", "low", "two", "three", "four",
    "wheeler", "vehicle", "car", "bike", "truck", "auto", "crash", "accident", "injury",
    "head", "chest", "leg", "arm", "back", "neck", "patient", "victim", "caller", "driver",
    "operator", "responder", "facility", "report", "case", "incident", "summary", "redacted",
}
REDACT_CONTEXTUAL_NAME_RE = re.compile(
    r"\b([A-Z][a-zA-Z.'\-]+(?:\s+[A-Z][a-zA-Z.'\-]+){1,2})"
    r"(?=\s+(?:is|was|has|had|needs|need|fell|got|hit|bleeding|injured|diabetic|unconscious|"
    r"conscious|pregnant|stable|critical|allergic|suffering|taken|shifted|reported|called|lives|stays)\b)"
)


def _redact_contextual_name(m):
    phrase = m.group(1)
    words = [w.lower().rstrip(".,;") for w in phrase.split()]
    if any(w in _NON_NAME_BIGRAM_WORDS for w in words):
        return phrase
    return "[redacted-name]"
REDACT_CLINICAL_RE = re.compile(
    r"\b(?:diagnosed\s+with|history\s+of|suffering\s+from|on\s+medication(?:\s+for)?|allergic\s+to|prescribed)"
    r"\s+[^,.;\n]{2,60}"
    r"|\b(?:diabet(?:es|ic)|asthma(?:tic)?|hypertension|hiv(?:\+ve|\s+positive)?|tuberculosis|epilep(?:sy|tic)|"
    r"seizure(?:s)?|cardiac\s+arrest|heart\s+attack|stroke|hemorrhage|haemorrhage|internal\s+bleeding|"
    r"concussion|fracture(?:d)?|unconscious|comatose|pregnant|insulin|metformin|warfarin|aspirin|"
    r"chemotherapy|dialysis|bp\s*[:=]?\s*\d{2,3}/\d{2,3}|spo2\s*[:=]?\s*\d{2,3}%?)\b",
    re.IGNORECASE,
)
REDACT_DOB_RE = re.compile(
    r"\b(?:dob|date\s+of\s+birth|born\s+on)\s*[:\-]?\s*\d{1,4}[\-/\.]\d{1,2}[\-/\.]\d{1,4}\b",
    re.IGNORECASE,
)
REDACT_PHONE_RE = re.compile(r"(?:(?:\+|00)\d{1,3}[\s\-.]?)?(?:\(?\d{2,5}\)?[\s\-.]?){2,}\d{2,5}")
REDACT_LABEL_PHONE_RE = re.compile(
    r"\b(?:call(?:\s+me)?|callback|contact|phone|mob(?:ile)?|whatsapp|tel)\b[:\s\-]*(?:at\s+)?[+\d][\d\s\-.()]{6,}\d",
    re.IGNORECASE,
)
REDACT_ADDR_RE = re.compile(
    r"\b(?:flat|house|door|apt|apartment|plot|villa|block|sector)\s*(?:no\.?|#)?\s*(?=[A-Za-z0-9\-/]*\d)[A-Za-z0-9\-/]+\b"
    r"|\b(?:street|road|lane)\s*(?:no\.?|#)?\s*(?=[A-Za-z0-9\-/]*\d)[A-Za-z0-9\-/]+\b",
    re.IGNORECASE,
)

MAX_LANDMARK_LEN = 120
MAX_CONTEXT_LEN = 280
MAX_REASON_LEN = 500
MAX_ACCURACY_M = 100000.0
MAX_PAGE_SIZE = 200
DEFAULT_PAGE_SIZE = 50
MAX_EXPORT_ROWS = 1000
PBKDF2_ITERATIONS = 260_000
MIN_PASSWORD_LEN = 10
MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 300
WEAK_PASSWORDS = {
    "1", "0", "password", "password1", "password123", "1234567890", "0123456789",
    "qwerty12345", "admin12345", "operator123", "resqnet1234", "changeme123",
    "letmein1234", "welcome1234",
}

CASE_SORT_MAP = {
    "created_desc": "created DESC, id DESC",
    "created_asc": "created ASC, id ASC",
}
EVENT_SORT_MAP = {
    "seq_asc": "seq ASC",
    "seq_desc": "seq DESC",
}


class RuleError(Exception):
    """A request that breaks a workflow rule. Shown to the user, never hidden."""


class RateLimitError(RuleError):
    """Raised when a caller exceeds the allowed request rate (maps to HTTP 429)."""


class SessionCapacityError(RuleError):
    """Raised when active session capacity is exhausted (maps to HTTP 503; never evicts active sessions)."""


class ConflictError(RuleError):
    """Raised on optimistic concurrency version mismatch (maps to HTTP 409)."""


class NotFoundError(RuleError):
    """Raised when a requested resource does not exist (maps to HTTP 404)."""


class ForbiddenError(RuleError, PermissionError):
    """Raised when an action violates object/role ownership (403 in HTTP, RuleError in core tests)."""


def haversine_m(a_lat, a_lon, b_lat, b_lon):
    r = 6371000.0
    p1, p2 = math.radians(a_lat), math.radians(b_lat)
    dp, dl = p2 - p1, math.radians(b_lon - a_lon)
    h = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    h = min(1.0, max(0.0, h))
    return 2 * r * math.asin(math.sqrt(h))


def _bbox_deltas(lat, radius_m):
    """Conservative bounding-box deltas (d_lat, d_lon) in degrees around (lat, radius_m)."""
    d_lat = (radius_m / 111000.0) * 1.15 + 1e-6
    cos_lat = math.cos(math.radians(lat))
    if abs(cos_lat) < 1e-4:
        d_lon = 180.0
    else:
        d_lon = min(180.0, (radius_m / (111000.0 * abs(cos_lat))) * 1.15 + 1e-6)
    return d_lat, d_lon


def mask_phone(phone):
    """Mask a plaintext phone number; never expose ciphertext length or tag suffixes."""
    s = str(phone or "")
    if not s:
        return ""
    if s.startswith(("enc1:", "v2:")):
        return "[REDACTED]"
    if len(s) >= 4:
        return "*" * max(0, len(s) - 4) + s[-4:]
    return "****"


def hash_session_token(token):
    """Domain-separated SHA-256 digest so raw session tokens are never stored in SQLite."""
    return "sha256:" + hashlib.sha256(f"resqnet-session-v1:{token}".encode("utf-8")).hexdigest()


def hash_witness_token(token, case_id):
    """Domain-separated SHA-256 digest binding a witness bearer token to its specific case_id."""
    material = f"resqnet-witness-v1:{case_id}:{token}".encode("utf-8")
    return "sha256:" + hashlib.sha256(material).hexdigest()


_DUMMY_WITNESS_HASH = hash_witness_token("invalid-dummy-token", "RQ-0000")


def _redact_name_match(m):
    full = m.group(0)
    cand = m.group(1)
    # If there is no explicit punctuation separator (: or - or "is"), skip common status words.
    prefix = full[: len(full) - len(cand)]
    has_sep = any(ch in prefix for ch in (":", "-")) or re.search(r"\bis\s+$", prefix, re.IGNORECASE)
    first_word = cand.split()[0].lower().rstrip(".,;")
    if first_word in _NON_NAME_WORDS:
        return full
    # Also stop before trailing common words like "near", "is", "was" in unpunctuated phrases.
    if not has_sep:
        words = cand.split()
        kept = []
        for w in words:
            wl = w.lower().rstrip(".,;")
            if wl in _NON_NAME_WORDS or wl in ("near", "at", "from", "with", "and", "or", "by", "reports", "reported"):
                break
            kept.append(w)
        if not kept:
            return full
        cand = " ".join(kept)
    return full.replace(cand, "[redacted-name]", 1)


def _derive_subkey(master_key_bytes, label):
    return hmac.new(master_key_bytes, label.encode("utf-8"), hashlib.sha256).digest()


def _xor_keystream(key, nonce, data):
    out = bytearray(len(data))
    counter = 0
    pos = 0
    while pos < len(data):
        block = hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest()
        take = min(len(block), len(data) - pos)
        for i in range(take):
            out[pos + i] = data[pos + i] ^ block[i]
        pos += take
        counter += 1
    return bytes(out)


KEY_ID_RE = re.compile(r"^[A-Za-z0-9._\-]{1,32}$")
MIN_DATA_PASSPHRASE_LEN = 16
MAX_KEYRING_JSON_BYTES = 16_384


def parse_keyring_json(raw_json):
    """Strictly parse RESQNET_DATA_KEYS JSON rejecting duplicate key IDs, oversized configs, and bad types."""
    if not isinstance(raw_json, str) or not raw_json.strip():
        raise RuleError("RESQNET_DATA_KEYS must be a non-empty JSON object")
    if len(raw_json.encode("utf-8")) > MAX_KEYRING_JSON_BYTES:
        raise RuleError("RESQNET_DATA_KEYS exceeds maximum allowed size")

    def _no_dups(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise RuleError(f"Duplicate key_id in RESQNET_DATA_KEYS: {k!r}")
            out[k] = v
        return out

    try:
        parsed = json.loads(raw_json, object_pairs_hook=_no_dups)
    except RuleError:
        raise
    except Exception as exc:
        raise RuleError("RESQNET_DATA_KEYS must be valid JSON mapping key_id -> key") from exc
    if not isinstance(parsed, dict) or not parsed:
        raise RuleError("RESQNET_DATA_KEYS must be a non-empty JSON object")
    for k, v in parsed.items():
        if not isinstance(k, str) or not KEY_ID_RE.match(k):
            raise RuleError(f"Invalid key_id in RESQNET_DATA_KEYS: {k!r}")
        if not isinstance(v, str) or not v.strip():
            raise RuleError(f"Invalid key material for key_id={k!r}")
    return parsed


def derive_callback_keys(data_key, key_id="k1"):
    """Derive separated 256-bit AES-GCM encryption and HMAC blind-index keys.

    - Prefers a 32-byte CSPRNG key (`bytes`, `base64:<...>`, or `hex:<...>`) expanded via HKDF-SHA256.
    - If a passphrase string is given, stretches it via PBKDF2-HMAC-SHA256 (260,000 iterations)
      with a domain-separated salt before expanding via HKDF-SHA256.
    - Never uses single-round SHA-256 for v2 keys.
    """
    raw_bytes = None
    is_passphrase = False
    if isinstance(data_key, (bytes, bytearray)):
        if len(data_key) == 32:
            raw_bytes = bytes(data_key)
        else:
            raw_bytes = bytes(data_key)
            is_passphrase = True
    elif isinstance(data_key, str):
        if data_key.startswith("base64:"):
            decoded = base64.b64decode(data_key[7:].strip(), validate=True)
            if len(decoded) != 32:
                raise ValueError("base64: RESQNET_DATA_KEY must decode to exactly 32 bytes (256 bits)")
            raw_bytes = decoded
        elif data_key.startswith("hex:"):
            decoded = bytes.fromhex(data_key[4:].strip())
            if len(decoded) != 32:
                raise ValueError("hex: RESQNET_DATA_KEY must decode to exactly 32 bytes (256 bits)")
            raw_bytes = decoded
        else:
            raw_bytes = data_key.encode("utf-8")
            is_passphrase = True
    else:
        raise ValueError("Unsupported data_key type")

    if is_passphrase:
        if len(raw_bytes) < MIN_DATA_PASSPHRASE_LEN:
            raise RuleError(
                f"Passphrase RESQNET_DATA_KEY must be at least {MIN_DATA_PASSPHRASE_LEN} characters; "
                "prefer a random 256-bit 'base64:...' or 'hex:...' key"
            )
        salt = f"resqnet-callback-kdf-v2:{key_id}".encode("utf-8")
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=PBKDF2_ITERATIONS)
        ikm = kdf.derive(raw_bytes)
    else:
        ikm = raw_bytes

    enc_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"resqnet-callback-aes256gcm-v2").derive(ikm)
    idx_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"resqnet-callback-blind-index-v2").derive(ikm)
    return enc_key, idx_key


def _legacy_decrypt_enc1(value, legacy_master_key_bytes):
    """Legacy enc1: decryption ONLY for controlled one-time migration to v2 AES-256-GCM."""
    if not legacy_master_key_bytes:
        raise RuleError("RESQNET_DATA_KEY is required to decrypt legacy enc1: callback records")
    parts = value.split(":")
    if len(parts) != 4:
        raise RuleError("Corrupted legacy enc1: callback record")
    _, n_hex, c_hex, t_hex = parts
    try:
        nonce = bytes.fromhex(n_hex)
        ct = bytes.fromhex(c_hex)
        tag = bytes.fromhex(t_hex)
    except ValueError as exc:
        raise RuleError("Corrupted legacy enc1: callback record") from exc
    enc_key = _derive_subkey(legacy_master_key_bytes, "resqnet-cb-enc-v1")
    mac_key = _derive_subkey(legacy_master_key_bytes, "resqnet-cb-mac-v1")
    expected = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise RuleError("Legacy encrypted callback authentication failed")
    return _xor_keystream(enc_key, nonce, ct).decode("utf-8")


def encrypt_callback(plaintext, enc_key, key_id="k1"):
    """Vetted AES-256-GCM (PyCA cryptography) returning v2:aes256gcm:<key_id>:<nonce_b64>:<ct_tag_b64>."""
    if not enc_key or len(enc_key) != 32:
        raise ValueError("A 32-byte AES-256 encryption key is required")
    nonce = os.urandom(12)
    aad = f"v2:aes256gcm:{key_id}".encode("utf-8")
    ct_and_tag = AESGCM(enc_key).encrypt(nonce, str(plaintext or "").encode("utf-8"), aad)
    n_b64 = base64.urlsafe_b64encode(nonce).decode("ascii")
    c_b64 = base64.urlsafe_b64encode(ct_and_tag).decode("ascii")
    return f"v2:aes256gcm:{key_id}:{n_b64}:{c_b64}"


def decrypt_callback(value, enc_key, legacy_master_key_bytes=None):
    """Strictly parse and decrypt v2:aes256gcm:... envelopes; migrate/read enc1: only with legacy key."""
    if not isinstance(value, str) or not value:
        return value
    if value.startswith("v2:"):
        if not enc_key or len(enc_key) != 32:
            raise RuleError("RESQNET_DATA_KEY is required to decrypt callback records")
        parts = value.split(":")
        if len(parts) != 5 or parts[0] != "v2" or parts[1] != "aes256gcm" or not parts[2]:
            raise RuleError("Invalid or unsupported encrypted callback envelope")
        key_id, n_b64, c_b64 = parts[2], parts[3], parts[4]
        try:
            nonce = base64.urlsafe_b64decode(n_b64.encode("ascii"))
            ct_and_tag = base64.urlsafe_b64decode(c_b64.encode("ascii"))
        except Exception as exc:
            raise RuleError("Corrupted encrypted callback envelope encoding") from exc
        if len(nonce) != 12 or len(ct_and_tag) < 16:
            raise RuleError("Corrupted encrypted callback envelope length")
        aad = f"v2:aes256gcm:{key_id}".encode("utf-8")
        try:
            pt = AESGCM(enc_key).decrypt(nonce, ct_and_tag, aad)
        except InvalidTag as exc:
            raise RuleError("Encrypted callback authentication failed") from exc
        return pt.decode("utf-8")
    if value.startswith("enc1:"):
        return _legacy_decrypt_enc1(value, legacy_master_key_bytes)
    if value.startswith("v") and ":" in value[:4]:
        raise RuleError("Unsupported encrypted callback envelope version")
    return value


def callback_blind_index(callback, idx_key, key_id=None):
    """Deterministic HMAC-SHA256 blind index using the dedicated blind-index key (optionally versioned)."""
    digest = hmac.new(idx_key, str(callback or "").encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{key_id}:{digest}" if key_id else digest


def envelope_key_id(value):
    """Extract key_id from a v2:aes256gcm:<key_id>:... envelope, or None if not v2."""
    if not isinstance(value, str) or not value.startswith("v2:aes256gcm:"):
        return None
    parts = value.split(":")
    if len(parts) == 5 and parts[2]:
        return parts[2]
    return None


_IDEM_SENSITIVE_KEYS = frozenset({
    "token",
    "witness_token",
    "witness_token_expires_at",
    "witness_token_revoked",
    "callback",
    "callback_hmac",
    "password",
    "password_hash",
    "csrf",
    "csrf_token",
})


def _sanitize_idempotency_response(obj):
    """Recursively strip secrets, callbacks, and sensitive metadata before persisting idempotency JSON.

    Also applies redact_sensitive() to free-text fields ('landmark', 'context') so PII/clinical/plate
    details are not retained in plaintext inside idempotency_keys.
    """
    if isinstance(obj, dict):
        cleaned = {}
        for k, v in obj.items():
            if k in _IDEM_SENSITIVE_KEYS:
                continue
            if k in ("landmark", "context") and isinstance(v, str):
                cleaned[k] = redact_sensitive(v)
            else:
                cleaned[k] = _sanitize_idempotency_response(v)
        return cleaned
    if isinstance(obj, list):
        return [_sanitize_idempotency_response(x) for x in obj]
    return obj


def redact_sensitive(text):
    """Unicode-normalized, deterministic defense-in-depth redaction for PII, clinical, and transport identifiers.

    Primary privacy control is strict role-based field allowlisting. Pattern-based redaction reduces
    accidental leakage in free text but is NOT a guarantee of complete clinical/PII removal or legal compliance.
    """
    if text is None:
        return ""
    s = unicodedata.normalize("NFKC", str(text))
    s = ZERO_WIDTH_RE.sub("", s)
    # Preserve synthetic summary IDs (SUM-<12 hex>) so random digit runs are not false-positived as phones.
    preserved = {}
    def _save_sum_id(m):
        tok = f"\x00SUMID{len(preserved)}\x00"
        preserved[tok] = m.group(0)
        return tok
    s = REDACT_SUM_ID_RE.sub(_save_sum_id, s)
    s = REDACT_EMAIL_RE.sub("[redacted-email]", s)
    s = REDACT_PAN_RE.sub("[redacted-id]", s)
    s = REDACT_AADHAAR_RE.sub("[redacted-id]", s)
    s = REDACT_DOB_RE.sub("[redacted-dob]", s)
    s = REDACT_VEHICLE_RE.sub("[redacted-vehicle]", s)
    s = REDACT_LABEL_PHONE_RE.sub("[redacted-phone]", s)
    def _mask_phone_match(m):
        digits = sum(ch.isdigit() for ch in m.group(0))
        return "[redacted-phone]" if digits >= 8 else m.group(0)
    s = REDACT_PHONE_RE.sub(_mask_phone_match, s)
    s = REDACT_NAME_LABEL_RE.sub(_redact_name_match, s)
    s = REDACT_TITLE_NAME_RE.sub("[redacted-name]", s)
    s = REDACT_CONTEXTUAL_NAME_RE.sub(_redact_contextual_name, s)
    s = REDACT_CLINICAL_RE.sub("[redacted-clinical]", s)
    s = REDACT_ADDR_RE.sub("[redacted-address]", s)
    for tok, orig in preserved.items():
        s = s.replace(tok, orig)
    return s


def redact_nested(obj):
    """Recursively apply redact_sensitive() to strings inside nested dicts/lists without mutating input."""
    if isinstance(obj, str):
        return redact_sensitive(obj)
    if isinstance(obj, dict):
        return {k: redact_nested(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_nested(v) for v in obj]
    return obj


def _strict_number(value):
    """Accept only finite real int/float values; explicitly reject bool, str, None, NaN, and Inf."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("must be a number")
    val = float(value)
    if not math.isfinite(val):
        raise ValueError("must be finite")
    return val


def _strict_int(value):
    """Accept only real int values; explicitly reject bool, float, str, and None."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("must be an integer")
    return value


def _parse_bool(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        v = value.strip().lower()
        if v in ("true", "1", "yes", "on"):
            return True
        if v in ("false", "0", "no", "off", ""):
            return False
    return False


def validate_password_strength(password: str):
    """Reject empty, short, repeated, all-numeric, or common predictable passwords."""
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LEN:
        raise RuleError(f"Password must be at least {MIN_PASSWORD_LEN} characters")
    low = password.strip().lower()
    if low in WEAK_PASSWORDS or low.isdigit() or len(set(low)) <= 2:
        raise RuleError("Password is too weak or predictable")


def hash_password(password: str, iterations: int = PBKDF2_ITERATIONS) -> str:
    """Hash a password with per-account CSPRNG salt using PBKDF2-HMAC-SHA256."""
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", str(password).encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time PBKDF2-HMAC-SHA256 verification."""
    try:
        scheme, iters_s, salt_b64, hash_b64 = str(stored_hash).split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iters_s)
        salt = base64.b64decode(salt_b64.encode("ascii"))
        expected = base64.b64decode(hash_b64.encode("ascii"))
        actual = hashlib.pbkdf2_hmac("sha256", str(password).encode("utf-8"), salt, iterations)
        return secrets.compare_digest(actual, expected)
    except Exception:
        return False


_DUMMY_PASSWORD_HASH = hash_password("dummy-timing-equalizer-never-matches")


def request_fingerprint(payload) -> str:
    """Deterministic SHA-256 hex digest of a canonical JSON payload."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


SCHEMA = """
CREATE TABLE IF NOT EXISTS counters (
  name TEXT PRIMARY KEY,
  val INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS accounts (
  account_id TEXT PRIMARY KEY,
  role TEXT NOT NULL,
  actor TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  password_version INTEGER NOT NULL DEFAULT 1,
  credential_source TEXT NOT NULL DEFAULT 'provisioned',
  must_change_password INTEGER NOT NULL DEFAULT 0,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until REAL NOT NULL DEFAULT 0,
  password_updated_at REAL,
  active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS idempotency_keys (
  scope TEXT NOT NULL,
  owner_id TEXT NOT NULL,
  idem_key TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  status TEXT NOT NULL,
  response_code INTEGER,
  response_json TEXT,
  created_at REAL NOT NULL,
  expires_at REAL NOT NULL,
  PRIMARY KEY (scope, owner_id, idem_key)
);
CREATE INDEX IF NOT EXISTS idx_idempotency_expires ON idempotency_keys(expires_at);
CREATE TABLE IF NOT EXISTS cases (
  id TEXT PRIMARY KEY,
  created REAL NOT NULL,
  state TEXT NOT NULL,
  owner TEXT NOT NULL,
  owner_account_id TEXT NOT NULL DEFAULT '',
  version INTEGER NOT NULL DEFAULT 1,
  lat REAL NOT NULL,
  lon REAL NOT NULL,
  accuracy_m REAL NOT NULL DEFAULT 0,
  landmark TEXT DEFAULT '',
  callback TEXT NOT NULL,
  callback_hmac TEXT DEFAULT '',
  incident_type TEXT NOT NULL,
  context TEXT DEFAULT '',
  media_consent INTEGER DEFAULT 0,
  witness_token TEXT NOT NULL,
  witness_token_expires_at REAL,
  witness_token_revoked INTEGER NOT NULL DEFAULT 0,
  callback_verified INTEGER DEFAULT 0,
  location_confirmed INTEGER DEFAULT 0,
  duplicates_checked INTEGER DEFAULT 0,
  acknowledged_dups TEXT DEFAULT '',
  responder TEXT,
  facility TEXT,
  task_sent REAL,
  summary_sent REAL,
  last_update REAL,
  merged_into TEXT,
  escalated INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id TEXT,
  case_id TEXT NOT NULL,
  ts REAL NOT NULL,
  role TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  from_state TEXT,
  to_state TEXT,
  reason TEXT DEFAULT '',
  correlation_id TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS facility_summaries (
  summary_id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL,
  facility TEXT NOT NULL,
  previous_facility TEXT DEFAULT '',
  reassignment_reason TEXT DEFAULT '',
  original_summary_sent REAL,
  sent_at REAL NOT NULL,
  sent_seq INTEGER,
  acknowledged_at REAL,
  acknowledged_by TEXT,
  ack_latency_s REAL,
  orig_ack_latency_s REAL
);
CREATE INDEX IF NOT EXISTS idx_facility_summaries_case ON facility_summaries(case_id, sent_at DESC, sent_seq DESC);
CREATE INDEX IF NOT EXISTS idx_cases_callback_created ON cases(callback, created);
CREATE INDEX IF NOT EXISTS idx_cases_state ON cases(state);
CREATE INDEX IF NOT EXISTS idx_cases_created_lat_lon ON cases(created, lat, lon);
CREATE INDEX IF NOT EXISTS idx_cases_responder_state_created ON cases(responder, state, created DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_cases_facility_created ON cases(facility, created DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_events_case_seq ON events(case_id, seq);
CREATE INDEX IF NOT EXISTS idx_events_case_action_ts ON events(case_id, action, ts);
CREATE INDEX IF NOT EXISTS idx_events_action_case_seq ON events(action, case_id, seq);
CREATE TABLE IF NOT EXISTS key_checks (
  key_id TEXT PRIMARY KEY,
  check_value TEXT NOT NULL,
  created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  role TEXT NOT NULL,
  actor TEXT NOT NULL,
  password_version INTEGER,
  must_change_password INTEGER NOT NULL DEFAULT 0,
  csrf TEXT NOT NULL,
  created_at REAL NOT NULL,
  last_seen_at REAL NOT NULL,
  idle_expires_at REAL NOT NULL,
  expires_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_account ON sessions(account_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at, idle_expires_at);
CREATE TABLE IF NOT EXISTS rate_limits (
  bucket TEXT NOT NULL,
  key TEXT NOT NULL,
  window_start REAL NOT NULL,
  window_s REAL NOT NULL,
  count INTEGER NOT NULL,
  expires_at REAL NOT NULL,
  PRIMARY KEY (bucket, key)
);
CREATE INDEX IF NOT EXISTS idx_rate_limits_expires ON rate_limits(expires_at);
CREATE TRIGGER IF NOT EXISTS trg_events_no_update
BEFORE UPDATE ON events
BEGIN
  SELECT RAISE(ABORT, 'Audit events are immutable');
END;
CREATE TRIGGER IF NOT EXISTS trg_events_no_delete
BEFORE DELETE ON events
BEGIN
  SELECT RAISE(ABORT, 'Audit events are immutable');
END;
"""


class Store:
    def __init__(self, path=":memory:", clock=time.time, timeouts=None, start_number=1042,
                 require_escalation_for_stalled=True, data_key=None, key_id="k1",
                 data_keys=None, active_key_id=None):
        # Build versioned keyring: {key_id: (enc_key_32b, idx_key_32b)}.
        self._keyring = {}
        self._data_key = None  # legacy SHA-256 key retained ONLY for migrating enc1: rows
        if data_keys:
            if not isinstance(data_keys, dict) or not data_keys:
                raise RuleError("data_keys must be a non-empty dict of {key_id: key}")
            for kid, kval in data_keys.items():
                if not isinstance(kid, str) or not KEY_ID_RE.match(kid):
                    raise RuleError(f"Invalid key_id: {kid!r}")
                if kid in self._keyring:
                    raise RuleError(f"Duplicate key_id: {kid!r}")
                self._keyring[kid] = derive_callback_keys(kval, key_id=kid)
            self._key_id = str(active_key_id or next(iter(self._keyring))).strip()
            if self._key_id not in self._keyring:
                raise RuleError(f"active_key_id={self._key_id!r} is not present in data_keys")
            active_raw = data_keys[self._key_id]
            dk_raw = active_raw.encode("utf-8") if isinstance(active_raw, str) else bytes(active_raw)
            self._data_key = hashlib.sha256(dk_raw).digest()
        elif data_key:
            self._key_id = str(key_id or "k1").strip()
            self._keyring[self._key_id] = derive_callback_keys(data_key, key_id=self._key_id)
            dk_raw = data_key.encode("utf-8") if isinstance(data_key, str) else bytes(data_key)
            self._data_key = hashlib.sha256(dk_raw).digest()
        else:
            self._key_id = str(key_id or "k1").strip()
        self._enc_key, self._idx_key = self._keyring.get(self._key_id, (None, None))
        self.db = sqlite3.connect(path, check_same_thread=False, timeout=5.0, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        if path != ":memory:":
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA secure_delete=ON")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript(SCHEMA)
        self.clock = clock
        try:
            self._migrate()
            self._validate_keyring()
        except Exception:
            self.db.close()
            raise
        self.timeouts = dict(DEFAULT_TIMEOUTS, **(timeouts or {}))
        self.lock = threading.RLock()
        self.start_number = start_number
        self.require_escalation_for_stalled = require_escalation_for_stalled
        # Initialize monotonic counter without resetting an existing higher counter,
        # and synchronize with any legacy IDs in cases or events.
        self.db.execute(
            "INSERT OR IGNORE INTO counters(name, val) VALUES('case_id', ?)",
            (start_number - 1,),
        )
        self._sync_case_counter()

    def _sync_case_counter(self):
        """Advance counters.case_id past every existing RQ-<digits> ID in cases or events."""
        max_num = self.start_number - 1
        cur = self.db.execute("SELECT val FROM counters WHERE name='case_id'").fetchone()
        if cur and cur[0] is not None:
            max_num = max(max_num, int(cur[0]))
        for sql in ("SELECT id FROM cases WHERE id LIKE 'RQ-%'", "SELECT DISTINCT case_id FROM events WHERE case_id LIKE 'RQ-%'"):
            for row in self.db.execute(sql):
                cid = str(row[0] or "")
                suffix = cid[3:]
                if suffix.isdigit():
                    max_num = max(max_num, int(suffix))
        self.db.execute("UPDATE counters SET val = ? WHERE name='case_id' AND val < ?", (max_num, max_num))

    def _migrate(self):
        """Add columns safely if opening an older PoC SQLite database."""
        case_cols = {r[1] for r in self.db.execute("PRAGMA table_info(cases)")}
        if "version" not in case_cols:
            self.db.execute("ALTER TABLE cases ADD COLUMN version INTEGER NOT NULL DEFAULT 1")
        if "acknowledged_dups" not in case_cols:
            self.db.execute("ALTER TABLE cases ADD COLUMN acknowledged_dups TEXT DEFAULT ''")
        if "owner_account_id" not in case_cols:
            self.db.execute("ALTER TABLE cases ADD COLUMN owner_account_id TEXT NOT NULL DEFAULT ''")
        if "witness_token_expires_at" not in case_cols:
            self.db.execute("ALTER TABLE cases ADD COLUMN witness_token_expires_at REAL")
        if "witness_token_revoked" not in case_cols:
            self.db.execute("ALTER TABLE cases ADD COLUMN witness_token_revoked INTEGER NOT NULL DEFAULT 0")
        if "callback_hmac" not in case_cols:
            self.db.execute("ALTER TABLE cases ADD COLUMN callback_hmac TEXT DEFAULT ''")
        self.db.execute("CREATE INDEX IF NOT EXISTS idx_cases_callback_hmac_created ON cases(callback_hmac, created)")
        # Migrate legacy plaintext and enc1: callback rows to v2 AES-256-GCM when key is configured.
        if self._enc_key:
            legacy_cbs = self.db.execute(
                "SELECT id, callback FROM cases WHERE callback != '' AND callback NOT LIKE 'v2:aes256gcm:%'"
            ).fetchall()
            for pc_id, pc_val in legacy_cbs:
                pt = decrypt_callback(pc_val, self._enc_key, legacy_master_key_bytes=self._data_key)
                new_env = encrypt_callback(pt, self._enc_key, key_id=self._key_id)
                # Verify newly encrypted envelope decrypts back identically before updating DB.
                if decrypt_callback(new_env, self._enc_key) != pt:
                    raise RuleError("Callback encryption round-trip verification failed during migration")
                self.db.execute(
                    "UPDATE cases SET callback=?, callback_hmac=? WHERE id=?",
                    (new_env, callback_blind_index(pt, self._idx_key, key_id=self._key_id), pc_id),
                )
        # Scrub any legacy persisted idempotency responses containing plaintext callbacks or tokens.
        idem_rows = self.db.execute(
            "SELECT scope, owner_id, idem_key, response_json FROM idempotency_keys WHERE response_json IS NOT NULL"
        ).fetchall()
        for ir in idem_rows:
            raw_json = ir[3]
            if not raw_json:
                continue
            try:
                parsed = json.loads(raw_json)
            except Exception:
                self.db.execute(
                    "UPDATE idempotency_keys SET response_json='{}' WHERE scope=? AND owner_id=? AND idem_key=?",
                    (ir[0], ir[1], ir[2]),
                )
                continue
            sanitized = json.dumps(_sanitize_idempotency_response(parsed), allow_nan=False, default=str)
            if sanitized != raw_json:
                self.db.execute(
                    "UPDATE idempotency_keys SET response_json=? WHERE scope=? AND owner_id=? AND idem_key=?",
                    (sanitized, ir[0], ir[1], ir[2]),
                )
        # Migrate any legacy plaintext witness tokens to case-bound SHA-256 digests in place.
        plain_toks = self.db.execute(
            "SELECT id, witness_token FROM cases WHERE witness_token NOT LIKE 'sha256:%'"
        ).fetchall()
        for pt_id, pt_val in plain_toks:
            if pt_val:
                self.db.execute(
                    "UPDATE cases SET witness_token=? WHERE id=?",
                    (hash_witness_token(pt_val, pt_id), pt_id),
                )
        # Safely migrate legacy generic 'operator' ownership without altering historical audit events.
        legacy_rows = self.db.execute("SELECT id FROM cases WHERE owner='operator'").fetchall()
        for lrow in legacy_rows:
            cid = lrow[0]
            ev = self.db.execute(
                "SELECT actor FROM events WHERE case_id=? AND role='operator'"
                " AND actor IS NOT NULL AND actor != '' AND actor != 'operator'"
                " ORDER BY seq ASC LIMIT 1",
                (cid,),
            ).fetchone()
            if ev:
                ev_actor = ev[0]
                acct = self.db.execute(
                    "SELECT account_id FROM accounts WHERE actor=? AND role='operator'",
                    (ev_actor,),
                ).fetchone()
                acct_id = acct[0] if acct else ""
                self.db.execute(
                    "UPDATE cases SET owner=?, owner_account_id=? WHERE id=? AND owner='operator'",
                    (ev_actor, acct_id, cid),
                )
            else:
                self.db.execute(
                    "UPDATE cases SET owner='legacy_unknown', owner_account_id='' WHERE id=? AND owner='operator'",
                    (cid,),
                )
        ev_cols = {r[1] for r in self.db.execute("PRAGMA table_info(events)")}
        if "event_id" not in ev_cols:
            self.db.execute("ALTER TABLE events ADD COLUMN event_id TEXT")
        if "correlation_id" not in ev_cols:
            self.db.execute("ALTER TABLE events ADD COLUMN correlation_id TEXT DEFAULT ''")
        acct_cols = {r[1] for r in self.db.execute("PRAGMA table_info(accounts)")}
        if "password_version" not in acct_cols:
            self.db.execute("ALTER TABLE accounts ADD COLUMN password_version INTEGER NOT NULL DEFAULT 1")
        if "credential_source" not in acct_cols:
            self.db.execute("ALTER TABLE accounts ADD COLUMN credential_source TEXT NOT NULL DEFAULT 'provisioned'")
        fs_cols = {r[1] for r in self.db.execute("PRAGMA table_info(facility_summaries)")}
        if "previous_facility" not in fs_cols:
            self.db.execute("ALTER TABLE facility_summaries ADD COLUMN previous_facility TEXT DEFAULT ''")
        if "reassignment_reason" not in fs_cols:
            self.db.execute("ALTER TABLE facility_summaries ADD COLUMN reassignment_reason TEXT DEFAULT ''")
        if "original_summary_sent" not in fs_cols:
            self.db.execute("ALTER TABLE facility_summaries ADD COLUMN original_summary_sent REAL")
        if "orig_ack_latency_s" not in fs_cols:
            self.db.execute("ALTER TABLE facility_summaries ADD COLUMN orig_ack_latency_s REAL")

    def sanitize_storage(self):
        """Verify zero plaintext callbacks remain in live tables, truncate WAL, and VACUUM SQLite pages.

        Note: reduces residual plaintext in SQLite pages/WAL files; does NOT guarantee forensic erasure
        on SSDs, copy-on-write filesystems, OS snapshots, or historical backups.
        """
        with self.lock:
            plain_cb = self.db.execute(
                "SELECT COUNT(*) FROM cases WHERE callback != '' AND callback NOT LIKE 'v2:aes256gcm:%'"
            ).fetchone()[0]
            if plain_cb > 0:
                raise RuleError(
                    f"Cannot finalize cleanup: {plain_cb} unmigrated callback row(s) remain. "
                    "Open the DB with RESQNET_DATA_KEY / RESQNET_DATA_KEYS first."
                )
            now = self.clock()
            with self._tx():
                self.db.execute("DELETE FROM idempotency_keys WHERE expires_at <= ?", (now,))
                self.db.execute("DELETE FROM sessions WHERE expires_at <= ? OR idle_expires_at <= ?", (now, now))
                self.db.execute("DELETE FROM rate_limits WHERE expires_at <= ?", (now,))
            wal_res = self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            self.db.execute("VACUUM")
            return {
                "unmigrated_callbacks": int(plain_cb),
                "wal_checkpoint": tuple(wal_res) if wal_res is not None else None,
                "vacuum": "ok",
            }

    def close(self):
        with self.lock:
            self.db.close()

    # ------------------------------------------------------------ individual accounts
    def provision_account(self, account_id, role, actor, password, must_change_password=False, overwrite_password=False):
        """Create an individual account with a per-account salted PBKDF2-HMAC-SHA256 hash."""
        if role not in ("operator", "responder", "facility"):
            raise RuleError("Invalid account role")
        if not account_id or not actor:
            raise RuleError("account_id and actor are required")
        validate_password_strength(password)
        pw_hash = hash_password(password)
        now = self.clock()
        with self.lock:
            with self._tx():
                existing = self.db.execute(
                    "SELECT account_id FROM accounts WHERE account_id=? OR actor=?",
                    (account_id, actor),
                ).fetchone()
                if existing is None:
                    self.db.execute(
                        "INSERT INTO accounts(account_id,role,actor,password_hash,must_change_password,"
                        "failed_attempts,locked_until,password_updated_at,active)"
                        " VALUES(?,?,?,?,?,0,0,?,1)",
                        (account_id, role, actor, pw_hash, int(bool(must_change_password)), now),
                    )
                elif overwrite_password:
                    self.db.execute(
                        "UPDATE accounts SET password_hash=?, must_change_password=?, failed_attempts=0,"
                        " locked_until=0, password_updated_at=?, active=1 WHERE account_id=?",
                        (pw_hash, int(bool(must_change_password)), now, existing["account_id"]),
                    )

    def get_account(self, account_id):
        with self.lock:
            row = self.db.execute(
                "SELECT account_id, role, actor, password_version, credential_source,"
                " must_change_password, active, password_updated_at"
                " FROM accounts WHERE account_id=?",
                (account_id,),
            ).fetchone()
            return dict(row) if row else None

    def get_account_password_version(self, account_id):
        with self.lock:
            row = self.db.execute(
                "SELECT password_version, active FROM accounts WHERE account_id=?",
                (account_id,),
            ).fetchone()
            if not row or not row["active"]:
                return None
            return int(row["password_version"])

    def get_account_auth_state(self, account_id):
        """Return authoritative live auth state for session enforcement, or None if missing/disabled."""
        with self.lock:
            row = self.db.execute(
                "SELECT password_version, must_change_password, active FROM accounts WHERE account_id=?",
                (account_id,),
            ).fetchone()
            if not row or not row["active"]:
                return None
            return {
                "password_version": int(row["password_version"]),
                "must_change_password": bool(row["must_change_password"]),
            }

    def account_password_matches(self, account_id, password):
        """Return True if password matches stored hash without exposing either value."""
        with self.lock:
            row = self.db.execute(
                "SELECT password_hash FROM accounts WHERE account_id=?",
                (account_id,),
            ).fetchone()
            if not row:
                return False
            return verify_password(str(password or ""), row["password_hash"])

    def rotate_account_password(self, account_id, new_password, actor="admin-cli",
                                source="admin_rotated", must_change_password=False):
        """Atomically rotate an existing account's password, bump password_version, and audit without secrets."""
        validate_password_strength(new_password)
        now = self.clock()
        new_hash = hash_password(new_password)
        with self.lock:
            with self._tx():
                row = self.db.execute(
                    "SELECT account_id, password_hash, password_version, active FROM accounts WHERE account_id=?",
                    (account_id,),
                ).fetchone()
                if not row:
                    raise NotFoundError(f"No account {account_id}")
                if not row["active"]:
                    raise ForbiddenError("Account is disabled")
                if verify_password(new_password, row["password_hash"]):
                    raise RuleError("New password must differ from current password")
                new_ver = int(row["password_version"]) + 1
                self.db.execute(
                    "UPDATE accounts SET password_hash=?, password_version=?, credential_source=?,"
                    " must_change_password=?, failed_attempts=0, locked_until=0, password_updated_at=?"
                    " WHERE account_id=?",
                    (new_hash, new_ver, str(source)[:40], int(bool(must_change_password)), now, account_id),
                )
                self._event(
                    "SYSTEM", "system", str(actor)[:64], "password_rotated",
                    "", "", f"account={account_id}; source={source}; version={new_ver}",
                )
                return new_ver

    def authenticate_account(self, actor, password):
        """Authenticate an individual account strictly by unique actor + password.

        Never allows the caller to pick or override role. Returns a safe identity dict or None.
        Uses constant-time verification and dummy hashing to prevent enumeration & timing leaks.
        """
        if not isinstance(actor, str) or not isinstance(password, str) or not actor.strip() or not password:
            verify_password("invalid", _DUMMY_PASSWORD_HASH)
            return None
        now = self.clock()
        with self.lock:
            row = self.db.execute(
                "SELECT account_id, role, actor, password_hash, password_version, must_change_password,"
                " failed_attempts, locked_until, active FROM accounts WHERE actor=?",
                (actor.strip(),),
            ).fetchone()
            if row is None or not row["active"]:
                verify_password(password, _DUMMY_PASSWORD_HASH)
                return None
            if row["locked_until"] and row["locked_until"] > now:
                verify_password(password, _DUMMY_PASSWORD_HASH)
                return None
            ok = verify_password(password, row["password_hash"])
            with self._tx():
                if not ok:
                    fails = int(row["failed_attempts"]) + 1
                    lock_until = now + LOCKOUT_SECONDS if fails >= MAX_FAILED_LOGINS else 0.0
                    self.db.execute(
                        "UPDATE accounts SET failed_attempts=?, locked_until=? WHERE account_id=?",
                        (fails, lock_until, row["account_id"]),
                    )
                    return None
                self.db.execute(
                    "UPDATE accounts SET failed_attempts=0, locked_until=0 WHERE account_id=?",
                    (row["account_id"],),
                )
            return {
                "account_id": row["account_id"],
                "role": row["role"],
                "actor": row["actor"],
                "password_version": int(row["password_version"]),
                "must_change_password": bool(row["must_change_password"]),
            }

    def change_password(self, account_id, current_password, new_password):
        """Rotate an individual account's password after verifying the current password."""
        validate_password_strength(new_password)
        if current_password == new_password:
            raise RuleError("New password must differ from current password")
        with self.lock:
            row = self.db.execute(
                "SELECT account_id, actor, password_hash, password_version, active FROM accounts WHERE account_id=?",
                (account_id,),
            ).fetchone()
            if not row or not row["active"] or not verify_password(str(current_password or ""), row["password_hash"]):
                raise ForbiddenError("Current password is incorrect")
            new_hash = hash_password(new_password)
            new_ver = int(row["password_version"]) + 1
            with self._tx():
                self.db.execute(
                    "UPDATE accounts SET password_hash=?, password_version=?, credential_source='user_changed',"
                    " must_change_password=0, failed_attempts=0, locked_until=0, password_updated_at=?"
                    " WHERE account_id=?",
                    (new_hash, new_ver, self.clock(), account_id),
                )
                self._event(
                    "SYSTEM", "system", str(row["actor"])[:64], "password_changed",
                    "", "", f"account={account_id}; source=user_changed; version={new_ver}",
                )
            return new_ver

    # ------------------------------------------------------------ idempotency (DB-backed)
    def reserve_idempotency(self, scope, owner_id, idem_key, fingerprint, ttl_s=300):
        """Atomically reserve an identity- and payload-bound idempotency key.

        Returns ("execute", None) for a new reservation, or ("replay", (status_code, response_dict)).
        Raises ConflictError (409) if the key was already used with a different payload or is in progress.
        """
        now = self.clock()
        with self.lock:
            with self._tx():
                self.db.execute("DELETE FROM idempotency_keys WHERE expires_at <= ?", (now,))
                row = self.db.execute(
                    "SELECT fingerprint, status, response_code, response_json"
                    " FROM idempotency_keys WHERE scope=? AND owner_id=? AND idem_key=?",
                    (scope, owner_id, idem_key),
                ).fetchone()
                if row is not None:
                    if not secrets.compare_digest(row["fingerprint"], fingerprint):
                        raise ConflictError("Idempotency-Key was already used with a different request payload")
                    if row["status"] != "completed":
                        raise ConflictError("A request with this Idempotency-Key is already in progress")
                    return "replay", (row["response_code"], _sanitize_idempotency_response(json.loads(row["response_json"])))
                self.db.execute(
                    "INSERT INTO idempotency_keys(scope,owner_id,idem_key,fingerprint,status,created_at,expires_at)"
                    " VALUES(?,?,?,?,'in_progress',?,?)",
                    (scope, owner_id, idem_key, fingerprint, now, now + ttl_s),
                )
                return "execute", None

    def complete_idempotency(self, scope, owner_id, idem_key, response_code, response_obj):
        """Mark a reserved idempotency key completed with a sanitized (no callbacks/tokens/PII) response."""
        safe = _sanitize_idempotency_response(response_obj)
        payload = json.dumps(safe, allow_nan=False, default=str)
        with self.lock:
            with self._tx():
                self.db.execute(
                    "UPDATE idempotency_keys SET status='completed', response_code=?, response_json=?"
                    " WHERE scope=? AND owner_id=? AND idem_key=?",
                    (int(response_code), payload, scope, owner_id, idem_key),
                )

    def abort_idempotency(self, scope, owner_id, idem_key):
        """Release an in-progress reservation after a failed or aborted transaction."""
        with self.lock:
            with self._tx():
                self.db.execute(
                    "DELETE FROM idempotency_keys WHERE scope=? AND owner_id=? AND idem_key=? AND status='in_progress'",
                    (scope, owner_id, idem_key),
                )

    def _check_or_replay_idempotency_in_tx(self, scope, owner_id, idem_key, fingerprint, now):
        """Inside an open transaction, prune expired keys and either replay a completed match or return None."""
        self.db.execute("DELETE FROM idempotency_keys WHERE expires_at <= ?", (now,))
        row = self.db.execute(
            "SELECT fingerprint, status, response_code, response_json"
            " FROM idempotency_keys WHERE scope=? AND owner_id=? AND idem_key=?",
            (scope, owner_id, idem_key),
        ).fetchone()
        if row is not None:
            if not secrets.compare_digest(row["fingerprint"], fingerprint):
                raise ConflictError("Idempotency-Key was already used with a different request payload")
            if row["status"] != "completed":
                raise ConflictError("A request with this Idempotency-Key is already in progress")
            return row["response_code"], _sanitize_idempotency_response(json.loads(row["response_json"]))
        return None

    def _store_completed_idempotency_in_tx(self, scope, owner_id, idem_key, fingerprint,
                                           response_code, response_obj, now, ttl_s):
        """Inside the same transaction as the business action, persist the sanitized completed replay record."""
        safe = _sanitize_idempotency_response(response_obj)
        payload = json.dumps(safe, allow_nan=False, default=str)
        self.db.execute(
            "INSERT INTO idempotency_keys("
            "scope,owner_id,idem_key,fingerprint,status,response_code,response_json,created_at,expires_at)"
            " VALUES(?,?,?,?,'completed',?,?,?,?)",
            (scope, owner_id, idem_key, fingerprint, int(response_code), payload, now, now + ttl_s),
        )

    def reset_idempotency(self):
        with self.lock:
            with self._tx():
                self.db.execute("DELETE FROM idempotency_keys")

    # ------------------------------------------------------------ durable bounded sessions
    def create_session(self, account_id, role, actor, ttl_s=3600, idle_ttl_s=1800,
                       password_version=None, must_change_password=False,
                       max_sessions=MAX_SESSIONS, max_per_account=MAX_SESSIONS_PER_ACCOUNT):
        """Create a CSPRNG session storing only its SHA-256 digest, with idle + absolute expiry."""
        now = self.clock()
        token = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(24)
        token_hash = hash_session_token(token)
        abs_exp = now + float(ttl_s)
        idle_exp = min(abs_exp, now + float(idle_ttl_s))
        with self.lock:
            with self._tx():
                self.db.execute(
                    "DELETE FROM sessions WHERE expires_at <= ? OR idle_expires_at <= ?",
                    (now, now),
                )
                acct_cnt = self.db.execute(
                    "SELECT COUNT(*) FROM sessions WHERE account_id=?", (account_id,)
                ).fetchone()[0]
                if acct_cnt >= max_per_account:
                    raise SessionCapacityError("Account session limit reached; please sign out of an existing session.")
                cnt = self.db.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
                if cnt >= max_sessions:
                    raise SessionCapacityError("Session capacity reached; please sign out of an existing session or try again later.")
                self.db.execute(
                    "INSERT INTO sessions("
                    "token_hash,account_id,role,actor,password_version,must_change_password,"
                    "csrf,created_at,last_seen_at,idle_expires_at,expires_at)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                    (token_hash, account_id, role, actor, password_version,
                     int(bool(must_change_password)), csrf_token, now, now, idle_exp, abs_exp),
                )
        return {
            "token": token,
            "account_id": account_id,
            "role": role,
            "actor": actor,
            "password_version": password_version,
            "must_change_password": bool(must_change_password),
            "csrf": csrf_token,
            "created_at": now,
            "last_seen_at": now,
            "idle_expires_at": idle_exp,
            "expires_at": abs_exp,
        }

    def lookup_session(self, token, idle_ttl_s=1800):
        """O(1) indexed session lookup enforcing both idle and absolute expiry."""
        if not token or not isinstance(token, str):
            return None
        now = self.clock()
        token_hash = hash_session_token(token)
        with self.lock:
            row = self.db.execute(
                "SELECT token_hash, account_id, role, actor, password_version, must_change_password,"
                " csrf, created_at, last_seen_at, idle_expires_at, expires_at"
                " FROM sessions WHERE token_hash=?",
                (token_hash,),
            ).fetchone()
            if row is None:
                return None
            if row["expires_at"] <= now or row["idle_expires_at"] <= now:
                with self._tx():
                    self.db.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))
                return None
            new_idle = min(float(row["expires_at"]), now + float(idle_ttl_s))
            with self._tx():
                self.db.execute(
                    "UPDATE sessions SET last_seen_at=?, idle_expires_at=? WHERE token_hash=?",
                    (now, new_idle, token_hash),
                )
            return {
                "token": token,
                "account_id": row["account_id"],
                "role": row["role"],
                "actor": row["actor"],
                "password_version": row["password_version"],
                "must_change_password": bool(row["must_change_password"]),
                "csrf": row["csrf"],
                "created_at": row["created_at"],
                "last_seen_at": now,
                "idle_expires_at": new_idle,
                "expires_at": row["expires_at"],
            }

    def revoke_session(self, token):
        if not token or not isinstance(token, str):
            return
        token_hash = hash_session_token(token)
        with self.lock:
            with self._tx():
                self.db.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))

    def revoke_account_sessions(self, account_id):
        if not account_id:
            return 0
        with self.lock:
            with self._tx():
                res = self.db.execute("DELETE FROM sessions WHERE account_id=?", (account_id,))
                return res.rowcount

    def reset_sessions(self):
        with self.lock:
            with self._tx():
                self.db.execute("DELETE FROM sessions")

    # ------------------------------------------------------------ durable bounded rate limiter
    def check_rate_limit(self, bucket, key, limit, window_s=60, max_keys=MAX_RATE_LIMIT_KEYS):
        """O(1) indexed, bounded, multi-process-safe rate limit check backed by SQLite."""
        now = self.clock()
        win_s = float(window_s)
        lim = int(limit)
        b = str(bucket)[:64]
        k = str(key)[:128]
        with self.lock:
            try:
                with self._tx():
                    row = self.db.execute(
                        "SELECT window_start, window_s, count, expires_at"
                        " FROM rate_limits WHERE bucket=? AND key=?",
                        (b, k),
                    ).fetchone()
                    if row is not None and row["expires_at"] > now:
                        if int(row["count"]) >= lim:
                            retry_after = max(1, int(row["expires_at"] - now))
                            raise RateLimitError(f"Too many requests. Please wait {retry_after}s and try again.")
                        self.db.execute(
                            "UPDATE rate_limits SET count = count + 1 WHERE bucket=? AND key=?",
                            (b, k),
                        )
                        return
                    # New or expired window: prune ONLY expired rows; never evict active security state.
                    if row is None:
                        cnt = self.db.execute("SELECT COUNT(*) FROM rate_limits").fetchone()[0]
                        if cnt >= max_keys:
                            self.db.execute("DELETE FROM rate_limits WHERE expires_at <= ?", (now,))
                            cnt2 = self.db.execute("SELECT COUNT(*) FROM rate_limits").fetchone()[0]
                            if cnt2 >= max_keys:
                                raise RateLimitError("Rate-limit capacity reached. Please wait and try again.")
                    exp = now + win_s
                    self.db.execute(
                        "INSERT INTO rate_limits(bucket,key,window_start,window_s,count,expires_at)"
                        " VALUES(?,?,?,?,1,?)"
                        " ON CONFLICT(bucket, key) DO UPDATE SET"
                        " window_start=excluded.window_start, window_s=excluded.window_s,"
                        " count=1, expires_at=excluded.expires_at",
                        (b, k, now, win_s, exp),
                    )
            except RateLimitError:
                raise
            except sqlite3.Error as exc:
                # Fail closed on rate-limit store errors so abuse protection is never silently bypassed.
                raise RateLimitError("Rate-limit service temporarily unavailable") from exc

    def reset_rate_limits(self):
        with self.lock:
            with self._tx():
                self.db.execute("DELETE FROM rate_limits")

    # ------------------------------------------------------------ transaction helper
    def _tx(self):
        """Context manager for atomic SQLite transactions."""
        db = self.db

        class _Tx:
            def __enter__(self):
                db.execute("BEGIN IMMEDIATE")
                return db

            def __exit__(self, exc_type, exc, tb):
                if exc_type is not None:
                    db.execute("ROLLBACK")
                    return False
                db.execute("COMMIT")
                return False

        return _Tx()

    # ------------------------------------------------------------ helpers
    def _next_id(self):
        """Monotonic persistent ID generator with bounded collision avoidance against cases & events."""
        for _ in range(100):
            self.db.execute("UPDATE counters SET val = val + 1 WHERE name='case_id'")
            n = self.db.execute("SELECT val FROM counters WHERE name='case_id'").fetchone()[0]
            cid = f"RQ-{n}"
            exists_case = self.db.execute("SELECT 1 FROM cases WHERE id=? LIMIT 1", (cid,)).fetchone()
            exists_ev = self.db.execute("SELECT 1 FROM events WHERE case_id=? LIMIT 1", (cid,)).fetchone()
            if not exists_case and not exists_ev:
                return cid
        raise RuleError("Could not allocate a unique case ID after 100 attempts")

    def _event(self, cid, role, actor, action, frm, to, reason="", correlation_id=""):
        clean_reason = redact_sensitive(str(reason or "").strip()[:MAX_REASON_LEN])
        event_id = f"EVT-{secrets.token_hex(8)}"
        self.db.execute(
            "INSERT INTO events(event_id,case_id,ts,role,actor,action,from_state,to_state,reason,correlation_id)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            (event_id, cid, self.clock(), role, actor, action, frm, to, clean_reason, str(correlation_id or "")[:64]),
        )

    def _validate_keyring(self):
        """Validate configured keys against key_checks and confirm required historical key_ids exist."""
        if not self._keyring:
            return
        now = self.clock()
        for kid, (enc_k, _) in self._keyring.items():
            row = self.db.execute("SELECT check_value FROM key_checks WHERE key_id=?", (kid,)).fetchone()
            if row is not None:
                try:
                    val = decrypt_callback(row["check_value"], enc_k)
                except RuleError as exc:
                    raise RuleError(f"Key validation failed for key_id={kid}: wrong or corrupted key") from exc
                if val != "RESQNET-KEY-CHECK-V2":
                    raise RuleError(f"Key validation failed for key_id={kid}: check value mismatch")
            else:
                cv = encrypt_callback("RESQNET-KEY-CHECK-V2", enc_k, key_id=kid)
                self.db.execute(
                    "INSERT INTO key_checks(key_id, check_value, created_at) VALUES(?,?,?)",
                    (kid, cv, now),
                )
        # Ensure every v2 key_id referenced in cases is available in the keyring.
        rows = self.db.execute(
            "SELECT DISTINCT callback FROM cases WHERE callback LIKE 'v2:aes256gcm:%'"
        ).fetchall()
        missing = set()
        for r in rows:
            kid = envelope_key_id(r[0])
            if kid and kid not in self._keyring:
                missing.add(kid)
        if missing:
            raise RuleError(f"Missing required historical decryption key(s): {', '.join(sorted(missing))}")

    def _decrypt_with_keyring(self, value):
        if not isinstance(value, str) or not value:
            return value
        if value.startswith("v2:aes256gcm:"):
            kid = envelope_key_id(value)
            if not kid:
                raise RuleError("Invalid encrypted callback envelope")
            entry = self._keyring.get(kid)
            if entry is None:
                raise RuleError(f"Missing decryption key for key_id={kid}")
            return decrypt_callback(value, entry[0])
        return decrypt_callback(value, self._enc_key, legacy_master_key_bytes=self._data_key)

    def _candidate_blind_indexes(self, callback):
        """Return versioned + legacy candidate blind indexes across all active/historical keys."""
        cands = []
        for kid, (_, idx_k) in self._keyring.items():
            cands.append(callback_blind_index(callback, idx_k, key_id=kid))
            cands.append(callback_blind_index(callback, idx_k, key_id=None))
        return cands

    def rotate_callback_keys(self, actor="admin-cli"):
        """Resumably re-encrypt callbacks and blind indexes to the active key_id with round-trip verification."""
        if not self._enc_key or not self._idx_key:
            raise RuleError("Active encryption key is required to rotate callback keys")
        target_prefix = f"v2:aes256gcm:{self._key_id}:"
        idx_prefix = f"{self._key_id}:"
        migrated = 0
        with self.lock:
            rows = self.db.execute(
                "SELECT id, callback, callback_hmac FROM cases WHERE callback != ''"
                " AND (callback NOT LIKE ? OR callback_hmac NOT LIKE ?)",
                (target_prefix + "%", idx_prefix + "%"),
            ).fetchall()
            for r in rows:
                cid, cb_val = r["id"], r["callback"]
                with self._tx():
                    pt = self._decrypt_with_keyring(cb_val)
                    new_env = encrypt_callback(pt, self._enc_key, key_id=self._key_id)
                    if decrypt_callback(new_env, self._enc_key) != pt:
                        raise RuleError(f"Key rotation round-trip verification failed for {cid}")
                    new_idx = callback_blind_index(pt, self._idx_key, key_id=self._key_id)
                    self.db.execute(
                        "UPDATE cases SET callback=?, callback_hmac=? WHERE id=?",
                        (new_env, new_idx, cid),
                    )
                    migrated += 1
            if migrated > 0:
                with self._tx():
                    self._event(
                        "SYSTEM", "system", str(actor)[:64], "keys_rotated",
                        "", "", f"active_key_id={self._key_id}; migrated={migrated}",
                    )
        return migrated

    def _decode_case_row(self, row):
        d = dict(row)
        if "callback" in d:
            d["callback"] = self._decrypt_with_keyring(d["callback"])
        d.pop("callback_hmac", None)
        return d

    def get(self, cid):
        with self.lock:
            row = self.db.execute("SELECT * FROM cases WHERE id=?", (cid,)).fetchone()
            if not row:
                raise NotFoundError(f"No case {cid}")
            return self._decode_case_row(row)

    def events(self, cid=None, limit=None, offset=0, sort="seq_asc"):
        order = EVENT_SORT_MAP.get(sort)
        if not order:
            raise RuleError("Invalid sort option")
        with self.lock:
            params = []
            q = "SELECT * FROM events"
            if cid:
                q += " WHERE case_id=?"
                params.append(cid)
            q += f" ORDER BY {order}"
            if limit is not None:
                limit = max(1, min(MAX_PAGE_SIZE, int(limit)))
                offset = max(0, int(offset))
                q += " LIMIT ? OFFSET ?"
                params.extend([limit, offset])
            return [self._decode_case_row(r) for r in self.db.execute(q, params)]

    def count_events(self, cid=None):
        with self.lock:
            if cid:
                return self.db.execute("SELECT COUNT(*) FROM events WHERE case_id=?", (cid,)).fetchone()[0]
            return self.db.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    def all_cases(self, limit=None, offset=0, state=None, sort="created_desc"):
        order = CASE_SORT_MAP.get(sort)
        if not order:
            raise RuleError("Invalid sort option")
        with self.lock:
            params = []
            q = "SELECT * FROM cases"
            if state:
                q += " WHERE state=?"
                params.append(state)
            q += f" ORDER BY {order}"
            if limit is not None:
                limit = max(1, min(MAX_PAGE_SIZE, int(limit)))
                offset = max(0, int(offset))
                q += " LIMIT ? OFFSET ?"
                params.extend([limit, offset])
            return [self._decode_case_row(r) for r in self.db.execute(q, params)]

    def count_cases(self, state=None):
        with self.lock:
            if state:
                return self.db.execute("SELECT COUNT(*) FROM cases WHERE state=?", (state,)).fetchone()[0]
            return self.db.execute("SELECT COUNT(*) FROM cases").fetchone()[0]

    # ------------------------------------------------------------ witness
    def submit_report(self, lat, lon, accuracy_m, callback, incident_type,
                      landmark="", context="", media_consent=False, correlation_id="",
                      owner_actor=None, owner_account_id=""):
        """Witness report. Only location, callback and type are required."""
        _, (code, payload) = self.submit_report_idempotent(
            lat, lon, accuracy_m, callback, incident_type,
            landmark=landmark, context=context, media_consent=media_consent,
            correlation_id=correlation_id, idempotency=None,
            owner_actor=owner_actor, owner_account_id=owner_account_id,
        )
        return payload["id"], payload["token"]

    def submit_report_idempotent(self, lat, lon, accuracy_m, callback, incident_type,
                                 landmark="", context="", media_consent=False,
                                 correlation_id="", idempotency=None,
                                 owner_actor=None, owner_account_id=""):
        """Atomically execute report creation and completed idempotency record in a single transaction.

        idempotency: optional tuple (scope, owner_id, idem_key, fingerprint, ttl_s).
        Returns ("replay", (status_code, sanitized_dict)) or ("executed", (201, {"id": cid, "token": token})).
        """
        with self.lock:
            errors = []
            try:
                lat = _strict_number(lat)
                lon = _strict_number(lon)
                if not (-90 <= lat <= 90 and -180 <= lon <= 180):
                    errors.append("location out of range")
            except ValueError:
                errors.append("location must be finite numbers (not booleans or strings)")
            acc = 0.0
            if accuracy_m is not None and accuracy_m != "":
                try:
                    acc = _strict_number(accuracy_m)
                    if not (0 <= acc <= MAX_ACCURACY_M):
                        errors.append(f"accuracy must be between 0 and {int(MAX_ACCURACY_M)} m")
                except ValueError:
                    errors.append("accuracy must be a finite number (not a boolean or string)")
            callback = re.sub(r"[\s-]", "", str(callback or ""))
            if not PHONE_RE.match(callback):
                errors.append("callback must be an Indian mobile number like +919876543210")
            if not isinstance(incident_type, str) or incident_type not in INCIDENT_TYPES:
                errors.append("incident type missing")
            if errors:
                raise RuleError("; ".join(errors))

            clean_landmark = str(landmark or "").strip()[:MAX_LANDMARK_LEN]
            clean_context = str(context or "").strip()[:MAX_CONTEXT_LEN]
            consent = int(_parse_bool(media_consent))
            now = self.clock()
            since = now - 600

            with self._tx():
                if idempotency is not None:
                    scope, owner_id, idem_key, fingerprint, ttl_s = idempotency
                    replay = self._check_or_replay_idempotency_in_tx(scope, owner_id, idem_key, fingerprint, now)
                    if replay is not None:
                        return "replay", replay
                if self._enc_key:
                    cands = self._candidate_blind_indexes(callback)
                    ph = ",".join("?" for _ in cands)
                    n = self.db.execute(
                        f"SELECT COUNT(*) FROM cases WHERE callback_hmac IN ({ph}) AND created>?",
                        (*cands, since),
                    ).fetchone()[0]
                    cb_hmac = callback_blind_index(callback, self._idx_key, key_id=self._key_id)
                    stored_cb = encrypt_callback(callback, self._enc_key, key_id=self._key_id)
                else:
                    cb_hmac = ""
                    n = self.db.execute(
                        "SELECT COUNT(*) FROM cases WHERE callback=? AND created>?",
                        (callback, since),
                    ).fetchone()[0]
                    stored_cb = callback
                if n >= 3:
                    raise RateLimitError("Too many reports from this number. Please call 112 directly.")
                cid = self._next_id()
                token = secrets.token_urlsafe(24)
                token_hash = hash_witness_token(token, cid)
                token_exp = now + WITNESS_TOKEN_TTL_S
                init_owner = str(owner_actor).strip() if owner_actor else "unassigned"
                init_owner_id = str(owner_account_id or "").strip() if owner_actor else ""
                self.db.execute(
                    "INSERT INTO cases(id,created,state,owner,owner_account_id,version,lat,lon,accuracy_m,landmark,callback,callback_hmac,"
                    "incident_type,context,media_consent,witness_token,witness_token_expires_at,witness_token_revoked,last_update)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (cid, now, RECEIVED, init_owner, init_owner_id, 1, lat, lon, acc, clean_landmark, stored_cb, cb_hmac,
                     incident_type, clean_context, consent, token_hash, token_exp, 0, now),
                )
                self._event(cid, "witness", "witness-app", "submit", "", RECEIVED, correlation_id=correlation_id)
                if idempotency is not None:
                    scope, owner_id, idem_key, fingerprint, ttl_s = idempotency
                    self._store_completed_idempotency_in_tx(
                        scope, owner_id, idem_key, fingerprint, 201, {"id": cid}, now, ttl_s
                    )
            return "executed", (201, {"id": cid, "token": token})

    def revoke_witness_token(self, cid):
        """Revoke the witness bearer token for a case so it can no longer be used."""
        with self.lock:
            with self._tx():
                res = self.db.execute(
                    "UPDATE cases SET witness_token_revoked=1 WHERE id=?",
                    (cid,),
                )
                return res.rowcount == 1

    def witness_view(self, cid, token):
        """Oracle-free, constant-time witness status check binding token hash to case_id, expiry, and revocation."""
        with self.lock:
            row = self.db.execute(
                "SELECT id, state, witness_token, witness_token_expires_at, witness_token_revoked"
                " FROM cases WHERE id=?",
                (cid,),
            ).fetchone()
            candidate_hash = hash_witness_token(token, cid) if isinstance(token, str) and token else ""
            stored_hash = row["witness_token"] if row else _DUMMY_WITNESS_HASH
            match = secrets.compare_digest(stored_hash, candidate_hash)
            now = self.clock()
            expired = bool(row and row["witness_token_expires_at"] is not None and now >= row["witness_token_expires_at"])
            revoked = bool(row and row["witness_token_revoked"])
            if not row or not match or expired or revoked:
                # Always return identical 403 error regardless of whether cid exists (no existence oracle).
                raise ForbiddenError("Not authorised for this case")
            return {
                "id": row["id"],
                "state": row["state"],
                "message": "If anyone is in immediate danger, call 112 now. Do not wait for this app.",
            }

    # ------------------------------------------------------------ actions
    def _has_escalation_since_last_exception(self, cid, exc_state):
        last_exc = self.db.execute(
            "SELECT MAX(seq) FROM events WHERE case_id=? AND to_state=? AND from_state!=to_state",
            (cid, exc_state),
        ).fetchone()[0]
        if last_exc is None:
            return True
        esc = self.db.execute(
            "SELECT 1 FROM events WHERE case_id=? AND action='escalate' AND seq>? LIMIT 1",
            (cid, last_exc),
        ).fetchone()
        return esc is not None

    def act(self, cid, role, actor, action, reason="", expected_version=None,
            correlation_id="", owner_account_id="", **kw):
        _, (_, case_obj) = self.act_idempotent(
            cid, role, actor, action, reason=reason, expected_version=expected_version,
            correlation_id=correlation_id, idempotency=None,
            owner_account_id=owner_account_id, **kw,
        )
        return case_obj

    def act_idempotent(self, cid, role, actor, action, reason="", expected_version=None,
                       correlation_id="", idempotency=None, owner_account_id="", **kw):
        """Atomically execute a case action/note and persist the completed idempotency record in one transaction.

        idempotency: optional tuple (scope, owner_id, idem_key, fingerprint, ttl_s).
        Returns ("replay", (status_code, sanitized_dict)) or ("executed", (200, case_dict)).
        """
        with self.lock:
            self.check_timeouts()
            now = self.clock()
            with self._tx():
                if idempotency is not None:
                    scope, owner_id, idem_key, fingerprint, ttl_s = idempotency
                    replay = self._check_or_replay_idempotency_in_tx(scope, owner_id, idem_key, fingerprint, now)
                    if replay is not None:
                        return "replay", replay
                row = self.db.execute("SELECT * FROM cases WHERE id=?", (cid,)).fetchone()
                if not row:
                    raise NotFoundError(f"No case {cid}")
                c = dict(row)
                if expected_version is not None:
                    try:
                        ev = _strict_int(expected_version)
                    except ValueError:
                        raise RuleError("expected_version must be an integer")
                    if c["version"] != ev:
                        raise ConflictError("Case was updated by another action. Please refresh and try again.")
                if role not in ROLES:
                    raise RuleError("Unknown role")
                raw_reason = "" if reason is None else str(reason)
                reason = raw_reason.strip()
                if len(reason) > MAX_REASON_LEN:
                    raise RuleError(f"Reason must be at most {MAX_REASON_LEN} characters")
                if action in REASON_REQUIRED and not reason:
                    raise RuleError(f"'{action}' needs a reason")
                if role == "responder" and c["responder"] != actor:
                    raise ForbiddenError("This task belongs to another responder")
                if role == "facility" and c["facility"] != actor:
                    raise ForbiddenError("This summary was not sent to your facility")
                frm = c["state"]
                if (action, role) in NOTES:
                    self._note(c, role, actor, action, reason, correlation_id=correlation_id, **kw)
                    result = self.get(cid)
                    if idempotency is not None:
                        scope, owner_id, idem_key, fingerprint, ttl_s = idempotency
                        safe = dict(result)
                        safe.pop("witness_token", None)
                        self._store_completed_idempotency_in_tx(
                            scope, owner_id, idem_key, fingerprint, 200, safe, now, ttl_s
                        )
                    return "executed", (200, result)
                if (action, role) not in TRANSITIONS:
                    raise RuleError(f"Role '{role}' cannot '{action}'")
                allowed, to = TRANSITIONS[(action, role)]
                if frm not in allowed:
                    raise RuleError(f"Cannot '{action}' while case is {frm}")

                updates = {"state": to, "last_update": self.clock(), "version": c["version"] + 1}

                # Bind real authenticated operator identity when claiming/handling a case.
                if role == "operator":
                    if action == "start_review" or c.get("owner") in ("", "unassigned", "legacy_unknown", "operator"):
                        updates["owner"] = actor
                        updates["owner_account_id"] = str(owner_account_id or "").strip()

                if action == "approve":
                    missing = [
                        k for k in ("callback_verified", "location_confirmed", "duplicates_checked")
                        if not c[k]
                    ]
                    if missing:
                        labels = {
                            "callback_verified": "callback verification",
                            "location_confirmed": "location confirmation",
                            "duplicates_checked": "duplicate check",
                        }
                        raise RuleError("Before approving, complete: " + ", ".join(labels[m] for m in missing))
                    # TOCTOU defense: revalidate duplicates inside the same atomic transaction immediately before approval.
                    current_dups = set(self.possible_duplicates(cid))
                    acked_raw = c.get("acknowledged_dups") or ""
                    acked_dups = {x.strip() for x in acked_raw.split(",") if x.strip()}
                    new_dups = sorted(current_dups - acked_dups)
                    if new_dups:
                        raise ConflictError(
                            f"New possible duplicate(s) detected since last check: {', '.join(new_dups)}. "
                            "Re-run duplicate check before approving."
                        )

                if action == "send_task":
                    if frm in (STALLED, DECLINED, UNREACHABLE) and self.require_escalation_for_stalled:
                        if not self._has_escalation_since_last_exception(cid, frm):
                            raise RuleError(f"Before re-sending a {frm} task, record an escalation with a reason")
                        if not reason:
                            raise RuleError(f"Re-sending a {frm} task requires a reason")
                    if not kw.get("responder"):
                        raise RuleError("Choose a responder")
                    new_resp = str(kw["responder"])
                    prev_resp = c.get("responder")
                    now = self.clock()
                    if prev_resp:
                        # Reassignment: require an explicit reason and record previous -> new assignee + timer reset.
                        if not reason:
                            raise RuleError("Reassigning a task requires a reason")
                        reason = f"reassigned {prev_resp} -> {new_resp} (accept timer reset): {reason}"
                    updates.update(responder=new_resp, task_sent=now)

                if action == "acknowledge":
                    now = self.clock()
                    req_sum_id = str(kw.get("summary_id") or "").strip()
                    if req_sum_id:
                        srow = self.db.execute(
                            "SELECT summary_id, case_id, facility, sent_at, original_summary_sent, acknowledged_at"
                            " FROM facility_summaries WHERE summary_id=?",
                            (req_sum_id,),
                        ).fetchone()
                        if not srow or srow["case_id"] != cid or srow["facility"] != actor:
                            raise ForbiddenError("Summary does not match this case and facility")
                        if srow["acknowledged_at"] is not None:
                            raise RuleError("This summary has already been acknowledged")
                    else:
                        # Bind deterministically to the most recent unacknowledged summary for this case & facility.
                        srow = self.db.execute(
                            "SELECT summary_id, case_id, facility, sent_at, original_summary_sent, acknowledged_at"
                            " FROM facility_summaries"
                            " WHERE case_id=? AND facility=? AND acknowledged_at IS NULL"
                            " ORDER BY sent_seq DESC, sent_at DESC LIMIT 1",
                            (cid, actor),
                        ).fetchone()
                    if srow is not None:
                        latency = max(0.0, now - float(srow["sent_at"]))
                        orig_ts = srow["original_summary_sent"] if srow["original_summary_sent"] is not None else srow["sent_at"]
                        orig_latency = max(0.0, now - float(orig_ts))
                        self.db.execute(
                            "UPDATE facility_summaries SET acknowledged_at=?, acknowledged_by=?,"
                            " ack_latency_s=?, orig_ack_latency_s=?"
                            " WHERE summary_id=? AND acknowledged_at IS NULL",
                            (now, actor, latency, orig_latency, srow["summary_id"]),
                        )
                        reason = f"{srow['summary_id']} ({round(latency, 1)}s)" + (f" · {reason}" if reason else "")

                if action in ("decline", "unable") or to in EXCEPTIONS:
                    # Preserve the named owning operator instead of overwriting with generic 'operator'.
                    if not c.get("owner") or c.get("owner") == "operator":
                        updates["owner"] = "legacy_unknown"
                        updates["owner_account_id"] = ""

                sets = ",".join(f"{k}=?" for k in updates)
                self.db.execute(f"UPDATE cases SET {sets} WHERE id=?", (*updates.values(), cid))
                self._event(
                    cid, role, actor, action, frm, to,
                    reason or str(kw.get("responder", "")),
                    correlation_id=correlation_id,
                )
                result = self.get(cid)
                if idempotency is not None:
                    scope, owner_id, idem_key, fingerprint, ttl_s = idempotency
                    safe = dict(result)
                    safe.pop("witness_token", None)
                    self._store_completed_idempotency_in_tx(
                        scope, owner_id, idem_key, fingerprint, 200, safe, now, ttl_s
                    )
            return "executed", (200, result)

    def _note(self, c, role, actor, action, reason, correlation_id="", **kw):
        cid, st = c["id"], c["state"]
        if st in TERMINAL:
            raise RuleError("Case is closed")
        allowed_states = NOTE_ALLOWED_STATES.get(action)
        if allowed_states is not None and st not in allowed_states:
            raise RuleError(f"Cannot '{action}' while case is {st}")
        upd = {}
        if action in ("verify_callback", "confirm_location", "check_duplicates"):
            if st != UNDER_REVIEW:
                raise RuleError(f"Cannot '{action}' while case is {st}; start review first")
        if action == "verify_callback":
            upd["callback_verified"] = 1
        elif action == "confirm_location":
            if kw.get("landmark"):
                new_landmark = str(kw["landmark"]).strip()[:MAX_LANDMARK_LEN]
                if new_landmark != c["landmark"]:
                    upd["landmark"] = new_landmark
                    # Changing location invalidates prior duplicate check so it must be re-verified
                    upd["duplicates_checked"] = 0
                    upd["acknowledged_dups"] = ""
            upd["location_confirmed"] = 1
        elif action == "check_duplicates":
            dups = self.possible_duplicates(cid)
            upd["duplicates_checked"] = 1
            upd["acknowledged_dups"] = ",".join(sorted(dups))
            reason = reason or ("possible duplicates: " + ", ".join(dups) if dups else "no match found")
        elif action == "position_update":
            if st not in (ASSIGNED, EN_ROUTE):
                raise RuleError("Position updates are for an active task")
            reason = reason or "still en route"
        elif action == "reassign_owner":
            target = str(kw.get("target") or "").strip()
            if not target:
                raise RuleError("Choose a target operator account")
            trow = self.db.execute(
                "SELECT account_id, actor FROM accounts WHERE role='operator' AND active=1"
                " AND (account_id=? OR actor=?)",
                (target, target),
            ).fetchone()
            if not trow:
                raise NotFoundError(f"Unknown or inactive operator '{target}'")
            prev_owner = c.get("owner") or "unassigned"
            upd.update(owner=trow["actor"], owner_account_id=trow["account_id"])
            reason = f"{prev_owner} -> {trow['actor']} ({trow['account_id']}): {reason}"
        elif action == "escalate":
            upd["escalated"] = 1
        elif action == "send_summary":
            if st not in (EN_ROUTE, ARRIVED):
                raise RuleError("Send the facility summary once a responder is en route or has arrived")
            if not kw.get("facility"):
                raise RuleError("Choose a facility")
            now = self.clock()
            fac = str(kw["facility"]).strip()
            prev_fac = str(c.get("facility") or "").strip()
            reassign_reason = ""
            is_same_fac_resend = False
            if prev_fac:
                if prev_fac != fac:
                    if not reason:
                        raise RuleError("Reassigning a facility summary requires a reason")
                    reassign_reason = reason
                else:
                    if not reason:
                        raise RuleError("Resending a facility summary requires a reason")
                    is_same_fac_resend = True
                    reassign_reason = reason
            # Preserve the original summary delivery timestamp across resends and reassignments.
            first_row = self.db.execute(
                "SELECT MIN(sent_at) FROM facility_summaries WHERE case_id=?", (cid,)
            ).fetchone()
            orig_sent = float(first_row[0]) if first_row and first_row[0] is not None else now
            summary_id = f"SUM-{secrets.token_hex(6)}"
            if is_same_fac_resend:
                # Same-facility manual resend MUST NOT reset the active acknowledgement timer.
                upd["facility"] = fac
                ev_reason = f"{summary_id} · resent to {fac}: {reassign_reason}"
            elif reassign_reason:
                upd.update(facility=fac, summary_sent=now)
                ev_reason = f"{summary_id} · reassigned {prev_fac} -> {fac}: {reassign_reason}"
            else:
                upd.update(facility=fac, summary_sent=now)
                ev_reason = f"{summary_id} · {reason or fac}"
            self._event(cid, role, actor, action, st, st, ev_reason, correlation_id=correlation_id)
            sent_seq = self.db.execute("SELECT last_insert_rowid()").fetchone()[0]
            self.db.execute(
                "INSERT INTO facility_summaries("
                "summary_id,case_id,facility,previous_facility,reassignment_reason,"
                "original_summary_sent,sent_at,sent_seq)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (summary_id, cid, fac, prev_fac if (reassign_reason or is_same_fac_resend) else "",
                 reassign_reason, orig_sent, now, sent_seq),
            )
            reason = None
        elif action == "merge_into":
            target = str(kw.get("target") or "").strip()
            if not target:
                raise RuleError("Choose a target case to merge into")
            if target == cid:
                raise RuleError("Cannot merge a case into itself")
            tgt_row = self.db.execute("SELECT * FROM cases WHERE id=?", (target,)).fetchone()
            if not tgt_row:
                raise NotFoundError(f"No case {target}")
            tgt = dict(tgt_row)
            if tgt["state"] in TERMINAL or tgt["state"] == ACKNOWLEDGED:
                raise RuleError("Cannot merge into an acknowledged, closed, or cancelled case")
            if st not in (RECEIVED, UNDER_REVIEW):
                raise RuleError("Only unreviewed reports can be merged")
            upd.update(merged_into=target, state=CANCELLED)
            self._event(cid, role, actor, action, st, CANCELLED,
                        f"merged into {target}: {reason}", correlation_id=correlation_id)
            reason = None
        if upd or action == "position_update":
            upd["last_update"] = self.clock()
            upd["version"] = c["version"] + 1
            sets = ",".join(f"{k}=?" for k in upd)
            self.db.execute(f"UPDATE cases SET {sets} WHERE id=?", (*upd.values(), cid))
        if reason is not None:
            self._event(cid, role, actor, action, st, st, reason, correlation_id=correlation_id)

    # ------------------------------------------------------------ duplicate check (indexed)
    def possible_duplicates(self, cid, radius_m=300, window_s=900):
        """Indexed temporal + spatial bounding-box candidate query followed by exact Haversine."""
        with self.lock:
            c = self.get(cid)
            d_lat, d_lon = _bbox_deltas(c["lat"], radius_m)
            t_min, t_max = c["created"] - window_s, c["created"] + window_s
            lat_min, lat_max = c["lat"] - d_lat, c["lat"] + d_lat
            lon_min, lon_max = c["lon"] - d_lon, c["lon"] + d_lon
            rows = self.db.execute(
                "SELECT id, lat, lon FROM cases"
                " WHERE id != ?"
                "   AND state NOT IN (?, ?)"
                "   AND created BETWEEN ? AND ?"
                "   AND lat BETWEEN ? AND ?"
                "   AND lon BETWEEN ? AND ?"
                " ORDER BY created DESC",
                (cid, CLOSED, CANCELLED, t_min, t_max, lat_min, lat_max, lon_min, lon_max),
            ).fetchall()
            out = []
            for o in rows:
                if haversine_m(c["lat"], c["lon"], o["lat"], o["lon"]) <= radius_m:
                    out.append(o["id"])
            return out

    def check_timeouts(self):
        """No silent auto-close: overdue cases go back to a human, never away.

        Uses version-aware conditional atomic updates so stale timer snapshots can
        never overwrite a freshly re-sent task or a recent responder update.
        """
        with self.lock:
            now = self.clock()
            t = self.timeouts
            rows = self.db.execute(
                "SELECT id, state, version, task_sent, last_update, summary_sent"
                " FROM cases WHERE state IN (?, ?, ?, ?)",
                (COORDINATING, ASSIGNED, EN_ROUTE, ARRIVED),
            ).fetchall()
            stalled_ids = []
            for row in rows:
                st = row["state"]
                if st == COORDINATING and row["task_sent"] and now - row["task_sent"] > t["accept"]:
                    if self.apply_timeout_candidate(row["id"], st, row["version"], row["task_sent"]):
                        stalled_ids.append(row["id"])
                elif st in (ASSIGNED, EN_ROUTE) and row["last_update"] and now - row["last_update"] > t["stale"]:
                    if self.apply_timeout_candidate(row["id"], st, row["version"], row["last_update"]):
                        stalled_ids.append(row["id"])
                elif st == ARRIVED and row["summary_sent"] and now - row["summary_sent"] > t["ack"]:
                    if self.apply_ack_overdue_candidate(row["id"], row["version"], row["summary_sent"]):
                        pass
            return stalled_ids

    def apply_timeout_candidate(self, cid, expected_state, expected_version, expected_ts):
        """Atomically stall a case ONLY if state, version, qualifying timestamp, and deadline still match.

        Returns True if the case was stalled by this call, False if discarded as stale/already handled.
        """
        with self.lock:
            now = self.clock()
            t = self.timeouts
            with self._tx():
                cur = self.db.execute(
                    "SELECT state, version, task_sent, last_update FROM cases WHERE id=?",
                    (cid,),
                ).fetchone()
                if not cur:
                    return False
                if cur["state"] != expected_state or cur["version"] != expected_version:
                    return False
                if expected_state == COORDINATING:
                    if cur["task_sent"] is None or cur["task_sent"] != expected_ts:
                        return False
                    if now - cur["task_sent"] <= t["accept"]:
                        return False
                    reason = f"no responder accepted within {t['accept']}s"
                    res = self.db.execute(
                        "UPDATE cases SET state=?, last_update=?, version=version+1"
                        " WHERE id=? AND state=? AND version=? AND task_sent=?",
                        (STALLED, now, cid, COORDINATING, expected_version, expected_ts),
                    )
                elif expected_state in (ASSIGNED, EN_ROUTE):
                    if cur["last_update"] is None or cur["last_update"] != expected_ts:
                        return False
                    if now - cur["last_update"] <= t["stale"]:
                        return False
                    reason = f"no responder update for {t['stale']}s"
                    res = self.db.execute(
                        "UPDATE cases SET state=?, last_update=?, version=version+1"
                        " WHERE id=? AND state=? AND version=? AND last_update=?",
                        (STALLED, now, cid, expected_state, expected_version, expected_ts),
                    )
                else:
                    return False
                if res.rowcount != 1:
                    return False
                self._event(cid, "system", "timer", "stall", expected_state, STALLED, reason)
                return True

    def apply_ack_overdue_candidate(self, cid, expected_version, expected_summary_ts):
        """Atomically record flag_ack_overdue once per summary_sent if still overdue and unacknowledged."""
        with self.lock:
            now = self.clock()
            t = self.timeouts
            with self._tx():
                cur = self.db.execute(
                    "SELECT state, version, summary_sent FROM cases WHERE id=?",
                    (cid,),
                ).fetchone()
                if not cur or cur["state"] != ARRIVED:
                    return False
                if cur["version"] != expected_version or cur["summary_sent"] != expected_summary_ts:
                    return False
                if not cur["summary_sent"] or now - cur["summary_sent"] <= t["ack"]:
                    return False
                last_sum_seq = self.db.execute(
                    "SELECT MAX(seq) FROM events WHERE case_id=? AND action='send_summary'",
                    (cid,),
                ).fetchone()[0] or 0
                done = self.db.execute(
                    "SELECT 1 FROM events WHERE case_id=? AND action='flag_ack_overdue' AND seq>? LIMIT 1",
                    (cid, last_sum_seq),
                ).fetchone()
                if done:
                    return False
                self._event(
                    cid, "system", "timer", "flag_ack_overdue", ARRIVED, ARRIVED,
                    f"facility has not acknowledged within {t['ack']}s; operator to follow up",
                )
                return True

    # ------------------------------------------------------------ views (least privilege + privacy + pagination)
    def count_responder_cases(self, actor, state=None):
        with self.lock:
            allowed_states = (COORDINATING, ASSIGNED, EN_ROUTE, ARRIVED)
            if state:
                if state not in allowed_states:
                    return 0
                return self.db.execute(
                    "SELECT COUNT(*) FROM cases WHERE responder=? AND state=?",
                    (actor, state),
                ).fetchone()[0]
            return self.db.execute(
                "SELECT COUNT(*) FROM cases WHERE responder=? AND state IN (?, ?, ?, ?)",
                (actor, *allowed_states),
            ).fetchone()[0]

    def responder_view(self, actor, limit=DEFAULT_PAGE_SIZE, offset=0, state=None, sort="created_desc"):
        order = CASE_SORT_MAP.get(sort)
        if not order:
            raise RuleError("Invalid sort option")
        limit = max(1, min(MAX_PAGE_SIZE, int(limit)))
        offset = max(0, int(offset))
        allowed_states = (COORDINATING, ASSIGNED, EN_ROUTE, ARRIVED)
        with self.lock:
            if state:
                if state not in allowed_states:
                    return []
                rows = self.db.execute(
                    "SELECT id, state, lat, lon, landmark, incident_type, callback, task_sent, last_update, version"
                    f" FROM cases WHERE responder=? AND state=? ORDER BY {order} LIMIT ? OFFSET ?",
                    (actor, state, limit, offset),
                ).fetchall()
            else:
                rows = self.db.execute(
                    "SELECT id, state, lat, lon, landmark, incident_type, callback, task_sent, last_update, version"
                    f" FROM cases WHERE responder=? AND state IN (?, ?, ?, ?) ORDER BY {order} LIMIT ? OFFSET ?",
                    (actor, *allowed_states, limit, offset),
                ).fetchall()
            return [self._decode_case_row(r) for r in rows]

    def count_facility_cases(self, actor, state=None):
        with self.lock:
            if state:
                return self.db.execute(
                    "SELECT COUNT(*) FROM cases WHERE facility=? AND state=?",
                    (actor, state),
                ).fetchone()[0]
            return self.db.execute(
                "SELECT COUNT(*) FROM cases WHERE facility=?",
                (actor,),
            ).fetchone()[0]

    def facility_view(self, actor, limit=DEFAULT_PAGE_SIZE, offset=0, state=None, sort="created_desc"):
        order = CASE_SORT_MAP.get(sort)
        if not order:
            raise RuleError("Invalid sort option")
        limit = max(1, min(MAX_PAGE_SIZE, int(limit)))
        offset = max(0, int(offset))
        with self.lock:
            if state:
                rows = self.db.execute(
                    "SELECT id, state, landmark, lat, lon, incident_type, responder, summary_sent,"
                    f" last_update, context, version FROM cases WHERE facility=? AND state=? ORDER BY {order} LIMIT ? OFFSET ?",
                    (actor, state, limit, offset),
                ).fetchall()
            else:
                rows = self.db.execute(
                    "SELECT id, state, landmark, lat, lon, incident_type, responder, summary_sent,"
                    f" last_update, context, version FROM cases WHERE facility=? ORDER BY {order} LIMIT ? OFFSET ?",
                    (actor, limit, offset),
                ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                # Privacy: facility never sees witness phone number; landmark and context are redacted server-side.
                d["landmark"] = redact_sensitive(d.get("landmark") or "")
                d["context"] = redact_sensitive(d.get("context") or "")
                out.append(d)
            return out

    # ------------------------------------------------------------ metrics (SQL-side aggregation)
    def metrics(self, since_ts=None):
        """Compute process metrics via database-side SQL aggregations (no full-table Python loads)."""
        with self.lock:
            case_where = " WHERE created >= ?" if since_ts is not None else ""
            case_params = (float(since_ts),) if since_ts is not None else ()
            ev_where = " WHERE ts >= ?" if since_ts is not None else ""
            ev_params = (float(since_ts),) if since_ts is not None else ()

            c_row = self.db.execute(
                f"SELECT COUNT(*), SUM(CASE WHEN callback != '' AND incident_type != '' AND lat IS NOT NULL THEN 1 ELSE 0 END)"
                f" FROM cases{case_where}",
                case_params,
            ).fetchone()
            total_cases = int(c_row[0] or 0)
            complete = int(c_row[1] or 0)

            e_row = self.db.execute(
                f"SELECT COUNT(*), SUM(CASE WHEN role != '' AND actor != '' AND ts IS NOT NULL THEN 1 ELSE 0 END)"
                f" FROM events{ev_where}",
                ev_params,
            ).fetchone()
            total_events = int(e_row[0] or 0)
            attributed = int(e_row[1] or 0)

            # Average review latency: first start_review timestamp minus case created timestamp
            rev_row = self.db.execute(
                "SELECT AVG(first_ts - c.created) FROM ("
                "  SELECT case_id, MIN(ts) AS first_ts FROM events WHERE action='start_review' GROUP BY case_id"
                f") r JOIN cases c ON c.id = r.case_id{case_where.replace('created', 'c.created')}",
                case_params,
            ).fetchone()
            avg_review = round(rev_row[0], 1) if rev_row and rev_row[0] is not None else None

            # Average acknowledgement latency: calculated directly against the exact acknowledged summary_id.
            # Never uses MIN(send_summary) which misattributed latency when multiple summaries were sent.
            ack_row = self.db.execute(
                "SELECT AVG(fs.ack_latency_s) FROM facility_summaries fs"
                " JOIN cases c ON c.id = fs.case_id"
                " WHERE fs.ack_latency_s IS NOT NULL"
                + (" AND c.created >= ?" if since_ts is not None else ""),
                case_params,
            ).fetchone()
            avg_ack = round(ack_row[0], 1) if ack_row and ack_row[0] is not None else None

            orig_ack_row = self.db.execute(
                "SELECT AVG(fs.orig_ack_latency_s) FROM facility_summaries fs"
                " JOIN cases c ON c.id = fs.case_id"
                f"{' WHERE c.created >= ? AND' if since_ts is not None else ' WHERE'} fs.orig_ack_latency_s IS NOT NULL",
                case_params,
            ).fetchone()
            avg_orig_ack = round(orig_ack_row[0], 1) if orig_ack_row and orig_ack_row[0] is not None else None
            if avg_ack is None:
                # Legacy fallback for event-only records without facility_summaries rows:
                # pair each acknowledge with the LATEST preceding send_summary (never MIN).
                fb_row = self.db.execute(
                    "SELECT AVG(a.ts - ("
                    "  SELECT s.ts FROM events s WHERE s.case_id = a.case_id AND s.action = 'send_summary'"
                    "    AND s.seq < a.seq ORDER BY s.seq DESC LIMIT 1"
                    ")) FROM events a JOIN cases c ON c.id = a.case_id"
                    " WHERE a.action = 'acknowledge'"
                    + (" AND c.created >= ?" if since_ts is not None else "")
                    + " AND EXISTS ("
                    "  SELECT 1 FROM events s WHERE s.case_id = a.case_id AND s.action = 'send_summary'"
                    "    AND s.seq < a.seq"
                    ")",
                    case_params,
                ).fetchone()
                avg_ack = round(fb_row[0], 1) if fb_row and fb_row[0] is not None else None

            # Exceptions followed up substantively vs notes-only vs untouched (SQL aggregation)
            exc_row = self.db.execute(
                "WITH last_exc AS ("
                "  SELECT e.case_id, MAX(e.seq) AS exc_seq"
                "  FROM events e"
                "  JOIN cases c ON c.id = e.case_id"
                f"  WHERE e.to_state IN (?, ?, ?) AND e.from_state != e.to_state"
                + (" AND c.created >= ?" if since_ts is not None else "")
                + "  GROUP BY e.case_id"
                ") "
                "SELECT "
                "  COUNT(*), "
                "  SUM(CASE WHEN EXISTS ("
                "    SELECT 1 FROM events a WHERE a.case_id = le.case_id AND a.role = 'operator'"
                "      AND a.seq > le.exc_seq AND a.action IN (?, ?, ?, ?)"
                "  ) THEN 1 ELSE 0 END), "
                "  SUM(CASE WHEN NOT EXISTS ("
                "    SELECT 1 FROM events a WHERE a.case_id = le.case_id AND a.role = 'operator'"
                "      AND a.seq > le.exc_seq AND a.action IN (?, ?, ?, ?)"
                "  ) AND EXISTS ("
                "    SELECT 1 FROM events a WHERE a.case_id = le.case_id AND a.role = 'operator'"
                "      AND a.seq > le.exc_seq"
                "  ) THEN 1 ELSE 0 END) "
                "FROM last_exc le",
                (
                    DECLINED, UNREACHABLE, STALLED,
                    *case_params,
                    *("escalate", "send_task", "cancel", "close"),
                    *("escalate", "send_task", "cancel", "close"),
                ),
            ).fetchone()
            exc_total = int(exc_row[0] or 0)
            handled = int(exc_row[1] or 0)
            notes_only = int(exc_row[2] or 0)

            # Silently closed terminal cases (no operator event moving into CLOSED/CANCELLED)
            silent_row = self.db.execute(
                "SELECT COUNT(*) FROM cases c WHERE c.state IN (?, ?)"
                + (" AND c.created >= ?" if since_ts is not None else "")
                + " AND NOT EXISTS ("
                "   SELECT 1 FROM events e WHERE e.case_id = c.id AND e.role = 'operator' AND e.to_state IN (?, ?)"
                " )",
                (CLOSED, CANCELLED, *case_params, CLOSED, CANCELLED),
            ).fetchone()
            silently_closed = int(silent_row[0] or 0)

            return {
                "cases": total_cases,
                "report_completeness": f"{complete}/{total_cases}",
                "avg_review_latency_s": avg_review,
                "avg_ack_latency_s": avg_ack,
                "avg_orig_ack_latency_s": avg_orig_ack,
                "attributed_events": f"{attributed}/{total_events}",
                "exceptions_followed_up": f"{handled}/{exc_total}",
                "exception_notes_only": notes_only,
                "silently_closed_cases": silently_closed,
            }

    def export(self, limit=MAX_EXPORT_ROWS):
        """Privacy-safe consistent-snapshot export: newest `limit` cases and ONLY their events."""
        with self.lock:
            lim = max(1, min(MAX_EXPORT_ROWS, int(limit)))
            max_events = min(MAX_EXPORT_ROWS * 10, lim * 50)
            self.db.execute("BEGIN")
            try:
                cases = [
                    dict(r) for r in self.db.execute(
                        "SELECT * FROM cases ORDER BY created DESC, id DESC LIMIT ?",
                        (lim,),
                    )
                ]
                case_ids = [c["id"] for c in cases]
                ev = []
                events_truncated = False
                if case_ids:
                    # Chunk IN (...) clauses and bound each chunk with LIMIT max_events + 1
                    # so SQLite never loads unbounded event histories into memory.
                    rows = []
                    fetch_lim = max_events + 1
                    for i in range(0, len(case_ids), 500):
                        chunk = case_ids[i:i + 500]
                        ph = ",".join("?" for _ in chunk)
                        rows.extend(
                            dict(r) for r in self.db.execute(
                                f"SELECT * FROM events WHERE case_id IN ({ph}) ORDER BY seq ASC LIMIT ?",
                                (*chunk, fetch_lim),
                            )
                        )
                    rows.sort(key=lambda r: r["seq"])
                    if len(rows) > max_events:
                        events_truncated = True
                        ev = rows[:max_events]
                    else:
                        ev = rows
                exported_at = self.clock()
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise

            safe_cases = [
                {
                    "id": c["id"],
                    "created": c["created"],
                    "state": c["state"],
                    "owner": c["owner"],
                    "owner_account_id": c.get("owner_account_id", ""),
                    "version": c["version"],
                    "lat": round(c["lat"], 3),
                    "lon": round(c["lon"], 3),
                    "accuracy_m": c["accuracy_m"],
                    "landmark": redact_sensitive(c["landmark"]),
                    # Never decrypt or mask ciphertext in ordinary exports; emit a fixed privacy-safe placeholder.
                    "callback_masked": "[REDACTED]" if c.get("callback") else "",
                    "incident_type": c["incident_type"],
                    "context": redact_sensitive(c["context"]),
                    "media_consent": bool(c["media_consent"]),
                    "responder": c["responder"],
                    "facility": c["facility"],
                    "escalated": bool(c["escalated"]),
                }
                for c in cases
            ]
            safe_events = [
                {
                    "event_id": e["event_id"],
                    "seq": e["seq"],
                    "case_id": e["case_id"],
                    "ts": e["ts"],
                    "role": e["role"],
                    "actor": e["actor"],
                    "action": e["action"],
                    "from_state": e["from_state"],
                    "to_state": e["to_state"],
                    "reason": redact_sensitive(e["reason"]),
                }
                for e in ev
            ]
            return json.dumps(
                {
                    "metadata": {
                        "exported_at": exported_at,
                        "snapshot_scope": "latest_cases_with_events",
                        "limit": lim,
                        "case_count": len(safe_cases),
                        "event_count": len(safe_events),
                        "events_truncated": events_truncated,
                    },
                    "cases": safe_cases,
                    "events": safe_events,
                },
                indent=2,
                default=str,
            )
