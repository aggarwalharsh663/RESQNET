"""RESQNET proof of concept: hardened web server (requires cryptography==51.0.1; see requirements.txt).

Run:  python3 server.py          then open http://127.0.0.1:8000
Fast timers for a live demo:  RESQNET_FAST=1 python3 server.py
"""
from collections import deque
from http.cookies import SimpleCookie
import hashlib
import ipaddress
import json
import os
import re
import secrets
import threading
import time
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlparse, parse_qs

from resqnet.core import (
    Store, RuleError, RateLimitError, SessionCapacityError, ConflictError, NotFoundError,
    MAX_PAGE_SIZE, DEFAULT_PAGE_SIZE, INCIDENT_TYPES, request_fingerprint, parse_keyring_json,
)

ROOT = Path(__file__).parent
STATIC = ROOT / "static"
FAST = os.environ.get("RESQNET_FAST", "").strip() == "1"
TIMEOUTS = {"accept": 20, "stale": 45, "ack": 30} if FAST else None
DB_PATH = os.environ.get("RESQNET_DB", ":memory:")

RESPONDERS = ["SIM-07", "SIM-03"]
FACILITIES = ["City Hospital ED (simulated)", "North Trauma Centre (simulated)"]
OPERATORS = ["Operator 01", "Operator 02"]

ROLE_ACTORS = {
    "operator": OPERATORS,
    "responder": RESPONDERS,
    "facility": FACILITIES,
}

# Individual account directory: each account has a unique identity and its own credential.
# No shared role passcodes or hardcoded default passwords are used anywhere.
ACCOUNT_SPECS = [
    ("op-01", "operator", "Operator 01", "RESQNET_PASS_OP_01"),
    ("op-02", "operator", "Operator 02", "RESQNET_PASS_OP_02"),
    ("resp-sim-07", "responder", "SIM-07", "RESQNET_PASS_SIM_07"),
    ("resp-sim-03", "responder", "SIM-03", "RESQNET_PASS_SIM_03"),
    ("fac-city", "facility", "City Hospital ED (simulated)", "RESQNET_PASS_FAC_CITY"),
    ("fac-north", "facility", "North Trauma Centre (simulated)", "RESQNET_PASS_FAC_NORTH"),
]
ACTOR_TO_ACCOUNT_ID = {actor: aid for aid, _, actor, _ in ACCOUNT_SPECS}
IS_PRODUCTION = os.environ.get("RESQNET_ENV", "development").strip().lower() == "production"
ROTATE_FROM_ENV = os.environ.get("RESQNET_ROTATE_PASSWORDS", "").strip() == "1"
DATA_KEY = os.environ.get("RESQNET_DATA_KEY", "").strip() or None
DATA_KEYS_RAW = os.environ.get("RESQNET_DATA_KEYS", "").strip() or None
DATA_KEYS = parse_keyring_json(DATA_KEYS_RAW) if DATA_KEYS_RAW else None
ACTIVE_KEY_ID = os.environ.get("RESQNET_ACTIVE_KEY_ID", "").strip() or None
if IS_PRODUCTION and not (DATA_KEY or DATA_KEYS):
    raise RuntimeError("RESQNET_DATA_KEY or RESQNET_DATA_KEYS must be set in production to encrypt callback numbers at rest.")

SESSION_COOKIE = "resqnet_session"
SESSION_TTL_S = int(os.environ.get("RESQNET_SESSION_TTL_S", "3600"))
SESSION_IDLE_TTL_S = int(os.environ.get("RESQNET_SESSION_IDLE_TTL_S", "1800"))
COOKIE_SECURE = os.environ.get("RESQNET_COOKIE_SECURE", "").strip() == "1"
def _parse_trusted_proxy_hops(raw):
    s = (raw or "0").strip()
    if not s:
        return 0
    try:
        hops = int(s)
    except ValueError as exc:
        raise RuntimeError("RESQNET_TRUSTED_PROXY_HOPS must be an integer between 0 and 16") from exc
    if not (0 <= hops <= 16):
        raise RuntimeError("RESQNET_TRUSTED_PROXY_HOPS must be between 0 and 16")
    return hops


TRUSTED_PROXY_HOPS = _parse_trusted_proxy_hops(os.environ.get("RESQNET_TRUSTED_PROXY_HOPS", "0"))
def _parse_trusted_proxy_networks(raw_csv):
    nets = []
    for item in (raw_csv or "").split(","):
        s = item.strip()
        if not s:
            continue
        try:
            nets.append(ipaddress.ip_network(s, strict=False))
        except ValueError:
            continue
    return tuple(nets)


TRUSTED_PROXIES = {
    x.strip() for x in os.environ.get("RESQNET_TRUSTED_PROXIES", "").split(",") if x.strip()
}
TRUSTED_PROXY_NETWORKS = _parse_trusted_proxy_networks(os.environ.get("RESQNET_TRUSTED_PROXIES", ""))
if TRUSTED_PROXY_HOPS > 0 and not TRUSTED_PROXY_NETWORKS:
    raise RuntimeError("RESQNET_TRUSTED_PROXY_HOPS > 0 requires valid entries in RESQNET_TRUSTED_PROXIES")


def _parse_ip(value):
    try:
        return ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return None


def _is_trusted_proxy(ip_obj):
    if ip_obj is None:
        return False
    if str(ip_obj) in TRUSTED_PROXIES:
        return True
    return any(ip_obj in net for net in TRUSTED_PROXY_NETWORKS)

store = Store(DB_PATH, timeouts=TIMEOUTS, data_key=DATA_KEY, data_keys=DATA_KEYS, active_key_id=ACTIVE_KEY_ID)
_PASSWORD_DRIFT_WARNINGS = []


def provision_default_accounts(target_store=None, production=None, rotate_from_env=None, active_sessions=None):
    """Provision individual accounts from env vars without silently overwriting existing credentials.

    - In production mode (RESQNET_ENV=production), NO default/ephemeral accounts are auto-created.
    - When an account already exists and its RESQNET_PASS_* env var differs from the stored hash:
      * If rotate_from_env is False (default): retain the existing password and emit a secret-free warning.
      * If rotate_from_env is True (RESQNET_ROTATE_PASSWORDS=1): explicitly rotate the password,
        bump password_version, record a secret-free audit entry, and revoke all existing sessions.
    """
    st = target_store or store
    is_prod = IS_PRODUCTION if production is None else bool(production)
    do_rotate = ROTATE_FROM_ENV if rotate_from_env is None else bool(rotate_from_env)
    sess_store = active_sessions
    generated = []
    warnings = []
    for account_id, role, actor, env_var in ACCOUNT_SPECS:
        env_pw = os.environ.get(env_var, "").strip()
        existing = st.get_account(account_id)
        if env_pw:
            if existing is None:
                st.provision_account(account_id, role, actor, env_pw, overwrite_password=False)
            elif not st.account_password_matches(account_id, env_pw):
                if do_rotate:
                    st.rotate_account_password(account_id, env_pw, actor="env-rotation", source="env_rotated")
                    if sess_store is not None:
                        sess_store.revoke_account(account_id)
                else:
                    warnings.append((account_id, env_var))
        elif not is_prod and existing is None:
            pw = secrets.token_urlsafe(14)
            st.provision_account(account_id, role, actor, pw, overwrite_password=False)
            generated.append((actor, role, env_var, pw))
    if target_store is None:
        _PASSWORD_DRIFT_WARNINGS[:] = warnings
    return generated


_GENERATED_ACCOUNT_PASSWORDS = provision_default_accounts(store)
TYPES = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
}
CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)
MAX_BODY_BYTES = 10_000
MAX_JSON_DEPTH = 16
IDEMPOTENCY_TTL_S = 300
ALLOWED_REPORT_FIELDS = {"lat", "lon", "accuracy_m", "callback", "incident_type", "landmark", "context", "media_consent"}
ALLOWED_ACTION_FIELDS = {"action", "reason", "responder", "facility", "landmark", "target", "expected_version", "summary_id"}
ALLOWED_LOGIN_FIELDS = {"role", "actor", "passcode"}
ALLOWED_CHANGE_PASSWORD_FIELDS = {"current_password", "new_password"}
REQ_ID_RE = re.compile(r"^[A-Za-z0-9\-_]{1,64}$")
IDEM_KEY_RE = re.compile(r"^[A-Za-z0-9\-_.:]{1,128}$")


class AuthError(PermissionError):
    """Missing, invalid, expired, or revoked credentials (maps to HTTP 401)."""


class PasswordChangeRequiredError(PermissionError):
    """Account must complete a mandatory password change before accessing protected routes (HTTP 403)."""


class PayloadTooLargeError(RuleError):
    """Request body exceeds MAX_BODY_BYTES (maps to HTTP 413)."""


class UnsupportedMediaTypeError(RuleError):
    """Invalid Content-Type header (maps to HTTP 415)."""


class RateLimiter:
    """Bounded, indexed, multi-process-safe rate limiter backed by SQLite."""

    def __init__(self, store_ref=None, clock=None):
        self._store_ref = store_ref
        self._clock = clock

    def _st(self):
        return self._store_ref if self._store_ref is not None else store

    def check(self, bucket, key, limit, window_s=60):
        return self._st().check_rate_limit(bucket, key, limit, window_s=window_s)

    def reset(self):
        self._st().reset_rate_limits()


class SessionStore:
    """Durable, bounded, multi-process-safe session store backed by SQLite (hashed tokens + idle/abs expiry)."""

    def __init__(self, store_ref=None, clock=None, ttl_s=SESSION_TTL_S, idle_ttl_s=SESSION_IDLE_TTL_S):
        self._store_ref = store_ref
        self._clock = clock
        self.ttl_s = ttl_s
        self.idle_ttl_s = idle_ttl_s

    def _st(self):
        return self._store_ref if self._store_ref is not None else store

    def issue(self, role, actor, ttl_s=None, account_id=None, password_version=None, must_change_password=False):
        aid = account_id or ACTOR_TO_ACCOUNT_ID.get(actor) or f"{role}:{actor}"
        ttl = self.ttl_s if ttl_s is None else ttl_s
        idle = min(ttl, self.idle_ttl_s)
        return self._st().create_session(
            account_id=aid,
            role=role,
            actor=actor,
            ttl_s=ttl,
            idle_ttl_s=idle,
            password_version=password_version,
            must_change_password=must_change_password,
        )

    def lookup(self, token):
        return self._st().lookup_session(token, idle_ttl_s=self.idle_ttl_s)

    def revoke(self, token):
        self._st().revoke_session(token)

    def revoke_account(self, account_id):
        """Revoke all active sessions belonging to a specific account."""
        return self._st().revoke_account_sessions(account_id)

    def reset(self):
        self._st().reset_sessions()


class IdempotencyCache:
    """Thin adapter delegating idempotency storage to the transactional SQLite store."""

    def reset(self):
        store.reset_idempotency()


limiter = RateLimiter()
sessions = SessionStore()
idempotency = IdempotencyCache()


def issue_session(role, actor, ttl_s=None, account_id=None, password_version=None, must_change_password=None):
    """Helper to mint a valid server-side session (used by login and tests)."""
    aid = account_id or ACTOR_TO_ACCOUNT_ID.get(actor) or f"{role}:{actor}"
    auth_state = store.get_account_auth_state(aid)
    if password_version is None and auth_state is not None:
        password_version = auth_state["password_version"]
    if must_change_password is None:
        must_change_password = auth_state["must_change_password"] if auth_state is not None else False
    return sessions.issue(
        role, actor, ttl_s=ttl_s, account_id=aid,
        password_version=password_version,
        must_change_password=must_change_password,
    )


def _check_json_depth(obj, depth=0):
    if depth > MAX_JSON_DEPTH:
        raise RuleError("JSON nesting too deep")
    if isinstance(obj, dict):
        for v in obj.values():
            _check_json_depth(v, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            _check_json_depth(v, depth + 1)


def _parse_int_param(q, name, default, min_v, max_v):
    raw = q.get(name, [None])[0]
    if raw is None or raw == "":
        return default
    try:
        val = int(raw)
    except ValueError:
        raise RuleError(f"Invalid '{name}' parameter")
    if val < min_v or val > max_v:
        raise RuleError(f"'{name}' must be between {min_v} and {max_v}")
    return val


class Handler(BaseHTTPRequestHandler):
    server_version = "RESQNET-PoC"
    sys_version = ""
    timeout = 10

    def log_message(self, fmt, *args):
        pass

    # ---------------------------------------------------------- utils
    def _req_id(self):
        if not hasattr(self, "_correlation_id"):
            incoming = (self.headers.get("X-Request-Id") or "").strip()
            self._correlation_id = incoming if REQ_ID_RE.match(incoming) else f"req-{secrets.token_hex(6)}"
        return self._correlation_id

    def _security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "geolocation=(self), microphone=(), camera=()")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Request-Id", self._req_id())
        if COOKIE_SECURE:
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

    def send_error(self, code, message=None, explain=None):
        """Override default HTML error page so all parser/method errors emit JSON + CSP headers."""
        msg = message or "Request error"
        body = json.dumps({"error": msg}, allow_nan=False).encode("utf-8")
        self.send_response(code)
        self._security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if code in (405, 501):
            self.send_header("Allow", "GET, HEAD, POST, OPTIONS")
        self.end_headers()
        if getattr(self, "command", "") != "HEAD":
            self.wfile.write(body)

    def _write_body(self, data):
        if not getattr(self, "_head_only", False):
            self.wfile.write(data)

    def _json(self, code, obj, extra_headers=None):
        body = json.dumps(obj, default=str, allow_nan=False).encode("utf-8")
        self.send_response(code)
        self._security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self._write_body(body)

    def _client_ip(self):
        peer_raw = self.client_address[0] if self.client_address else "unknown"
        peer_ip = _parse_ip(peer_raw)
        # Only parse X-Forwarded-For when the direct peer is a verified trusted proxy IP/network.
        # Never trust X-Real-IP or Forwarded headers automatically.
        if peer_ip is None or not _is_trusted_proxy(peer_ip):
            return str(peer_ip) if peer_ip is not None else "unknown"
        # Combine duplicate X-Forwarded-For headers in order (never silently drop duplicates).
        if hasattr(self.headers, "get_all"):
            xff_headers = self.headers.get_all("X-Forwarded-For") or []
        else:
            raw_xff = self.headers.get("X-Forwarded-For")
            xff_headers = [raw_xff] if raw_xff else []
        if not xff_headers:
            return str(peer_ip)
        combined = ",".join(xff_headers)
        if not combined.strip():
            return str(peer_ip)
        parts = [p.strip() for p in combined.split(",")]
        if len(parts) > 16:
            # Excessive forwarding chain: reject and fall back to verified direct peer.
            return str(peer_ip)
        parsed_chain = []
        for part in parts:
            ip_obj = _parse_ip(part)
            if ip_obj is None:
                # Malformed or empty entry in chain: reject entire header and fall back to peer IP.
                return str(peer_ip)
            parsed_chain.append(ip_obj)
        # When explicit hop count is configured, trust strictly the hop at -TRUSTED_PROXY_HOPS
        # (ignoring any attacker-prepended entries to the left).
        if TRUSTED_PROXY_HOPS > 0:
            if len(parsed_chain) < TRUSTED_PROXY_HOPS:
                return str(peer_ip)
            return str(parsed_chain[-TRUSTED_PROXY_HOPS])
        for ip_obj in reversed(parsed_chain):
            if not _is_trusted_proxy(ip_obj):
                return str(ip_obj)
        return str(peer_ip)

    def _check_origin(self):
        origin = (self.headers.get("Origin") or "").strip()
        if not origin:
            return
        host = (self.headers.get("Host") or "").strip().lower()
        parsed = urlparse(origin)
        if parsed.scheme not in ("http", "https") or parsed.netloc.lower() != host:
            cl = self.headers.get("Content-Length")
            if cl and cl.isdigit() and int(cl) <= MAX_BODY_BYTES:
                self.rfile.read(int(cl))
            raise PermissionError("Cross-origin state-changing requests are not allowed")

    def _extract_token(self):
        """Extract session token from Authorization: Bearer or HttpOnly cookie."""
        auth = self.headers.get("Authorization")
        if auth:
            parts = auth.strip().split(" ", 1)
            if len(parts) != 2 or parts[0].lower() != "bearer":
                return None, "bearer_malformed"
            return parts[1].strip(), "bearer"
        cookie_hdr = self.headers.get("Cookie")
        if cookie_hdr:
            c = SimpleCookie()
            try:
                c.load(cookie_hdr)
            except Exception:
                return None, "cookie_malformed"
            morsel = c.get(SESSION_COOKIE)
            if morsel and morsel.value:
                return morsel.value.strip(), "cookie"
        return None, "none"

    def _who(self, need=None, require_csrf=False, allow_password_change_required=False):
        tok, source = self._extract_token()
        if source in ("none", "bearer_malformed", "cookie_malformed") or not tok:
            limiter.check("auth_fail", self._client_ip(), limit=30, window_s=60)
            raise AuthError("Authentication required")
        sess = sessions.lookup(tok)
        if sess is None:
            limiter.check("auth_fail", self._client_ip(), limit=30, window_s=60)
            raise AuthError("Session expired or invalid")
        # Read authoritative live account state; reject missing/disabled accounts and invalid/legacy password_version.
        auth_state = store.get_account_auth_state(sess["account_id"])
        sess_pv = sess.get("password_version")
        if (
            auth_state is None
            or sess_pv is None
            or isinstance(sess_pv, bool)
            or not isinstance(sess_pv, int)
            or auth_state["password_version"] != sess_pv
        ):
            sessions.revoke(tok)
            raise AuthError("Session expired or invalid")
        must_change = bool(auth_state["must_change_password"])
        sess["must_change_password"] = must_change
        # Require CSRF header on state-changing cookie-authenticated requests
        if require_csrf and source == "cookie":
            csrf = (self.headers.get("X-CSRF-Token") or "").strip()
            if not csrf or not secrets.compare_digest(csrf, sess["csrf"]):
                raise PermissionError("Invalid or missing CSRF token")
        # Server-enforced mandatory password-change gate across all protected routes.
        if must_change and not allow_password_change_required:
            raise PasswordChangeRequiredError("Password change required before accessing this resource")
        if need and sess["role"] not in need:
            raise PermissionError(f"This view is for: {', '.join(sorted(need))}")
        return sess

    def _body(self):
        if self.headers.get("Transfer-Encoding"):
            raise RuleError("Transfer-Encoding is not supported")
        cl_values = self.headers.get_all("Content-Length") or []
        if len(cl_values) > 1:
            raise RuleError("Duplicate Content-Length headers")
        if not cl_values:
            return {}
        try:
            n = int(cl_values[0].strip())
        except ValueError:
            raise RuleError("Invalid Content-Length header")
        if n < 0:
            raise RuleError("Invalid Content-Length header")
        if n > MAX_BODY_BYTES:
            if n <= 65536:
                self.rfile.read(n)
            self.close_connection = True
            raise PayloadTooLargeError("Request too large")
        if n == 0:
            return {}
        ct_raw = (self.headers.get("Content-Type") or "").strip()
        ct_parts = [x.strip().lower() for x in ct_raw.split(";") if x.strip()]
        ct = ct_parts[0] if ct_parts else ""
        if ct != "application/json":
            if n <= MAX_BODY_BYTES:
                self.rfile.read(n)
            raise UnsupportedMediaTypeError("Content-Type must be application/json")
        for param in ct_parts[1:]:
            if param.startswith("charset="):
                cs = param.split("=", 1)[1].strip().strip('"')
                if cs != "utf-8":
                    if n <= MAX_BODY_BYTES:
                        self.rfile.read(n)
                    raise UnsupportedMediaTypeError("Only UTF-8 charset is supported")
        raw = self.rfile.read(n)
        if len(raw) != n:
            raise RuleError("Incomplete request body")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            raise RuleError("Invalid JSON request body")
        _check_json_depth(data)
        if not isinstance(data, dict):
            raise RuleError("Request body must be a JSON object")
        return data

    def _reject_unexpected(self, body, allowed, endpoint):
        extra = set(body.keys()) - allowed
        if extra:
            raise RuleError(f"Unexpected field(s) for {endpoint}: {', '.join(sorted(extra))}")

    def _handle(self, fn):
        try:
            store.check_timeouts()
            fn()
        except SessionCapacityError as e:
            self._json(503, {"error": str(e)})
        except RateLimitError as e:
            self._json(429, {"error": str(e)}, {"Retry-After": "60"})
        except AuthError as e:
            self._json(401, {"error": str(e)})
        except PasswordChangeRequiredError as e:
            self._json(403, {"error": str(e), "code": "password_change_required", "must_change_password": True})
        except PermissionError as e:
            self._json(403, {"error": str(e)})
        except NotFoundError as e:
            self._json(404, {"error": str(e)})
        except ConflictError as e:
            self._json(409, {"error": str(e)})
        except PayloadTooLargeError as e:
            self._json(413, {"error": str(e)})
        except UnsupportedMediaTypeError as e:
            self._json(415, {"error": str(e)})
        except RuleError as e:
            self._json(400, {"error": str(e)})
        except (ValueError, KeyError) as e:
            self._json(400, {"error": f"Bad request: {e}"})
        except Exception:
            self._json(500, {"error": "Internal server error"})

    # ---------------------------------------------------------- methods
    def do_GET(self):
        self._head_only = False
        self._handle(self._get)

    def do_HEAD(self):
        self._head_only = True
        self._handle(self._get)

    def do_POST(self):
        self._head_only = False
        self._handle(self._post)

    def do_OPTIONS(self):
        self._head_only = True
        self.send_response(204)
        self._security_headers()
        self.send_header("Allow", "GET, HEAD, POST, OPTIONS")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_TRACE(self):
        self._json(405, {"error": "Method not allowed"}, {"Allow": "GET, HEAD, POST, OPTIONS"})

    def do_PUT(self):
        self._json(405, {"error": "Method not allowed"}, {"Allow": "GET, HEAD, POST, OPTIONS"})

    def do_DELETE(self):
        self._json(405, {"error": "Method not allowed"}, {"Allow": "GET, HEAD, POST, OPTIONS"})

    def do_PATCH(self):
        self._json(405, {"error": "Method not allowed"}, {"Allow": "GET, HEAD, POST, OPTIONS"})

    # ---------------------------------------------------------- GET
    def _get(self):
        u = urlparse(self.path)
        p, q = u.path, parse_qs(u.query)
        if p == "/" or p.startswith("/static/"):
            rel = "index.html" if p == "/" else p[len("/static/"):]
            if "\x00" in rel:
                return self._json(404, {"error": "not found"})
            static_root = STATIC.resolve()
            f = (static_root / rel).resolve()
            if static_root not in f.parents or not f.is_file():
                return self._json(404, {"error": "not found"})
            data = f.read_bytes()
            self.send_response(200)
            self._security_headers()
            self.send_header("Content-Type", TYPES.get(f.suffix, "application/octet-stream"))
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            return self._write_body(data)

        if p == "/api/config":
            limiter.check("config", self._client_ip(), limit=60, window_s=60)
            return self._json(200, {
                "operators": OPERATORS,
                "responders": RESPONDERS,
                "facilities": FACILITIES,
                "incident_types": sorted(INCIDENT_TYPES),
                "timeouts": store.timeouts,
                "fast": FAST,
            })

        if p == "/api/auth/session":
            sess = self._who(allow_password_change_required=True)
            return self._json(200, {
                "account_id": sess["account_id"],
                "role": sess["role"],
                "actor": sess["actor"],
                "must_change_password": bool(sess.get("must_change_password")),
                "csrf_token": sess["csrf"],
                "expires_at": sess["expires_at"],
            })

        m = re.fullmatch(r"/api/reports/(RQ-\d+)", p)
        if m:
            limiter.check("witness_view", self._client_ip(), limit=60, window_s=60)
            if "token" in q:
                raise RuleError("Witness token must not be passed in the URL; use X-Witness-Token header")
            wtok = (self.headers.get("X-Witness-Token") or "").strip()
            if not wtok:
                auth = (self.headers.get("Authorization") or "").strip()
                if auth.lower().startswith("witness "):
                    wtok = auth[8:].strip()
            if not wtok:
                raise AuthError("Witness token required in X-Witness-Token header")
            return self._json(200, store.witness_view(m[1], wtok))

        if p == "/api/cases":
            self._who({"operator"})
            limiter.check("cases_read", self._client_ip(), limit=120, window_s=60)
            limit = _parse_int_param(q, "limit", DEFAULT_PAGE_SIZE, 1, MAX_PAGE_SIZE)
            offset = _parse_int_param(q, "offset", 0, 0, 1_000_000)
            sort = q.get("sort", ["created_desc"])[0]
            state = q.get("state", [None])[0] or None
            total = store.count_cases(state=state)
            out = []
            for c in store.all_cases(limit=limit, offset=offset, state=state, sort=sort):
                c = dict(c)
                c.pop("witness_token", None)
                c.pop("witness_token_expires_at", None)
                c.pop("witness_token_revoked", None)
                if c["state"] in ("CLOSED", "CANCELLED"):
                    c["possible_duplicates"] = []
                else:
                    c["possible_duplicates"] = store.possible_duplicates(c["id"])
                out.append(c)
            return self._json(200, {
                "items": out,
                "total": total,
                "limit": limit,
                "offset": offset,
                "has_more": (offset + len(out)) < total,
            })

        m = re.fullmatch(r"/api/cases/(RQ-\d+)/events", p)
        if m:
            self._who({"operator"})
            limiter.check("events_read", self._client_ip(), limit=120, window_s=60)
            limit = _parse_int_param(q, "limit", DEFAULT_PAGE_SIZE, 1, MAX_PAGE_SIZE)
            offset = _parse_int_param(q, "offset", 0, 0, 1_000_000)
            sort = q.get("sort", ["seq_asc"])[0]
            total = store.count_events(cid=m[1])
            items = store.events(cid=m[1], limit=limit, offset=offset, sort=sort)
            return self._json(200, {
                "items": items,
                "total": total,
                "limit": limit,
                "offset": offset,
                "has_more": (offset + len(items)) < total,
            })

        if p == "/api/tasks":
            sess = self._who({"responder"})
            limiter.check("tasks_read", self._client_ip(), limit=120, window_s=60)
            limit = _parse_int_param(q, "limit", DEFAULT_PAGE_SIZE, 1, MAX_PAGE_SIZE)
            offset = _parse_int_param(q, "offset", 0, 0, 1_000_000)
            sort = q.get("sort", ["created_desc"])[0]
            state = q.get("state", [None])[0] or None
            total = store.count_responder_cases(sess["actor"], state=state)
            items = store.responder_view(sess["actor"], limit=limit, offset=offset, state=state, sort=sort)
            return self._json(200, {
                "items": items,
                "total": total,
                "limit": limit,
                "offset": offset,
                "has_more": (offset + len(items)) < total,
            })

        if p == "/api/handoffs":
            sess = self._who({"facility"})
            limiter.check("handoffs_read", self._client_ip(), limit=120, window_s=60)
            limit = _parse_int_param(q, "limit", DEFAULT_PAGE_SIZE, 1, MAX_PAGE_SIZE)
            offset = _parse_int_param(q, "offset", 0, 0, 1_000_000)
            sort = q.get("sort", ["created_desc"])[0]
            state = q.get("state", [None])[0] or None
            total = store.count_facility_cases(sess["actor"], state=state)
            items = store.facility_view(sess["actor"], limit=limit, offset=offset, state=state, sort=sort)
            return self._json(200, {
                "items": items,
                "total": total,
                "limit": limit,
                "offset": offset,
                "has_more": (offset + len(items)) < total,
            })

        if p == "/api/metrics":
            self._who({"operator"})
            limiter.check("metrics_read", self._client_ip(), limit=60, window_s=60)
            since_hours = q.get("since_hours", [None])[0]
            since_ts = None
            if since_hours is not None and since_hours != "":
                hrs = _parse_int_param(q, "since_hours", 24, 1, 8760)
                since_ts = store.clock() - (hrs * 3600)
            return self._json(200, store.metrics(since_ts=since_ts))

        if p == "/api/audit":
            self._who({"operator"})
            limiter.check("audit_read", self._client_ip(), limit=60, window_s=60)
            limit = _parse_int_param(q, "limit", DEFAULT_PAGE_SIZE, 1, MAX_PAGE_SIZE)
            offset = _parse_int_param(q, "offset", 0, 0, 1_000_000)
            sort = q.get("sort", ["seq_desc"])[0]
            case_id = q.get("case_id", [None])[0] or None
            total = store.count_events(cid=case_id)
            items = store.events(cid=case_id, limit=limit, offset=offset, sort=sort)
            return self._json(200, {
                "items": items,
                "total": total,
                "limit": limit,
                "offset": offset,
                "has_more": (offset + len(items)) < total,
            })

        if p == "/api/export":
            self._who({"operator"})
            limiter.check("export", self._client_ip(), limit=10, window_s=60)
            limit = _parse_int_param(q, "limit", 200, 1, 1000)
            payload = store.export(limit=limit).encode("utf-8")
            self.send_response(200)
            self._security_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="resqnet-export.json"')
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return self._write_body(payload)

        self._json(404, {"error": "not found"})

    # ---------------------------------------------------------- POST
    def _post(self):
        self._check_origin()
        p = urlparse(self.path).path
        b = self._body()
        ip = self._client_ip()
        idem_key = (self.headers.get("Idempotency-Key") or "").strip()[:128]

        if p == "/api/auth/login":
            limiter.check("auth_login", ip, limit=15, window_s=60)
            self._reject_unexpected(b, ALLOWED_LOGIN_FIELDS, "/api/auth/login")
            claimed_role = str(b.get("role") or "").strip().lower()
            actor = str(b.get("actor") or "").strip()
            passcode = str(b.get("passcode") or "")
            acct = store.authenticate_account(actor, passcode)
            if acct is None:
                raise AuthError("Invalid credentials")
            if claimed_role and claimed_role != acct["role"]:
                raise AuthError("Invalid credentials")
            sess = sessions.issue(
                acct["role"], acct["actor"],
                account_id=acct["account_id"],
                password_version=acct["password_version"],
                must_change_password=acct["must_change_password"],
            )
            cookie = f"{SESSION_COOKIE}={sess['token']}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL_S}"
            if COOKIE_SECURE:
                cookie += "; Secure"
            return self._json(
                200,
                {
                    "account_id": sess["account_id"],
                    "role": sess["role"],
                    "actor": sess["actor"],
                    "must_change_password": bool(acct["must_change_password"]),
                    "csrf_token": sess["csrf"],
                    "expires_at": sess["expires_at"],
                },
                extra_headers={"Set-Cookie": cookie},
            )

        if p == "/api/auth/logout":
            tok, source = self._extract_token()
            if source == "cookie":
                sess = sessions.lookup(tok)
                if sess:
                    csrf = (self.headers.get("X-CSRF-Token") or "").strip()
                    if not csrf or not secrets.compare_digest(csrf, sess["csrf"]):
                        raise PermissionError("Invalid or missing CSRF token")
            sessions.revoke(tok)
            cookie = f"{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
            if COOKIE_SECURE:
                cookie += "; Secure"
            return self._json(200, {"ok": True}, extra_headers={"Set-Cookie": cookie})

        if p == "/api/auth/logout-all":
            sess = self._who(require_csrf=True, allow_password_change_required=True)
            revoked = sessions.revoke_account(sess["account_id"])
            cookie = f"{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
            if COOKIE_SECURE:
                cookie += "; Secure"
            return self._json(200, {"ok": True, "revoked": revoked}, extra_headers={"Set-Cookie": cookie})

        if p == "/api/auth/change-password":
            sess = self._who(require_csrf=True, allow_password_change_required=True)
            limiter.check("auth_change_pw", ip, limit=10, window_s=60)
            self._reject_unexpected(b, ALLOWED_CHANGE_PASSWORD_FIELDS, "/api/auth/change-password")
            new_ver = store.change_password(
                sess["account_id"],
                str(b.get("current_password") or ""),
                str(b.get("new_password") or ""),
            )
            sessions.revoke_account(sess["account_id"])
            new_sess = sessions.issue(
                sess["role"], sess["actor"],
                account_id=sess["account_id"],
                password_version=new_ver,
                must_change_password=False,
            )
            cookie = f"{SESSION_COOKIE}={new_sess['token']}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL_S}"
            if COOKIE_SECURE:
                cookie += "; Secure"
            return self._json(
                200,
                {
                    "ok": True,
                    "account_id": new_sess["account_id"],
                    "role": new_sess["role"],
                    "actor": new_sess["actor"],
                    "must_change_password": False,
                    "csrf_token": new_sess["csrf"],
                    "expires_at": new_sess["expires_at"],
                },
                extra_headers={"Set-Cookie": cookie},
            )

        m = re.fullmatch(r"/api/reports/(RQ-\d+)/status", p)
        if m:
            limiter.check("witness_view", self._client_ip(), limit=60, window_s=60)
            wtok = (self.headers.get("X-Witness-Token") or "").strip()
            if not wtok:
                auth = (self.headers.get("Authorization") or "").strip()
                if auth.lower().startswith("witness "):
                    wtok = auth[8:].strip()
            if not wtok:
                raise AuthError("Witness token required in X-Witness-Token header")
            return self._json(200, store.witness_view(m[1], wtok))

        if p == "/api/reports":
            limiter.check("submit_report", ip, limit=30, window_s=60)
            self._reject_unexpected(b, ALLOWED_REPORT_FIELDS, "/api/reports")
            # Derive owning operator strictly from verified server session (never client body).
            owner_actor = None
            owner_account_id = ""
            tok, _ = self._extract_token()
            if tok:
                sess = sessions.lookup(tok)
                if sess and sess.get("role") == "operator":
                    auth_state = store.get_account_auth_state(sess["account_id"])
                    if auth_state and auth_state["password_version"] == sess.get("password_version") and not auth_state["must_change_password"]:
                        owner_actor = sess["actor"]
                        owner_account_id = sess["account_id"]
            idem = None
            if idem_key:
                if not IDEM_KEY_RE.match(idem_key):
                    raise RuleError("Invalid Idempotency-Key format")
                owner_id = owner_account_id or ("anon:" + hashlib.sha256(f"ip:{ip}".encode("utf-8")).hexdigest()[:24])
                fp = request_fingerprint({"op": "submit_report", "body": b})
                idem = ("submit_report", owner_id, idem_key, fp, IDEMPOTENCY_TTL_S)
            mode, (status_code, payload) = store.submit_report_idempotent(
                b.get("lat"), b.get("lon"), b.get("accuracy_m"), b.get("callback"),
                b.get("incident_type"), b.get("landmark", ""), b.get("context", ""),
                b.get("media_consent", False), correlation_id=self._req_id(),
                idempotency=idem, owner_actor=owner_actor, owner_account_id=owner_account_id,
            )
            if mode == "replay":
                # Never re-expose witness_token on replay
                return self._json(status_code, {**payload, "replayed": True})
            return self._json(status_code, payload)

        m = re.fullmatch(r"/api/cases/(RQ-\d+)/actions", p)
        if m:
            sess = self._who({"operator", "responder", "facility"}, require_csrf=True)
            limiter.check("case_action", ip, limit=60, window_s=60)
            self._reject_unexpected(b, ALLOWED_ACTION_FIELDS, "/api/cases/<id>/actions")
            idem = None
            if idem_key:
                if not IDEM_KEY_RE.match(idem_key):
                    raise RuleError("Invalid Idempotency-Key format")
                action_scope = f"action:{m[1]}"
                owner_id = sess["account_id"]
                fp = request_fingerprint({"op": action_scope, "case_id": m[1], "body": b})
                idem = (action_scope, owner_id, idem_key, fp, IDEMPOTENCY_TTL_S)
            action = str(b.pop("action", "") or "")
            reason = str(b.pop("reason", "") or "")
            expected_version = b.pop("expected_version", None)
            extra = {k: str(v) for k, v in b.items() if k in ("responder", "facility", "landmark", "target", "summary_id") and v is not None}
            if extra.get("responder") and extra["responder"] not in RESPONDERS:
                raise RuleError("Unknown responder")
            if extra.get("facility") and extra["facility"] not in FACILITIES:
                raise RuleError("Unknown facility")
            mode, (status_code, c) = store.act_idempotent(
                m[1], sess["role"], sess["actor"], action, reason,
                expected_version=expected_version, correlation_id=self._req_id(),
                idempotency=idem, owner_account_id=sess["account_id"], **extra,
            )
            c = dict(c)
            c.pop("witness_token", None)
            c.pop("witness_token_expires_at", None)
            c.pop("witness_token_revoked", None)
            if mode == "replay":
                return self._json(status_code, {**c, "replayed": True})
            return self._json(status_code, c)

        if p == "/api/demo/seed":
            self._who({"operator"}, require_csrf=True)
            limiter.check("demo_seed", ip, limit=10, window_s=60)
            seed_demo()
            return self._json(200, {"ok": True})

        self._json(404, {"error": "not found"})


def seed_demo():
    """Two synthetic reports near Chennai Outer Ring Road; the second is a likely duplicate."""
    store.submit_report(12.9165, 80.1006, 8, "+919800000021", "road_crash", "ORR near Vandalur interchange",
                        "Two-wheeler and car, one person on the road")
    store.submit_report(12.9170, 80.1010, 25, "+919800000034", "road_crash", "Vandalur flyover",
                        "Bike crash, crowd gathering")


def timer_loop(stop_event):
    while not stop_event.wait(2):
        try:
            store.check_timeouts()
        except Exception:
            pass


if __name__ == "__main__":
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8000"))
    stop_event = threading.Event()
    threading.Thread(target=timer_loop, args=(stop_event,), daemon=True).start()
    httpd = ThreadingHTTPServer((host, port), Handler)
    print(f"RESQNET PoC running on http://{host}:{port}  (synthetic data only, no real dispatch)")
    if not (DATA_KEY or DATA_KEYS):
        print("WARNING: RESQNET_DATA_KEY / RESQNET_DATA_KEYS is not set; callback numbers are stored unencrypted in dev mode.")
    if _PASSWORD_DRIFT_WARNINGS:
        print("WARNING: Configured RESQNET_PASS_* differs from stored credentials (existing passwords retained):")
        for account_id, env_var in _PASSWORD_DRIFT_WARNINGS:
            print(f"  account={account_id} env={env_var} -> run rotate_password.py or set RESQNET_ROTATE_PASSWORDS=1")
    if _GENERATED_ACCOUNT_PASSWORDS:
        print("Individual ephemeral account passcodes (override with RESQNET_PASS_* env vars):")
        for actor, role, env_var, pw in _GENERATED_ACCOUNT_PASSWORDS:
            print(f"  [{role}] {actor} ({env_var}): {pw}")
    if FAST:
        print("Fast timers on:", store.timeouts)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down RESQNET PoC...")
    finally:
        stop_event.set()
        httpd.server_close()
        store.close()
