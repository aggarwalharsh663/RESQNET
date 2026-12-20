"""RESQNET proof of concept: hardened web server (Python standard library only).

Run:  python3 server.py          then open http://127.0.0.1:8000
Fast timers for a live demo:  RESQNET_FAST=1 python3 server.py
"""
from collections import deque
from http.cookies import SimpleCookie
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
    Store, RuleError, RateLimitError, ConflictError, NotFoundError,
    MAX_PAGE_SIZE, DEFAULT_PAGE_SIZE, INCIDENT_TYPES,
)

ROOT = Path(__file__).parent
STATIC = ROOT / "static"
FAST = os.environ.get("RESQNET_FAST", "").strip() == "1"
TIMEOUTS = {"accept": 20, "stale": 45, "ack": 30} if FAST else None
DB_PATH = os.environ.get("RESQNET_DB", ":memory:")

RESPONDERS = ["SIM-07", "SIM-03"]
FACILITIES = ["City Hospital ED (simulated)", "North Trauma Centre (simulated)"]
OPERATORS = ["Operator 02"]

ROLE_ACTORS = {
    "operator": OPERATORS,
    "responder": RESPONDERS,
    "facility": FACILITIES,
}

# Server-side passcodes: read from environment, or generate ephemeral CSPRNG passcodes at startup.
# Never hardcode production secrets or embed tokens in frontend JavaScript.
def _load_passcodes():
    codes = {
        "operator": os.environ.get("RESQNET_OPERATOR_PASS", "").strip(),
        "responder": os.environ.get("RESQNET_RESPONDER_PASS", "").strip(),
        "facility": os.environ.get("RESQNET_FACILITY_PASS", "").strip(),
    }
    generated = False
    for role, val in codes.items():
        if not val:
            codes[role] = secrets.token_urlsafe(12)
            generated = True
    return codes, generated


PASSCODES, _GENERATED_PASSCODES = _load_passcodes()
SESSION_COOKIE = "resqnet_session"
SESSION_TTL_S = int(os.environ.get("RESQNET_SESSION_TTL_S", "3600"))
COOKIE_SECURE = os.environ.get("RESQNET_COOKIE_SECURE", "").strip() == "1"

store = Store(DB_PATH, timeouts=TIMEOUTS)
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
ALLOWED_ACTION_FIELDS = {"action", "reason", "responder", "facility", "landmark", "target", "expected_version"}
ALLOWED_LOGIN_FIELDS = {"role", "actor", "passcode"}
REQ_ID_RE = re.compile(r"^[A-Za-z0-9\-_]{1,64}$")


class AuthError(PermissionError):
    """Missing, invalid, expired, or revoked credentials (maps to HTTP 401)."""


class PayloadTooLargeError(RuleError):
    """Request body exceeds MAX_BODY_BYTES (maps to HTTP 413)."""


class UnsupportedMediaTypeError(RuleError):
    """Invalid Content-Type header (maps to HTTP 415)."""


class RateLimiter:
    """Thread-safe in-memory sliding-window rate limiter keyed by (bucket, client_ip)."""

    def __init__(self, clock=time.time):
        self.clock = clock
        self._hits = {}
        self._lock = threading.Lock()

    def check(self, bucket, key, limit, window_s=60):
        now = self.clock()
        cutoff = now - window_s
        k = (bucket, key)
        with self._lock:
            q = self._hits.get(k)
            if q is None:
                q = deque()
                self._hits[k] = q
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= limit:
                retry_after = max(1, int(window_s - (now - q[0])))
                raise RateLimitError(f"Too many requests. Please wait {retry_after}s and try again.")
            q.append(now)

    def reset(self):
        with self._lock:
            self._hits.clear()


class SessionStore:
    """Thread-safe server-side session store with TTL expiration and revocation."""

    def __init__(self, clock=time.time, ttl_s=SESSION_TTL_S):
        self.clock = clock
        self.ttl_s = ttl_s
        self._sessions = {}
        self._lock = threading.Lock()

    def issue(self, role, actor, ttl_s=None):
        now = self.clock()
        token = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(24)
        exp = now + (self.ttl_s if ttl_s is None else ttl_s)
        rec = {"token": token, "role": role, "actor": actor, "csrf": csrf_token, "created_at": now, "expires_at": exp}
        with self._lock:
            self._prune(now)
            self._sessions[token] = rec
        return dict(rec)

    def lookup(self, token):
        if not token or not isinstance(token, str):
            return None
        now = self.clock()
        with self._lock:
            found = None
            for k, rec in self._sessions.items():
                if secrets.compare_digest(token, k):
                    found = rec
            if found is None:
                return None
            if found["expires_at"] <= now:
                self._sessions.pop(found["token"], None)
                return None
            return dict(found)

    def revoke(self, token):
        if not token:
            return
        with self._lock:
            for k in list(self._sessions.keys()):
                if secrets.compare_digest(token, k):
                    self._sessions.pop(k, None)

    def reset(self):
        with self._lock:
            self._sessions.clear()

    def _prune(self, now):
        expired = [k for k, v in self._sessions.items() if v["expires_at"] <= now]
        for k in expired:
            self._sessions.pop(k, None)


class IdempotencyCache:
    """Thread-safe TTL cache for POST Idempotency-Key replay protection."""

    def __init__(self, clock=time.time, ttl_s=IDEMPOTENCY_TTL_S):
        self.clock = clock
        self.ttl_s = ttl_s
        self._entries = {}
        self._lock = threading.Lock()

    def get(self, scope, key):
        now = self.clock()
        with self._lock:
            self._prune(now)
            ent = self._entries.get((scope, key))
            if ent is None:
                return None
            return ent[1]

    def set(self, scope, key, status, obj):
        now = self.clock()
        with self._lock:
            self._prune(now)
            if len(self._entries) > 5000:
                self._entries.clear()
            self._entries[(scope, key)] = (now + self.ttl_s, (status, obj))

    def reset(self):
        with self._lock:
            self._entries.clear()

    def _prune(self, now):
        dead = [k for k, (exp, _) in self._entries.items() if exp <= now]
        for k in dead:
            self._entries.pop(k, None)


limiter = RateLimiter()
sessions = SessionStore()
idempotency = IdempotencyCache()


def issue_session(role, actor, ttl_s=None):
    """Helper to mint a valid server-side session (used by login and tests)."""
    return sessions.issue(role, actor, ttl_s=ttl_s)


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
        self.wfile.write(body)

    def _client_ip(self):
        # Never trust arbitrary client-supplied X-Forwarded-For headers.
        return self.client_address[0] if self.client_address else "unknown"

    def _check_origin(self):
        origin = (self.headers.get("Origin") or "").strip()
        if not origin:
            return
        host = (self.headers.get("Host") or "").strip().lower()
        parsed = urlparse(origin)
        if parsed.scheme not in ("http", "https") or parsed.netloc.lower() != host:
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

    def _who(self, need=None, require_csrf=False):
        tok, source = self._extract_token()
        if source in ("none", "bearer_malformed", "cookie_malformed") or not tok:
            limiter.check("auth_fail", self._client_ip(), limit=30, window_s=60)
            raise AuthError("Authentication required")
        sess = sessions.lookup(tok)
        if sess is None:
            limiter.check("auth_fail", self._client_ip(), limit=30, window_s=60)
            raise AuthError("Session expired or invalid")
        # Require CSRF header on state-changing cookie-authenticated requests
        if require_csrf and source == "cookie":
            csrf = (self.headers.get("X-CSRF-Token") or "").strip()
            if not csrf or not secrets.compare_digest(csrf, sess["csrf"]):
                raise PermissionError("Invalid or missing CSRF token")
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
        ct = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ct and ct != "application/json":
            raise UnsupportedMediaTypeError("Content-Type must be application/json")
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
        except RateLimitError as e:
            self._json(429, {"error": str(e)}, {"Retry-After": "60"})
        except AuthError as e:
            self._json(401, {"error": str(e)})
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
        self._handle(self._get)

    def do_POST(self):
        self._handle(self._post)

    def do_PUT(self):
        self._json(405, {"error": "Method not allowed"})

    def do_DELETE(self):
        self._json(405, {"error": "Method not allowed"})

    def do_PATCH(self):
        self._json(405, {"error": "Method not allowed"})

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
            return self.wfile.write(data)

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
            sess = self._who()
            return self._json(200, {
                "role": sess["role"],
                "actor": sess["actor"],
                "csrf_token": sess["csrf"],
                "expires_at": sess["expires_at"],
            })

        m = re.fullmatch(r"/api/reports/(RQ-\d+)", p)
        if m:
            limiter.check("witness_view", self._client_ip(), limit=60, window_s=60)
            return self._json(200, store.witness_view(m[1], q.get("token", [""])[0]))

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
            return self._json(200, store.responder_view(sess["actor"]))

        if p == "/api/handoffs":
            sess = self._who({"facility"})
            limiter.check("handoffs_read", self._client_ip(), limit=120, window_s=60)
            return self._json(200, store.facility_view(sess["actor"]))

        if p == "/api/metrics":
            self._who({"operator"})
            limiter.check("metrics_read", self._client_ip(), limit=60, window_s=60)
            return self._json(200, store.metrics())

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
            return self.wfile.write(payload)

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
            role = str(b.get("role") or "").strip().lower()
            actor = str(b.get("actor") or "").strip()
            passcode = str(b.get("passcode") or "")
            if role not in ROLE_ACTORS:
                raise AuthError("Invalid role or passcode")
            if actor not in ROLE_ACTORS[role]:
                raise AuthError("Invalid role or passcode")
            expected = PASSCODES.get(role, "")
            if not expected or not secrets.compare_digest(passcode, expected):
                raise AuthError("Invalid role or passcode")
            sess = sessions.issue(role, actor)
            cookie = f"{SESSION_COOKIE}={sess['token']}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL_S}"
            if COOKIE_SECURE:
                cookie += "; Secure"
            return self._json(
                200,
                {"role": sess["role"], "actor": sess["actor"], "csrf_token": sess["csrf"], "expires_at": sess["expires_at"]},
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

        if p == "/api/reports":
            limiter.check("submit_report", ip, limit=30, window_s=60)
            self._reject_unexpected(b, ALLOWED_REPORT_FIELDS, "/api/reports")
            if idem_key:
                cached = idempotency.get("submit_report", idem_key)
                if cached is not None:
                    return self._json(cached[0], cached[1])
            cid, token = store.submit_report(
                b.get("lat"), b.get("lon"), b.get("accuracy_m"), b.get("callback"),
                b.get("incident_type"), b.get("landmark", ""), b.get("context", ""),
                b.get("media_consent", False), correlation_id=self._req_id(),
            )
            res = {"id": cid, "token": token}
            if idem_key:
                idempotency.set("submit_report", idem_key, 201, res)
            return self._json(201, res)

        m = re.fullmatch(r"/api/cases/(RQ-\d+)/actions", p)
        if m:
            sess = self._who({"operator", "responder", "facility"}, require_csrf=True)
            limiter.check("case_action", ip, limit=60, window_s=60)
            self._reject_unexpected(b, ALLOWED_ACTION_FIELDS, "/api/cases/<id>/actions")
            if idem_key:
                cached = idempotency.get(f"action:{sess['actor']}:{m[1]}", idem_key)
                if cached is not None:
                    return self._json(cached[0], cached[1])
            action = str(b.pop("action", "") or "")
            reason = str(b.pop("reason", "") or "")
            expected_version = b.pop("expected_version", None)
            extra = {k: str(v) for k, v in b.items() if k in ("responder", "facility", "landmark", "target") and v is not None}
            if extra.get("responder") and extra["responder"] not in RESPONDERS:
                raise RuleError("Unknown responder")
            if extra.get("facility") and extra["facility"] not in FACILITIES:
                raise RuleError("Unknown facility")
            c = store.act(
                m[1], sess["role"], sess["actor"], action, reason,
                expected_version=expected_version, correlation_id=self._req_id(), **extra,
            )
            c.pop("witness_token", None)
            if idem_key:
                idempotency.set(f"action:{sess['actor']}:{m[1]}", idem_key, 200, c)
            return self._json(200, c)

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
    if _GENERATED_PASSCODES:
        print("Ephemeral session passcodes (set RESQNET_*_PASS env vars to override):")
        for r, code in PASSCODES.items():
            print(f"  {r}: {code}")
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
