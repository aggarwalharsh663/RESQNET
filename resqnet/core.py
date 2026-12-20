"""RESQNET core: incident record, role-checked state machine, atomic audit trail.

Plain Python + SQLite (standard library only).
All data is synthetic. This prototype never contacts a real emergency service.
"""
import json
import math
import re
import secrets
import sqlite3
import threading
import time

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
    ("note", "operator"), ("position_update", "responder"), ("flag_ack_overdue", "system"), ("flag_stale", "system"),
}
REASON_REQUIRED = {"decline", "unable", "cancel", "mark_unreachable", "escalate", "merge_into", "stall"}

DEFAULT_TIMEOUTS = {"accept": 180, "stale": 600, "ack": 300}
PHONE_RE = re.compile(r"^\+91[6-9]\d{9}$")
# Redaction patterns for free-text fields shared with facilities or exports
REDACT_PHONE_RE = re.compile(r"(?:\+?\d[\d\s\-().]{7,}\d)")
REDACT_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

MAX_LANDMARK_LEN = 120
MAX_CONTEXT_LEN = 280
MAX_REASON_LEN = 500
MAX_ACCURACY_M = 100000.0
MAX_PAGE_SIZE = 200
DEFAULT_PAGE_SIZE = 50
MAX_EXPORT_ROWS = 1000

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
    s = str(phone or "")
    if len(s) >= 4:
        return "*" * max(0, len(s) - 4) + s[-4:]
    return "****"


def redact_sensitive(text):
    """Strip phone numbers and email addresses from free-text witness context."""
    s = str(text or "")
    s = REDACT_EMAIL_RE.sub("[redacted-email]", s)
    s = REDACT_PHONE_RE.sub("[redacted-phone]", s)
    return s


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


SCHEMA = """
CREATE TABLE IF NOT EXISTS counters (
  name TEXT PRIMARY KEY,
  val INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS cases (
  id TEXT PRIMARY KEY,
  created REAL NOT NULL,
  state TEXT NOT NULL,
  owner TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  lat REAL NOT NULL,
  lon REAL NOT NULL,
  accuracy_m REAL NOT NULL DEFAULT 0,
  landmark TEXT DEFAULT '',
  callback TEXT NOT NULL,
  incident_type TEXT NOT NULL,
  context TEXT DEFAULT '',
  media_consent INTEGER DEFAULT 0,
  witness_token TEXT NOT NULL,
  callback_verified INTEGER DEFAULT 0,
  location_confirmed INTEGER DEFAULT 0,
  duplicates_checked INTEGER DEFAULT 0,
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
CREATE INDEX IF NOT EXISTS idx_cases_callback_created ON cases(callback, created);
CREATE INDEX IF NOT EXISTS idx_cases_state ON cases(state);
CREATE INDEX IF NOT EXISTS idx_cases_created_lat_lon ON cases(created, lat, lon);
CREATE INDEX IF NOT EXISTS idx_events_case_seq ON events(case_id, seq);
CREATE INDEX IF NOT EXISTS idx_events_case_action_ts ON events(case_id, action, ts);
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
                 require_escalation_for_stalled=True):
        self.db = sqlite3.connect(path, check_same_thread=False, timeout=5.0, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        if path != ":memory:":
            self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.executescript(SCHEMA)
        self._migrate()
        self.clock = clock
        self.timeouts = dict(DEFAULT_TIMEOUTS, **(timeouts or {}))
        self.lock = threading.RLock()
        self.start_number = start_number
        self.require_escalation_for_stalled = require_escalation_for_stalled
        # Initialize monotonic counter without resetting an existing higher counter
        self.db.execute(
            "INSERT OR IGNORE INTO counters(name, val) VALUES('case_id', ?)",
            (start_number - 1,),
        )

    def _migrate(self):
        """Add columns safely if opening an older PoC SQLite database."""
        case_cols = {r[1] for r in self.db.execute("PRAGMA table_info(cases)")}
        if "version" not in case_cols:
            self.db.execute("ALTER TABLE cases ADD COLUMN version INTEGER NOT NULL DEFAULT 1")
        ev_cols = {r[1] for r in self.db.execute("PRAGMA table_info(events)")}
        if "event_id" not in ev_cols:
            self.db.execute("ALTER TABLE events ADD COLUMN event_id TEXT")
        if "correlation_id" not in ev_cols:
            self.db.execute("ALTER TABLE events ADD COLUMN correlation_id TEXT DEFAULT ''")

    def close(self):
        with self.lock:
            self.db.close()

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
        """Monotonic persistent ID generator (never reuses IDs after deletion or restart)."""
        self.db.execute("UPDATE counters SET val = val + 1 WHERE name='case_id'")
        n = self.db.execute("SELECT val FROM counters WHERE name='case_id'").fetchone()[0]
        return f"RQ-{n}"

    def _event(self, cid, role, actor, action, frm, to, reason="", correlation_id=""):
        clean_reason = redact_sensitive(str(reason or "").strip()[:MAX_REASON_LEN])
        event_id = f"EVT-{secrets.token_hex(8)}"
        self.db.execute(
            "INSERT INTO events(event_id,case_id,ts,role,actor,action,from_state,to_state,reason,correlation_id)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)",
            (event_id, cid, self.clock(), role, actor, action, frm, to, clean_reason, str(correlation_id or "")[:64]),
        )

    def get(self, cid):
        with self.lock:
            row = self.db.execute("SELECT * FROM cases WHERE id=?", (cid,)).fetchone()
            if not row:
                raise NotFoundError(f"No case {cid}")
            return dict(row)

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
            return [dict(r) for r in self.db.execute(q, params)]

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
            return [dict(r) for r in self.db.execute(q, params)]

    def count_cases(self, state=None):
        with self.lock:
            if state:
                return self.db.execute("SELECT COUNT(*) FROM cases WHERE state=?", (state,)).fetchone()[0]
            return self.db.execute("SELECT COUNT(*) FROM cases").fetchone()[0]

    # ------------------------------------------------------------ witness
    def submit_report(self, lat, lon, accuracy_m, callback, incident_type,
                      landmark="", context="", media_consent=False, correlation_id=""):
        """Witness report. Only location, callback and type are required."""
        with self.lock:
            errors = []
            try:
                lat, lon = float(lat), float(lon)
                if not (math.isfinite(lat) and math.isfinite(lon) and -90 <= lat <= 90 and -180 <= lon <= 180):
                    errors.append("location out of range")
            except (TypeError, ValueError):
                errors.append("location missing")
            acc = 0.0
            if accuracy_m not in (None, ""):
                try:
                    acc = float(accuracy_m)
                    if not (math.isfinite(acc) and 0 <= acc <= MAX_ACCURACY_M):
                        errors.append(f"accuracy must be between 0 and {int(MAX_ACCURACY_M)} m")
                except (TypeError, ValueError):
                    errors.append("accuracy must be a number")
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
                n = self.db.execute(
                    "SELECT COUNT(*) FROM cases WHERE callback=? AND created>?",
                    (callback, since),
                ).fetchone()[0]
                if n >= 3:
                    raise RateLimitError("Too many reports from this number. Please call 112 directly.")
                cid = self._next_id()
                token = secrets.token_urlsafe(24)
                self.db.execute(
                    "INSERT INTO cases(id,created,state,owner,version,lat,lon,accuracy_m,landmark,callback,"
                    "incident_type,context,media_consent,witness_token,last_update)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (cid, now, RECEIVED, "operator", 1, lat, lon, acc, clean_landmark, callback,
                     incident_type, clean_context, consent, token, now),
                )
                self._event(cid, "witness", "witness-app", "submit", "", RECEIVED, correlation_id=correlation_id)
            return cid, token

    def witness_view(self, cid, token):
        with self.lock:
            c = self.get(cid)
            if not isinstance(token, str) or not secrets.compare_digest(c["witness_token"], token):
                raise ForbiddenError("Not authorised for this case")
            return {
                "id": c["id"],
                "state": c["state"],
                "message": "If anyone is in immediate danger, call 112 now. Do not wait for this app.",
            }

    # ------------------------------------------------------------ actions
    def _has_escalation_since_last_stall(self, cid):
        last_stall = self.db.execute(
            "SELECT MAX(seq) FROM events WHERE case_id=? AND to_state=? AND from_state!=to_state",
            (cid, STALLED),
        ).fetchone()[0]
        if last_stall is None:
            return True
        esc = self.db.execute(
            "SELECT 1 FROM events WHERE case_id=? AND action='escalate' AND seq>? LIMIT 1",
            (cid, last_stall),
        ).fetchone()
        return esc is not None

    def act(self, cid, role, actor, action, reason="", expected_version=None, correlation_id="", **kw):
        with self.lock:
            self.check_timeouts()
            with self._tx():
                row = self.db.execute("SELECT * FROM cases WHERE id=?", (cid,)).fetchone()
                if not row:
                    raise NotFoundError(f"No case {cid}")
                c = dict(row)
                if expected_version is not None and c["version"] != int(expected_version):
                    raise ConflictError("Case was updated by another action. Please refresh and try again.")
                if role not in ROLES:
                    raise RuleError("Unknown role")
                reason = str(reason or "").strip()[:MAX_REASON_LEN]
                if action in REASON_REQUIRED and not reason:
                    raise RuleError(f"'{action}' needs a reason")
                if role == "responder" and c["responder"] != actor:
                    raise ForbiddenError("This task belongs to another responder")
                if role == "facility" and c["facility"] != actor:
                    raise ForbiddenError("This summary was not sent to your facility")
                frm = c["state"]
                if (action, role) in NOTES:
                    self._note(c, role, actor, action, reason, correlation_id=correlation_id, **kw)
                    return self.get(cid)
                if (action, role) not in TRANSITIONS:
                    raise RuleError(f"Role '{role}' cannot '{action}'")
                allowed, to = TRANSITIONS[(action, role)]
                if frm not in allowed:
                    raise RuleError(f"Cannot '{action}' while case is {frm}")

                updates = {"state": to, "last_update": self.clock(), "version": c["version"] + 1}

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

                if action == "send_task":
                    if frm == STALLED and self.require_escalation_for_stalled:
                        if not self._has_escalation_since_last_stall(cid):
                            raise RuleError("Before re-sending a STALLED task, record an escalation with a reason")
                        if not reason:
                            raise RuleError("Re-sending a STALLED task requires a reason")
                    if not kw.get("responder"):
                        raise RuleError("Choose a responder")
                    updates.update(responder=str(kw["responder"]), task_sent=self.clock())

                if action in ("decline", "unable"):
                    updates["owner"] = "operator"
                if to in EXCEPTIONS:
                    updates["owner"] = "operator"

                sets = ",".join(f"{k}=?" for k in updates)
                self.db.execute(f"UPDATE cases SET {sets} WHERE id=?", (*updates.values(), cid))
                self._event(
                    cid, role, actor, action, frm, to,
                    reason or str(kw.get("responder", "")),
                    correlation_id=correlation_id,
                )
            return self.get(cid)

    def _note(self, c, role, actor, action, reason, correlation_id="", **kw):
        cid, st = c["id"], c["state"]
        if st in TERMINAL:
            raise RuleError("Case is closed")
        upd = {}
        if action == "verify_callback":
            upd["callback_verified"] = 1
        elif action == "confirm_location":
            if kw.get("landmark"):
                new_landmark = str(kw["landmark"]).strip()[:MAX_LANDMARK_LEN]
                if new_landmark != c["landmark"]:
                    upd["landmark"] = new_landmark
                    # Changing location invalidates prior duplicate check so it must be re-verified
                    upd["duplicates_checked"] = 0
            upd["location_confirmed"] = 1
        elif action == "check_duplicates":
            upd["duplicates_checked"] = 1
            dups = self.possible_duplicates(cid)
            reason = reason or ("possible duplicates: " + ", ".join(dups) if dups else "no match found")
        elif action == "position_update":
            if st not in (ASSIGNED, EN_ROUTE):
                raise RuleError("Position updates are for an active task")
            reason = reason or "still en route"
        elif action == "escalate":
            upd["escalated"] = 1
        elif action == "send_summary":
            if st not in (EN_ROUTE, ARRIVED):
                raise RuleError("Send the facility summary once a responder is en route or has arrived")
            if not kw.get("facility"):
                raise RuleError("Choose a facility")
            upd.update(facility=str(kw["facility"]), summary_sent=self.clock())
            reason = reason or str(kw["facility"])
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
        """No silent auto-close: overdue cases go back to a human, never away."""
        with self.lock:
            now = self.clock()
            t = self.timeouts
            rows = self.db.execute(
                "SELECT * FROM cases WHERE state IN (?, ?, ?, ?)",
                (COORDINATING, ASSIGNED, EN_ROUTE, ARRIVED),
            ).fetchall()
            for row in rows:
                c = dict(row)
                st = c["state"]
                if st == COORDINATING and c["task_sent"] and now - c["task_sent"] > t["accept"]:
                    with self._tx():
                        cur = self.db.execute("SELECT state, version FROM cases WHERE id=?", (c["id"],)).fetchone()
                        if cur and cur["state"] == COORDINATING:
                            self._system_stall(c["id"], cur["state"], cur["version"],
                                               f"no responder accepted within {t['accept']}s")
                elif st in (ASSIGNED, EN_ROUTE) and now - c["last_update"] > t["stale"]:
                    with self._tx():
                        cur = self.db.execute("SELECT state, version FROM cases WHERE id=?", (c["id"],)).fetchone()
                        if cur and cur["state"] in (ASSIGNED, EN_ROUTE):
                            self._system_stall(c["id"], cur["state"], cur["version"],
                                               f"no responder update for {t['stale']}s")
                elif st == ARRIVED and c["summary_sent"] and now - c["summary_sent"] > t["ack"]:
                    # Check by monotonic event seq after the latest send_summary so subsequent
                    # summaries always get a fresh overdue flag even within the same clock tick.
                    last_sum_seq = self.db.execute(
                        "SELECT MAX(seq) FROM events WHERE case_id=? AND action='send_summary'",
                        (c["id"],),
                    ).fetchone()[0] or 0
                    done = self.db.execute(
                        "SELECT 1 FROM events WHERE case_id=? AND action='flag_ack_overdue' AND seq>? LIMIT 1",
                        (c["id"], last_sum_seq),
                    ).fetchone()
                    if not done:
                        with self._tx():
                            self._event(
                                c["id"], "system", "timer", "flag_ack_overdue", st, st,
                                f"facility has not acknowledged within {t['ack']}s; operator to follow up",
                            )

    def _system_stall(self, cid, frm_state, version, reason):
        self.db.execute(
            "UPDATE cases SET state=?, owner='operator', last_update=?, version=? WHERE id=?",
            (STALLED, self.clock(), version + 1, cid),
        )
        self._event(cid, "system", "timer", "stall", frm_state, STALLED, reason)

    # ------------------------------------------------------------ views (least privilege + privacy)
    def responder_view(self, actor):
        with self.lock:
            rows = self.db.execute(
                "SELECT id, state, lat, lon, landmark, incident_type, callback, task_sent, last_update, version"
                " FROM cases WHERE responder=? AND state IN (?, ?, ?, ?) ORDER BY created DESC",
                (actor, COORDINATING, ASSIGNED, EN_ROUTE, ARRIVED),
            ).fetchall()
            return [dict(r) for r in rows]

    def facility_view(self, actor):
        with self.lock:
            rows = self.db.execute(
                "SELECT id, state, landmark, lat, lon, incident_type, responder, summary_sent,"
                " last_update, context, version FROM cases WHERE facility=? ORDER BY created DESC",
                (actor,),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                # Privacy: facility never sees witness phone number, and free-text context is redacted.
                d["context"] = redact_sensitive(d.get("context") or "")
                out.append(d)
            return out

    # ------------------------------------------------------------ metrics
    def metrics(self):
        with self.lock:
            cases = self.all_cases()
            ev = self.events()
            by = {}
            for e in ev:
                by.setdefault(e["case_id"], []).append(e)

            def first(cid, action):
                for e in by.get(cid, []):
                    if e["action"] == action:
                        return e["ts"]

            complete = sum(1 for c in cases if c["callback"] and c["incident_type"] and c["lat"] is not None)
            review = [first(c["id"], "start_review") - c["created"] for c in cases if first(c["id"], "start_review")]
            ack = [first(c["id"], "acknowledge") - first(c["id"], "send_summary") for c in cases
                   if first(c["id"], "acknowledge") and first(c["id"], "send_summary")]
            attributed = sum(1 for e in ev if e["role"] and e["actor"] and e["ts"])

            exc_cases = [c for c in cases if any(
                e["to_state"] in EXCEPTIONS and e["from_state"] != e["to_state"] for e in by.get(c["id"], []))]
            handled = []
            notes_only = []
            for c in exc_cases:
                exc_evs = [e for e in by[c["id"]] if e["to_state"] in EXCEPTIONS and e["from_state"] != e["to_state"]]
                last_exc_seq = max(e["seq"] for e in exc_evs)
                after = [e for e in by[c["id"]] if e["role"] == "operator" and e["seq"] > last_exc_seq]
                if any(e["action"] in SUBSTANTIVE_FOLLOWUP_ACTIONS for e in after):
                    handled.append(c)
                elif after:
                    notes_only.append(c)

            silently_closed = [c for c in cases if c["state"] in TERMINAL and not any(
                e["role"] == "operator" and e["to_state"] in TERMINAL for e in by.get(c["id"], []))]

            def avg(xs):
                return round(sum(xs) / len(xs), 1) if xs else None

            return {
                "cases": len(cases),
                "report_completeness": f"{complete}/{len(cases)}",
                "avg_review_latency_s": avg(review),
                "avg_ack_latency_s": avg(ack),
                "attributed_events": f"{attributed}/{len(ev)}",
                "exceptions_followed_up": f"{len(handled)}/{len(exc_cases)}",
                "exception_notes_only": len(notes_only),
                "silently_closed_cases": len(silently_closed),
            }

    def export(self, limit=MAX_EXPORT_ROWS):
        """Privacy-safe operational export using explicit field allowlist (no witness_token, masked callback)."""
        with self.lock:
            lim = max(1, min(MAX_EXPORT_ROWS, int(limit)))
            cases = self.all_cases(limit=lim, offset=0)
            safe_cases = [
                {
                    "id": c["id"],
                    "created": c["created"],
                    "state": c["state"],
                    "owner": c["owner"],
                    "version": c["version"],
                    "lat": c["lat"],
                    "lon": c["lon"],
                    "accuracy_m": c["accuracy_m"],
                    "landmark": c["landmark"],
                    "callback_masked": mask_phone(c["callback"]),
                    "incident_type": c["incident_type"],
                    "context": redact_sensitive(c["context"]),
                    "media_consent": bool(c["media_consent"]),
                    "responder": c["responder"],
                    "facility": c["facility"],
                    "escalated": bool(c["escalated"]),
                }
                for c in cases
            ]
            ev = self.events(limit=min(MAX_EXPORT_ROWS, lim * 5), offset=0)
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
            return json.dumps({"cases": safe_cases, "events": safe_events}, indent=2, default=str)
