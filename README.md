# RESQNET: Proof of Concept

**Intelligent crash response & emergency care network**
Road safety innovation, Theme 03: Emergency care that saves crash victims
Team: Harikeerth S · Kaavy Agarwal · Harsh Aggarwal (IIT Madras Hackathon)

> **Simulation only.** All data is synthetic. This prototype never contacts 112, an ambulance or a hospital.
> It complements ERSS 112. It does not diagnose, triage patients or dispatch anyone by itself.

RESQNET is a coordination layer for road-crash response. One structured incident record is shared by four
authorised roles (witness, operator, responder, receiving facility). Every state change has a named owner, a
timestamp and a reason. Exceptions go back to a human. The hand-off ends with an explicit acknowledgement from
the receiving facility.

---

## 1. Run it (2 minutes, nothing to install)

Requires **Python 3.9 or newer** (tested on 3.9, 3.11, 3.12 and 3.13). It uses only the Python standard library:
no pip, no database server, no internet.

### Windows one-click launch

Double-click **`start.bat`** (or run it from a terminal). It detects Python 3.9+, starts the server on `http://localhost:8000`, and opens your browser automatically.

For fast demo timers (`accept: 20 s`, `stale: 45 s`, `ack: 30 s`):

```bat
start.bat fast
```

### Manual launch (all platforms)

```bash
cd resqnet-poc
python3 server.py        # on Windows: py server.py or python server.py
```

Open **http://localhost:8000** in a browser.

For a live demo with short timers (stall after 20 s instead of 3 min):

```bash
RESQNET_FAST=1 python3 server.py                       # macOS / Linux
$env:RESQNET_FAST="1"; python server.py                # Windows PowerShell
set RESQNET_FAST=1&& python server.py                  # Windows Command Prompt
```

On Windows, use `python` instead of `python3` in every command below.

Other options: `PORT=9000` changes the port; `RESQNET_DB=resqnet.db` keeps data in a file (default: in memory).

### Run the scripted simulation (no browser)

```bash
python3 simulate.py
```

It plays one full incident (RQ-1042) and one injected failure (RQ-1043, nobody accepts the task), then prints
both timelines and the process metrics. It uses a simulated clock, so the output is the same every time.

### Run the tests

```bash
python3 -m unittest discover -s tests -t .
```

13 tests cover the full path, field validation, role permissions, stalled tasks, declines, overdue
acknowledgements, duplicate merging, rate limiting and privacy of the facility view.

---

## 2. Five-minute walkthrough for a reviewer

1. **Witness tab.** Click *Use demo location*, type a callback number such as `+919800000021`, keep
   *Road crash*, press **SUBMIT REPORT**. A case ID (RQ-1042) appears with a live status. The red
   *Call 112* button stays on top the whole time.
2. **Operator tab.** Select RQ-1042. Click *Start review*, then *Callback verified*, *Location confirmed* and
   *Duplicate check*. **Approve** is refused until all three checks are done. Choose `SIM-07` and press
   *Send responder task*. The timeline on the right records every step with actor and time.
3. **Responder tab** (signed in as SIM-07). **Accept**, then **En route**, then **Arrived**. Try signing in as
   SIM-03: the task is not visible to them.
4. **Operator tab.** Press *Send facility summary* (City Hospital ED).
5. **Facility tab.** **ACKNOWLEDGE RECEIPT**. Note the facility never sees the caller's phone number.
6. **Audit & metrics tab.** See the metrics and the full audit log; download it as JSON.

**Try the failure path:** start with `RESQNET_FAST=1`, submit a second report, approve it and send the task,
then do nothing. After 20 s the case turns **STALLED** and returns to the operator, who can *Escalate* (a
reason is required) and re-send to another responder. Nothing is ever closed silently.
*Load 2 demo reports* adds two reports at almost the same spot, to try the duplicate warning and *Merge duplicate*.

---

## 3. What the prototype demonstrates

| Idea in the deck | Where it is in the code |
|---|---|
| Structured first report, only essential fields | `Store.submit_report` validates location, Indian mobile callback and incident type |
| Call first, never blocked by the form | Witness screen: `tel:112` button always on top; errors tell the user to call 112 |
| One case, one accountable owner | `cases.owner`; exceptions set the owner back to the operator |
| Every transition has an owner | `TRANSITIONS` table: each action is allowed only for one role and from listed states |
| Human checks before coordination | `approve` refuses until callback, location and duplicate checks are recorded |
| No silent auto-close | `check_timeouts` moves overdue cases to `STALLED` or flags them; only an operator can close or cancel, with a reason |
| Explicit facility acknowledgement | `acknowledge` is a facility-only action, allowed once the responder has arrived |
| Least-privilege views | `responder_view`, `facility_view`, `witness_view` return only what each role needs |
| Duplicate reports | `possible_duplicates` (300 m, 15 min). A human decides with `merge_into` |
| False or malicious reports | Rate limit: 3 reports per number per 10 minutes |
| Audit trail | `events` table: case, time, role, actor, action, from-state, to-state, reason |
| Process metrics | `Store.metrics`: completeness, review latency, acknowledgement latency, attributed events, exceptions followed up, silently closed cases |

### State machine

```
RECEIVED -> UNDER_REVIEW -> COORDINATING -> ASSIGNED -> EN_ROUTE -> ARRIVED -> ACKNOWLEDGED -> CLOSED
                 |                ^   |          |           |
                 v                |   v          v           v
            UNREACHABLE ----------+ DECLINED / STALLED  (owner = operator; re-send, escalate or cancel)
```

Default timers: no acceptance in 3 min -> STALLED; no responder update for 10 min -> STALLED;
facility has not acknowledged 5 min after the summary -> flagged for operator follow-up.

---

## 4. Project layout

```
resqnet-poc/
  start.bat          Windows one-click launcher (supports `start.bat fast`)
  server.py          HTTP server + JSON API (standard library)
  simulate.py        scripted synthetic run with a simulated clock
  resqnet/core.py    incident store, state machine, timers, views, metrics
  static/            single-page UI (index.html, app.js, style.css), no build step
  tests/test_core.py unit tests
  LICENSE            MIT License
  .gitignore         ignores Python caches, local DBs, env and OS files
  .gitattributes     consistent LF/CRLF line endings across platforms
```

### API summary

| Method | Path | Who |
|---|---|---|
| POST | `/api/reports` | witness (no sign-in) returns case ID + private status token |
| GET | `/api/reports/<id>?token=` | witness status |
| GET | `/api/cases`, `/api/cases/<id>/events`, `/api/metrics`, `/api/audit` | operator |
| POST | `/api/cases/<id>/actions` `{action, reason?, responder?, facility?, target?}` | operator / responder / facility |
| GET | `/api/tasks` | responder |
| GET | `/api/handoffs` | facility |

Demo sign-in uses fixed role tokens (`op-demo`, `resp-07`, `resp-03`, `fac-city`, `fac-north`) sent as
`Authorization: Bearer <token>`. The UI sends them for you.

---

## 5. Frontend highlights

- No build step, zero external dependencies (plain HTML, CSS, and JavaScript).
- Scroll progress indicator, header elevation on scroll, and `IntersectionObserver`-based reveal animations (respecting `prefers-reduced-motion`).
- Live case progress stepper in both the Witness receipt and Operator case detail view.
- Keyboard-accessible in-app modals replacing native browser prompts (`Esc` to cancel, `Enter` to confirm).
- Client-side live search filter for the Audit log table and JSON export.

---

## 6. Limits (honest scope)

- Demo tokens stand in for real sign-in. A pilot needs proper authentication, encryption at rest and a security review.
- Responders and facilities are simulated. Integration with ERSS 112, ambulance services or hospitals happens only
  with authorised partners, agreed procedures and written approval.
- No map tiles are loaded, so it works offline; locations are coordinates plus a landmark.
- Not presented as legally compliant. Privacy, telecom, health-data and emergency-service requirements must be
  mapped with qualified stakeholders before any live pilot.
