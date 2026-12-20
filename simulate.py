"""Scripted synthetic run: one full incident and one injected failure.

Run:  python3 simulate.py
Prints both case timelines and the process metrics. Uses a simulated clock,
so it finishes instantly and gives the same output every time.
"""
from datetime import datetime, timedelta, timezone

from resqnet.core import Store

IST = timezone(timedelta(hours=5, minutes=30))
T0 = datetime(2026, 12, 20, 20, 14, tzinfo=IST).timestamp()


class Clock:
    def __init__(self):
        self.t = T0

    def __call__(self):
        return self.t

    def at(self, hhmm):
        h, m = map(int, hhmm.split(":"))
        self.t = datetime(2026, 12, 20, h, m, tzinfo=IST).timestamp()


def show(store, cid):
    print(f"\n{cid}  (final state: {store.get(cid)['state']})")
    for e in store.events(cid):
        hhmm = datetime.fromtimestamp(e["ts"], IST).strftime("%H:%M")
        change = f"{e['from_state'] or '—'} -> {e['to_state']}" if e["from_state"] != e["to_state"] else "(note)"
        print(f"  {hhmm}  {e['actor']:<30} {e['action']:<18} {change:<28} {e['reason']}")


def main():
    clk = Clock()
    s = Store(clock=clk)
    O, OP = "operator", "Operator 02"

    # ---- RQ-1042: the full hand-off
    clk.at("20:14")
    a, _ = s.submit_report(12.9165, 80.1006, 8, "+919800000021", "road_crash", "ORR near Vandalur interchange")
    clk.at("20:16")
    s.act(a, O, OP, "start_review")
    s.act(a, O, OP, "verify_callback")
    s.act(a, O, OP, "confirm_location")
    clk.at("20:17")
    s.act(a, O, OP, "check_duplicates")
    s.act(a, O, OP, "approve")
    clk.at("20:18")
    s.act(a, O, OP, "send_task", responder="SIM-07")
    clk.at("20:19")
    s.act(a, "responder", "SIM-07", "accept")
    clk.at("20:20")
    s.act(a, "responder", "SIM-07", "en_route")
    clk.at("20:26")
    s.act(a, "responder", "SIM-07", "position_update", reason="ETA 5 min")
    clk.at("20:31")
    s.act(a, "responder", "SIM-07", "arrived")
    s.act(a, O, OP, "send_summary", facility="City Hospital ED (simulated)")
    clk.at("20:32")
    s.act(a, "facility", "City Hospital ED (simulated)", "acknowledge")
    clk.at("20:40")
    s.act(a, O, OP, "close", reason="hospital acknowledged receipt; synthetic run complete")

    # ---- RQ-1043: injected failure, nobody accepts the task
    clk.at("20:58")
    b, _ = s.submit_report(12.9302, 80.1150, 15, "+919800000055", "two_wheeler_crash", "ORR service road")
    clk.at("21:00")
    for act in ("start_review", "verify_callback", "confirm_location", "check_duplicates", "approve"):
        s.act(b, O, OP, act)
    clk.at("21:02")
    s.act(b, O, OP, "send_task", responder="SIM-03")
    clk.at("21:06")              # 4 minutes later: past the 3-minute accept window
    s.check_timeouts()           # -> STALLED, back to the operator
    s.act(b, O, OP, "escalate", reason="no acceptance; approved fallback notified")
    clk.at("21:07")
    s.act(b, O, OP, "send_task", responder="SIM-07", reason="reassigned after escalation")

    show(s, a)
    show(s, b)
    print("\nProcess metrics (synthetic run)")
    for k, v in s.metrics().items():
        print(f"  {k:<26} {v}")


if __name__ == "__main__":
    main()
