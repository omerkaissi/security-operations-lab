"""Compare two queue policies on the same sign-in facts, before any follow-up."""

from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta

from . import iam_queue


DAILY_CAPACITY = 15


@dataclass(frozen=True)
class SignIn:
    event_id: int
    timestamp: datetime
    current: str
    mismatch: bool
    warnings: int
    reset: bool
    changed: bool
    no_recent: bool

    @classmethod
    def from_known(cls, event_id, timestamp, known):
        previous = known["previous_sign_in"]
        changed = previous is not None and (
            previous["same_client"] is False or previous["same_address"] is False
        )
        return cls(
            event_id, timestamp, iam_queue.assessment(known)[1],
            bool(known["mismatch_ids_24h"]), known["warnings_30m"],
            bool(known["reset_ids_24h"]), changed, known["sign_ins_30d"] == 0,
        )

    @property
    def second(self):
        if self.mismatch or (self.warnings >= 2 and (self.reset or self.changed or self.no_recent)):
            return "High"
        if self.warnings or self.reset or self.changed:
            return "Medium"
        return "Low"

    def tie_break(self):
        # True signals first, then earlier sign-ins. IDs break exact time ties only.
        return (not self.mismatch, -self.warnings, not self.reset, not self.changed,
                not self.no_recent, self.timestamp, self.event_id)

    def change_reason(self):
        """Return one mutually exclusive reason for each changed level."""
        if self.current == self.second:
            return None
        if self.second == "High":
            return "At least two warnings and no sign-in in 30 days"
        if self.second == "Low":
            return ("No sign-in in 30 days and no other signal" if self.no_recent
                    else "Unclear previous setup and no other signal")
        if self.reset and self.changed:
            return "One warning with both a reset and a setup change"
        if self.reset:
            return "One warning with a reset only"
        return "One warning with a setup change only"


def ranked(sign_ins, rule):
    """Apply the same tie-break in this comparison without changing the practice queue."""
    if rule not in ("current", "second"):
        raise ValueError("Choose the current or second rule")
    return sorted(sign_ins, key=lambda s: (iam_queue.ORDER[getattr(s, rule)], s.tie_break()))


def daily_workload(sign_ins, period):
    """Group by recorded calendar date, including quiet and partial days.

    Each day gets 15 fresh review slots. Count High cases past the last slot
    on that date, without carrying work or unused slots into another day.
    """
    by_day = defaultdict(list)
    for sign_in in sign_ins:
        if not period.start <= sign_in.timestamp < period.stop:
            raise ValueError("Sign-in outside reporting period")
        by_day[sign_in.timestamp.date()].append(sign_in)

    day = period.start.date()
    while datetime.combine(day, datetime.min.time()) < period.stop:
        counts = {}
        for rule in ("current", "second"):
            queue = ranked(by_day[day], rule)
            levels = [getattr(s, rule) for s in queue]
            totals = Counter(levels)
            totals["overflow"] = levels[DAILY_CAPACITY:].count("High")
            counts[rule] = totals
        yield day, counts
        day += timedelta(days=1)
