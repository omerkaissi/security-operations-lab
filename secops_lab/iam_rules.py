"""Pair IAM-UEBA password-limit warnings with the next sign-in for that account."""

from collections.abc import Iterable
from datetime import datetime, timedelta
from itertools import groupby
import re
from typing import NamedTuple


WARNING = "exceed_failed_password_limit"
SIGN_IN = "log_in"
ACCOUNT = re.compile(r"<user:[0-9]+>")


class AuthEvent(NamedTuple):
    event_id: int
    timestamp: datetime
    actor: str
    action: str


class SignInMatch(NamedTuple):
    warning: AuthEvent
    sign_in: AuthEvent
    delay_seconds: int
    ambiguous: bool


class SignInReview(NamedTuple):
    sign_ins: tuple[AuthEvent, ...]
    matches: tuple[SignInMatch, ...]
    ambiguous_event_ids: frozenset[int]


class Period(NamedTuple):
    """An inclusive start and exclusive stop on the recorded clock."""

    start: datetime
    stop: datetime


def split_periods(db) -> tuple[Period, Period]:
    """Split elapsed time across the full log, including non-sign-in activity."""
    low, high = db.execute("SELECT min(timestamp), max(timestamp) FROM iam_events").fetchone()
    if not low or low == high:
        raise ValueError("The 80/20 split needs at least two distinct timestamps")
    first, last = datetime.fromisoformat(low), datetime.fromisoformat(high)
    cutoff = first + (last - first) * 4 / 5
    # IAM-UEBA records whole seconds. Include the very last second of the file.
    return Period(first, cutoff), Period(cutoff, last + timedelta(seconds=1))


def match_sign_ins(events: Iterable[AuthEvent], window_minutes: int = 30) -> SignInReview:
    """Use one sign-in per warning and the most recent warning per sign-in.

    A timestamp tie never establishes order. For equal-time events of the same
    kind, the smallest source ID represents the group and the tie stays visible.
    """
    if type(window_minutes) is not int or window_minutes <= 0:
        raise ValueError("The window must be a positive number of whole minutes")
    limit = timedelta(minutes=window_minutes)
    unique = {}
    for event in events:
        if event.action not in (WARNING, SIGN_IN) or not ACCOUNT.fullmatch(event.actor):
            continue
        if unique.setdefault(event.event_id, event) != event:
            raise ValueError(f"Conflicting records for event ID {event.event_id}")

    ordered = sorted(unique.values(), key=lambda e: (e.actor, e.timestamp, e.event_id))
    sign_ins = []
    matches = []
    ambiguous = set()
    for _, account in groupby(ordered, key=lambda e: e.actor):
        pending = None
        for stamp, group in groupby(account, key=lambda e: e.timestamp):
            batch = list(group)
            if len(batch) > 1:
                ambiguous.update(e.event_id for e in batch)
            successes = [e for e in batch if e.action == SIGN_IN]
            sign_ins.extend(successes)

            # Consume earlier warnings before admitting any from this second.
            if successes and pending is not None:
                delay = stamp - pending.timestamp
                if delay <= limit:
                    success = successes[0]
                    tied = pending.event_id in ambiguous or success.event_id in ambiguous
                    matches.append(SignInMatch(pending, success, int(delay.total_seconds()), tied))
                pending = None
            # Every outstanding warning would point to the same next success.
            # The latest one gives its shortest strictly positive delay.
            warning = next((e for e in batch if e.action == WARNING), None)
            if warning is not None:
                pending = warning

    return SignInReview(tuple(sign_ins), tuple(matches), frozenset(ambiguous))


def review_period(db, period: Period, window_minutes: int) -> SignInReview:
    """Count sign-ins by their own time, carrying in just enough prior history."""
    if period.start >= period.stop:
        raise ValueError("The start must precede the stop")
    since = period.start - timedelta(minutes=window_minutes)
    rows = db.execute(
        """
        SELECT event_id, timestamp, actor, action
          FROM iam_events
         WHERE timestamp >= ? AND timestamp < ? AND action IN (?, ?)
        """,
        (since.isoformat(), period.stop.isoformat(), WARNING, SIGN_IN),
    )
    events = [
        AuthEvent(event_id, datetime.fromisoformat(stamp), actor, action)
        for event_id, stamp, actor, action in rows
    ]
    # A sign-in just before the cutoff can already have used a warning.
    review = match_sign_ins(events, window_minutes)
    return SignInReview(
        tuple(e for e in review.sign_ins if e.timestamp >= period.start),
        tuple(m for m in review.matches if m.sign_in.timestamp >= period.start),
        frozenset(e.event_id for e in events
                  if e.timestamp >= period.start and e.event_id in review.ambiguous_event_ids),
    )
