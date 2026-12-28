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
