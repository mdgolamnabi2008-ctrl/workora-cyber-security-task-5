
"""guard.py: Login Guard, the rules that slow down and then stop password guessing."""

from __future__ import annotations

import math
import unicodedata
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from audit import NullLog


@dataclass(frozen=True)
class Policy:
    max_failures: int = 5
    lockout_minutes: int = 15
    delay_from: int = 2
    first_delay: float = 1.0
    max_delay: float = 30.0
    ip_max_failures: int = 20
    ip_window_minutes: int = 15
    ip_block_minutes: int = 15


@dataclass
class Decision:
    allowed: bool
    reason: str
    retry_after: int = 0


@dataclass
class UserRecord:
    failures: int = 0
    locked_until: datetime | None = None
    wait_until: datetime | None = None
    lockouts: int = 0


@dataclass
class IpRecord:
    failures: deque = field(default_factory=deque)
    blocked_until: datetime | None = None
    blocks: int = 0


def normalise_user(name: str) -> str:
    return unicodedata.normalize('NFKC', name).strip().casefold()[:64]


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class FakeClock:
    def __init__(self, start: datetime):
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **delta) -> datetime:
        self.now += timedelta(**delta)
        return self.now

    def set(self, when: datetime) -> None:
        self.now = when


def seconds_left(until: datetime, now: datetime) -> int:
    return max(0, math.ceil((until - now).total_seconds()))


# TODO 1
def delay_for(failures: int, policy: Policy = Policy()) -> float:
    if failures < policy.delay_from:
        return 0.0

    delay = policy.first_delay * (2 ** (failures - policy.delay_from))
    return min(delay, policy.max_delay)


class LoginGuard:
    def __init__(self, policy: Policy = Policy(), clock=utc_now, log=None):
        self.policy = policy
        self.clock = clock
        self.log = log or NullLog()
        self.users: dict[str, UserRecord] = {}
        self.ips: dict[str, IpRecord] = {}

    # TODO 2
    def check(self, user: str, ip: str) -> Decision:
        now = self.clock()
        key = normalise_user(user)

        ip_record = self.ips.get(ip)

        if ip_record is not None and ip_record.blocked_until is not None:
            if now < ip_record.blocked_until:
                remaining = seconds_left(ip_record.blocked_until, now)
                self.log.write(
                    now, 'refused',
                    user=key,
                    ip=ip,
                    reason='address blocked',
                    seconds_left=remaining
                )
                return Decision(False, 'ip_blocked', remaining)

        user_record = self.users.get(key)

        if user_record is not None:
            if user_record.locked_until is not None:
                if now < user_record.locked_until:
                    remaining = seconds_left(user_record.locked_until, now)
                    self.log.write(
                        now, 'refused',
                        user=key,
                        ip=ip,
                        reason='account locked',
                        seconds_left=remaining
                    )
                    return Decision(False, 'locked', remaining)

                user_record.locked_until = None
                user_record.failures = 0
                user_record.wait_until = None

            if user_record.wait_until is not None:
                if now < user_record.wait_until:
                    remaining = seconds_left(user_record.wait_until, now)
                    self.log.write(
                        now, 'refused',
                        user=key,
                        ip=ip,
                        reason='too soon',
                        seconds_left=remaining
                    )
                    return Decision(False, 'wait', remaining)

        return Decision(True, 'ok')

    # TODO 3
    def record_failure(self, user: str, ip: str) -> None:
        now = self.clock()
        key = normalise_user(user)

        record = self.users.setdefault(key, UserRecord())
        record.failures += 1

        self.log.write(
            now, 'failure',
            user=key,
            ip=ip,
            failures=record.failures
        )

        if record.failures >= self.policy.max_failures:
            record.locked_until = now + timedelta(
                minutes=self.policy.lockout_minutes
            )
            record.wait_until = None
            record.lockouts += 1

            self.log.write(
                now, 'lockout',
                user=key,
                ip=ip,
                failures=record.failures,
                until=record.locked_until
            )
        else:
            delay = delay_for(record.failures, self.policy)

            if delay > 0:
                record.wait_until = now + timedelta(seconds=delay)
            else:
                record.wait_until = None

        ip_record = self.ips.setdefault(ip, IpRecord())
        cutoff = now - timedelta(minutes=self.policy.ip_window_minutes)

        ip_record.failures.append(now)

        while ip_record.failures and ip_record.failures[0] <= cutoff:
            ip_record.failures.popleft()

        if len(ip_record.failures) >= self.policy.ip_max_failures:
            if ip_record.blocked_until is None or now >= ip_record.blocked_until:
                ip_record.blocked_until = now + timedelta(
                    minutes=self.policy.ip_block_minutes
                )
                ip_record.blocks += 1

                self.log.write(
                    now, 'ip_block',
                    ip=ip,
                    failures=len(ip_record.failures),
                    until=ip_record.blocked_until
                )

    # TODO 4
    def record_success(self, user: str, ip: str) -> None:
        now = self.clock()
        key = normalise_user(user)

        record = self.users.get(key)

        if record is None:
            return

        if record.failures > 0:
            self.log.write(
                now, 'success_after_failures',
                user=key,
                ip=ip,
                failures=record.failures
            )

        record.failures = 0
        record.wait_until = None
