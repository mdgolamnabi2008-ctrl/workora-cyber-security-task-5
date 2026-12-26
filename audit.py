
"""audit.py: the security audit log, and the summary an administrator reads."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

MAX_TEXT = 100


def utc_text(when: datetime) -> str:
    return when.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


class NullLog:
    def write(self, time: datetime, event: str, **fields) -> dict:
        return {}


class AuditLog:
    def __init__(self, path, fresh: bool = False):
        self.path = Path(path)
        if fresh:
            self.path.write_text('', encoding='utf-8')

    # TODO 5
    def write(self, time: datetime, event: str, **fields) -> dict:
        if any('pass' in name.lower() for name in fields):
            raise ValueError('Password fields must not be logged.')

        record = {
            'time': utc_text(time),
            'event': event
        }

        for name, value in fields.items():
            if isinstance(value, datetime):
                value = utc_text(value)
            elif isinstance(value, str):
                value = value[:MAX_TEXT]

            record[name] = value

        with self.path.open('a', encoding='utf-8') as file:
            file.write(json.dumps(record) + '\n')

        return record


def read_events(path) -> list[dict]:
    text = Path(path).read_text(encoding='utf-8')
    return [json.loads(line) for line in text.splitlines() if line.strip()]


@dataclass
class Summary:
    events: int = 0
    first: str = ''
    last: str = ''
    failures: int = 0
    lockouts: Counter = field(default_factory=Counter)
    blocks: Counter = field(default_factory=Counter)
    refused: Counter = field(default_factory=Counter)
    addresses_per_account: dict = field(default_factory=dict)
    accounts_per_address: dict = field(default_factory=dict)


# TODO 6
def summarise(events: list[dict]) -> Summary:
    summary = Summary()

    for item in events:
        summary.events += 1

        event_time = item.get('time', '')

        if summary.events == 1:
            summary.first = event_time

        summary.last = event_time

        event = item.get('event')

        if event == 'failure':
            summary.failures += 1

            user = item.get('user', '')
            ip = item.get('ip', '')

            summary.addresses_per_account.setdefault(user, set()).add(ip)
            summary.accounts_per_address.setdefault(ip, set()).add(user)

        elif event == 'lockout':
            summary.lockouts[item.get('user', '')] += 1

        elif event == 'ip_block':
            summary.blocks[item.get('ip', '')] += 1

        elif event == 'refused':
            summary.refused[item.get('reason', '')] += 1

    return summary


def plural(n: int, word: str) -> str:
    if n == 1:
        return f'{n:,} {word}'
    return f'{n:,} {word}' + (
        'es' if word.endswith(('s', 'sh', 'ch', 'x')) else 's'
    )


def report(summary: Summary, name: str) -> str:
    refused = ', '.join(
        f'{reason} {n:,}' for reason, n in summary.refused.most_common()
    )

    lines = [
        f'Audit summary of {name}',
        f'  {plural(summary.events, "event")}, from {summary.first} to {summary.last}',
        '',
        f'  Wrong passwords   {summary.failures:>6,}',
        f'  Lockouts          {sum(summary.lockouts.values()):>6,}   on {plural(len(summary.lockouts), "account")}',
        f'  Address blocks    {sum(summary.blocks.values()):>6,}',
        f'  Tries refused     {sum(summary.refused.values()):>6,}   {refused}',
        ''
    ]

    if summary.lockouts:
        lines.append('Accounts locked out')
        for user, n in sorted(
            summary.lockouts.items(),
            key=lambda item: (-item[1], item[0])
        ):
            sources = len(summary.addresses_per_account.get(user, ()))
            lines.append(
                f'  {user:<18}{plural(n, "lockout"):<14}'
                f'wrong passwords from {plural(sources, "address")}'
            )
        lines.append('')

    if summary.blocks:
        lines.append('Addresses blocked')
        for ip, n in sorted(
            summary.blocks.items(),
            key=lambda item: (-item[1], item[0])
        ):
            accounts = len(summary.accounts_per_address.get(ip, ()))
            lines.append(
                f'  {ip:<18}{plural(n, "block"):<14}'
                f'wrong passwords on {plural(accounts, "account")}'
            )
        lines.append('')

    return '\n'.join(lines).rstrip('\n') + '\n'


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description='Summarise a Login Guard audit log.'
    )
    parser.add_argument('log', help='the audit log, such as audit.jsonl')
    parser.add_argument('--out', help='also save the summary to this file')
    args = parser.parse_args(argv)

    try:
        events = read_events(args.log)
    except FileNotFoundError:
        print(f'There is no audit log at {args.log}: run login.py or attack.py first.')
        return 1
    except json.JSONDecodeError:
        print(f'{args.log} has a line that is not JSON: is it an audit log?')
        return 1

    text = report(summarise(events), Path(args.log).name)
    print(text, end='')

    if args.out:
        Path(args.out).write_text(text, encoding='utf-8')
        print(f'Saved to {args.out}')

    return 0


if __name__ == '__main__':
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.exit(main())