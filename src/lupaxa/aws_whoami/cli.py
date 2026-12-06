"""Command line interface for aws-whoami."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Sequence

from rich.console import Console
from rich.text import Text

from .identity import SessionIdentity, account_check, collect_identities, exit_code, format_expires, permission_warnings

_RULE = "─" * 50
_LABEL_WIDTH = 17


def main(argv: Sequence[str] | None = None) -> None:
    """Run the aws-whoami command."""
    raise SystemExit(run(argv))


def run(argv: Sequence[str] | None = None, *, console: Console | None = None) -> int:
    """Parse arguments, print the report, and return the process status."""
    args = parse_args(argv)
    identities = collect_identities(profile=args.profile, all_profiles=args.all_profiles)
    render(identities, mode=_mode(args), expected_account=args.check_account, as_list=args.all_profiles, console=console or Console(highlight=False, width=200))
    return exit_code(identities, args.check_account)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse aws-whoami arguments."""
    parser = argparse.ArgumentParser(prog="aws-whoami", description="Show who AWS thinks you are, and how long the session remains valid.")
    parser.add_argument("--profile", help="Inspect one named profile")
    parser.add_argument("--all", action="store_true", dest="all_profiles", help="Inspect every configured profile")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="Print machine-readable JSON")
    output.add_argument("--quiet", action="store_true", help="Print nothing and return status via the exit code")
    output.add_argument("--arn", action="store_true", help="Print only the identity ARN")
    output.add_argument("--account", action="store_true", help="Print only the account ID")
    output.add_argument("--expires", action="store_true", help="Print only the credential expiration")
    parser.add_argument("--check-account", dest="check_account", metavar="ACCOUNT_ID", type=_account_id, help="Exit 0 only when the account ID matches")
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.all_profiles and args.profile:
        parser.error("--all cannot be combined with --profile")
    return args


def render(identities: list[SessionIdentity], *, mode: str, expected_account: str | None, as_list: bool, console: Console | None = None) -> None:
    """Print identities in the selected output mode."""
    if mode == "quiet":
        return
    if mode == "json":
        _print_json(identities, expected_account=expected_account, as_list=as_list)
        return
    if mode in {"arn", "account", "expires"}:
        _print_fields(identities, mode=mode, as_list=as_list)
        return
    output = console or Console(highlight=False, width=200)
    for index, identity in enumerate(identities):
        if index:
            output.print()
        _print_human(identity, expected_account=expected_account, console=output)


def _mode(args: argparse.Namespace) -> str:
    if args.json:
        return "json"
    if args.quiet:
        return "quiet"
    if args.arn:
        return "arn"
    if args.account:
        return "account"
    if args.expires:
        return "expires"
    return "human"


def _print_json(identities: list[SessionIdentity], *, expected_account: str | None, as_list: bool) -> None:
    rows = [_payload(identity, expected_account) for identity in identities]
    body: object = rows if as_list else rows[0]
    print(json.dumps(body, indent=2))


def _payload(identity: SessionIdentity, expected_account: str | None) -> dict[str, object]:
    check = account_check(identity, expected_account)
    extra = permission_warnings(identity, expected_account)
    stored = identity.warnings
    return identity.as_dict(extra_warnings=tuple(item for item in extra if item not in stored), account_check=check)


def _print_fields(identities: list[SessionIdentity], *, mode: str, as_list: bool) -> None:
    for identity in identities:
        value = _field_value(identity, mode)
        if as_list:
            print(f"{identity.profile}\t{value}")
        else:
            print(value)


def _field_value(identity: SessionIdentity, mode: str) -> str:
    if mode == "arn":
        return identity.arn or "Unknown"
    if mode == "account":
        return identity.account_id or "Unknown"
    return format_expires(identity.expires_at)


def _print_human(identity: SessionIdentity, *, expected_account: str | None, console: Console) -> None:
    console.print("AWS Session Identity")
    console.print(_RULE)
    rows: list[tuple[str, str | Text]] = []
    if identity.error is None or identity.account_id:
        rows.extend(
            [
                ("Account ID", _or_unknown(identity.account_id)),
                ("Account Alias", _or_unknown(identity.account_alias)),
                ("Identity Type", _or_unknown(identity.identity_type)),
                ("Role", _or_dash(identity.role)),
                ("Session", _or_dash(identity.session_name)),
            ]
        )
    rows.extend(
        [
            ("Profile", identity.profile or "Unknown"),
            ("Region", _or_unknown(identity.region)),
            ("Source", _or_unknown(identity.source)),
        ]
    )
    for label, value in rows:
        console.print(_line(label, value))
    console.print()
    console.print(_line("Session Status", _status_text(identity.status)))
    console.print(_line("Expires At", format_expires(identity.expires_at)))
    console.print(_line("Time Remaining", identity.time_remaining or "Unknown"))
    console.print(_RULE)
    for warning in permission_warnings(identity, expected_account):
        console.print(Text(f"Warning: {warning}", style="yellow"))
    if identity.error:
        console.print(Text(identity.error, style="red"))


def _line(label: str, value: str | Text) -> Text:
    line = Text(f"{label + ':':<{_LABEL_WIDTH}}")
    if isinstance(value, Text):
        line.append_text(value)
    else:
        line.append(value)
    return line


def _status_text(status: str) -> Text:
    style = {"ACTIVE": "green", "EXPIRED": "red", "ERROR": "red"}.get(status, "yellow")
    return Text(status, style=style)


def _or_unknown(value: str | None) -> str:
    return value if value else "Unknown"


def _or_dash(value: str | None) -> str:
    return value if value else "—"


def _account_id(value: str) -> str:
    if re.fullmatch(r"\d{12}", value) is None:
        message = "account id must be 12 digits"
        raise argparse.ArgumentTypeError(message)
    return value


if __name__ == "__main__":
    main(sys.argv[1:])
