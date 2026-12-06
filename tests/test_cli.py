"""Command line status and output modes."""

import json
from datetime import UTC, datetime

import pytest

from lupaxa.aws_whoami.cli import main, run
from lupaxa.aws_whoami.identity import SessionIdentity

NOW = datetime(2026, 11, 30, 17, 30, tzinfo=UTC)


def test_human_report_matches_the_session_fields(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("lupaxa.aws_whoami.cli.collect_identities", lambda **kwargs: [_active()])
    assert run([]) == 0
    output = capsys.readouterr().out
    assert "AWS Session Identity" in output
    assert "Account ID:      123456789012" in output
    assert "Account Alias:   development" in output
    assert "Identity Type:   Assumed Role" in output
    assert "Role:            AdministratorAccess" in output
    assert "Session:         developer@example.com" in output
    assert "Profile:         development" in output
    assert "Region:          eu-west-2" in output
    assert "Source:          AWS SSO" in output
    assert "Session Status:  ACTIVE" in output
    assert "Expires At:      2026-11-30 17:30:00 UTC" in output
    assert "Time Remaining:  2h 10m" in output


def test_json_is_one_object(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("lupaxa.aws_whoami.cli.collect_identities", lambda **kwargs: [_active()])
    assert run(["--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["account_id"] == "123456789012"
    assert payload["source"] == "AWS SSO"
    assert payload["expires_at"] == "2026-11-30T17:30:00Z"
    assert payload["time_remaining"] == "2h 10m"
    assert payload["error"] is None


def test_single_fields(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("lupaxa.aws_whoami.cli.collect_identities", lambda **kwargs: [_active()])
    assert run(["--arn"]) == 0
    assert capsys.readouterr().out == "arn:aws:sts::123456789012:assumed-role/Admin/developer@example.com\n"
    assert run(["--account"]) == 0
    assert capsys.readouterr().out == "123456789012\n"
    assert run(["--expires"]) == 0
    assert capsys.readouterr().out == "2026-11-30 17:30:00 UTC\n"


def test_unknown_expiry_field(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("lupaxa.aws_whoami.cli.collect_identities", lambda **kwargs: [_active(expires_at=None, time_remaining=None)])
    assert run(["--expires"]) == 0
    assert capsys.readouterr().out == "Unknown\n"


def test_quiet_prints_nothing(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("lupaxa.aws_whoami.cli.collect_identities", lambda **kwargs: [_active()])
    assert run(["--quiet"]) == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""


def test_expired_session_exits_1(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("lupaxa.aws_whoami.cli.collect_identities", lambda **kwargs: [_active(status="EXPIRED", warnings=("Credentials have expired",))])
    assert run(["--quiet"]) == 1


def test_check_account_match_and_mismatch(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("lupaxa.aws_whoami.cli.collect_identities", lambda **kwargs: [_active()])
    assert run(["--check-account", "123456789012", "--quiet"]) == 0
    assert run(["--check-account", "210987654321"]) == 2
    assert "Account 123456789012 is not the expected account 210987654321" in capsys.readouterr().out


def test_lookup_failure_exits_1_before_an_account_mismatch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("lupaxa.aws_whoami.cli.collect_identities", lambda **kwargs: [_active(status="ERROR", account_id=None, error="No credentials found")])
    assert run(["--check-account", "123456789012", "--quiet"]) == 1


def test_all_json_is_a_list(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("lupaxa.aws_whoami.cli.collect_identities", lambda **kwargs: [_active(), _active(profile="production", account_id="210987654321")])
    assert run(["--all", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert [item["profile"] for item in payload] == ["development", "production"]


def test_all_account_field_prefixes_the_profile(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("lupaxa.aws_whoami.cli.collect_identities", lambda **kwargs: [_active(), _active(profile="production", account_id="210987654321")])
    assert run(["--all", "--account"]) == 0
    assert capsys.readouterr().out == "development\t123456789012\nproduction\t210987654321\n"


def test_profile_and_all_conflict() -> None:
    with pytest.raises(SystemExit) as caught:
        run(["--profile", "development", "--all"])
    assert caught.value.code == 2


def test_check_account_must_be_twelve_digits() -> None:
    with pytest.raises(SystemExit) as caught:
        run(["--check-account", "123"])
    assert caught.value.code == 2


def test_main_exits_with_the_status(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("lupaxa.aws_whoami.cli.collect_identities", lambda **kwargs: [_active(status="EXPIRED")])
    with pytest.raises(SystemExit) as caught:
        main(["--quiet"])
    assert caught.value.code == 1


def _active(**overrides: object) -> SessionIdentity:
    payload: dict[str, object] = {
        "profile": "development",
        "account_id": "123456789012",
        "account_alias": "development",
        "identity_type": "Assumed Role",
        "role": "AdministratorAccess",
        "session_name": "developer@example.com",
        "arn": "arn:aws:sts::123456789012:assumed-role/Admin/developer@example.com",
        "user_id": "AROAEXAMPLE:developer@example.com",
        "region": "eu-west-2",
        "source": "AWS SSO",
        "status": "ACTIVE",
        "expires_at": NOW,
        "time_remaining": "2h 10m",
        "warnings": (),
        "error": None,
    }
    payload.update(overrides)
    return SessionIdentity(**payload)  # type: ignore[arg-type]
