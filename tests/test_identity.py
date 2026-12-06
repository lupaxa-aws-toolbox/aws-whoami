"""Caller identity parsing and session reports."""

from datetime import UTC, datetime, timedelta

from botocore.exceptions import ClientError, UnauthorizedSSOTokenError

from lupaxa.aws_whoami.identity import format_expires, format_remaining, inspect_session, parse_caller_arn, source_label

NOW = datetime(2026, 11, 30, 15, 20, tzinfo=UTC)
SSO_ARN = "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_AdministratorAccess_1a2b3c4d5e6f7890/developer@example.com"


def test_parse_assumed_role() -> None:
    identity_type, role, session_name = parse_caller_arn("arn:aws:sts::123456789012:assumed-role/Admin/session")
    assert identity_type == "Assumed Role"
    assert role == "Admin"
    assert session_name == "session"


def test_parse_sso_permission_set() -> None:
    identity_type, role, session_name = parse_caller_arn(SSO_ARN)
    assert identity_type == "Assumed Role"
    assert role == "AdministratorAccess"
    assert session_name == "developer@example.com"


def test_parse_iam_user_path() -> None:
    identity_type, role, session_name = parse_caller_arn("arn:aws:iam::123456789012:user/division/Ada")
    assert identity_type == "IAM User"
    assert role is None
    assert session_name == "Ada"


def test_parse_root_and_federated_user() -> None:
    assert parse_caller_arn("arn:aws:iam::123456789012:root") == ("Root", None, "root")
    assert parse_caller_arn("arn:aws:sts::123456789012:federated-user/Ada") == ("Federated User", None, "Ada")


def test_parse_unknown_resource() -> None:
    assert parse_caller_arn("arn:aws:iam::123456789012:role/Admin") == ("Unknown", None, None)


def test_source_labels() -> None:
    assert source_label("sso") == "AWS SSO"
    assert source_label("env") == "Environment Variables"
    assert source_label("iam-role") == "Instance Role"
    assert source_label("shared-credentials-file") == "Shared Credentials"
    assert source_label(None) == "Unknown"
    assert source_label("custom-thing") == "Custom Thing"


def test_format_remaining() -> None:
    assert format_remaining(NOW + timedelta(hours=2, minutes=10), now=NOW) == "2h 10m"
    assert format_remaining(NOW + timedelta(days=1, hours=2), now=NOW) == "1d 2h"
    assert format_remaining(NOW + timedelta(minutes=8), now=NOW) == "8m"
    assert format_remaining(NOW + timedelta(seconds=12), now=NOW) == "12s"
    assert format_remaining(NOW - timedelta(seconds=1), now=NOW) == "0m"
    assert format_remaining(None, now=NOW) is None


def test_format_expires_is_unknown_without_provider_metadata() -> None:
    assert format_expires(None) == "Unknown"
    assert format_expires(datetime(2026, 11, 30, 17, 30, tzinfo=UTC)) == "2026-11-30 17:30:00 UTC"


def test_sso_session_report() -> None:
    report = inspect_session(_session(method="sso", expiry=NOW + timedelta(hours=2, minutes=10)), profile="development", now=NOW)
    assert report.account_id == "123456789012"
    assert report.account_alias == "development"
    assert report.identity_type == "Assumed Role"
    assert report.role == "AdministratorAccess"
    assert report.session_name == "developer@example.com"
    assert report.profile == "development"
    assert report.region == "eu-west-2"
    assert report.source == "AWS SSO"
    assert report.status == "ACTIVE"
    assert report.time_remaining == "2h 10m"
    assert report.warnings == ()
    assert report.error is None


def test_missing_expiry_stays_unknown() -> None:
    report = inspect_session(_session(method="env", expiry=None), profile="default", now=NOW)
    assert report.status == "ACTIVE"
    assert report.expires_at is None
    assert report.time_remaining is None
    assert report.source == "Environment Variables"


def test_naive_expiry_is_treated_as_utc() -> None:
    report = inspect_session(_session(method="env", expiry=datetime(2026, 11, 30, 17, 30)), profile="default", now=NOW)
    assert report.expires_at == datetime(2026, 11, 30, 17, 30, tzinfo=UTC)


def test_imminent_expiry_warns_and_stays_active() -> None:
    report = inspect_session(_session(method="sso", expiry=NOW + timedelta(minutes=8)), profile="development", now=NOW)
    assert report.status == "ACTIVE"
    assert report.warnings == ("Credentials expire in 8m",)


def test_provider_expiry_in_the_past_is_expired() -> None:
    report = inspect_session(_session(method="sso", expiry=NOW - timedelta(minutes=1)), profile="development", now=NOW)
    assert report.status == "EXPIRED"
    assert report.time_remaining == "0m"
    assert "Credentials have expired" in report.warnings


def test_alias_denial_is_unknown_and_does_not_fail_the_report() -> None:
    denied = ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}}, "ListAccountAliases")
    report = inspect_session(_session(method="shared-credentials-file", expiry=None, alias=denied), profile="default", now=NOW)
    assert report.status == "ACTIVE"
    assert report.account_alias is None
    assert report.account_id == "123456789012"


def test_expired_token_keeps_known_source_and_expiry() -> None:
    expiry = NOW - timedelta(minutes=5)
    report = inspect_session(_session(method="sso", expiry=expiry, sts_error=_expired_token()), profile="development", now=NOW)
    assert report.status == "EXPIRED"
    assert report.account_id is None
    assert report.source == "AWS SSO"
    assert report.expires_at == expiry
    assert report.warnings == ("Credentials have expired",)
    assert report.error


def test_sso_login_is_not_attempted() -> None:
    report = inspect_session(_session(method="sso", expiry=None, credentials_error=UnauthorizedSSOTokenError()), profile="development", now=NOW)
    assert report.status == "EXPIRED"
    assert report.account_id is None


def test_missing_credentials() -> None:
    report = inspect_session(_session(method="env", expiry=None, credentials=False), profile="default", now=NOW)
    assert report.status == "ERROR"
    assert report.error == "No credentials found"


def test_root_warns_while_the_session_stays_active() -> None:
    report = inspect_session(_session(method="env", expiry=None, arn="arn:aws:iam::123456789012:root"), profile="default", now=NOW)
    assert report.identity_type == "Root"
    assert report.status == "ACTIVE"
    assert report.warnings == ("This session is the root user",)


def test_region_is_unknown_when_the_session_has_none() -> None:
    report = inspect_session(_session(method="env", expiry=None, region=None), profile="default", now=NOW)
    assert report.region is None
    assert report.account_id == "123456789012"


class _Credentials:
    def __init__(self, method: str, expiry: datetime | None) -> None:
        self.method = method
        self._expiry_time = expiry


class _STS:
    def __init__(self, identity: dict[str, str], error: Exception | None) -> None:
        self._identity = identity
        self._error = error

    def get_caller_identity(self) -> dict[str, str]:
        if self._error is not None:
            raise self._error
        return self._identity


class _IAM:
    def __init__(self, alias: list[str] | Exception) -> None:
        self._alias = alias

    def list_account_aliases(self) -> dict[str, list[str]]:
        if isinstance(self._alias, Exception):
            raise self._alias
        return {"AccountAliases": self._alias}


class _Session:
    def __init__(
        self,
        credentials: _Credentials | None,
        identity: dict[str, str],
        alias: list[str] | Exception,
        region: str | None,
        sts_error: Exception | None,
        credentials_error: Exception | None,
    ) -> None:
        self.region_name = region
        self._credentials = credentials
        self._identity = identity
        self._alias = alias
        self._sts_error = sts_error
        self._credentials_error = credentials_error

    def get_credentials(self) -> _Credentials | None:
        if self._credentials_error is not None:
            raise self._credentials_error
        return self._credentials

    def client(self, service_name: str, region_name: str | None = None) -> _STS | _IAM:
        del region_name
        if service_name == "sts":
            return _STS(self._identity, self._sts_error)
        return _IAM(self._alias)


def _session(
    *,
    method: str,
    expiry: datetime | None,
    alias: list[str] | Exception | None = None,
    region: str | None = "eu-west-2",
    arn: str = SSO_ARN,
    credentials: bool = True,
    sts_error: Exception | None = None,
    credentials_error: Exception | None = None,
) -> _Session:
    return _Session(
        _Credentials(method, expiry) if credentials else None,
        {"Account": "123456789012", "Arn": arn, "UserId": "AROAEXAMPLE:developer@example.com"},
        ["development"] if alias is None else alias,
        region,
        sts_error,
        credentials_error,
    )


def _expired_token() -> ClientError:
    return ClientError({"Error": {"Code": "ExpiredToken", "Message": "expired"}}, "GetCallerIdentity")
