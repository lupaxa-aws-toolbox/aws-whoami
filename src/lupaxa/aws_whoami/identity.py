"""
Resolve one AWS session into an identity report.

STS GetCallerIdentity does not include credential expiration. Expiry is read from the credential provider that signed the call. When that provider does not expose an expiry, the report says Unknown.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import boto3
from botocore.exceptions import BotoCoreError, ClientError

_IMMINENT = timedelta(minutes=15)
_API_REGION = "us-east-1"
_SSO_ROLE = re.compile(r"^AWSReservedSSO_(.+)_[0-9a-fA-F]{8,}$")
_EXPIRED_CODES = frozenset({"ExpiredToken", "ExpiredTokenException", "RequestExpired"})
_EXPIRED_TYPES = frozenset({"UnauthorizedSSOTokenError", "SSOTokenLoadError"})
_SOURCES = {
    "assume-role": "Assume Role",
    "assume-role-with-web-identity": "Web Identity",
    "config-file": "Shared Credentials",
    "container-role": "Container Role",
    "custom-process": "Credential Process",
    "env": "Environment Variables",
    "explicit": "Explicit Keys",
    "iam-role": "Instance Role",
    "shared-credentials-file": "Shared Credentials",
    "sso": "AWS SSO",
}


@dataclass(frozen=True)
class SessionIdentity:
    """One profile's caller identity and session lifetime."""

    profile: str
    account_id: str | None
    account_alias: str | None
    identity_type: str | None
    role: str | None
    session_name: str | None
    arn: str | None
    user_id: str | None
    region: str | None
    source: str | None
    status: str
    expires_at: datetime | None
    time_remaining: str | None
    warnings: tuple[str, ...]
    error: str | None

    def as_dict(self, *, extra_warnings: tuple[str, ...] = (), account_check: str | None = None) -> dict[str, object]:
        """Return a JSON-ready mapping. ``account_check`` is included only when set."""
        payload: dict[str, object] = {
            "account_id": self.account_id,
            "account_alias": self.account_alias,
            "identity_type": self.identity_type,
            "role": self.role,
            "session": self.session_name,
            "arn": self.arn,
            "user_id": self.user_id,
            "profile": self.profile,
            "region": self.region,
            "source": self.source,
            "status": self.status,
            "expires_at": format_expires_iso(self.expires_at),
            "time_remaining": self.time_remaining,
            "warnings": [*self.warnings, *extra_warnings],
            "error": self.error,
        }
        if account_check is not None:
            payload["account_check"] = account_check
        return payload


def parse_caller_arn(arn: str) -> tuple[str, str | None, str | None]:
    """Return identity type, role, and session name from a caller ARN."""
    resource = arn.split(":", 5)[-1] if arn.startswith("arn:") else arn
    if resource == "root":
        return "Root", None, "root"
    if resource.startswith("user/"):
        name = resource.removeprefix("user/").rsplit("/", 1)[-1]
        return "IAM User", None, name or None
    if resource.startswith("assumed-role/"):
        role, separator, session_name = resource.removeprefix("assumed-role/").partition("/")
        display_role = permission_set_name(role) if role else None
        return "Assumed Role", display_role, session_name if separator and session_name else None
    if resource.startswith("federated-user/"):
        name = resource.removeprefix("federated-user/")
        return "Federated User", None, name or None
    return "Unknown", None, None


def permission_set_name(role: str) -> str:
    """Return the IAM Identity Center permission set, or the role name unchanged."""
    match = _SSO_ROLE.fullmatch(role)
    if match is None:
        return role
    return match.group(1)


def source_label(method: str | None) -> str:
    """Return the display name for a botocore credential method."""
    if not method:
        return "Unknown"
    return _SOURCES.get(method, method.replace("-", " ").title())


def format_remaining(expires_at: datetime | None, *, now: datetime) -> str | None:
    """Return a short remaining-time label, or None when expiry is unknown."""
    if expires_at is None:
        return None
    seconds = int((expires_at - now).total_seconds())
    if seconds <= 0:
        return "0m"
    days, remainder = divmod(seconds, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes, secs = divmod(remainder, 60)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m"
    return f"{secs}s"


def format_expires(expires_at: datetime | None) -> str:
    """Return the UTC expiry timestamp, or Unknown."""
    if expires_at is None:
        return "Unknown"
    return expires_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def format_expires_iso(expires_at: datetime | None) -> str | None:
    """Return the UTC expiry as an ISO-8601 string, or None."""
    if expires_at is None:
        return None
    return expires_at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def configured_profiles() -> list[str]:
    """Return shared-config profile names in botocore's order."""
    profiles = getattr(boto3.Session(), "available_profiles", [])
    if not isinstance(profiles, list):
        return []
    return [item for item in profiles if isinstance(item, str)]


def collect_identities(*, profile: str | None, all_profiles: bool, now: datetime | None = None) -> list[SessionIdentity]:
    """Inspect one profile, or every configured profile."""
    moment = now or datetime.now(UTC)
    if all_profiles:
        names = configured_profiles()
        if not names:
            return [_empty(profile="", error="No configured profiles")]
        return [inspect_profile(name, now=moment) for name in names]
    return [inspect_profile(profile, now=moment)]


def inspect_profile(profile: str | None, *, now: datetime | None = None) -> SessionIdentity:
    """Open a boto3 session for ``profile`` and report its caller identity."""
    moment = now or datetime.now(UTC)
    label = profile or os.environ.get("AWS_PROFILE") or "default"
    try:
        session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    except (BotoCoreError, ClientError) as error:
        return _failure(profile=label, error=error)
    return inspect_session(session, profile=label, now=moment)


def inspect_session(session: object, *, profile: str, now: datetime | None = None) -> SessionIdentity:
    """Report the caller identity for an existing session. Does not log in or write credentials."""
    moment = now or datetime.now(UTC)
    region = _region_name(session)
    try:
        credentials = _invoke(session, "get_credentials")
    except (BotoCoreError, ClientError) as error:
        return _failure(profile=profile, error=error, region=region)
    if credentials is None:
        return _empty(profile=profile, error="No credentials found", region=region)

    method = _credential_method(credentials)
    expires_at = _credential_expiry(credentials)
    source = source_label(method)
    endpoint = region or _API_REGION
    try:
        payload = _invoke(_invoke(session, "client", "sts", region_name=endpoint), "get_caller_identity")
    except (BotoCoreError, ClientError) as error:
        return _failure(profile=profile, error=error, region=region, source=source, expires_at=expires_at, now=moment)

    account_id = _mapping_str(payload, "Account")
    arn = _mapping_str(payload, "Arn")
    user_id = _mapping_str(payload, "UserId")
    if account_id is None or arn is None:
        return _empty(profile=profile, error="STS returned an incomplete caller identity", region=region, source=source, expires_at=expires_at)

    identity_type, role, session_name = parse_caller_arn(arn)
    alias = _account_alias(session, endpoint)
    status, warnings, remaining = _lifetime(identity_type=identity_type, expires_at=expires_at, now=moment)
    return SessionIdentity(
        profile=profile,
        account_id=account_id,
        account_alias=alias,
        identity_type=identity_type,
        role=role,
        session_name=session_name,
        arn=arn,
        user_id=user_id,
        region=region,
        source=source,
        status=status,
        expires_at=expires_at,
        time_remaining=remaining,
        warnings=warnings,
        error=None,
    )


def permission_warnings(identity: SessionIdentity, expected_account: str | None) -> tuple[str, ...]:
    """Return stored warnings plus an account mismatch when a check was requested."""
    if expected_account is None or identity.account_id == expected_account:
        return identity.warnings
    found = identity.account_id or "Unknown"
    return (*identity.warnings, f"Account {found} is not the expected account {expected_account}")


def account_check(identity: SessionIdentity, expected_account: str | None) -> str | None:
    """Return match or mismatch when an expected account was given."""
    if expected_account is None:
        return None
    if identity.account_id == expected_account:
        return "match"
    return "mismatch"


def exit_code(identities: list[SessionIdentity], expected_account: str | None) -> int:
    """Return 0 when every session is active, 2 on an account mismatch, otherwise 1."""
    if not identities or any(item.status != "ACTIVE" for item in identities):
        return 1
    if expected_account is not None and any(item.account_id != expected_account for item in identities):
        return 2
    return 0


def _lifetime(*, identity_type: str | None, expires_at: datetime | None, now: datetime) -> tuple[str, tuple[str, ...], str | None]:
    remaining = format_remaining(expires_at, now=now)
    warnings: list[str] = []
    status = "ACTIVE"
    if expires_at is not None and expires_at <= now:
        status = "EXPIRED"
        warnings.append("Credentials have expired")
    elif expires_at is not None and expires_at - now <= _IMMINENT:
        warnings.append(f"Credentials expire in {remaining}")
    if identity_type == "Root":
        warnings.append("This session is the root user")
    return status, tuple(warnings), remaining


def _account_alias(session: object, endpoint: str) -> str | None:
    try:
        payload = _invoke(_invoke(session, "client", "iam", region_name=endpoint), "list_account_aliases")
    except (BotoCoreError, ClientError):
        return None
    aliases = _alias_names(payload)
    if not aliases:
        return None
    return aliases[0]


def _alias_names(payload: object) -> list[str]:
    if not isinstance(payload, Mapping):
        return []
    values = payload.get("AccountAliases")
    if not isinstance(values, list):
        return []
    return [item for item in values if isinstance(item, str) and item]


def _failure(*, profile: str, error: BaseException, region: str | None = None, source: str | None = None, expires_at: datetime | None = None, now: datetime | None = None) -> SessionIdentity:
    moment = now or datetime.now(UTC)
    expired = _is_expired(error)
    warnings = ("Credentials have expired",) if expired else ()
    return SessionIdentity(
        profile=profile,
        account_id=None,
        account_alias=None,
        identity_type=None,
        role=None,
        session_name=None,
        arn=None,
        user_id=None,
        region=region,
        source=source,
        status="EXPIRED" if expired else "ERROR",
        expires_at=expires_at,
        time_remaining=format_remaining(expires_at, now=moment),
        warnings=warnings,
        error=_error_text(error),
    )


def _empty(*, profile: str, error: str, region: str | None = None, source: str | None = None, expires_at: datetime | None = None) -> SessionIdentity:
    return SessionIdentity(
        profile=profile,
        account_id=None,
        account_alias=None,
        identity_type=None,
        role=None,
        session_name=None,
        arn=None,
        user_id=None,
        region=region,
        source=source,
        status="ERROR",
        expires_at=expires_at,
        time_remaining=None,
        warnings=(),
        error=error,
    )


def _is_expired(error: BaseException) -> bool:
    names = {item.__name__ for item in type(error).__mro__}
    if names & _EXPIRED_TYPES:
        return True
    if isinstance(error, ClientError):
        return _error_code(error) in _EXPIRED_CODES
    return False


def _error_code(error: ClientError) -> str:
    response = error.response
    if not isinstance(response, Mapping):
        return ""
    info = response.get("Error")
    if not isinstance(info, Mapping):
        return ""
    code = info.get("Code")
    if isinstance(code, str):
        return code
    return ""


def _error_text(error: BaseException) -> str:
    message = str(error).strip()
    if message:
        return message
    return error.__class__.__name__


def _region_name(session: object) -> str | None:
    region = getattr(session, "region_name", None)
    if isinstance(region, str) and region.strip():
        return region.strip()
    return None


def _credential_method(credentials: object) -> str | None:
    method = getattr(credentials, "method", None)
    if isinstance(method, str) and method:
        return method
    return None


def _credential_expiry(credentials: object) -> datetime | None:
    """Read provider metadata. Never invent an expiry the provider did not supply."""
    expiry = getattr(credentials, "_expiry_time", None)
    if not isinstance(expiry, datetime):
        return None
    if expiry.tzinfo is None:
        return expiry.replace(tzinfo=UTC)
    return expiry.astimezone(UTC)


def _mapping_str(payload: object, key: str) -> str | None:
    if not isinstance(payload, Mapping):
        return None
    value = payload.get(key)
    if isinstance(value, str) and value:
        return value
    return None


def _invoke(target: object, name: str, *args: object, **kwargs: object) -> object:
    method = getattr(target, name)
    if not callable(method):
        message = f"{name} is not callable"
        raise TypeError(message)
    return method(*args, **kwargs)
