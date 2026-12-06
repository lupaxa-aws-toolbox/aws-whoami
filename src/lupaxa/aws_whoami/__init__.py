"""Report the AWS identity behind the current credentials."""

from .identity import SessionIdentity, collect_identities, inspect_profile
from .version import __version__, get_version

__all__ = [
    "SessionIdentity",
    "__version__",
    "collect_identities",
    "get_version",
    "inspect_profile",
]
