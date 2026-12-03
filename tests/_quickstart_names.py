"""Names of the quickstart suite's compose projects (T-211): a prefix of the caller's, a mode and the process ID.

The suite starts its stacks next to whatever else runs on the same Docker host (an agent's own projects, a developer's
stack); `TINYSESAM_QUICKSTART_PROJECT_PREFIX` lets the caller choose the names so that the clean-up check of a project
and the caller's own filter by name never touch each other. Pure functions, no Docker: `tests/test_quickstart_names.py`.
"""

from __future__ import annotations

import re

ENV = "TINYSESAM_QUICKSTART_PROJECT_PREFIX"
DEFAULT_PREFIX = "tsqs"
#: What Compose accepts of a project name: lower-case letters, digits, hyphen and underscore, starting with a letter or
#: a digit. The prefix is a part of the name, so it follows the same rule.
_PREFIX = re.compile(r"[a-z0-9][a-z0-9_-]*")


def prefix(environ) -> str:
    """The prefix from the environment (default `tsqs`); a value Compose would refuse is an error, not a fallback."""
    value = (environ.get(ENV) or "").strip() or DEFAULT_PREFIX
    if not _PREFIX.fullmatch(value):
        raise ValueError(
            f"{ENV}={value!r}: a Compose project name takes lower-case letters, digits, '-' and '_', "
            "starting with a letter or a digit"
        )
    return value


def project_name(environ, mode: str, pid: int) -> str:
    """`<prefix>-<mode>-<pid>`: one project per stack, the PID keeps two runs apart."""
    return f"{prefix(environ)}-{mode}-{pid}"
