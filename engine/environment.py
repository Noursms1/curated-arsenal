# -*- coding: utf-8 -*-
"""Which deployment this is, and which document it is therefore allowed to touch.

A Vercel preview inherits the production environment variables, so a preview of a page
that reads the state store reads *production's* store: it lists real callers, and an
action on it changes what production does. Deployment Protection is a second layer over
that, not a substitute for it, so the separation is made here, in the code, where it holds
whether or not anybody turned a dashboard setting on.

The rule is one line long: a deployment that is not production gets its own document name,
derived from the configured one, and never the configured one. The derivation is a suffix,
so it needs no second variable to be set and cannot silently fall back to the production
name when a variable is missing - which is the failure that would matter.

``ARSENAL_ENV`` says what this is when the platform does not; it wins over the platform's
own answer, so a local run can be told to behave like a preview and a preview can be told
to behave like production when that is genuinely wanted. With neither set, this is a local
run and nothing is renamed: a developer's machine is not a preview.
"""
from __future__ import annotations

import os
from typing import Dict, Optional

PRODUCTION = "production"
LOCAL = "local"

# Said explicitly by the operator. Beats the platform's answer.
ENV_NAME = "ARSENAL_ENV"
# Set by the platform the deployment runs on.
PLATFORM_ENV = "VERCEL_ENV"

# Appended to the document name. A colon for the Redis prefix, a dot for a file path.
PREVIEW_PREFIX_SUFFIX = ":preview"
PREVIEW_PATH_SUFFIX = ".preview"


def environment(env: Optional[Dict[str, str]] = None) -> str:
    """The name of this deployment's environment, lowercased."""
    source = os.environ if env is None else env
    explicit = (source.get(ENV_NAME) or "").strip().lower()
    if explicit:
        return explicit
    platform = (source.get(PLATFORM_ENV) or "").strip().lower()
    if platform:
        return platform
    return LOCAL


def is_production(env: Optional[Dict[str, str]] = None) -> bool:
    return environment(env) == PRODUCTION


def is_preview(env: Optional[Dict[str, str]] = None) -> bool:
    """A deployment that is not production: preview, staging, development, anything named.

    A local run is not one of these. It has its own file already and no production store
    to collide with, so renaming its document would only surprise whoever is debugging.
    """
    name = environment(env)
    return name not in (PRODUCTION, LOCAL)


def scope_prefix(prefix: str, env: Optional[Dict[str, str]] = None) -> str:
    """The Redis prefix this deployment may use. Idempotent."""
    if not is_preview(env):
        return prefix
    base = (prefix or "").rstrip(":")
    if base.endswith(PREVIEW_PREFIX_SUFFIX):
        return base
    return base + PREVIEW_PREFIX_SUFFIX


def scope_path(path: str, env: Optional[Dict[str, str]] = None) -> str:
    """The file path this deployment may use. Idempotent, and keeps the .json ending."""
    if not is_preview(env):
        return path
    if PREVIEW_PATH_SUFFIX in os.path.basename(path):
        return path
    root, extension = os.path.splitext(path)
    return root + PREVIEW_PATH_SUFFIX + (extension or ".json")


def describe(env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """What the page says about itself: the name, and whether it is the real one."""
    name = environment(env)
    return {
        "name": name,
        "production": "yes" if name == PRODUCTION else "no",
        "preview": "yes" if is_preview(env) else "no",
    }
