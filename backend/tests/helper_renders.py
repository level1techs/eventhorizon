"""Every variant of the generated helper scripts, rendered once for the tests.

Neither PowerShell nor a Windows host is available to the test suite, so the
generated scripts are checked as text. This module renders each combination
the routes can produce (forwarder, Sysmon profile, http or https, token state)
and extracts the documents embedded in them.

Not a test module: unittest discovery only collects ``test*.py``.
"""
from __future__ import annotations

import functools
import re

from app.laptop_helper import generate_laptop_script
from app.linux_helper import generate_linux_script
from app.windows_helper import (
    FORWARDERS,
    SYSMON_PROFILES,
    generate_windows_script,
    get_forwarder_step,
    render_capture_script,
)

CA_SHA1 = "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678"
CA_SHA256 = "9F99" * 16
CLIENT_CA_SHA1 = "B2C3D4E5F60718293A4B5C6D7E8F901234567890"
SYSMON_SHA256 = "0123456789abcdef" * 4
SIGNED_IN_TOKEN = "tok_EN.123-xyz"
ENDPOINTS = (("http", "192.0.2.10", "8000"), ("https", "collector.example", "8443"))
# Windows and laptop scripts never carry the token, only whether one is
# required. The Linux script embeds it for signed-in callers.
WINDOWS_TOKEN_STATES = {"open": False, "token": True}
# token state -> (token embedded by the generator, token_required)
LINUX_TOKEN_STATES = {
    "open": ("", False),
    "signed-out": ("", True),
    "signed-in": (SIGNED_IN_TOKEN, True),
}


@functools.lru_cache(maxsize=None)
def windows_scripts() -> dict:
    """The setup script for every forwarder, profile, scheme and token state."""
    scripts = {}
    for forwarder in FORWARDERS:
        for profile in SYSMON_PROFILES:
            for scheme, host, port in ENDPOINTS:
                for state, required in WINDOWS_TOKEN_STATES.items():
                    key = f"windows/{forwarder}/{profile}/{scheme}/{state}"
                    scripts[key] = generate_windows_script(
                        collector_ip=host, collector_port=port, scheme=scheme,
                        profile=profile, forwarder=forwarder, ca_sha1=CA_SHA1,
                        wef_host="wef.example", token_required=required,
                        sysmon_sha256=SYSMON_SHA256, ca_sha256=CA_SHA256,
                        client_ca_sha1=CLIENT_CA_SHA1,
                    )
    return scripts


@functools.lru_cache(maxsize=None)
def forwarder_snippets() -> dict:
    """The forwarder blocks the UI shows on their own (forwarder_step.command)."""
    snippets = {}
    for forwarder in FORWARDERS:
        for scheme, host, port in ENDPOINTS:
            for state, required in WINDOWS_TOKEN_STATES.items():
                step = get_forwarder_step(
                    forwarder, f"{scheme}://{host}:{port}", host, port, required,
                    ca_sha1=CA_SHA1, wef_host="wef.example", ca_sha256=CA_SHA256,
                    client_ca_sha1=CLIENT_CA_SHA1,
                )
                snippets[f"snippet/{forwarder}/{scheme}/{state}"] = step["command"]
    return snippets


@functools.lru_cache(maxsize=None)
def capture_scripts() -> dict:
    """The read-only capture the helper serves on its own (capture_step.command)."""
    return {"capture": render_capture_script()}


@functools.lru_cache(maxsize=None)
def laptop_scripts() -> dict:
    scripts = {}
    for profile in SYSMON_PROFILES:
        for scheme, host, port in ENDPOINTS:
            for required in (False, True):
                key = f"laptop/{profile}/{scheme}/{'token' if required else 'open'}"
                scripts[key] = generate_laptop_script(
                    collector_ip=host, collector_port=port, scheme=scheme,
                    profile=profile, token_required=required,
                    sysmon_sha256=SYSMON_SHA256,
                    ca_sha1=CA_SHA1 if scheme == "https" else "",
                    ca_sha256=CA_SHA256 if scheme == "https" else "",
                )
    return scripts


@functools.lru_cache(maxsize=None)
def linux_scripts() -> dict:
    scripts = {}
    for profile in ("baseline", "investigate"):
        for scheme, host, port in ENDPOINTS:
            for state, (token, required) in LINUX_TOKEN_STATES.items():
                key = f"linux/{profile}/{scheme}/{state}"
                scripts[key] = generate_linux_script(
                    collector_ip=host, collector_port=port, scheme=scheme,
                    profile=profile, collector_hostname=host, token=token,
                    token_required=required,
                )
    return scripts


def here_string(script: str, variable: str) -> str | None:
    """Body of the single-quoted here-string assigned to ``$variable``, or None."""
    match = re.search(
        r"\$" + re.escape(variable) + r" = @'\r?\n(.*?)\r?\n'@", script, re.S
    )
    return match.group(1) if match else None


def function_text(script: str, name: str) -> str | None:
    """Source of the top-level PowerShell function ``name``, or None."""
    match = re.search(
        r"^function " + re.escape(name) + r" \{\n.*?^\}$", script, re.S | re.M
    )
    return match.group(0) if match else None


def forwarder_block(script: str, forwarder: str) -> str:
    """The marker-delimited step-8 section of a setup script."""
    begin = f"# ==== EVENT HORIZON FORWARDER: {forwarder} BEGIN ===="
    end = f"# ==== EVENT HORIZON FORWARDER: {forwarder} END ===="
    return script[script.index(begin):script.index(end)]


def forwarder_scripts() -> dict:
    """forward-events.ps1 as each powershell setup script writes it."""
    out = {}
    for key, script in windows_scripts().items():
        body = here_string(script, "forwardCode")
        if body is not None:
            out[key + "/forward-events.ps1"] = body
    return out


def powershell_renders() -> dict:
    """Every PowerShell text a Windows host may run."""
    out = {}
    out.update(windows_scripts())
    out.update(forwarder_scripts())
    out.update(forwarder_snippets())
    out.update(capture_scripts())
    out.update(laptop_scripts())
    return out
