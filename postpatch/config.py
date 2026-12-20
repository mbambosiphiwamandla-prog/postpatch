"""Configuration review: MachineKey material, plaintext credentials, error detail."""

import re
from typing import List, Tuple

from . import rules
from .bundle import Bundle
from .model import Finding

MACHINE_KEY = re.compile(r"<machinekey\b[^>]*>", re.I | re.S)
ATTR = re.compile(r"([a-zA-Z]+)\s*=\s*[\"']([^\"']*)[\"']")
PASSWORD = re.compile(
    r"(?:password|pwd|passwd)\s*=\s*[\"']([^\"']{1,120})[\"']", re.I
)
CONN_STRING = re.compile(r"connectionstring\s*=\s*[\"']([^\"']{1,400})[\"']", re.I)
PLACEHOLDERS = {"", "auto", "autogenerate", "autogenerate,isolateapps", "****", "changeme", "placeholder"}


def _mask(value: str) -> str:
    """Show enough to identify the credential, never enough to use it."""
    if len(value) <= 4:
        return "[masked]"
    return value[:2] + "[masked]"


def analyze(bundle: Bundle) -> List[Finding]:
    findings: List[Finding] = []
    static_keys: List[str] = []
    secrets: List[str] = []
    verbose: List[str] = []

    for item, text in bundle.config_texts():
        if not text:
            continue
        for match in MACHINE_KEY.finditer(text):
            tag = match.group(0)
            attributes = {k.lower(): v for k, v in ATTR.findall(tag)}
            auto = attributes.get("autogenerate", "").lower()
            validation = attributes.get("validationkey", "")
            decryption = attributes.get("decryptionkey", "")
            if auto.startswith("false") or (
                validation and decryption and validation.lower() not in PLACEHOLDERS
            ):
                static_keys.append(
                    "%s (validationKey and decryptionKey configured, AutoGenerate=%s)"
                    % (item.rel, auto or "unset")
                )

        for match in PASSWORD.finditer(text):
            value = match.group(1).strip()
            if value.lower() in PLACEHOLDERS or value.startswith("{{") or value.startswith("%"):
                continue
            secrets.append("%s: password value %s" % (item.rel, _mask(value)))
        for match in CONN_STRING.finditer(text):
            value = match.group(1)
            if re.search(r"(password|pwd)\s*=", value, re.I) and "integrated security" not in value.lower():
                secrets.append("%s: connection string with a password %s" % (item.rel, _mask(value)))

        lower = text.lower()
        if re.search(r"customerrors[^>]*mode\s*=\s*[\"']off", lower) or re.search(
            r"debug\s*=\s*[\"']true", lower
        ):
            verbose.append(item.rel)

    if static_keys:
        findings.append(rules.make("PP-KEY-001", evidence=static_keys[:6], artifact=static_keys[0].split(" ")[0]))
    if secrets:
        findings.append(rules.make("PP-SECRET-001", evidence=secrets[:8], artifact=secrets[0].split(":")[0]))
    if verbose:
        findings.append(rules.make("PP-CONFIG-001", evidence=["detailed errors enabled: %s" % ", ".join(verbose[:6])], artifact=verbose[0]))
    return findings


def static_machine_key(bundle: Bundle) -> Tuple[bool, List[str]]:
    for item, text in bundle.config_texts():
        for match in MACHINE_KEY.finditer(text or ""):
            attributes = {k.lower(): v for k, v in ATTR.findall(match.group(0))}
            auto = attributes.get("autogenerate", "").lower()
            validation = attributes.get("validationkey", "").lower()
            decryption = attributes.get("decryptionkey", "").lower()
            generated = "autogenerate" in validation or "autogenerate" in decryption
            if auto.startswith("false") or (validation and decryption and not generated):
                return True, [item.rel]
    return False, []
