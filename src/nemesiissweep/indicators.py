"""Indicators from Unit 42's Table 1 and cluster write-ups, stored defanged.

Only what Unit 42 published. Network indicators age fast; a miss here means
nothing. File paths with placeholders are kept as patterns.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .redact import defang_ip, refang


@dataclass(frozen=True)
class Indicator:
    kind: str
    value: str  # defanged where it could be live
    note: str


INDICATORS: tuple[Indicator, ...] = (
    Indicator("ipv4", "168.144.137[.]247", "Exploit source"),
    Indicator("ipv4", "198.211.104[.]54", "Payload host and encryptor communication; also an exploit source"),
    Indicator("url", "hxxp://198.211.104[.]54/data[.]js", "Referenced in exploit requests"),
    Indicator("http_header", "X-ATOUXL", "Carries the payload URL to the injected code"),
    Indicator("http_header", "X-BEEWOS", "Payload-URL header name from a later run (names change every run)"),
    Indicator("http_header", "X-XPRKPD", "Payload-URL header name from a later run (names change every run)"),
    Indicator("http_header", "X-JBWHIR", "Payload-URL header name from a later run (names change every run)"),
    Indicator("dotnet_module", "single_any", "In-memory loader"),
    Indicator("dotnet_module", "FileEncryptor20", "In-memory encryptor"),
    Indicator(
        "path",
        r"C:\ProgramData\DeviceHealth_<10 hex characters>\project.xml",
        "MSBuild project file that loads the encryptor",
    ),
    Indicator("path", r"C:\Windows\SystemTemp\nemesis_url\main_<PID>.txt", "Loader staging file"),
    Indicator("path", r"C:\Windows\Temp\H_<6 hex characters>\*.txt", "Loader staging files"),
    Indicator(
        "scheduled_task",
        r"\Microsoft\Windows\DeviceHealth\D<ID>",
        "Deleted by the encryptor before encryption",
    ),
    Indicator(
        "sha256",
        "c172cb49d6d903249d222772f912abe5b8f0334d402eb0a7f8011ad4c949a7fe",
        "Ransom note (README.md)",
    ),
    Indicator(
        "qtox_id",
        "7584478F2ACF7AA64AFFAA5A6D486B83706F1602B2C2617A60287B1FB12E9A284B369A2AD0F4",
        "Attacker contact in the ransom note",
    ),
    Indicator("file_extension", ".sorry", "Encrypted files (temporary files use .tmpab and .tmpac)"),
    Indicator("account", "nmsadm", "Local administrator Unit 42 calls hidden (cluster 1)"),
    Indicator("file_name", "iisexpress_worker.exe", "Renamed XMRig miner run from ASPNET_Cache (cluster 3)"),
)

IOC_IPS: frozenset[str] = frozenset(refang(i.value) for i in INDICATORS if i.kind == "ipv4")
IOC_HEADERS: frozenset[str] = frozenset(i.value.lower() for i in INDICATORS if i.kind == "http_header")
NOTE_SHA256 = next(i.value for i in INDICATORS if i.kind == "sha256")
QTOX_ID = next(i.value for i in INDICATORS if i.kind == "qtox_id")
MODULE_NAMES = tuple(i.value for i in INDICATORS if i.kind == "dotnet_module")

# The placeholder paths as regular expressions over a lower-cased, backslash path.
STAGING_PATHS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?:^|\\)programdata\\devicehealth_[0-9a-f]{10}\\project\.xml$"), "MSBuild project (Sorry)"),
    (re.compile(r"(?:^|\\)windows\\systemtemp\\nemesis_url\\main_\d+\.txt$"), "loader staging file"),
    (re.compile(r"(?:^|\\)windows\\temp\\h_[0-9a-f]{6}\\[^\\]+\.txt$"), "loader staging file"),
)
TASK_PATH = re.compile(r"(?i)\\microsoft\\windows\\devicehealth\\d[^\\\s\"]+")

_IP_TOKEN = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")


def ioc_hits(text: str) -> list[str]:
    """Published network and module indicators found in free text (defanged in the result)."""
    hits: list[str] = []
    for ip in _IP_TOKEN.findall(text):
        if ip in IOC_IPS:
            hits.append(defang_ip(ip))
    for name in MODULE_NAMES:
        if re.search(rf"(?i)(?<![\w]){re.escape(name)}(?![\w])", text):
            hits.append(name)
    for header in IOC_HEADERS:
        if re.search(rf"(?i)(?<![\w-]){re.escape(header)}(?![\w-])", text):
            hits.append(header.upper())
    return sorted(set(hits))
