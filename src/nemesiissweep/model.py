from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, text: str) -> Severity:
        try:
            return cls[text.upper()]
        except KeyError:
            raise ValueError(f"unknown severity {text!r}") from None


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: Severity
    title: str
    basis: str  # key into sources.Q


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    title: str
    where: str
    detail: str
    basis: str
    when: str = ""
    count: int = 1
    evidence: list[str] = field(default_factory=list)

    def to_json(self) -> dict[str, Any]:
        return {
            "rule": self.rule_id,
            "severity": self.severity.label,
            "title": self.title,
            "where": self.where,
            "when": self.when,
            "count": self.count,
            "detail": self.detail,
            "evidence": list(self.evidence),
            "basis": self.basis,
        }


@dataclass
class Coverage:
    """What was read and which checks could not run, so an empty section is not read as clean."""

    inputs: dict[str, int] = field(default_factory=dict)
    skipped: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def add_input(self, kind: str, n: int = 1) -> None:
        self.inputs[kind] = self.inputs.get(kind, 0) + n

    #: Counters of files and directories opened. Opening a file is not reading anything from it.
    CONTAINERS = frozenset({"listing files", "event files", "web log files", "copied directories"})

    @property
    def read_anything(self) -> bool:
        """True when at least one record, line, path, file or account was actually read."""
        return any(n for k, n in self.inputs.items() if k not in self.CONTAINERS)
