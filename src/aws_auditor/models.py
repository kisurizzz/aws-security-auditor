"""The data shapes shared by every check."""

from dataclasses import dataclass
from enum import IntEnum


class Severity(IntEnum):
    """Higher number means more serious, so severities can be compared and sorted."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True)
class Finding:
    """One security problem found on one AWS resource."""

    check_id: str
    severity: Severity
    resource: str
    region: str
    problem: str
    fix: str
    iso_controls: tuple[str, ...]

    def to_dict(self) -> dict:
        """Return a version of the finding that can be written as JSON."""
        return {
            "check_id": self.check_id,
            "severity": self.severity.name,
            "resource": self.resource,
            "region": self.region,
            "problem": self.problem,
            "fix": self.fix,
            "iso_controls": list(self.iso_controls),
        }
