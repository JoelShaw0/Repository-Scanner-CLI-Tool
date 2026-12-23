from enum import Enum
from dataclasses import dataclass
from pathlib import Path

# Enum to describe the Severity Level of a Finding
class Severity(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

# Dataclass to represent a finding found for a single vunerability
@dataclass(frozen=True)
class Finding():
    file_path: Path
    line_num: int
    rule_id: str
    severity_level: Severity
    sanitized_text: str

# Dataclass containing all findings related to a vunerability scan 
@dataclass
class ScanResult():
    target_search_dir: Path
    scan_timestamp: str
    scanned_file_count: int
    skipped_file_count: int
    collection_of_findings: list[Finding]

    def get_severity_count(self) -> tuple[int, int, int]:
        high_count: int = 0
        mid_count: int = 0
        low_count: int = 0
        for finding in self.collection_of_findings:
            if finding.severity_level == Severity.HIGH:
                high_count += 1
            elif finding.severity_level == Severity.MEDIUM:
                mid_count += 1
            elif finding.severity_level == Severity.LOW:
                low_count += 1
        return low_count, mid_count, high_count