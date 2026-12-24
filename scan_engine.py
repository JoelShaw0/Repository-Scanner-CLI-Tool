from pathlib import Path
import os, log_setup, logging
from file_discovery import FileDiscovery
from rules import SecretRule, ProtocolRule, Rule, rule_factory
from models import Finding, Severity, ScanResult
from datetime import datetime

class ScanEngine():
    def __init__(self, rule_list: list[Rule]) -> None:
        self.rule_list = rule_list
        self.log_path = log_setup.log_setup()

    def binary_file_check(self, file: Path) -> bool:
        null_byte = b'\x00'
        with(open(file,"br")) as current_file:
            first_bytes = current_file.read(20)
        if null_byte in first_bytes:
            return True
        return False

    def scan_file(self, target_directory_path: Path, resolved_files: list[str], callback_function: None) -> ScanResult:
        scanned_counter: int = 0
        skipped_counter: int = 0
        collection_of_findings: list[Finding] = []
        current_date_time: str = datetime.today().strftime('%Y-%m-%d_%H.%M.%S')
        for file in resolved_files:
            if self.binary_file_check(Path(file)):
                logging.warning(f"File: {file} has a binary format. Skipping file.")
                skipped_counter += 1
            else:
                with(open(file, "r", encoding="utf-8")):
                    for line_num, line in enumerate(file, start=1):
                        for rule in self.rule_list:
                            collection_of_findings.extend(rule.inspect_line(line, Path(file), line_num))
                            scanned_counter += 1
        return ScanResult(target_directory_path, current_date_time, scanned_counter, skipped_counter, collection_of_findings)