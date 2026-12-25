from pathlib import Path
import os, logging
from file_discovery import FileDiscovery
from rules import SecretRule, ProtocolRule, Rule, rule_factory
from models import Finding, Severity, ScanResult
from datetime import datetime
from typing import Callable

class ScanEngine():
    def __init__(self, rule_list: list[Rule]) -> None:
        self.rule_list = rule_list

    def binary_file_check(self, file: Path) -> bool:
        null_byte = b'\x00'
        with(open(file,"br")) as current_file:
            first_bytes = current_file.read(4000)
        if null_byte in first_bytes:
            return True
        return False

    def progress_bar(self) -> None:
        print("Progress Loading")

    def scan_file(self, target_directory_path: Path, resolved_files: list[str], callback: Callable | None = None) -> ScanResult:
        scanned_counter: int = 0
        skipped_counter: int = 0
        collection_of_findings: list[Finding] = []
        current_date_time: str = datetime.today().strftime('%Y-%m-%d_%H.%M.%S')
        file_finding: list[Finding] = []
        for file in resolved_files:
            if self.binary_file_check(Path(file)):
                logging.warning(f"File: {file} has a binary format. Skipping file.")
                skipped_counter += 1
            else:
                with(open(file, "r", encoding="utf-8")) as current_file:
                    #print(f"Checking File {file}")
                    for line_num, line in enumerate(current_file, start=1):
                        #print(f"line: {line}")
                        for rule in self.rule_list:
                            rule_finding = rule.inspect_line(line, Path(file), line_num)
                            #print(f"Rule Finding {rule_finding}")
                            collection_of_findings.extend(rule_finding)
                            file_finding.extend(rule_finding)
                    logging.info(f"Insecure Patterns in Line: {line} of File {file}: {file_finding}\n")
                    print(f"{file_finding}\n")
                    file_finding = []
                    scanned_counter += 1
            if callback is not None:
                callback()
        #print(ScanResult(target_directory_path, current_date_time, scanned_counter, skipped_counter, collection_of_findings))
        return ScanResult(target_directory_path, current_date_time, scanned_counter, skipped_counter, collection_of_findings)