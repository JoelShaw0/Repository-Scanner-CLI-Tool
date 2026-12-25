import logging
from rules import Rule
from pathlib import Path
from models import Finding, ScanResult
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
            logging.info(f"Binary Error for file: {file.name}")
            return True
        return False

    def progress_bar(self) -> None:
        print("Progress Loading")

    def scan_file(self, target_directory_path: Path, resolved_files: list[Path], callback: Callable | None = None) -> ScanResult:
        scanned_counter: int = 0
        skipped_counter: int = 0
        collection_of_findings: list[Finding] = []
        current_date_time: str = datetime.today().strftime('%Y-%m-%d_%H.%M.%S')
        file_finding: list[Finding] = []
        for file in resolved_files:
            try:
                if self.binary_file_check(file):
                    logging.warning(f"File: {file.name} has a binary format. Skipping file.")
                    skipped_counter += 1
                else:
                    with(open(file, "r", encoding="utf-8")) as current_file:
                        file_finding = []
                        for line_num, line in enumerate(current_file, start=1):
                            for rule in self.rule_list:
                                rule_finding = rule.inspect_line(line, file, line_num)
                                collection_of_findings.extend(rule_finding)
                                file_finding.extend(rule_finding)
                        scanned_counter += 1
                        logging.info(f"Insecure Patterns in File {file.name}. Total Findings in file is {len(file_finding)}. See CSV or JSON report for more details.\n")
            except UnicodeDecodeError as e:
                logging.warning(f"Skipping file {file} since it is non-UTF-8 formatted: {e}")
                skipped_counter += 1
            except PermissionError as e:
                logging.error(f"Skipping file {file} since it lacks read permissions: {e}")
                skipped_counter += 1
            except OSError as e:
                logging.error(f"Skipping file, OS had an error reading {file}: {e}")
                skipped_counter += 1
            if callback is not None:
                callback()
        return ScanResult(target_directory_path, current_date_time, scanned_counter, skipped_counter, collection_of_findings)