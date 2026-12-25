import models, logging, log_setup, os
from pathlib import Path
from rules import SecretRule, rule_factory
from models import Severity
from file_discovery import FileDiscovery
from scan_engine import ScanEngine

def main():
    Levels = models.Severity("low")
    print(Levels)
    log_path = log_setup.log_setup()
    print(f"Log file here: {log_path}")
    logging.info("hi")

    Findings = [models.Finding(file_path=Path("."), line_num=2, rule_id="HTTP", severity_level=models.Severity.MEDIUM, sanitized_text="HTTP:/127.0.0.1"), models.Finding(file_path=Path("."), line_num=5, rule_id="TELNET", severity_level=models.Severity.HIGH, sanitized_text="TELNET 127.0.0.1")]
    print(Findings)
    Scanned = models.ScanResult(target_search_dir=Path("."), scan_timestamp="Some_Time", scanned_file_count=2, skipped_file_count=0, collection_of_findings=Findings)
    print(Scanned)

    low_count, mid_count, high_count = Scanned.get_severity_count()
    logging.info(f"High: {high_count}, Medium {mid_count}, Low {low_count}")

    #newSecret = SecretRule("api_key", Severity.LOW, "api_key")
    http_rule, ftp_rule, telnet_rule, api_key_rule, secret_rule, token_rule = rule_factory()

    search_path = "test/secrets.env"
 # "test/credentials.yaml" # "test/secrets.env"

    with (open(search_path, "r", encoding="utf-8")) as current_file:
        for line_num, line in enumerate(current_file, start=1):
            http_rule.inspect_line(line, Path(search_path), line_num)
            ftp_rule.inspect_line(line, Path(search_path), line_num)
            telnet_rule.inspect_line(line, Path(search_path), line_num)
            api_key_rule.inspect_line(line, Path(search_path), line_num)
            secret_rule.inspect_line(line, Path(search_path), line_num)
            token_rule.inspect_line(line, Path(search_path), line_num)

        '''def inspect_file(self, file_path: Path):
        with (open(file_path, "r", encoding="utf-8")) as current_file:
            for line_num, line in enumerate(current_file, start=1):
                self.inspect_line(line, file_path, line_num)'''

    me = FileDiscovery(None, None)
    files_for_scan = me.resolve_files_for_search(Path("."), None)

    engine = ScanEngine([http_rule, ftp_rule, telnet_rule, api_key_rule, secret_rule, token_rule])
    engine.scan_file(Path("."), files_for_scan, engine.progress_bar)

    '''search_path = '.'

    for path, sub_dirs, files in os.walk(search_path):
        print(f"Searching: {path}")
        print(f"\tFolders: {sub_dirs}")
        print(f"\tFiles: {files}\n")'''


main()