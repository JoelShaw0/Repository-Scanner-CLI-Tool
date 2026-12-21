import argparse
from pathlib import Path
from rich import print

def get_arguments() -> tuple[str, str, str]:
    parser = argparse.ArgumentParser()
    parser.add_argument("-f", "--format", help="Format JSON or CSV")
    parser.add_argument("-p", "--path", help="Input Path for directory to search")
    parser.add_argument("-o", "--out", help="Name of Log File")
    args = parser.parse_args()
    return args.path, args.format, args.out

def get_file_extenstions() -> list[str]:
    return [".env", ".yaml", ".json", ".conf", ".log"]

def match_insecure_patterns() -> list[str]:
    return ["http://", "telnet://", "ftp://", "API_KEY=", "SECRET="]

def check_directory(path: str, logger) -> dict[int, list[str]]:
    search_path: "Path" = Path(path)
    insecure_findings: dict[int, list[str]] = {}
    insecure_patterns: list[str] = match_insecure_patterns()
    findings_count: int = 0
    if not search_path.is_dir():
        raise Exception("Invalid Format Argument Specified. Please pass a valid directory in order to search for vunerabilities.")
    for file in search_path.rglob("*"):
        if (file.is_file()) and (file.suffix.lower() in get_file_extenstions()):
            print(f"Searching File [bold yellow]{file.name}[/bold yellow]...")
            logger.log_info(f"Currently Searching {file.name} for insecure patterns")
            with (open(file, "r", encoding="utf-8")) as current_file:
                for line_num, line in enumerate(current_file, start=1):
                    for pattern in insecure_patterns:
                        if pattern in line:
                            logger.log_critical(f"Insecure Pattern in Line: {line} of File {file}")
                            print(f":cross_mark: Found insecure pattern in [bold red]{file.name}[/bold red] see output files for more details")
                            findings_count += 1
                            insecure_findings[findings_count] = [f"Insecure Pattern: {pattern}", f"Line Text: {line}", f"File Path: {path}/{file}", f"Line Number: {line_num}"]
            print(f"Finished Searching [bold green]{file.name}")
    print(f"Found [bold red]{findings_count}[/bold red] total insecure patterns in the {search_path} directory. Please assess the results within the output files.")
    return insecure_findings
