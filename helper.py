import argparse
from pathlib import Path

def get_arguments() -> tuple[str, str, str]:
    parser = argparse.ArgumentParser()
    parser.add_argument("-f", "--format", help="Format JSON or CSV")
    parser.add_argument("-p", "--path", help="Input Path")
    parser.add_argument("-o", "--out", help="Show output message")
    args = parser.parse_args()
    return args.path, args.format, args.out

def get_file_extenstions() -> list[str]:
    return [".env", ".yaml", ".json", ".conf", ".log"]

def match_insecure_patterns() -> list[str]:
    return ["http://", "telnet://", "ftp://", "API_KEY=", "SECRET="]

'''def get_severity(pattern: str) -> str:
    if "http" in pattern:
        return "low"
    if "ftp" in pattern or "telnet" in pattern:
        return "high"
    return "unknown"'''

def check_directory(path: str, logger) -> dict[int, list[str]]:
    search_path: "Path" = Path(path)
    insecure_findings: dict[int, list[str]] = {}
    insecure_patterns: list[str] = match_insecure_patterns()
    num_of_vun: int = 0
    if not search_path.is_dir():
        raise Exception("Invalid Format Argument Specified. Please pass a valid directory in order to search for vunerabilities.")
    for file in search_path.rglob("*"):
        if (file.is_file()) and (file.suffix.lower() in get_file_extenstions()):
            with (open(file, "r", encoding="utf-8")) as current_file:
                for line_num, line in enumerate(current_file, start=1):
                    for pattern in insecure_patterns:
                        if pattern in line:
                            logger.warning(f"Insecure Pattern in Line: {line} of File {file}")
                            num_of_vun += 1
                            insecure_findings[num_of_vun] = [f"Pattern: {pattern}", f"Line Text: {line}", f"File Path: {path}/{file}", f"Line Number: {line_num}"]
    #print(insecure_findings)
    return insecure_findings
