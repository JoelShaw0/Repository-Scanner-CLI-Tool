from abc import ABC, abstractmethod
from models import Severity, Finding
from pathlib import Path
import re

class Rule(ABC):
    def __init__(self, rule_id: str, severity_level: Severity) -> None:
        self.rule_id = rule_id
        self.severity_level = severity_level

    @abstractmethod
    def inspect_line(self, line_of_text: str, file_path: Path, line_num: int) -> list[Finding]:
        pass

class ProtocolRule(Rule):
    def __init__(self, rule_id: str, severity_level: Severity, protocol_pattern: str, search_exclusions: list[str] | None) -> None:
        super().__init__(rule_id, severity_level)
        self.protocol_pattern = protocol_pattern
        self.search_exclusions = search_exclusions or None

    def inspect_line(self, line_of_text: str, file_path: Path, line_num: int) -> list[Finding]:
        findings_list = []
        '''if self.search_exclusions is not None and self.protocol_pattern in self.search_exclusions:
            for search in self.search_exclusions:
                search_expression = re.compile(search, re.IGNORECASE)
            return []'''
        if self.protocol_pattern.lower() in line_of_text.lower():
            new_protocol_finding = Finding(file_path, line_num, self.rule_id, self.severity_level, line_of_text.replace("\n", ""))
            findings_list.append(new_protocol_finding)
            #print(findings_list)
        return findings_list

class SecretRule(Rule):
    def __init__(self, rule_id: str, severity_level: Severity, search_regex: str) -> None:
        super().__init__(rule_id, severity_level)
        self.regex = re.compile(rf"""{search_regex}""", re.IGNORECASE)
        if self.regex.groups != 2:
            raise ValueError(f"Need two groups (prefex + secret value) defined in order to use Secret Rule class. Only found {self.regex.groups} in {self.regex}.")

    def inspect_line(self, line_of_text: str, file_path: Path, line_num: int) -> list[Finding]:
        findings_list, matches = [], list(self.regex.finditer(line_of_text))
        #print(f"Line {line_of_text}, File Path: {file_path}, Line Number {line_num}")
        #print(matches)
        if not matches:
            return []
        sanatized_text = self.regex.sub(r"\1 [SANITIZED]", line_of_text).replace("\n", "")
        #print(f"Line {line_of_text}, File Path: {file_path}, Line Number {line_num}")
        new_protocol_finding = Finding(file_path, line_num, self.rule_id, self.severity_level, sanatized_text)
        #print(new_protocol_finding)
        findings_list.append(new_protocol_finding)
        
        return findings_list

def rule_factory() -> list[Rule]:
    api_key_regex: str = r"""(api[-_]?key["']?\s*[:=]\s*["']?)([^"'\s]+)"""
    secret_regex: str = r"""(secret(?:[-_]?(?:key|token))?["']?\s*[:=]\s*["']?)([^"'\s]+)"""
    token_regex: str = r"""(bearer(?:[-_]?token)?["']?\s*[:=]\s*["']?|\bbearer\s+["']?)([^"'\s]+)"""

    http_rule = ProtocolRule("http", Severity.LOW, "http://", None)
    ftp_rule = ProtocolRule("ftp", Severity.MEDIUM, "ftp", None)
    telnet_rule = ProtocolRule("telnet", Severity.HIGH, "telnet", None)
    api_key_rule = SecretRule("api_key", Severity.HIGH, api_key_regex)
    secret_rule = SecretRule("secret", Severity.HIGH, secret_regex)
    token_rule = SecretRule("token", Severity.HIGH, token_regex)
    return [http_rule, ftp_rule, telnet_rule, api_key_rule, secret_rule, token_rule]