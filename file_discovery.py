from pathlib import Path
import os, logging

class FileDiscovery():
    def __init__(self, allowed_file_extentions: set[str] | None = None, ignored_directories: set[str] | None = None) -> None:
        if allowed_file_extentions is None:
            self.allowed_file_extentions = {".env", ".yml", ".yaml", ".json", ".conf", ".config", ".log"}
        else:
            self.allowed_file_extentions = allowed_file_extentions

        if ignored_directories is None:
            self.ignored_directories = {".git", ".venv", "__pycache__"}
        else:
            self.ignored_directories = ignored_directories

    def resolve_files_for_search(self, target_directory: Path, output_file_dest: Path | None = None) -> list[str]:
        allowed_files = []
        if not target_directory.is_dir():
            raise Exception(f"Target directory: {target_directory} is not a directory. Please provide a correctly formatted directory.")
        for root, dirs, files in Path.walk(target_directory):
            if root.name in self.ignored_directories:
                logging.info(f"Removing {root.name} directory from search files. It is in the ignored directories list")
                dirs.clear()
                continue
            for file in files:
                split_file = os.path.splitext(file)
                if len(split_file) == 2 and (split_file[1].lower() in self.allowed_file_extentions) or (split_file[0].lower() in self.allowed_file_extentions):
                    print(f"Allowed File {file}")
                    allowed_files.append(str(root / file))
        print(sorted(allowed_files))
        return sorted(allowed_files)
