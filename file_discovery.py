from pathlib import Path
import os

class FileDiscovery():
    def __init__(self, allowed_file_extentions: set[str] | None = None, ignored_directories: set[str] | None = None) -> None:
        if allowed_file_extentions is None:
            self.allowed_file_extentions = {".env", ".yml", ".yaml", ".json", ".config", ".log"}
        else:
            self.allowed_file_extentions = allowed_file_extentions

        if ignored_directories is None:
            self.ignored_directories = {".git", "venv", "__pycache__"}
        else:
            self.ignored_directories = ignored_directories

    def resolve_files_for_search(self, target_directory: Path) -> list[str]:
        allowed_files = []
        if not target_directory.is_dir():
            raise Exception(f"Target directory: {target_directory} is not a directory. Please provide a correctly formatted directory.")
        for root, dirs, files in Path.walk(target_directory):
            #print(f"Current Folder: {root.name}")
            #print(f"Direcories: {dir}")
            if root.name in self.ignored_directories:
                print(f"clearing the {root.name} directory")
                dirs.clear()
            for file in files:
                #print(f"File: {file}")
                split_file = os.path.splitext(file)
                #print(f"Split_File 1: {split_file[1]}")
                if len(split_file) == 2 and (split_file[1].lower() in self.allowed_file_extentions):
                    print(f"Allowed File {file}")
                    allowed_files.append(root / file)
        print(sorted(allowed_files))
        return sorted(allowed_files)
