from pathlib import Path
import os, logging

class FileDiscovery():
    def __init__(self, allowed_file_extentions: set[str] | None = None, ignored_directories: set[str] | None = None) -> None:
        if allowed_file_extentions is None:
            self.allowed_file_extentions = {".env", ".yml", ".yaml", ".json", ".conf", ".config", ".log"}
        else:
            self.allowed_file_extentions = allowed_file_extentions

        if ignored_directories is None:
            self.ignored_directories = {".git", ".venv", "venv", "__pycache__"}
        else:
            self.ignored_directories = ignored_directories

    def resolve_files_for_search(self, target_directory: Path, output_file_dest: Path | None = None) -> list[Path]:
        allowed_files = []
        if output_file_dest is not None:
            full_output_file_dest = Path.resolve(output_file_dest)
        if not target_directory.is_dir():
            raise NotADirectoryError(f"Target directory: {target_directory} is not a directory or doesn't exist. Please provide a correctly formatted directory.")
        for root, dirs, files in Path.walk(target_directory):
            if root.name in self.ignored_directories:
                logging.info(f"Removing {root.name} directory from search files. It is an ignored directory for this scan.")
                dirs.clear()
                continue
            for file in files:
                if output_file_dest is not None and Path.resolve(root / file) == full_output_file_dest:
                    logging.info(f"Removing {file} from search files. It is the output file for the JSON/CSV report.")
                    continue
                split_file = os.path.splitext(file)
                if len(split_file) == 2 and (split_file[1].lower() in self.allowed_file_extentions) or (split_file[0].lower() in self.allowed_file_extentions):
                    logging.info(f"Adding {file} to Scan")
                    allowed_files.append(Path.resolve(root / file))
        return sorted(allowed_files)
