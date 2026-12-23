import logging
from datetime import datetime
from pathlib import Path

# Create configuration setup using python logging module
def log_setup(name: str = "logger") -> Path:
    current_date_time: str = datetime.today().strftime('%Y-%m-%d_%H.%M.%S')
    log_file_path: Path = Path.cwd().resolve() / Path("logs")
    log_file_path.mkdir(parents=True, exist_ok=True)
    log_name: Path = Path(f"{current_date_time}_{name}.txt")

    logging.basicConfig(filename=log_file_path / log_name, format='%(module)s %(asctime)s %(levelname)s: %(message)s', encoding='utf-8', filemode='w', level=logging.DEBUG)
    return log_file_path / log_name