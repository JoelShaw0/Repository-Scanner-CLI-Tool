import logging, os

class Logger():
    def __init__(self, output_file: str) -> None:
        if output_file:
            self.log_name = f"{output_file}.txt"
        else:
            self.log_name = "logger.txt"
    
        if os.path.exists(self.log_name):
            os.remove(self.log_name)
    
        self.logger = logging.getLogger(__name__)
        logging.basicConfig(filename=self.log_name, format='%(asctime)s %(levelname)s: %(message)s', encoding='utf-8', level=logging.INFO)

    def log_info(self, log_message: str) -> None:
        self.logger.info(log_message)

    def log_critical(self, log_message: str) -> None:
        self.logger.critical(log_message)