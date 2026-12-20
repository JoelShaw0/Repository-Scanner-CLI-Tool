import logging, os

def instantiate_logger(output_file: str):
    log_name: str = ""
    
    if output_file:
        log_name = f"{output_file}.log"
    else:
        log_name = "logger.log"

    if os.path.exists(log_name):
        os.remove(log_name)

    logger = logging.getLogger(__name__)
    logging.basicConfig(filename=log_name, encoding='utf-8', level=logging.INFO)
    return logger