

import logging
from pathlib import Path


def setup_logger():
    logger = logging.getLogger("HashCracker")
    logger.setLevel(logging.INFO)

    if not logger.handlers:
        log_file = Path(__file__).resolve().parent / "audit.log"

        file_handler = logging.FileHandler(
            log_file,
            encoding="utf-8"
        )

        formatter = logging.Formatter(
            "%(asctime)s - %(levelname)s - %(message)s"
        )

        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    return logger


def log_event(message):
    logger = setup_logger()
    logger.info(message)


def log_error(message):
    logger = setup_logger()
    logger.error(message)

def test_error_logging():
    log_error("TEST ERROR: Database connection failed")

if __name__ == "__main__":
    log_event("Audit logging system started")
    print("Audit logging is working!")

