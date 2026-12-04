"""Activity log: every important action is appended to logs/sanitizer.log."""
import logging
import os

from .config import LOG_DIR


def get_logger():
    log = logging.getLogger("sanitizer")
    if not log.handlers:
        log.setLevel(logging.INFO)
        try:
            os.makedirs(LOG_DIR, exist_ok=True)
            h = logging.FileHandler(os.path.join(LOG_DIR, "sanitizer.log"), encoding="utf-8")
            h.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
            log.addHandler(h)
        except OSError:
            log.addHandler(logging.NullHandler())
    return log
