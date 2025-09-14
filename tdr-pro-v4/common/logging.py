from __future__ import annotations
import logging
from python_json_logger import jsonlogger

def configure_logging(level: str = "INFO") -> None:
    root = logging.getLogger()
    root.handlers.clear()
    h = logging.StreamHandler()
    fmt = jsonlogger.JsonFormatter('%(asctime)s %(levelname)s %(name)s %(message)s')
    h.setFormatter(fmt)
    root.addHandler(h)
    root.setLevel(level.upper())

configure_logging()
