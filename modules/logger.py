import logging
import yaml
from pathlib import Path
from logging.handlers import RotatingFileHandler
from modules.project_root import get_project_root


class log_manager:
    _instance = None

    LEVEL_MAP = {
        "DEBUG": logging.DEBUG,
        "INFO": logging.INFO,
        "WARNING": logging.WARNING,
        "ERROR": logging.ERROR,
        "CRITICAL": logging.CRITICAL,
    }

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(log_manager, cls).__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self):
        if self._initialized:
            return
        self._initialized = True

        self.root = get_project_root(__file__, fallback_parents=1)
        self.config_path = self.root / "configs" / "logs.conf"
        default_log_dir = self.root / "logs"

        self.settings = self._load_config()

        custom_dir = self.settings.get("log_directory")
        self.log_path = Path(str(custom_dir).strip()) if custom_dir else default_log_dir
        self.log_path.mkdir(parents=True, exist_ok=True)

        raw_level = str(self.settings.get("log_level") or "DEBUG").strip().upper()
        self.min_level = self.LEVEL_MAP.get(raw_level, logging.DEBUG)

        max_mb = self.settings.get("max_size_mb")
        self.max_bytes = int(float(max_mb) * 1024 * 1024) if max_mb else 5 * 1024 * 1024

        backups = self.settings.get("backup_count")
        self.backup_count = int(backups) if backups is not None and str(backups).strip() != "" else 2

        self.logger = logging.getLogger("NexusV")
        self.logger.setLevel(self.min_level)
        self.logger.propagate = False

        if not self.logger.handlers:
            self._setup_handlers()

    def _load_config(self) -> dict:
        if self.config_path.exists():
            try:
                with open(self.config_path, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f) or {}
                    return data.get("logging", {}) if isinstance(data, dict) else {}
            except Exception:
                pass
        return {}

    def _setup_handlers(self):
        formatter = logging.Formatter(
            "%(levelname)s : %(asctime)s : [%(module)s:%(lineno)d] : %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )

        levels = {
            "debug": logging.DEBUG,
            "info": logging.INFO,
            "warning": logging.WARNING,
            "error": logging.ERROR,
            "critical": logging.CRITICAL,
        }

        for name, level in levels.items():
            if level < self.min_level:
                continue
            log_file = self.log_path / f"{name}.log"
            handler = RotatingFileHandler(
                log_file,
                maxBytes=self.max_bytes,
                backupCount=self.backup_count,
                encoding="utf-8",
            )
            handler.setLevel(level)
            handler.setFormatter(formatter)
            handler.addFilter(lambda record, lvl=level: record.levelno == lvl)
            self.logger.addHandler(handler)

    def log_debug(self, msg: str):
        self.logger.debug(msg, stacklevel=2)

    def log_info(self, msg: str):
        self.logger.info(msg, stacklevel=2)

    def log_warning(self, msg: str):
        self.logger.warning(msg, stacklevel=2)

    def log_error(self, msg: str):
        self.logger.error(msg, stacklevel=2)

    def log_critical(self, msg: str):
        self.logger.critical(msg, stacklevel=2)
