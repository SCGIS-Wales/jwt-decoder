"""Fixed identifiers shared across the package."""

from typing import Final

APP_NAME: Final = "jwtscope"

EXIT_OK: Final = 0
EXIT_BAD_TOKEN: Final = 1
EXIT_USAGE: Final = 2
EXIT_VERIFY_FAILED: Final = 3
EXIT_INPUT_ERROR: Final = 4
EXIT_NOT_ACTIVE: Final = 5
EXIT_INTERNAL: Final = 70
EXIT_INTERRUPTED: Final = 130
EXIT_BROKEN_PIPE: Final = 141

ENV_CONFIG_PATH: Final = "JWTSCOPE_CONFIG"
ENV_DEBUG: Final = "JWTSCOPE_DEBUG"
ENV_CACHE_DIR: Final = "JWTSCOPE_CACHE_DIR"
DEBUG_FLAG: Final = "--debug"
ISSUES_URL: Final = "https://github.com/SCGIS-Wales/jwt-decoder/issues"

COMMANDS: Final = ("decode", "verify", "decrypt", "encode", "mcp", "config", "completion")
ROOT_OPTIONS: Final = ("--help", "-h", "--version")
