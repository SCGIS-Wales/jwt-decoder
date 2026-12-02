"""Exception types. Each carries the process exit code it maps to."""

from jwtscope.constants import (
    EXIT_BAD_TOKEN,
    EXIT_BROKEN_PIPE,
    EXIT_INPUT_ERROR,
    EXIT_NOT_ACTIVE,
    EXIT_VERIFY_FAILED,
)


class JwtScopeError(Exception):
    """Base class for every error this package reports to the user."""

    exit_code: int = EXIT_INPUT_ERROR


class TokenFormatError(JwtScopeError):
    """The input is not a decodable token."""

    exit_code = EXIT_BAD_TOKEN


class VerificationError(JwtScopeError):
    """The token was decoded but failed verification.

    ``check`` names the check that failed: ``signature`` or a claim such as ``exp``.
    """

    exit_code = EXIT_VERIFY_FAILED

    def __init__(self, message: str, *, check: str = "signature") -> None:
        super().__init__(message)
        self.check = check


class DecryptionError(JwtScopeError):
    """An encrypted token could not be decrypted with the supplied keys."""

    exit_code = EXIT_VERIFY_FAILED


class KeyMaterialError(JwtScopeError):
    """A key, secret or key set could not be loaded or used."""


class FetchError(JwtScopeError):
    """A discovery document or key set could not be fetched, or is not what it should be."""


class ConfigError(JwtScopeError):
    """The configuration is missing, malformed or invalid."""


class TokenInputError(JwtScopeError):
    """No token could be read from the selected source."""


class NotActiveError(JwtScopeError):
    """The token is expired or not yet valid and ``--require-active`` was given."""

    exit_code = EXIT_NOT_ACTIVE


class OutputClosedError(JwtScopeError):
    """Standard output was closed by its reader, for example ``jwtd ... | head -1``."""

    exit_code = EXIT_BROKEN_PIPE
