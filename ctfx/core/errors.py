"""Errors that the CLI reports as a short message rather than a traceback."""


class CtfxError(Exception):
    exit_code = 1


class ConfigError(CtfxError):
    exit_code = 2


class DatabaseError(CtfxError):
    exit_code = 3


class NotFoundError(CtfxError):
    exit_code = 4


class InputError(CtfxError):
    """The challenge input is missing, malformed or over a limit."""

    exit_code = 5


class ExecutionError(CtfxError):
    """A tool could not be started for this input."""

    exit_code = 6


class NotApprovedError(CtfxError):
    """The permissions, or the user, said no."""

    exit_code = 7
