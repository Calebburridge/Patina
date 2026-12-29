"""Errors that reach the user. Each message says what happened, where, and what to try."""


class PatinaError(Exception):
    kind = "error"

    def __init__(self, message: str, hint: str = ""):
        super().__init__(message)
        self.message = message
        self.hint = hint

    def __str__(self) -> str:
        return f"{self.message} {self.hint}".strip()


class ConnectError(PatinaError):
    kind = "connect"


class AuthError(PatinaError):
    kind = "auth"


class HostKeyError(PatinaError):
    kind = "host_key"


class AlgorithmError(PatinaError):
    kind = "algorithm"


class DeviceTimeout(PatinaError):
    kind = "timeout"


class SessionLost(PatinaError):
    kind = "disconnect"


class CaptureError(PatinaError):
    """The device answered, but the text is not a complete config."""

    kind = "capture"


class CommandError(PatinaError):
    kind = "cli"


class PolicyError(PatinaError):
    """Patina refused, for example because Telnet is not allowed for this device."""

    kind = "policy"
