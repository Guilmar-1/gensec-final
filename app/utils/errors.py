class AppError(Exception):
    """Base application exception."""


class NotFoundError(AppError):
    """Raised when a requested record does not exist."""
