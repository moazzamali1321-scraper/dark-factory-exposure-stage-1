"""The error every refusal is raised as, and shorthands for the spec's codes."""
from __future__ import annotations


class ApiError(Exception):
    """A refusal: an HTTP status, an error code and a message (spec §4)."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message

    def body(self) -> dict:
        """The JSON body of the refusal."""
        return {"error": {"code": self.code, "message": self.message}}


def invalid(message: str) -> ApiError:
    """422 validation_failed."""
    return ApiError(422, "validation_failed", message)


def not_found(message: str = "not found") -> ApiError:
    """404 not_found."""
    return ApiError(404, "not_found", message)


def conflict(code: str, message: str) -> ApiError:
    """A 409 with `code`."""
    return ApiError(409, code, message)
