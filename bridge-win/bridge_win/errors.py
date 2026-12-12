"""Structured error definitions for the bridge_win application."""

from __future__ import annotations

from typing import TypedDict


class ErrorSpec(TypedDict):
    status: int
    message: str
    audit_event: str | None


class BridgeError(Exception):
    """Bridge error carrying a status code, stable error code, and audit metadata."""

    status: int
    code: str
    message: str
    retry_after_sec: int | None
    audit_event: str | None

    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        retry_after_sec: int | None = None,
        audit_event: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.retry_after_sec = retry_after_sec
        self.audit_event = audit_event

    def to_dict(self) -> dict[str, dict[str, str | int | None]]:
        return {
            "error": {
                "code": self.code,
                "message": self.message,
                "retry_after_sec": self.retry_after_sec,
            }
        }


ERROR_SPECS: dict[str, ErrorSpec] = {
    "INVALID_REQUEST": {
        "status": 400,
        "message": "Invalid request.",
        "audit_event": None,
    },
    "INVALID_PATH": {
        "status": 400,
        "message": "Path is outside the allowed sandbox.",
        "audit_event": "SANDBOX_VIOLATION",
    },
    "UNAUTHORIZED": {
        "status": 401,
        "message": "Authentication required.",
        "audit_event": "AUTH_REJECT",
    },
    "TOKEN_EXPIRED": {
        "status": 401,
        "message": "Authentication token has expired.",
        "audit_event": "AUTH_REJECT",
    },
    "TOKEN_REVOKED": {
        "status": 401,
        "message": "Authentication token has been revoked.",
        "audit_event": "AUTH_REJECT",
    },
    "SUBNET_FORBIDDEN": {
        "status": 403,
        "message": "Request source subnet is not allowed.",
        "audit_event": "AUTH_REJECT",
    },
    "PAIRING_DISABLED": {
        "status": 403,
        "message": "Pairing is disabled.",
        "audit_event": "PAIR_FAIL",
    },
    "PAIRING_CODE_INVALID": {
        "status": 403,
        "message": "Pairing code is invalid.",
        "audit_event": "PAIR_FAIL",
    },
    "EXTENSION_NOT_ALLOWED": {
        "status": 403,
        "message": "File extension is not allowed.",
        "audit_event": "SANDBOX_VIOLATION",
    },
    "SANDBOX_VIOLATION": {
        "status": 403,
        "message": "Sandbox policy violation.",
        "audit_event": "SANDBOX_VIOLATION",
    },
    "FILE_NOT_FOUND": {
        "status": 404,
        "message": "File not found.",
        "audit_event": None,
    },
    "FILE_TOO_LARGE": {
        "status": 413,
        "message": "File exceeds the allowed size limit.",
        "audit_event": "QUOTA_EXCEEDED",
    },
    "CHECKSUM_MISMATCH": {
        "status": 422,
        "message": "File checksum does not match.",
        "audit_event": "CHECKSUM_MISMATCH",
    },
    "FILE_LOCKED": {
        "status": 423,
        "message": "File is locked.",
        "audit_event": None,
    },
    "PAIRING_LOCKED": {
        "status": 429,
        "message": "Pairing is temporarily locked due to repeated failures.",
        "audit_event": "PAIR_LOCKOUT",
    },
    "CONCURRENCY_LIMIT": {
        "status": 429,
        "message": "Concurrency limit exceeded.",
        "audit_event": None,
    },
    "SERVICE_PAUSED": {
        "status": 503,
        "message": "Service is paused.",
        "audit_event": None,
    },
    "INSUFFICIENT_STORAGE": {
        "status": 507,
        "message": "Insufficient storage available.",
        "audit_event": "QUOTA_EXCEEDED",
    },
    "INTERNAL_ERROR": {
        "status": 500,
        "message": "Internal server error.",
        "audit_event": None,
    },
}


def make_error(
    code: str,
    message: str | None = None,
    retry_after_sec: int | None = None,
    audit_event: str | None = None,
) -> BridgeError:
    """Create a BridgeError from a stable error code."""

    spec = ERROR_SPECS.get(code)
    if spec is None:
        spec = ERROR_SPECS["INTERNAL_ERROR"]
        effective_code = "INTERNAL_ERROR"
    else:
        effective_code = code

    effective_message = message if message is not None else spec["message"]
    effective_audit_event = audit_event if audit_event is not None else spec["audit_event"]

    return BridgeError(
        status=spec["status"],
        code=effective_code,
        message=effective_message,
        retry_after_sec=retry_after_sec,
        audit_event=effective_audit_event,
    )
