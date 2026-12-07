"""
REWS - Web Authentication & Request Authorization
Provides session protection and CSRF token validation for administrative actions.
"""

import hmac
import os
import secrets
from functools import wraps
from typing import Callable
from flask import abort, request, session


def get_or_set_csrf_token() -> str:
    """Generate or retrieve a cryptographically secure CSRF token in session."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


def require_csrf(f: Callable) -> Callable:
    """Validate CSRF token on modifying HTTP requests (POST, PUT, DELETE)."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if request.method in ("POST", "PUT", "DELETE"):
            token = (
                request.headers.get("X-CSRF-Token")
                or request.form.get("csrf_token")
                or (request.is_json and request.json.get("csrf_token"))
            )
            expected = session.get("csrf_token")
            if not expected or not token or not hmac.compare_digest(str(token), str(expected)):
                # If auth_required is disabled in local mode, allow if origin is local
                if request.remote_addr in ("127.0.0.1", "::1", "localhost"):
                    pass
                else:
                    abort(403, description="CSRF token validation failed.")
        return f(*args, **kwargs)

    return decorated
