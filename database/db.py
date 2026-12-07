"""
REWS - Database Connection Manager
Thread-safe SQLite connection handling with WAL mode, busy timeouts, and transactions.
"""

import os
import sqlite3
import threading
from contextlib import contextmanager
from typing import Generator, Optional

DEFAULT_DB_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "rews.db"
)

_local = threading.local()


def get_db_path(configured_path: Optional[str] = None) -> str:
    """Resolve absolute path to SQLite database."""
    if configured_path:
        if os.path.isabs(configured_path):
            path = configured_path
        else:
            base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            path = os.path.abspath(os.path.join(base, configured_path))
    else:
        path = DEFAULT_DB_PATH
    os.makedirs(os.path.dirname(path), exist_ok=True)
    return path


def create_connection(db_path: str) -> sqlite3.Connection:
    """Create and configure a new SQLite connection with high-concurrency pragmas."""
    conn = sqlite3.connect(
        db_path,
        timeout=15.0,
        detect_types=sqlite3.PARSE_DECLTYPES | sqlite3.PARSE_COLNAMES,
        check_same_thread=False,
    )
    conn.row_factory = sqlite3.Row
    # Enable WAL mode for concurrent readers and writer
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


@contextmanager
def get_db(db_path: Optional[str] = None) -> Generator[sqlite3.Connection, None, None]:
    """Context manager providing an active SQLite database connection with transaction commit."""
    path = get_db_path(db_path)
    conn = create_connection(path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
