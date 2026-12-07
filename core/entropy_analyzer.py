"""
REWS - Shannon Entropy Analyzer & File Signature Inspector
Computes exact Shannon entropy (0 to 8 bits/byte) with bounded sampling and delta tracking.
"""

import math
import os
import time
from typing import Dict, Optional, Tuple

KNOWN_MAGIC_SIGNATURES: Dict[str, bytes] = {
    "pdf": b"%PDF",
    "zip_docx_xlsx": b"PK\x03\x04",
    "png": b"\x89PNG\r\n\x1a\n",
    "jpeg": b"\xff\xd8\xff",
    "gif": b"GIF8",
    "elf": b"\x7fELF",
    "gzip": b"\x1f\x8b",
    "sqlite": b"SQLite format 3\x00",
}

COMPRESSED_EXTENSIONS = {
    ".zip",
    ".gz",
    ".tar.gz",
    ".tgz",
    ".bz2",
    ".xz",
    ".7z",
    ".jpg",
    ".jpeg",
    ".png",
    ".mp4",
    ".mkv",
    ".avi",
    ".docx",
    ".xlsx",
    ".pptx",
}


def calculate_shannon_entropy(data: bytes) -> float:
    """
    Compute Shannon entropy H = -sum(p_i * log2(p_i)) over byte distribution.
    Returns a float in [0.0, 8.0].
    """
    if not data:
        return 0.0

    length = len(data)
    # Count frequencies of each byte 0..255
    freqs = [0] * 256
    for b in data:
        freqs[b] += 1

    entropy = 0.0
    for count in freqs:
        if count > 0:
            p = count / length
            entropy -= p * math.log2(p)

    return min(8.0, max(0.0, entropy))


def identify_magic_header(data: bytes) -> str:
    """Check if the byte buffer matches any known format magic header."""
    if not data:
        return "empty"

    for name, sig in KNOWN_MAGIC_SIGNATURES.items():
        if data.startswith(sig):
            return name

    # Check for text or generic binary
    try:
        data.decode("utf-8")
        return "plain_text"
    except UnicodeDecodeError:
        return "raw_binary"


class EntropyAnalyzer:
    """Handles bounded file sampling, entropy calculation, and signature verification."""

    def __init__(
        self,
        sample_bytes: int = 4096,
        high_threshold: float = 7.5,
        min_delta: float = 2.0,
        max_file_size_mb: int = 50,
    ):
        self.sample_bytes = sample_bytes
        self.high_threshold = high_threshold
        self.min_delta = min_delta
        self.max_file_size = max_file_size_mb * 1024 * 1024

    def read_file_sample(self, file_path: str) -> Tuple[Optional[bytes], int, float]:
        """
        Read bounded sample (first 4KB, plus last 4KB if large).
        Returns (sample_bytes, file_size, last_modified).
        """
        try:
            stat = os.stat(file_path)
            file_size = stat.st_size
            mtime = stat.st_mtime

            if file_size == 0:
                return b"", 0, mtime

            if file_size > self.max_file_size:
                # Bounded sample for large files
                with open(file_path, "rb") as f:
                    head = f.read(self.sample_bytes)
                return head, file_size, mtime

            with open(file_path, "rb") as f:
                if file_size <= self.sample_bytes * 2:
                    data = f.read()
                else:
                    head = f.read(self.sample_bytes)
                    f.seek(file_size - self.sample_bytes)
                    tail = f.read(self.sample_bytes)
                    data = head + tail
            return data, file_size, mtime

        except (OSError, IOError):
            return None, 0, 0.0

    def analyze_file(
        self,
        file_path: str,
        prior_entropy: Optional[float] = None,
        prior_magic: Optional[str] = None,
    ) -> Dict[str, any]:
        """
        Analyze file for entropy, delta from prior state, and magic header change.
        """
        start_time = time.perf_counter()
        sample, size, mtime = self.read_file_sample(file_path)
        read_latency_ms = (time.perf_counter() - start_time) * 1000.0

        if sample is None:
            return {
                "file_path": file_path,
                "status": "inaccessible_or_deleted",
                "entropy": None,
                "entropy_delta": None,
                "entropy_state": "unavailable",
                "magic_header": None,
                "magic_changed": False,
                "is_suspicious_entropy": False,
                "latency_ms": read_latency_ms,
                "file_size": 0,
            }

        calc_start = time.perf_counter()
        current_entropy = calculate_shannon_entropy(sample)
        entropy_latency_ms = (time.perf_counter() - calc_start) * 1000.0

        current_magic = identify_magic_header(sample)

        # Delta calculation
        entropy_state = "initial"
        entropy_delta = None
        magic_changed = False
        is_suspicious = False

        ext = os.path.splitext(file_path)[1].lower()
        is_naturally_compressed = ext in COMPRESSED_EXTENSIONS

        if prior_entropy is not None:
            entropy_state = "comparative"
            entropy_delta = round(current_entropy - prior_entropy, 4)

            # Check magic number loss (FR-16)
            if prior_magic and prior_magic != "raw_binary" and prior_magic != "empty":
                if current_magic != prior_magic:
                    magic_changed = True

            # Suspicious entropy logic (FR-10, FR-9)
            if is_naturally_compressed:
                # For already-compressed files, require significant delta OR magic loss
                if entropy_delta >= self.min_delta or magic_changed:
                    is_suspicious = True
            else:
                # Standard file: high entropy AND delta >= min_delta
                if current_entropy >= self.high_threshold and entropy_delta >= self.min_delta:
                    is_suspicious = True
        else:
            # Initial measurement - no delta available
            if not is_naturally_compressed and current_entropy >= self.high_threshold:
                # If an uncompressed text or code file starts at > 7.5, flag candidate
                is_suspicious = False  # Need behavioral correlation per SRS rules

        return {
            "file_path": file_path,
            "status": "analyzed",
            "entropy": round(current_entropy, 4),
            "entropy_delta": entropy_delta,
            "entropy_state": entropy_state,
            "magic_header": current_magic,
            "magic_changed": magic_changed,
            "is_suspicious_entropy": is_suspicious,
            "latency_ms": round(read_latency_ms + entropy_latency_ms, 3),
            "file_size": size,
            "last_modified": mtime,
            "is_naturally_compressed": is_naturally_compressed,
        }
