"""
REWS - Unit Tests: Shannon Entropy & File Signature Analysis
Tests Shannon formula, bounded sampling, delta calculation, and NFR-4 performance.
"""

import math
import os
import random
import tempfile
import time
import pytest

from rews.core.entropy_analyzer import (
    EntropyAnalyzer,
    calculate_shannon_entropy,
    identify_magic_header,
)


def test_shannon_entropy_known_values():
    # 1. Zero entropy for homogenous bytes
    zero_bytes = b"A" * 1024
    assert calculate_shannon_entropy(zero_bytes) == 0.0

    # 2. Maximum entropy (8.0 bits/byte) for uniform 256-byte distribution
    uniform_bytes = bytes(range(256)) * 16
    assert abs(calculate_shannon_entropy(uniform_bytes) - 8.0) < 0.0001

    # 3. Empty data
    assert calculate_shannon_entropy(b"") == 0.0

    # 4. Standard text
    text_bytes = b"The quick brown fox jumps over the lazy dog. Cybersecurity early warning system."
    ent = calculate_shannon_entropy(text_bytes)
    assert 3.5 <= ent <= 5.0


def test_entropy_delta_and_suspicion():
    analyzer = EntropyAnalyzer(high_threshold=7.5, min_delta=2.0)

    with tempfile.TemporaryDirectory() as tmp:
        fpath = os.path.join(tmp, "test_doc.txt")
        # Write normal text
        with open(fpath, "wb") as f:
            f.write(b"Hello world normal plaintext document.\n" * 50)

        # Baseline analysis
        res1 = analyzer.analyze_file(fpath)
        assert res1["entropy_state"] == "initial"
        assert res1["entropy"] < 6.0
        assert not res1["is_suspicious_entropy"]

        # Encrypt with high entropy random bytes
        with open(fpath, "wb") as f:
            f.write(os.urandom(2048))

        # Comparative analysis
        res2 = analyzer.analyze_file(fpath, prior_entropy=res1["entropy"])
        assert res2["entropy_state"] == "comparative"
        assert res2["entropy"] >= 7.5
        assert res2["entropy_delta"] >= 2.0
        assert res2["is_suspicious_entropy"] is True


def test_magic_number_detection():
    pdf_bytes = b"%PDF-1.4 header content"
    assert identify_magic_header(pdf_bytes) == "pdf"

    zip_bytes = b"PK\x03\x04 archive content"
    assert identify_magic_header(zip_bytes) == "zip_docx_xlsx"

    png_bytes = b"\x89PNG\r\n\x1a\n image content"
    assert identify_magic_header(png_bytes) == "png"


def test_nfr4_entropy_performance():
    """NFR-4: Entropy calculation for a 4 KB sample shall take less than 1 ms on average."""
    sample_4kb = os.urandom(4096)
    iterations = 500

    start = time.perf_counter()
    for _ in range(iterations):
        calculate_shannon_entropy(sample_4kb)
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    avg_latency_ms = elapsed_ms / iterations

    print(f"\nAverage 4KB entropy calculation latency: {avg_latency_ms:.4f} ms")
    assert avg_latency_ms < 1.0, f"Failed NFR-4: average latency {avg_latency_ms:.4f}ms exceeds 1.0ms"
