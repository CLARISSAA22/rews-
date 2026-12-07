"""
REWS - Dummy Document Generator
Generates realistic non-sensitive test documents (text, CSV, synthetic images) with valid magic headers.
"""

import os
import random
import string
from typing import List


def generate_dummy_text(file_path: str, paragraphs: int = 5) -> None:
    """Generate plain text document with normal low entropy (~4.0 - 4.5)."""
    words = [
        "audit", "compliance", "quarterly", "statement", "system", "performance",
        "reliability", "configuration", "telemetry", "endpoint", "security", "database",
        "monitoring", "process", "analysis", "entropy", "detection", "log", "policy"
    ]
    lines = []
    for _ in range(paragraphs * 8):
        line = " ".join(random.choice(words) for _ in range(12)) + "."
        lines.append(line)
    content = "\n\n".join(lines).encode("utf-8")
    with open(file_path, "wb") as f:
        f.write(content)


def generate_dummy_csv(file_path: str, rows: int = 50) -> None:
    """Generate dummy CSV with tabular structure and low entropy."""
    header = "RecordID,EmployeeName,Department,Salary,Status\n"
    lines = [header]
    departments = ["Engineering", "Security", "Operations", "Finance", "Legal"]
    for i in range(1, rows + 1):
        name = "User_" + "".join(random.choices(string.ascii_uppercase, k=4))
        dept = random.choice(departments)
        salary = random.randint(45000, 150000)
        lines.append(f"{i},{name},{dept},{salary},Active\n")
    with open(file_path, "wb") as f:
        f.write("".join(lines).encode("utf-8"))


def generate_dummy_pdf(file_path: str) -> None:
    """Generate dummy PDF with valid %PDF header."""
    header = b"%PDF-1.4\n%REWS Dummy Test File\n"
    body = b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
    trailer = b"trailer\n<< /Root 1 0 R >>\n%%EOF\n"
    with open(file_path, "wb") as f:
        f.write(header + body + trailer)


def populate_dummy_directory(target_dir: str, file_count: int = 30) -> List[str]:
    """Create a diverse set of test files inside target_dir."""
    os.makedirs(target_dir, exist_ok=True)
    created = []
    for i in range(file_count):
        mod = i % 3
        if mod == 0:
            fname = f"document_memo_{i:03d}.txt"
            path = os.path.join(target_dir, fname)
            generate_dummy_text(path)
        elif mod == 1:
            fname = f"financial_records_{i:03d}.csv"
            path = os.path.join(target_dir, fname)
            generate_dummy_csv(path)
        else:
            fname = f"annual_report_{i:03d}.pdf"
            path = os.path.join(target_dir, fname)
            generate_dummy_pdf(path)
        created.append(path)
    return created
