
from pathlib import Path
from uuid import uuid4

sandbox = Path("data/sandbox")

sandbox.mkdir(parents=True, exist_ok=True)

test_file = sandbox / f"rdrs_evidence_test_{uuid4().hex[:8]}.txt"

test_file.write_text(
    "Harmless RDRS evidence collection test.\n",
    encoding="utf-8"
)

print("Created test file:", test_file)
print("Original files were not modified.")
