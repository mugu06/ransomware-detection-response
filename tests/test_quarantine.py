
from pathlib import Path

from app.detectors.file_monitor import (
    quarantine_file,
    QUARANTINE_DIR
)


def test_quarantine_file():

    sandbox = Path("data/sandbox").resolve()
    sandbox.mkdir(parents=True, exist_ok=True)

    test_file = sandbox / "YOUR_TEST_FILE.txt"

    # Create a harmless test file.
    test_file.write_text(
        "This is a safe RDRS quarantine test.",
        encoding="utf-8"
    )

    # Copy the file into quarantine.
    result = quarantine_file(test_file)

    # Find the copied file.
    copied_files = list(
        QUARANTINE_DIR.glob("YOUR_TEST_FILE_*")
    )

    # Verify all three conditions.
    assert result is True
    assert test_file.exists()
    assert len(copied_files) > 0

    print("Quarantine successful:", result)
    print("Original file exists:", test_file.exists())
    print("Copy exists:", len(copied_files) > 0)
