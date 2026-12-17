
from pathlib import Path
import os
import math
from collections import Counter
from datetime import datetime
import sys

# Add the project root to Python's import path
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

# RDRS monitored folder
SANDBOX = Path("data/sandbox")
SANDBOX.mkdir(parents=True, exist_ok=True)

# Generate a unique test filename
timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
test_file = SANDBOX / f"critical_entropy_test_{timestamp}.bin"

# Generate 50 KB of harmless random data
random_data = os.urandom(50 * 1024)

# Write the test data
test_file.write_bytes(random_data)

# Calculate Shannon entropy
counts = Counter(random_data)
total = len(random_data)

entropy = -sum(
    (count / total) * math.log2(count / total)
    for count in counts.values()
)

print("\n========== RDRS ENTROPY TEST ==========")
print(f"Test file: {test_file}")
print(f"File size: {total} bytes")
print(f"Entropy: {entropy:.4f} bits per byte")

if entropy >= 7.0:
    print("Result: HIGH ENTROPY DETECTED")
else:
    print("Result: Normal entropy range")

print("=======================================")


from pathlib import Path
from datetime import datetime

# RDRS monitored sandbox
SANDBOX = Path("data/sandbox")
SANDBOX.mkdir(parents=True, exist_ok=True)

tag = datetime.now().strftime("%Y%m%d_%H%M%S")

print("\n========== RDRS CRITICAL TEST ==========")

# Step 1: Create and modify three harmless text files
for i in range(1, 4):
    file_path = SANDBOX / f"critical_modify_{tag}_{i}.txt"

    file_path.write_text(
        "Safe RDRS critical demonstration file.\n",
        encoding="utf-8"
    )

    file_path.write_text(
        "Safe RDRS critical demonstration file.\n"
        "Simulated file modification detected.\n",
        encoding="utf-8"
    )

    print(f"Modified: {file_path.name}")

# Step 2: Create and rename two additional harmless files
for letter in ("A", "B"):
    source = SANDBOX / f"critical_source_{tag}_{letter}.txt"
    destination = SANDBOX / f"critical_renamed_{tag}_{letter}.txt"

    source.write_text(
        "Harmless RDRS file rename demonstration.\n",
        encoding="utf-8"
    )

    source.rename(destination)

    print(f"Renamed: {source.name} -> {destination.name}")

print("\nCRITICAL test activity generated.")
print("All files contain harmless text.")
print("========================================")


def create_demo_warning_incident():
    """Create one clearly labelled WARNING incident for dashboard demo."""
    import json

    from app.database.db import SessionLocal
    from app.database.models import Incident, Alert

    db = SessionLocal()

    try:
        now = datetime.now().isoformat(timespec="seconds")

        incident = Incident(
            timestamp=now,
            level="WARNING",
            score=40,
            modifications=3,
            renames=2,
            description=(
                "DEMO ONLY: Suspicious file modification and rename "
                "activity detected during a harmless RDRS test. "
                "No ransomware was executed."
            ),
            evidence_files=json.dumps([]),
            suspect_process_id=None,
            status="OPEN"
        )

        db.add(incident)
        db.flush()

        alert = Alert(
            timestamp=now,
            level="WARNING",
            score=40,
            message=(
                "DEMO ONLY: Harmless file modification and rename "
                "activity detected. No ransomware was executed."
            ),
            status="OPEN",
            incident_id=incident.id
        )

        db.add(alert)
        db.commit()

        print("\n========== RDRS DEMO INCIDENT ==========")
        print(f"Incident ID: {incident.id}")
        print(f"Alert linked: Yes")
        print("Severity: WARNING")
        print("Score: 40")
        print("Status: OPEN")
        print("========================================")

        return incident.id

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()
if __name__ == "__main__":
    create_demo_warning_incident()