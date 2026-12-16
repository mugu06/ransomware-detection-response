
import math
from collections import Counter
from pathlib import Path


def calculate_entropy(data):
    """
    Calculate Shannon entropy for bytes.

    Returns a value between 0 and 8:
    - 0: completely predictable data
    - 8: highly random data
    """

    if not data:
        return 0.0

    counts = Counter(data)
    data_length = len(data)

    entropy = 0.0

    for count in counts.values():
        probability = count / data_length
        entropy -= probability * math.log2(probability)

    return round(entropy, 4)


def file_entropy(file_path):
    """
    Calculate entropy using up to the first 1 MB of a file.

    This function only reads the file.
    It never modifies or deletes it.
    """

    try:
        path = Path(file_path)

        if not path.is_file():
            return 0.0

        with path.open("rb") as file:
            data = file.read(1024 * 1024)

        return calculate_entropy(data)

    except (OSError, PermissionError) as error:
        print(f"Could not calculate file entropy for {file_path}: {error}")
        return 0.0

    except Exception as error:
        print(f"Unexpected entropy calculation error: {error}")
        return 0.0
