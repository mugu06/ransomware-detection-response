import math
from collections import Counter

def calculate_entropy(data):
    if not data:
        return 0

    counts = Counter(data)
    length = len(data)

    entropy = 0

    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)

    return entropy

def file_entropy(file_path):

    try:

        with open(
            file_path,
            "rb"
        ) as file:

            data = file.read(65536)

        return calculate_entropy(data)

    except Exception:

        return 0
