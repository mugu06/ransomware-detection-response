import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from app.core.entropy import calculate_entropy
from app.core.entropy import calculate_entropy

# ========================================

text = b"hello hello hello hello"

entropy = calculate_entropy(text)

print(f"Entropy: {entropy}")
# ======================================
import os

random_data = os.urandom(50000)

entropy = calculate_entropy(random_data)

print(f"Random Entropy: {entropy}")