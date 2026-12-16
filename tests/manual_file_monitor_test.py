
# # from pathlib import Path
# # from datetime import datetime
# # import time

# # # Project sandbox directory
# # sandbox_dir = Path("data/sandbox")

# # # Ensure the sandbox exists
# # sandbox_dir.mkdir(parents=True, exist_ok=True)

# # # Generate a unique filename
# # timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
# # test_file = sandbox_dir / f"rdrs_lifecycle_test_{timestamp}.txt"

# # # Create the file
# # test_file.write_text(
# #     "RDRS harmless file monitoring test - initial content.",
# #     encoding="utf-8"
# # )

# # print("Test file created:")
# # print(test_file.resolve())

# # # Wait for the file monitor
# # time.sleep(2)

# # # Modify the file
# # with test_file.open("a", encoding="utf-8") as file:
# #     file.write(
# #         "\nRDRS harmless file monitoring test - modified content."
# #     )

# # print("\nTest file modified successfully.")
# # print("File location:", test_file.resolve())

# from pathlib import Path
# from datetime import datetime
# import time

# sandbox = Path("data/sandbox")

# timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

# original = sandbox / f"rdrs_rename_test_{timestamp}.txt"
# renamed = sandbox / f"rdrs_rename_test_{timestamp}_renamed.txt"

# original.write_text(
#     "RDRS harmless rename detection test.",
#     encoding="utf-8"
# )

# print("Created:", original.resolve())

# time.sleep(2)

# original.rename(renamed)

# print("Renamed successfully.")
# print("New path:", renamed.resolve())

from pathlib import Path
from datetime import datetime
import time

sandbox = Path("data/sandbox")

timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
test_file = sandbox / f"rdrs_delete_test_{timestamp}.txt"

# Create a harmless test file
test_file.write_text(
    "RDRS harmless file deletion detection test.",
    encoding="utf-8"
)

print("Created:", test_file.resolve())

# Allow the monitor to detect creation
time.sleep(2)

# Delete only the file created by this test
test_file.unlink()

print("Deleted successfully:", test_file.name)
print("File still exists:", test_file.exists())
