import os


for i in range(1,10):
    with open(
        f"data/sandbox/random.bin{i}",
        "wb"
    ) as file:
        file.write(
            os.urandom(50000)
    )