# import shutil
# from pathlib import Path

# def quarantine_file(file_path):

#     quarantine_dir = Path(
#         "data/quarantine"
#     )

#     quarantine_dir.mkdir(
#         exist_ok=True
#     )

#     source = Path(file_path)

#     if source.exists():

#         destination = (
#             quarantine_dir
#             / source.name
#         )

#         shutil.copy2(
#             source,
#             destination
#         )

#         logger.warning(
#             f"Quarantined: {source}"
#         )