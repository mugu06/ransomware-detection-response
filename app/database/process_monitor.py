import psutil

def get_processes():

    processes = []

    for process in psutil.process_iter(
        ['pid', 'name']
    ):

        try:

            processes.append(
                process.info
            )

        except Exception:
            pass

    return processes
