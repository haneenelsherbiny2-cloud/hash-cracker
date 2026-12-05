
import time
import multiprocessing as mp

from core.brute_force_engine import (
    generate_candidates,
    calculate_hash
)


_STOP_EVENT = None


def worker_initializer(stop_event):
    global _STOP_EVENT
    _STOP_EVENT = stop_event


def split_candidates(candidates, chunk_size):
    """
    Generate small chunks without loading all candidates into memory.
    """
    if chunk_size < 1:
        raise ValueError("Chunk size must be positive")

    chunk = []

    for candidate in candidates:
        chunk.append(candidate)

        if len(chunk) >= chunk_size:
            yield chunk
            chunk = []

    if chunk:
        yield chunk


def parallel_worker(task):
    """
    Process one chunk of candidates.
    """
    candidates, target_hash, algorithm = task

    attempts = 0

    for index, candidate in enumerate(candidates):

        # Check stop signal every 64 candidates
        if index % 64 == 0 and _STOP_EVENT.is_set():
            break

        candidate_hash = calculate_hash(
            candidate,
            algorithm
        )

        attempts += 1

        if candidate_hash.lower() == target_hash.lower():

            _STOP_EVENT.set()

            return {
                "status": "Found",
                "attempts": attempts,
                "recovered_value": candidate
            }

    return {
        "status": (
            "Stopped" if _STOP_EVENT.is_set()
            else "Not Found"
        ),
        "attempts": attempts,
        "recovered_value": None
    }


def workers(
    target_hash,
    algorithm,
    settings,
    num_workers=4,
    timeout=None
):

    start_time = time.perf_counter()

    attempts = 0
    recovered_value = None
    status = "Not Found"
    error_message = None

    pool = None

    try:

        if num_workers < 1:
            raise ValueError("Workers must be at least 1")

        if timeout is not None and timeout <= 0:
            raise ValueError("Timeout must be positive")

        # Validate the hash algorithm
        calculate_hash("", algorithm)

        # Generate candidates lazily
        candidates = generate_candidates(settings)

        chunk_size = settings.get("chunk_size", 5000)

        chunks = iter(
            split_candidates(candidates, chunk_size)
        )

        context = mp.get_context("spawn")

        stop_event = context.Event()

        pool = context.Pool(
            processes=num_workers,
            initializer=worker_initializer,
            initargs=(stop_event,)
        )

        # Keep only a limited number of tasks in progress
        max_in_flight = num_workers * 2

        pending = []
        exhausted = False
        found = False

        def submit_next():

            nonlocal exhausted

            if exhausted or found:
                return

            try:
                chunk = next(chunks)

            except StopIteration:
                exhausted = True
                return

            task = (chunk, target_hash, algorithm)

            async_result = pool.apply_async(
                parallel_worker,
                (task,)
            )

            pending.append(async_result)

        # Submit the initial tasks
        for _ in range(max_in_flight):
            submit_next()

        deadline = (
            time.monotonic() + timeout
            if timeout is not None else None
        )

        # Dynamically submit new chunks as workers finish
        while pending:

            if deadline is not None:
                if time.monotonic() >= deadline:
                    status = "Timeout"
                    break

            ready_results = [
                item for item in pending
                if item.ready()
            ]

            if not ready_results:
                time.sleep(0.01)
                continue

            for async_result in ready_results:

                pending.remove(async_result)

                try:
                    result = async_result.get()

                except Exception as error:
                    status = "Error"
                    error_message = str(error)
                    stop_event.set()
                    break

                attempts += result["attempts"]

                if result["status"] == "Found":

                    status = "Found"
                    recovered_value = result["recovered_value"]
                    found = True
                    stop_event.set()

                # Submit another chunk only if no password was found
                if not found and status != "Error":
                    submit_next()

            if status == "Error":
                break

        # Stop or close the process pool
        if status in ("Found", "Error", "Timeout"):
            pool.terminate()
        else:
            pool.close()

        pool.join()
        pool = None

    except (ValueError, TypeError, KeyError) as error:

        status = "Error"
        error_message = str(error)

    finally:

        if pool is not None:
            pool.terminate()
            pool.join()

    elapsed_time = time.perf_counter() - start_time

    result = {
        "status": status,
        "attempts": attempts,
        "elapsed_time": elapsed_time,
        "algorithm": algorithm,
        "attack_method": "Brute Force Parallel",
        "recovered_value": recovered_value
    }

    if status == "Error":
        result["error"] = error_message

    return result
