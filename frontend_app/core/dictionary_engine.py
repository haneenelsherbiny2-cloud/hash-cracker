import hashlib
import time
from itertools import islice
from Crypto.Hash import MD4


def load_wordlist(file_path):
    try:
        with open(file_path, "r", encoding="latin-1") as file:
            for line in file:
                word = line.strip()
                if word:
                    yield word

    except FileNotFoundError:
        raise FileNotFoundError(
            f"Wordlist file not found: {file_path}"
        )

    except PermissionError:
        raise PermissionError(
            f"Permission denied: {file_path}"
        )


def calculate_hash(word, algorithm):

    algorithm = algorithm.lower()

    if algorithm == "ntlm":
        hash_object = MD4.new()
        hash_object.update(word.encode("utf-16le"))
        return hash_object.hexdigest()

    algorithms = {
        "md5": hashlib.md5,
        "sha1": hashlib.sha1,
        "sha256": hashlib.sha256,
        "sha512": hashlib.sha512
    }

    if algorithm not in algorithms:
        raise ValueError(f"Unsupported algorithm: {algorithm}")

    return algorithms[algorithm](
        word.encode("utf-8")
    ).hexdigest()


def dictionary_attack(
    target_hash,
    algorithm,
    wordlist,
    use_parallel=False,
    batch_size=32768,
    processes=None
):

    if not isinstance(target_hash, str) or not target_hash.strip():
        raise ValueError("Target hash cannot be empty.")

    if not isinstance(algorithm, str) or not algorithm.strip():
        raise ValueError("Algorithm cannot be empty.")

    if wordlist is None:
        raise ValueError("Wordlist cannot be None.")

    if not isinstance(batch_size, int) or batch_size <= 0:
        raise ValueError("Batch size must be a positive integer.")

    algorithm = algorithm.strip().lower()

    supported_algorithms = {
        "md5",
        "sha1",
        "sha256",
        "sha512",
        "ntlm"
    }

    if algorithm not in supported_algorithms:
        raise ValueError(f"Unsupported algorithm: {algorithm}")

    target_hash = target_hash.strip().lower()

    start_time = time.perf_counter()

    attempts = 0
    recovered_value = None
    status = "Not Found"

    engine = None

    try:

        if use_parallel:
            from core.hashcat_parallel import HashcatParallelEngine
            engine = HashcatParallelEngine(
                algorithm=algorithm,
                processes=processes
            )

            engine.start()

            while True:

                batch = list(islice(wordlist, batch_size))

                if not batch:
                    break

                hashes = engine.hash_batch(batch)

                for index, calculated_hash in enumerate(hashes):

                    if calculated_hash.lower() == target_hash:

                        attempts += index + 1
                        recovered_value = batch[index]
                        status = "Success"
                        break

                if status == "Success":
                    break

                attempts += len(batch)

        else:

            for word in wordlist:

                attempts += 1

                calculated_hash = calculate_hash(
                    word,
                    algorithm
                )

                if calculated_hash.lower() == target_hash:

                    recovered_value = word
                    status = "Success"
                    break

    finally:

        if engine is not None:
            engine.close()

    elapsed_time = time.perf_counter() - start_time

    return {
        "status": status,
        "recovered_value": recovered_value,
        "attempts": attempts,
        "elapsed_time": round(elapsed_time, 6),
        "algorithm": algorithm.upper(),
        "attack_method": "Dictionary Attack"
    }