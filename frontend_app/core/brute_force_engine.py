import hashlib
import time

from Crypto.Hash import MD4
from itertools import product



def generate_candidates(settings):
    """
    Generate password candidates
    based on the given settings.
    """
    charset = settings["charset"]
    min_length = settings["min_length"]
    max_length = settings["max_length"]
    max_candidates = settings.get("max_candidates", 10000)

    # Validate settings
    if not charset:
        raise ValueError("Character set cannot be empty")

    if min_length < 1 or max_length < min_length:
        raise ValueError("Invalid password length range")

    # Calculate total number of candidates
    total = sum(
        len(charset) ** length
        for length in range(min_length, max_length + 1)
    )

    if total > max_candidates:
        raise ValueError("Candidate limit exceeded")

    # Generate candidates
    for length in range(min_length, max_length + 1):

        for combination in product(charset, repeat=length):

            candidate = "".join(combination)

            yield candidate



def calculate_hash(candidate, algorithm):
    algorithm = algorithm.upper().replace("-", "")

    encoded_candidate = candidate.encode("utf-8")

    if algorithm == "NTLM":
        encoded_candidate = candidate.encode("utf-16le")
        return MD4.new(encoded_candidate).hexdigest()

    hash_object = hashlib.new(algorithm.lower())
    hash_object.update(encoded_candidate)

    return hash_object.hexdigest()






def brute_force_attack(target_hash, algorithm, settings):

    start_time = time.perf_counter()

    attempts = 0
    recovered_value = None

    try:
        target_hash = target_hash.lower()

        for candidate in generate_candidates(settings):

            attempts += 1

            candidate_hash = calculate_hash(
                candidate,
                algorithm
            )

            if candidate_hash.lower() == target_hash:
                recovered_value = candidate
                break

        status = "Found" if recovered_value else "Not Found"

    except ValueError as error:
        status = "Error"
        error_message = str(error)

    elapsed_time = time.perf_counter() - start_time

    result = {
        "status": status,
        "attempts": attempts,
        "elapsed_time": elapsed_time,
        "algorithm": algorithm,
        "attack_method": "Brute Force",
        "recovered_value": recovered_value
    }

    if status == "Error":
        result["error"] = error_message

    return result
