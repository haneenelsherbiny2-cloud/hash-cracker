from core.dictionary_engine import calculate_hash

def calc_hash(password: bytes, salt: dict) -> str:
    """
    Adapter between Hashcat's multiprocessing interface
    and our project's hash calculation function.
    """

    algorithm = salt["esalt"]["algorithm"]
    password_text = password.decode("utf-8")

    return calculate_hash(password_text, algorithm)