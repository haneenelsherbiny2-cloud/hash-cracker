
from core.parallel_engine import workers

target_hash = "8846f7eaee8fb117ad06bdd830b7586c"

settings = {
    "charset": "pasword",
    "min_length": 8,
    "max_length": 8,
    "max_candidates": 6000000,
    "chunk_size": 5000
}

if __name__ == "__main__":

    result = workers(
        target_hash=target_hash,
        algorithm="NTLM",
        settings=settings,
        num_workers=4,
        timeout=60
    )

    print("\n===== NTLM PARALLEL TEST =====")

    for key, value in result.items():
        print(f"{key}: {value}")
