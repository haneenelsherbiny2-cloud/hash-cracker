from hashcat_parallel import HashcatParallelEngine
from dictionary_engine import calculate_hash


def main():

    passwords = [
        f"test_password_{i}" for i in range(32)
    ]

    algorithm = "md5"
    processes = 4

    engine = HashcatParallelEngine(
        algorithm=algorithm,
        processes=processes
    )

    try:
        engine.start()

        actual_workers = len(engine.ctx["pool"]._pool)

        parallel_results = engine.hash_batch(passwords)

        all_match = all(
            result == calculate_hash(password, algorithm)
            for password, result in zip(passwords, parallel_results)
        )

        print("=== Multiprocessing Verification ===")
        print(f"Requested Processes: {processes}")
        print(f"Created Processes: {actual_workers}")
        print(f"Passwords Processed: {len(parallel_results)}")
        print(f"All Hashes Match: {all_match}")

        if actual_workers == processes and all_match:
            print("\nFINAL RESULT: PASS")
        else:
            print("\nFINAL RESULT: FAIL")

    finally:
        engine.close()

        print("\nEngine Closed:", not engine.initialized)
        print("Pool Closed:", "pool" not in engine.ctx)


if __name__ == "__main__":
    main()