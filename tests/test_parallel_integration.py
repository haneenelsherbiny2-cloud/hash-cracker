from dictionary_engine import dictionary_attack, calculate_hash


def main():

    words = [
        "admin",
        "hello123",
        "welcome",
        "password",
        "qwerty",
        "dragon",
        "monkey",
        "letmein"
    ]

    algorithm = "md5"
    target = calculate_hash("welcome", algorithm)

    print("=== Normal Processing ===")

    normal_result = dictionary_attack(
        target,
        algorithm,
        words
    )

    print(normal_result)

    print("\n=== Parallel Processing ===")

    parallel_result = dictionary_attack(
        target,
        algorithm,
        words,
        use_parallel=True,
        batch_size=4,
        processes=4
    )

    print(parallel_result)

    print("\n=== Integration Test ===")

    checks = {
        "Status Match":
            normal_result["status"] == parallel_result["status"],

        "Recovered Value Match":
            normal_result["recovered_value"] ==
            parallel_result["recovered_value"],

        "Attempts Match":
            normal_result["attempts"] == parallel_result["attempts"]
    }

    for name, result in checks.items():
        print(f"{name}: {result}")

    if all(checks.values()):
        print("\nFINAL RESULT: PASS")
    else:
        print("\nFINAL RESULT: FAIL")


if __name__ == "__main__":
    main()