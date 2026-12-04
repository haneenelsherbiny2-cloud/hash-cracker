from hash_identifier import identify_hash, resolve_algorithm_choice
from dictionary_engine import dictionary_attack, load_wordlist


def main():

    print("=" * 45)
    print("     Hash Identifier & Dictionary Attack")
    print("=" * 45)

    # Step 1: Get target hash
    target_hash = input("\nEnter the target hash: ").strip()

    # Step 2: Identify hash
    identification = identify_hash(target_hash)

    if not identification.is_valid:
        print("\nInvalid Hash:", identification.error)
        return

    # Step 3: Display possible algorithms
    possible_algorithms = identification.possible_algorithms

    print("\nPossible algorithms:")

    for algorithm in possible_algorithms:
        print("-", algorithm)

    # Step 4: Select algorithm
    if len(possible_algorithms) > 1:

        chosen = input(
            "\nChoose the hash algorithm: "
        ).strip()

    else:
        chosen = possible_algorithms[0]

    selection = resolve_algorithm_choice(
        identification,
        chosen
    )

    if not selection.is_valid:
        print("\nInvalid choice:", selection.error)
        return

    # Step 5: Get wordlist path
    wordlist_path = input(
        "\nEnter wordlist file path: "
    ).strip()

    # Step 6: Select processing mode
    print("\n=== Processing Mode ===")
    print("1. Normal Processing")
    print("2. Parallel Processing")

    mode = input(
        "\nChoose processing mode (1/2): "
    ).strip()

    if mode not in ("1", "2"):
        print("\nInvalid processing mode.")
        return

    use_parallel = (mode == "2")

    # Step 7: Execute dictionary attack
    try:

        wordlist = load_wordlist(wordlist_path)

        print("\nStarting Dictionary Attack...")

        if use_parallel:
            print("Processing Mode: Parallel")
        else:
            print("Processing Mode: Normal")

        result = dictionary_attack(
            target_hash=target_hash,
            algorithm=selection.cleaned_value,
            wordlist=wordlist,
            use_parallel=use_parallel
        )

        # Step 8: Display results
        print("\n" + "=" * 45)
        print("              Attack Results")
        print("=" * 45)

        for key, value in result.items():
            print(f"{key}: {value}")

        print("=" * 45)

    except (
        FileNotFoundError,
        PermissionError,
        ValueError,
        RuntimeError
    ) as error:

        print("\nError:", error)

    except KeyboardInterrupt:

        print("\nAttack interrupted by user.")


if __name__ == "__main__":
    main()