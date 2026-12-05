"""Command line interface for Hash Cracker."""
import argparse
import sys

from services import ValidationError, display_result, parse_user_input, start_audit


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Authorized offline hash testing (educational use only).")
    subparsers = parser.add_subparsers(dest="command")
    run = subparsers.add_parser("run", help="Run one configured offline test.")
    run.add_argument("--hash", dest="target_hash")
    run.add_argument("--algorithm", choices=("MD5", "NTLM", "SHA-1", "SHA-256", "SHA-512"))
    run.add_argument("--attack", choices=("dictionary", "brute_force"))
    run.add_argument("--wordlist", help="File inside data/wordlists.")
    run.add_argument("--charset", choices=("lowercase", "digits", "lowercase_digits"), default="lowercase")
    run.add_argument("--min-length", type=int, default=1)
    run.add_argument("--max-length", type=int, default=3)
    return parser


def interactive_input() -> dict[str, str]:
    print("Hash Cracker — authorized offline educational testing")
    attack = input("Attack method (1 Dictionary, 2 Brute Force): ").strip()
    attack = {"1": "dictionary", "2": "brute_force"}.get(attack, attack)
    data = {"target_hash": input("Target hash: ").strip(), "algorithm": input("Algorithm (MD5, SHA-256, NTLM): ").strip(), "attack_method": attack}
    if attack == "dictionary":
        data["wordlist"] = input("Wordlist filename in data/wordlists: ").strip()
    else:
        data["charset"] = input("Charset (lowercase, digits, lowercase_digits) [lowercase]: ").strip() or "lowercase"
        data["min_length"] = input("Minimum length [1]: ").strip() or "1"
        data["max_length"] = input("Maximum length [3]: ").strip() or "3"
    return data


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        data = interactive_input()
    else:
        data = vars(args)
    try:
        config = parse_user_input(data)
    except ValidationError as exc:
        print(f"Input error: {exc}", file=sys.stderr)
        return 2
    result = start_audit(config)
    print(display_result(result))
    return 0 if result["status"] in {"Recovered", "Not Found"} else 3


if __name__ == "__main__":
    raise SystemExit(main())
