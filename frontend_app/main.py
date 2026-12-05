"""Top-level command entry point."""
import argparse
import sys


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments and arguments[0] == "cli":
        from cli import main as cli_main
        return cli_main(arguments[1:])
    if arguments and arguments[0] == "web":
        from app import run
        run()
        return 0
    parser = argparse.ArgumentParser(description="Hash Cracker application")
    parser.add_argument("interface", nargs="?", choices=("cli", "web"), default="cli", help="Choose cli or web (default: cli).")
    parser.parse_args(arguments)
    from cli import main as cli_main
    return cli_main([])


if __name__ == "__main__":
    raise SystemExit(main())
