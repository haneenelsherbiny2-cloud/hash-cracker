
"""Shared validation and result handling used by CLI and Flask."""
import logging
import time
import sys
from pathlib import Path
from typing import Any

# Add the main project folder to the Python import path.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.append(str(PROJECT_ROOT))

# SQLite database and audit logging integration.
from database import initialize_database, save_result
from logger import log_event as audit_event, log_error as audit_error

from config import MAX_BRUTE_FORCE_LENGTH, MAX_WORDLIST_BYTES, SUPPORTED_ALGORITHMS, WORDLIST_DIR
from core.engine_adapter import run_engine
from core.hash_identifier import identify_hash, resolve_algorithm_choice

logger = logging.getLogger(__name__)


class ValidationError(ValueError):
    """A user-facing configuration error."""


def parse_user_input(raw: dict[str, Any]) -> dict[str, Any]:
    """Validate raw form/CLI fields and return a normalized engine config."""
    target_hash = str(raw.get("target_hash", raw.get("hash", ""))).strip()
    algorithm = str(raw.get("algorithm", "")).strip().upper()
    attack_method = (
        str(raw.get("attack_method", raw.get("attack", "")))
        .strip()
        .lower()
        .replace("-", "_")
        .replace(" ", "_")
    )

    if not target_hash:
        raise ValidationError("Target hash is required.")

    if algorithm not in SUPPORTED_ALGORITHMS:
        raise ValidationError("Choose MD5, NTLM, SHA-1, SHA-256, or SHA-512.")

    if attack_method not in {"dictionary", "brute_force"}:
        raise ValidationError("Choose Dictionary Attack or Brute Force Attack.")

    identification = identify_hash(target_hash)

    if not identification.is_valid:
        raise ValidationError(identification.error)

    core_algorithm = algorithm.replace("-", "")
    selection = resolve_algorithm_choice(identification, core_algorithm)

    if not selection.is_valid:
        expected_lengths = {
            "MD5": 32,
            "NTLM": 32,
            "SHA-1": 40,
            "SHA-256": 64,
            "SHA-512": 128,
        }
        expected = expected_lengths[algorithm]
        raise ValidationError(
            f"Hash format does not match {algorithm}; "
            f"expected {expected} hexadecimal characters."
        )

    config: dict[str, Any] = {
        "target_hash": target_hash.lower(),
        "algorithm": algorithm,
        "attack_method": attack_method,
    }

    if attack_method == "dictionary":
        raw_path = str(raw.get("wordlist", "")).strip()

        if not raw_path:
            raise ValidationError("Select a wordlist from data/wordlists.")

        candidate = Path(raw_path)

        if candidate.is_absolute() or ".." in candidate.parts:
            raise ValidationError("Wordlist must be inside data/wordlists.")

        if candidate.parts and candidate.parts[0].lower() == "wordlists":
            candidate = Path(*candidate.parts[1:])

        resolved = (WORDLIST_DIR / candidate).resolve()

        try:
            resolved.relative_to(WORDLIST_DIR)
        except ValueError as exc:
            raise ValidationError(
                "Wordlist must be inside data/wordlists."
            ) from exc

        if not resolved.is_file():
            raise ValidationError(
                "Wordlist file was not found inside data/wordlists."
            )

        if resolved.stat().st_size > MAX_WORDLIST_BYTES:
            raise ValidationError(
                "Wordlist is larger than the 100 MB limit."
            )

        try:
            with resolved.open("r", encoding="utf-8", errors="strict") as stream:
                stream.read(1)
        except (OSError, UnicodeError) as exc:
            raise ValidationError(
                "Wordlist cannot be read as UTF-8 text."
            ) from exc

        config["wordlist"] = str(resolved)

    else:
        charset = str(raw.get("charset", "lowercase")).strip().lower()

        charsets = {
            "lowercase": "abcdefghijklmnopqrstuvwxyz",
            "digits": "0123456789",
            "lowercase_digits": "abcdefghijklmnopqrstuvwxyz0123456789",
        }

        if charset not in charsets:
            raise ValidationError(
                "Choose lowercase, digits, or lowercase_digits "
                "for the character set."
            )

        try:
            min_length = int(raw.get("min_length", 1))
            max_length = int(raw.get("max_length", 3))
        except (TypeError, ValueError) as exc:
            raise ValidationError(
                "Brute force lengths must be whole numbers."
            ) from exc

        if (
            min_length < 1
            or max_length < min_length
            or max_length > MAX_BRUTE_FORCE_LENGTH
        ):
            raise ValidationError(
                f"Set lengths from 1 to {MAX_BRUTE_FORCE_LENGTH}, "
                "with minimum no greater than maximum."
            )

        config.update(
            charset=charsets[charset],
            charset_name=charset,
            min_length=min_length,
            max_length=max_length,
        )

    return config


def start_audit(config: dict[str, Any]) -> dict[str, Any]:
    """Run an engine, save successful results, and record audit events."""
    started = time.perf_counter()

    try:
        # Ensure the SQLite database and results table exist.
        initialize_database()

        audit_event(
            f"Attack started | "
            f"Hash: {config['target_hash']} | "
            f"Algorithm: {config['algorithm']} | "
            f"Method: {config['attack_method']}"
        )

        # Run the selected teammate engine.
        raw_result = run_engine(config)

        result = {
            "status": str(raw_result.get("status", "Error")),
            "attempts": int(raw_result.get("attempts", 0)),
            "elapsed_time": float(
                raw_result.get(
                    "elapsed_time",
                    time.perf_counter() - started,
                )
            ),
            "algorithm": str(
                raw_result.get("algorithm", config["algorithm"])
            ),
            "attack_method": str(
                raw_result.get("attack_method", config["attack_method"])
            ),
            "recovered_value": (
                raw_result.get("recovered_value")
                if raw_result.get("status") == "Recovered"
                else None
            ),
            "message": str(raw_result.get("message", "")),
        }

        for key in ("progress", "workers", "throughput", "error"):
            if key in raw_result:
                result[key] = raw_result[key]

        # Save only successfully recovered results.
        if (
            result["status"] == "Recovered"
            and result["recovered_value"] is not None
        ):
            try:
                save_result(
                    config["target_hash"],
                    result["recovered_value"],
                    result["elapsed_time"],
                    result["attempts"],
                )

                audit_event(
                    f"Attack completed successfully | "
                    f"Algorithm: {result['algorithm']} | "
                    f"Method: {result['attack_method']} | "
                    f"Attempts: {result['attempts']}"
                )

            except Exception as db_error:
                audit_error(
                    f"Could not save recovered result: {db_error}"
                )
                logger.exception("Failed to save recovered result")

                result["message"] += (
                    " The hash was recovered, but saving the result failed."
                )

        else:
            audit_event(
                f"Attack completed | "
                f"Status: {result['status']} | "
                f"Algorithm: {result['algorithm']} | "
                f"Method: {result['attack_method']} | "
                f"Attempts: {result['attempts']}"
            )

        return result

    except Exception as error:
        logger.exception("Selected engine raised an exception")
        audit_error(f"Attack failed: {error}")

        return {
            "status": "Error",
            "attempts": 0,
            "elapsed_time": time.perf_counter() - started,
            "algorithm": config["algorithm"],
            "attack_method": config["attack_method"],
            "recovered_value": None,
            "message": (
                "The selected engine or database initialization failed. "
                "Check application logs for details."
            ),
        }


def display_result(result: dict[str, Any]) -> str:
    """Format a result consistently for terminal output."""
    lines = [
        f"Status: {result['status']}",
        f"Algorithm: {result['algorithm']}",
        f"Attack method: {result['attack_method']}",
        f"Attempts: {result['attempts']}",
        f"Elapsed time: {result['elapsed_time']:.3f} seconds",
    ]

    if result.get("throughput") is not None:
        lines.append(f"Throughput: {result['throughput']}")

    if result.get("workers") is not None:
        lines.append(f"Workers: {result['workers']}")

    if (
        result["status"] == "Recovered"
        and result.get("recovered_value") is not None
    ):
        lines.append(f"Recovered value: {result['recovered_value']}")

    if result.get("message"):
        lines.append(f"Message: {result['message']}")

    return "\n".join(lines)
