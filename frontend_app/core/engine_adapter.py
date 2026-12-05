"""Connect the frontend service contract to the team's core engines."""
from typing import Any

from core.brute_force_engine import brute_force_attack
from core.dictionary_engine import dictionary_attack, load_wordlist


def _frontend_result(raw: dict[str, Any], config: dict[str, Any]) -> dict[str, Any]:
    """Translate the team's status names to the frontend's result contract."""
    status = str(raw.get("status", "Error"))
    if status in {"Success", "Found"}:
        status = "Recovered"
    result = {
        "status": status,
        "attempts": int(raw.get("attempts", 0)),
        "elapsed_time": float(raw.get("elapsed_time", 0.0)),
        "algorithm": config["algorithm"],
        "attack_method": config["attack_method"],
        "recovered_value": raw.get("recovered_value") if status == "Recovered" else None,
        "message": str(raw.get("message", raw.get("error", ""))),
    }
    for key in ("progress", "workers", "throughput"):
        if key in raw:
            result[key] = raw[key]
    if "error" in raw:
        result["error"] = str(raw["error"])
    return result


def run_engine(config: dict[str, Any]) -> dict[str, Any]:
    """Run the selected team engine with already validated frontend settings."""
    algorithm = config["algorithm"].replace("-", "")
    if config["attack_method"] == "dictionary":
        raw = dictionary_attack(
            target_hash=config["target_hash"],
            algorithm=algorithm,
            wordlist=load_wordlist(config["wordlist"]),
            use_parallel=False,
        )
    elif config["attack_method"] == "brute_force":
        settings = {
            "charset": config["charset"],
            "min_length": config["min_length"],
            "max_length": config["max_length"],
            "max_candidates": 1_000_000,
        }
        raw = brute_force_attack(
            target_hash=config["target_hash"],
            algorithm=algorithm,
            settings=settings,
        )
    else:
        raise ValueError("Unsupported attack method.")
    return _frontend_result(raw, config)
