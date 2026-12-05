
"""Adapter for registering and running the team's hash engines."""

from typing import Any, Callable


# Stores the engines registered by team members.
_registered_engines: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {}


def register_engine(
    attack_method: str,
    engine_function: Callable[[dict[str, Any]], dict[str, Any]],
) -> None:
    """Register a dictionary or brute-force engine."""
    method = attack_method.strip().lower().replace("-", "_").replace(" ", "_")

    if method not in {"dictionary", "brute_force"}:
        raise ValueError("Unsupported attack method.")

    if not callable(engine_function):
        raise TypeError("Engine must be a callable function.")

    _registered_engines[method] = engine_function


def _frontend_result(
    raw: dict[str, Any],
    config: dict[str, Any],
) -> dict[str, Any]:
    """Normalize an engine response for the frontend."""
    status = str(raw.get("status", "Error"))

    if status in {"Success", "Found"}:
        status = "Recovered"

    result = {
        "status": status,
        "attempts": int(raw.get("attempts", 0)),
        "elapsed_time": float(raw.get("elapsed_time", 0.0)),
        "algorithm": config["algorithm"],
        "attack_method": config["attack_method"],
        "recovered_value": (
            raw.get("recovered_value") if status == "Recovered" else None
        ),
        "message": str(raw.get("message", raw.get("error", ""))),
    }

    for key in ("progress", "workers", "throughput"):
        if key in raw:
            result[key] = raw[key]

    if "error" in raw:
        result["error"] = str(raw["error"])

    return result


def run_engine(config: dict[str, Any]) -> dict[str, Any]:
    """Run a registered engine or report that it is unavailable."""
    method = config["attack_method"]
    engine_function = _registered_engines.get(method)

    if engine_function is None:
        return {
            "status": "Error",
            "attempts": 0,
            "elapsed_time": 0.0,
            "algorithm": config["algorithm"],
            "attack_method": method,
            "recovered_value": None,
            "message": f"Engine Unavailable: {method} engine has not been registered.",
        }

    raw_result = engine_function(config)

    return _frontend_result(raw_result, config)
