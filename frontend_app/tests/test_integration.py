from core.engine_adapter import register_engine
from services import parse_user_input, start_audit


def test_registered_engine_result_is_normalized():
    register_engine("brute_force", lambda config: {"status": "Not Found", "attempts": 4, "elapsed_time": 0.2})
    config = parse_user_input({"hash": "a" * 32, "algorithm": "MD5", "attack": "brute_force"})
    result = start_audit(config)
    assert result["status"] == "Not Found"
    assert result["attempts"] == 4
    assert result["recovered_value"] is None
