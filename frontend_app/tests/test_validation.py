import pytest

from services import ValidationError, parse_user_input


def test_valid_brute_force_config():
    config = parse_user_input({"hash": "0" * 32, "algorithm": "MD5", "attack": "brute_force", "max_length": "2"})
    assert config["algorithm"] == "MD5"
    assert config["max_length"] == 2


@pytest.mark.parametrize("data", [
    {"hash": "", "algorithm": "MD5", "attack": "brute_force"},
    {"hash": "0" * 32, "algorithm": "SHA1", "attack": "brute_force"},
    {"hash": "0" * 31, "algorithm": "MD5", "attack": "brute_force"},
    {"hash": "0" * 32, "algorithm": "MD5", "attack": "other"},
    {"hash": "0" * 32, "algorithm": "MD5", "attack": "dictionary", "wordlist": "../../secret"},
])
def test_invalid_configs_are_rejected(data):
    with pytest.raises(ValidationError):
        parse_user_input(data)


def test_missing_wordlist_is_rejected():
    with pytest.raises(ValidationError, match="not found"):
        parse_user_input({"hash": "0" * 32, "algorithm": "NTLM", "attack": "dictionary", "wordlist": "missing.txt"})
