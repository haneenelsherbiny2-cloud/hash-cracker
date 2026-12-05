
import app as app_module
from app import app


def test_home_page_returns_200():
    response = app.test_client().get("/")
    assert response.status_code == 200
    assert b"Offline Hash Test" in response.data


def test_invalid_submission_shows_error():
    response = app.test_client().post(
        "/tests",
        data={
            "target_hash": "a" * 40,
            "algorithm": "MD5",
            "attack_method": "brute_force",
        },
    )

    assert response.status_code == 400
    assert b"Hash format does not match MD5" in response.data


def test_job_lifecycle_and_missing_engine_message(monkeypatch):
    # Run the background job immediately so the test does not race the thread.
    monkeypatch.setattr(
        app_module.executor,
        "submit",
        lambda function, *args, **kwargs: function(*args, **kwargs),
    )

    response = app.test_client().post(
        "/tests",
        data={
            "target_hash": "0" * 32,
            "algorithm": "MD5",
            "attack_method": "brute_force",
            "max_length": "1",
        },
        follow_redirects=True,
    )

    assert response.status_code == 200
    assert b"Engine Unavailable" in response.data


def test_history_page_returns_200():
    response = app.test_client().get("/history")
    assert response.status_code == 200
