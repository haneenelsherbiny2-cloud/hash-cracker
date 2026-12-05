from cli import main


def test_help_works(capsys):
    try:
        main(["--help"])
    except SystemExit as exc:
        assert exc.code == 0
    assert "authorized offline" in capsys.readouterr().out.lower()


def test_cli_rejects_invalid_input(capsys):
    code = main(["run", "--hash", "bad", "--algorithm", "MD5", "--attack", "brute_force"])
    assert code == 2
    assert "Input error" in capsys.readouterr().err
