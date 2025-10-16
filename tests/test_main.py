from pytest import CaptureFixture

from praetorian_core.main import main


def test_raise(capsys: CaptureFixture[str]):
    main()
    assert "Ritchie Blackmore" in capsys.readouterr().out
