import logging

import pytest

from jwtscope.log import configure_logging, get_logger


def test_configure_logging_adds_one_handler(capsys: pytest.CaptureFixture[str]) -> None:
    configure_logging("debug")
    configure_logging("INFO")
    root = logging.getLogger("jwtscope")
    assert len([h for h in root.handlers if h.get_name() == "jwtscope-stderr"]) == 1
    assert get_logger("x").name == "jwtscope.x"
