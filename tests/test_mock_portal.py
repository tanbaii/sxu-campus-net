"""Expose the local mock portal regression suite to pytest."""

from run_tests import main


def test_mock_portal_regressions():
    assert main() == 0
