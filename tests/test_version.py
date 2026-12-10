import subprocess
import sys
from pathlib import Path

import pytest

from tunnelholder import __version__

SCRIPTS_DIR = Path(sys.executable).parent
SCRIPT_SUFFIX = ".exe" if sys.platform == "win32" else ""


@pytest.mark.parametrize(
    "command",
    [
        pytest.param([sys.executable, "-m", "tunnelholder"], id="module"),
        pytest.param([SCRIPTS_DIR / f"th{SCRIPT_SUFFIX}"], id="th"),
        pytest.param([SCRIPTS_DIR / f"tunnelholder{SCRIPT_SUFFIX}"], id="tunnelholder"),
    ],
)
def test_version(command: list[str | Path]) -> None:
    result = subprocess.run(
        [*command, "--version"], check=True, capture_output=True, text=True
    )
    assert result.stdout == f"tunnelholder {__version__}\n"
