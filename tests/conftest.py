import pytest

from askfirst import Policy


@pytest.fixture
def workspace(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "README.md").write_text("# project\n")
    (root / "src").mkdir()
    (root / "src" / "app.py").write_text("print('hi')\n")
    (root / "build").mkdir()
    return root


@pytest.fixture
def policy(workspace):
    return Policy(workspace=workspace)
