from pathlib import Path


def test_dashboard_sandbox_exists():
    project_root = Path(__file__).resolve().parents[1]
    sandbox = project_root / "data" / "sandbox"

    assert sandbox.exists()
    assert sandbox.is_dir()


def test_dashboard_files_are_separate():
    project_root = Path(__file__).resolve().parents[1]

    dashboard = project_root / "app" / "dashboard"
    tests = project_root / "tests"

    assert dashboard.exists()
    assert tests.exists()
    assert dashboard != tests