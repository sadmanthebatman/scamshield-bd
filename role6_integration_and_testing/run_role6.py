"""Exercise the Role 6 backend in a temporary copy, preserving the shared app."""
from pathlib import Path
import json
import shutil
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
repo = here.parent

def run(folder, *args):
    subprocess.run([sys.executable, *args], cwd=folder, check=True)

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        backend = root / "backend"
        for folder in ("backend", "abir_link_checker", "mahamudul_data_and_rules"):
            shutil.copytree(repo / folder, root / folder,
                            ignore=shutil.ignore_patterns(".venv", "__pycache__", "*.db", "models", ".pytest_cache"))
        shutil.copy(here / "combine.py", backend / "app")
        shutil.copy(here / "evaluate.py", backend)
        shutil.copy(here / "test_backend.py", backend / "tests")
        run(backend, "train_model.py")
        run(backend, "evaluate.py")
        run(backend, "-m", "pytest", "-q")
        run(root / "abir_link_checker", "-m", "pytest", "-q")
        def read(path):
            return json.loads(path.read_text(encoding="utf-8"))
        if read(backend / "app/results.json") != read(here / "results.json"):
            raise SystemExit("Evaluation differs from the saved results.")
        print("Evaluation matches saved results.")
