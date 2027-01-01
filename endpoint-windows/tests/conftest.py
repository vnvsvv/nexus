import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for folder in (ROOT / "endpoint-windows", ROOT):
    sys.path.insert(0, str(folder))
