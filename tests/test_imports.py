import importlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))


def test_imports():
    for name in ('main', 'analytics', 'ai_analytics'):
        assert importlib.import_module(name)
