"""Entry point also usable from the lab's isolated embedded Python installation."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from controller.windows_build import main
if __name__ == '__main__': main()
