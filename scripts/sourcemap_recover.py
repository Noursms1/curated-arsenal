"""Hunt entry point. The implementation is the registered tool at data/scripts/sourcemap_recover.py."""
import os
import runpy

HERE = os.path.dirname(os.path.abspath(__file__))
TARGET = os.path.join(os.path.dirname(HERE), "data", "scripts", "sourcemap_recover.py")

if __name__ == "__main__":
    runpy.run_path(TARGET, run_name="__main__")
