"""Load a skill script as a module without installing anything."""
import importlib.util
import pathlib

SKILLS = pathlib.Path(__file__).resolve().parents[1] / 'skills'


def load(skill, script):
    path = SKILLS / skill / 'scripts' / script
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
