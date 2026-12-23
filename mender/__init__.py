"""Mender: Windows crash diagnosis and runtime repair tooling."""

__version__ = "0.2.0"

def __getattr__(name):
    if name == "IncidentWork":
        from controller.mcp import IncidentWork
        return IncidentWork
    raise AttributeError(name)

__all__ = ["IncidentWork"]
