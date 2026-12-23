"""MCP entry point for Mender crash analysis and repair workflows."""
from controller.mcp import main, serve

__all__ = ["main", "serve"]

if __name__ == "__main__":
    main()
