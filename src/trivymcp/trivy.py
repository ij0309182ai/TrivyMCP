from typing import Any

import httpx2
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError 

import re
import subprocess
import sys


def main() -> int:
    """Main entry point for the Trivy MCP server."""
    try:
        mcp.run(transport="stdio")
    except Exception as e:
        print(f"Error running MCP server: {e}", file=sys.stderr)
        return 1
    return 0

def init() -> MCPServer:
    """Initialize and return the Trivy MCP server."""
    return MCPServer("trivy", "trivy", "Trivy MCP server for vulnerability scanning")

mcp = init()

@mcp.tool()
async def scan_image(image: str, options: dict[str, Any] = None) -> dict[str, Any]:
    """
    Scan a Docker image for vulnerabilities.

    Args:
        image (str): The name of the image to scan.
        options (dict[str, Any], optional): Additional options for the scan. Defaults to None.
    Returns:
        dict[str, Any]: The scan results
    """
    # Implementation for scanning the image
    if image is None or image.strip() == "":
        raise ToolError("Image name cannot be empty")

    dockerNameRegex = r"^(?:(?=[^:\/]{4,253})(?!-)[a-zA-Z0-9-]{1,63}(?<!-)(?:\.(?!-)[a-zA-Z0-9-]{1,63}(?<!-))*(?::[0-9]{1,5})?/)?((?![._-])(?:[a-z0-9._-]*)(?<![._-])(?:/(?![._-])[a-z0-9._-]*(?<![._-]))*)(?::(?![.-])[a-zA-Z0-9_.-]{1,128})?$"

    if not re.match(dockerNameRegex, image):
        raise ToolError("Invalid Docker image name")

    # Implementation for scanning the image
    try:
        cmd = f"trivy image {image} --format json"
        scan_result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        if scan_result.returncode != 0:
            raise ToolError(f"Error while scanning the image: {scan_result.stderr.strip()}")

        scan_output = scan_result.stdout.strip()
        if  scan_output is None or scan_output.strip() == "":
            raise ToolError("No output received from Trivy scan")
        
        scan_result_json = httpx2.json.loads(scan_output)

        return scan_result_json

    except httpx2.json.JSONDecodeError as e:
        raise ToolError(f"Error decoding JSON output from Trivy scan: {str(e)}") 
    except subprocess.CalledProcessError as e:
        raise ToolError(f"Error while scanning the image: {e.stderr.strip()}")
    except Exception as e: 
        raise ToolError(f"Error while scanning the image: {str(e)}")


if __name__ == "__main__":
    sys.exit(main())