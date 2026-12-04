import hashlib
import os

TEMPLATE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "agent_templates")


def script_checksum(script: str) -> str:
    """SHA256 hex digest of a generated agent script, for download verification."""
    return hashlib.sha256(script.encode("utf-8")).hexdigest()


def build_agent_script(os_type: str, device_id: str, token: str, backend_url: str) -> str:
    filename = "agent_linux.py.template" if os_type == "linux" else "agent_windows.py.template"
    path = os.path.join(TEMPLATE_DIR, filename)
    with open(path, "r", encoding="utf-8") as f:
        content = f.read()

    content = content.replace("__DEVICE_ID__", device_id)
    content = content.replace("__TOKEN__", token)
    content = content.replace("__BACKEND_URL__", backend_url)
    return content
