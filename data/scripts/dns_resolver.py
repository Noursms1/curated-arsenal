import sys
import socket
import json
from urllib.parse import urlsplit

def _hostname(value):
    """Bare hostname from a target that may carry a scheme or a path.

    A tool is sometimes handed "https://x.ai" by a caller that wanted a URL.
    Resolving that string fails, so every resolver here goes through this first.
    """
    text = str(value or "").strip()
    if "://" in text:
        return (urlsplit(text).hostname or "").strip().lower()
    if text.count(":") == 1:  # host:port
        return text.split(":")[0].strip().lower()
    return text.rstrip("/").strip().lower()


def resolve(domain):
    try:
        ip = socket.gethostbyname(_hostname(domain))
        return {"domain": domain, "ip": ip, "status": "success"}
    except Exception as e:
        return {"domain": domain, "error": str(e), "status": "failed"}

if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    print(json.dumps(resolve(target), indent=2))
