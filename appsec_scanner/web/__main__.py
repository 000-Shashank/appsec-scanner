"""Launch the web UI with `python -m appsec_scanner.web`."""
from __future__ import annotations

import os


def main() -> None:
    try:
        import uvicorn
    except Exception:  # pragma: no cover
        raise SystemExit("Install the web extra: pip install fastapi uvicorn")
    host = os.environ.get("APPSEC_HOST", "127.0.0.1")
    port = int(os.environ.get("APPSEC_PORT", "8000"))
    print(f"AppSec Scanner UI → http://{host}:{port}")
    uvicorn.run("appsec_scanner.web.app:app", host=host, port=port, reload=False)


if __name__ == "__main__":
    main()
