import os
import uvicorn

host = os.getenv("FLAME_HOST", "127.0.0.1")
if host not in {"127.0.0.1", "localhost", "::1"} and not os.getenv("FLAME_ACCESS_TOKEN"):
    raise SystemExit("Set FLAME_ACCESS_TOKEN before exposing FLAME beyond localhost")

from .app import create_app

uvicorn.run(create_app(), host=host, port=int(os.getenv("PORT", "3000")), workers=1)
