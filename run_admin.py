"""On-demand launcher for the RideSync Localhost-Only Admin Panel.

Always binds strictly to 127.0.0.1 (never exposed to the public internet).
Run on EC2:
    /opt/ridesync/.venv/bin/python /opt/ridesync/run_admin.py
Then open from your PC via SSH port forwarding:
    ssh -i "C:\\path\\to\\ridesync.pem" -L 8081:127.0.0.1:8081 ubuntu@<EC2-IP>
    -> http://127.0.0.1:8081
"""

from __future__ import annotations

import uvicorn

from app import config
from app.admin_server import create_admin_app


if __name__ == "__main__":
    host = "127.0.0.1"  # Hard-pinned to loopback for security
    port = config.ADMIN_PORT
    print(f"RideSync Admin Panel running ONLY on http://{host}:{port}")
    print(f"Database: {config.DB_PATH}")
    uvicorn.run(create_admin_app(), host=host, port=port, log_level="info")
