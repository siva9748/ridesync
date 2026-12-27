"""Local and production entrypoint for the SSN / SNUC Privacy-First Carpool PWA.

Run with:
    python run.py
"""

from __future__ import annotations

import uvicorn

from app import config


def main() -> None:
    mode = "Microsoft Entra ID + " if config.MICROSOFT_AUTH_CONFIGURED else ""
    mode += "Dev Campus Sandbox" if config.ENABLE_DEV_AUTH else "Microsoft Entra ID Only"
    print(f"Starting SSN / SNUC Carpool Coordination PWA on http://{config.HOST}:{config.PORT}")
    print(f"Auth mode: {mode}")
    uvicorn.run(
        "app.main:create_app",
        factory=True,
        host=config.HOST,
        port=config.PORT,
        log_level="info",
    )


if __name__ == "__main__":
    main()
