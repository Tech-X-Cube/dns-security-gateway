"""
Simple dashboard API (unfilled)
"""

from fastapi import FastAPI

app = FastAPI(title="DNS Security Gateway")


@app.get("/")
def home():
    """Basic gateway status."""
    # TODO: return app name and status
    raise NotImplementedError


@app.get("/events")
def events():
    """Latest recorded DNS decisions."""
    # TODO: read database/dns_requests.log
    # TODO: return parsed JSON events
    raise NotImplementedError
