import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from .database import Base, engine
from .routers import devices, agent, scans, auth
from .rules import CHECKS, CATEGORIES, CONTROL_SET_VERSION

Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="Security Policy Compliance Checker",
    description="Registers endpoint agents, runs a weighted CIS/NIST-mapped compliance scan, "
                "tracks configuration drift over time, and exports PDF/HTML/JSON reports.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://compliancity.vercel.app"],  # tighten this to your frontend origin in production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(devices.router)
app.include_router(agent.router)
app.include_router(scans.router)


@app.get("/api/rules")
def get_rules():
    return {"control_set_version": CONTROL_SET_VERSION, "categories": CATEGORIES, "checks": CHECKS}


@app.get("/api/health")
def health():
    return {"status": "ok"}


# Serve the static frontend (so `uvicorn app.main:app` alone is enough to
# run the whole product locally, with no separate frontend server needed).
FRONTEND_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "..", "frontend")
if os.path.isdir(FRONTEND_DIR):
    app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
