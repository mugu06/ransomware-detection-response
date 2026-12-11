from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.detectors.detection_engine import (
    calculate_threat_score,
    threat_level
)

from app.detectors.threat_analyzer import (
    get_event_counts
)

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/health")
def health():

    return {
        "status": "healthy"
    }


@app.get("/status")
def status():

    modify, rename = get_event_counts()

    score = calculate_threat_score(
        modifications=modify,
        renames=rename,
        entropy=7.9
    )

    level = threat_level(score)

    return {
        "threat_level": level,
        "score": score,
        "modifications": modify,
        "renames": rename
    }


@app.get("/alerts")
def alerts():

    return {
        "alerts": [
            {
                "level": "CRITICAL",
                "score": 95,
                "status": "OPEN"
            }
        ]
    }