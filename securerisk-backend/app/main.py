import time
from datetime import datetime
from typing import List, Optional
from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
import uvicorn

from .models import (
    PredictionRequest, PredictionResponse, 
    FeedbackEntry, BatchFeedbackRequest,
    HealthResponse
)
from .predictor import PhishingPredictor


# Startup time for health checks
START_TIME = time.time()

app = FastAPI(
    title="SecureRisk ML API",
    description="Real-time phishing detection API for Chrome extension",
    version="2.0.0"
)

# CORS - allow your extension to call the API
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Your extension ID after publishing
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize predictor
predictor = PhishingPredictor()

# Simple API key auth (set in environment)
API_KEY = "SecureRiskAPIKey2026"
security = HTTPBearer(auto_error=False)


def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    if credentials is None or credentials.credentials != API_KEY:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key"
        )
    return credentials.credentials


@app.get("/health", response_model=HealthResponse)
async def health_check():
    """Health check endpoint"""
    return HealthResponse(
        status="healthy",
        model_loaded=predictor.model is not None,
        model_version=predictor.model_version,
        uptime_seconds=round(time.time() - START_TIME, 2)
    )


@app.post("/predict", response_model=PredictionResponse)
async def predict(
    request: PredictionRequest,
    api_key: str = Depends(verify_token)
):
    """
    Main prediction endpoint.
    Your extension sends URL + extracted features here.
    """
    try:
        result = predictor.predict(
            url=request.url,
            url_features=request.url_features.model_dump(),
            content_features=request.content_features.model_dump() if request.content_features else None
        )
        return PredictionResponse(**result)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Prediction failed: {str(e)}"
        )


@app.post("/predict/batch")
async def predict_batch(
    requests: List[PredictionRequest],
    api_key: str = Depends(verify_token)
):
    """Batch prediction for multiple URLs"""
    results = []
    for req in requests:
        result = predictor.predict(
            url=req.url,
            url_features=req.url_features.model_dump(),
            content_features=req.content_features.model_dump() if req.content_features else None
        )
        results.append(result)
    return {"predictions": results}


@app.post("/feedback")
async def submit_feedback(
    feedback: FeedbackEntry,
    api_key: str = Depends(verify_token)
):
    """
    Receive feedback from your extension.
    Store for periodic model retraining.
    """
    # Store feedback (in production, use a database)
    import json
    from pathlib import Path
    
    feedback_dir = Path("data/feedback")
    feedback_dir.mkdir(parents=True, exist_ok=True)
    
    feedback_file = feedback_dir / f"feedback_{datetime.now().strftime('%Y%m')}.jsonl"
    
    with open(feedback_file, "a") as f:
        f.write(json.dumps(feedback.model_dump()) + "\n")
    
    return {
        "success": True,
        "message": "Feedback recorded for model improvement",
        "total_stored": sum(1 for _ in open(feedback_file))
    }


@app.post("/feedback/batch")
async def submit_feedback_batch(
    request: BatchFeedbackRequest,
    api_key: str = Depends(verify_token)
):
    """Batch feedback submission from admin dashboard export"""
    results = []
    for entry in request.entries:
        result = await submit_feedback(entry, api_key)
        results.append(result)
    return {"processed": len(results), "results": results}


@app.get("/stats")
async def get_stats(api_key: str = Depends(verify_token)):
    """Get prediction statistics and feedback counts"""
    import json
    from pathlib import Path
    
    feedback_dir = Path("data/feedback")
    total_feedback = 0
    correct_count = 0
    
    if feedback_dir.exists():
        for f in feedback_dir.glob("*.jsonl"):
            with open(f) as file:
                for line in file:
                    total_feedback += 1
                    data = json.loads(line)
                    if data.get("feedback") == "correct":
                        correct_count += 1
    
    accuracy = (correct_count / total_feedback * 100) if total_feedback > 0 else 0
    
    return {
        "total_feedback": total_feedback,
        "accuracy_percent": round(accuracy, 2),
        "model_version": predictor.model_version,
        "model_loaded": predictor.model is not None
    }


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)