from pydantic import BaseModel, Field, HttpUrl
from typing import List, Optional
from datetime import datetime
from pydantic import BaseModel, ConfigDict

class SecureRiskBase(BaseModel):
    model_config = ConfigDict(protected_namespaces=())

# Then inherit:
class PredictionResponse(SecureRiskBase):
    ...


class UrlFeatures(BaseModel):
    model_config = {'protected_namespaces': ()}
    
    """22 URL features extracted by your extension"""
    brand_in_subdomain: float
    count_and: float
    count_at: float
    count_digits: float
    count_dots: float
    count_equal: float
    count_hyphens: float
    count_question: float
    count_underscore: float
    digit_ratio: float
    domain_entropy: float
    domain_length: float
    has_file_ext: float
    has_ip: float
    has_port: float
    has_www: float
    is_https: float  # Ensure this matches your training set
    path_depth: float
    query_length: float
    subdomain_count: float
    suspicious_keyword_count: float
    suspicious_tld: float

class ContentFeatures(BaseModel):
    model_config = {'protected_namespaces': ()}
    """12 DOM content features"""
    scripts: float = Field(..., ge=0)
    iframes: float = Field(..., ge=0)
    forms: float = Field(..., ge=0)
    inputs: float = Field(..., ge=0)
    password_inputs: float = Field(..., ge=0)
    hidden_inputs: float = Field(..., ge=0)
    links: float = Field(..., ge=0)
    external_links: float = Field(..., ge=0)
    imgs: float = Field(..., ge=0)
    has_form_action: float = Field(..., ge=0, le=1)
    meta_refresh: float = Field(..., ge=0)
    suspicious_form: float = Field(..., ge=0, le=1)


class PredictionRequest(BaseModel):
    model_config = {'protected_namespaces': ()}
    url: str
    url_features: UrlFeatures
    content_features: Optional[ContentFeatures] = None


class PredictionResponse(BaseModel):
    model_config = {'protected_namespaces': ()}
    url: str
    phishing_score: float = Field(..., ge=0, le=1)
    risk_level: str  # "safe" | "suspicious" | "dangerous"
    confidence: float
    url_contribution: float
    content_contribution: Optional[float] = None
    top_features: List[dict]
    reasons: List[str]
    model_version: str
    inference_time_ms: float


class FeedbackEntry(BaseModel):
    model_config = {'protected_namespaces': ()}
    url: str
    score: float
    feedback: str  # "correct" or "wrong"
    user_label: Optional[str] = None
    timestamp: int
    url_features: Optional[dict] = None
    content_features: Optional[dict] = None


class BatchFeedbackRequest(BaseModel):
    model_config = {'protected_namespaces': ()}
    entries: List[FeedbackEntry]


class HealthResponse(BaseModel):
    model_config = {'protected_namespaces': ()}
    status: str
    model_loaded: bool
    model_version: str
    uptime_seconds: float