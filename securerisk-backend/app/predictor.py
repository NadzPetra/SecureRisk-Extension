import json
import joblib
import numpy as np
import xgboost as xgb
from pathlib import Path
from typing import List, Dict, Optional
import time
from urllib.parse import urlparse

# Feature names must match training exactly
URL_FEATURE_NAMES = [
    "brand_in_subdomain", "count_and", "count_at",  # ← Add count_at
    "count_digits", "count_dots", "count_equal",
    "count_hyphens", "count_question","count_underscore", #"count_slashes", 
    "digit_ratio", "domain_entropy", "domain_length", "has_file_ext",
    "has_ip", "has_port", "is_https", "path_depth", #"path_length",
    "query_length", "subdomain_count", "suspicious_keyword_count",
    "suspicious_tld",# "url_length"
]  # 23 features

CONTENT_FEATURE_NAMES = [
    "scripts", "iframes", "forms", "inputs", "password_inputs",
    "hidden_inputs", "links", "external_links", "imgs",
    "has_form_action", "meta_refresh", "suspicious_form"
]

ALL_FEATURES = URL_FEATURE_NAMES + CONTENT_FEATURE_NAMES  # 31 features total

SUSPICIOUS_KEYWORDS = [
    'login', 'update', 'verify', 'secure', 'bank', 'account',
    'confirm', 'password', 'credential', 'authenticate', 'security',
    'signin', 'limited', 'suspended', 'unusual'
]

SUSPICIOUS_TLDS = {
    'tk', 'ml', 'ga', 'cf', 'top', 'xyz', 'club', 'online',
    'site', 'work', 'click', 'link', 'download'
}

BRAND_NAMES = [
    'paypal', 'apple', 'microsoft', 'amazon', 'google', 'facebook',
    'netflix', 'chase', 'wellsfargo', 'bankofamerica', 'citi', 'amex'
]

# Homograph detection
HOMOGRAPH_BRANDS = ['paypa1', 'amaz0n', 'micr0soft', 'g00gle', 'faceb00k', 'app1e', 'netfl1x']


class PhishingPredictor:
    def __init__(self, model_dir: str = "models"):
        self.model_dir = Path(model_dir)
        self.model = None
        self.scaler = None
        self.feature_names = None
        self.model_version = "1.0.0"
        self._load_model()
    
    def _load_model(self):
        """Load XGBoost model and scaler"""
        model_path = self.model_dir / "xgb_model.json"
        scaler_path = self.model_dir / "scaler.pkl"
        meta_path = self.model_dir / "feature_names.json"
        
        if model_path.exists():
            self.model = xgb.Booster()
            self.model.load_model(str(model_path))
            print(f"Loaded model from {model_path}")
        else:
            self.model = None
            print("WARNING: No trained model found. Using heuristic fallback.")
        
        if scaler_path.exists():
            self.scaler = joblib.load(scaler_path)
            print(f"Loaded scaler from {scaler_path}")
        
        if meta_path.exists():
            with open(meta_path) as f:
                meta = json.load(f)
                self.feature_names = meta.get("feature_names")
                self.model_version = meta.get("version", "1.0.0")
    
    def _scale_features(self, features: np.ndarray) -> np.ndarray:
        """Apply StandardScaler if available"""
        if self.scaler is not None:
            return self.scaler.transform(features.reshape(1, -1))[0]
        return features
    
    def _generate_reasons(self, url: str, url_features: dict, score: float) -> List[str]:
        """Generate human-readable reasons"""
        reasons = []
        u = url.lower()
        
        try:
            parsed = urlparse(u)
            hostname = parsed.hostname or ''
            domain_parts = hostname.split('.')
            domain = domain_parts[-2] if len(domain_parts) > 1 else domain_parts[0] if domain_parts else ''
        except:
            domain = ''
        
        # Homograph detection (always check, regardless of score)
        for fake in HOMOGRAPH_BRANDS:
            if fake in domain:
                reasons.append(f'Possible homograph attack: "{fake}" mimics a known brand')
                break
        
        if score < 0.3:
            positive = []
            if url_features.get('is_https', 0) == 1:
                positive.append('HTTPS')
            if url_features.get('suspicious_tld', 0) == 0:
                positive.append('common TLD')
            if url_features.get('suspicious_keyword_count', 0) == 0:
                positive.append('no suspicious keywords')
            if positive and not reasons:
                reasons.append(f"Positive indicators: {', '.join(positive)}")
            return reasons
        
        # High-risk indicators
        if url_features.get('suspicious_tld', 0) == 1:
            reasons.append("Uses suspicious top-level domain")
        if url_features.get('suspicious_keyword_count', 0) > 0:
            found = [k for k in SUSPICIOUS_KEYWORDS if k in u]
            if found:
                reasons.append(f"Contains suspicious keywords: {', '.join(found)}")
        if url_features.get('brand_in_subdomain', 0) == 1:
            reasons.append("Brand name in subdomain (potential impersonation)")
        if url_features.get('has_ip', 0) == 1:
            reasons.append("Uses IP address instead of domain")
        if url_features.get('is_https', 0) == 0:
            reasons.append("Not using HTTPS encryption")
        if url_features.get('has_port', 0) == 1:
            reasons.append("Uses non-standard port number")
        
        # Structural indicators
        if url_features.get('url_length', 0) > 100:
            reasons.append("Unusually long URL")
        if url_features.get('count_hyphens', 0) > 3:
            reasons.append("Excessive hyphens in URL")
        if url_features.get('count_dots', 0) > 4:
            reasons.append("Many dots (subdomains)")
        if url_features.get('digit_ratio', 0) > 0.3:
            reasons.append("High proportion of numbers in domain")
        if url_features.get('domain_entropy', 0) > 2.5:  # ← Lowered from 3.5
            reasons.append("Domain has high entropy (potential homograph attack)")
        if url_features.get('subdomain_count', 0) > 2:
            reasons.append("Multiple subdomains")
        if url_features.get('path_depth', 0) > 5:
            reasons.append("Deep directory structure")
        if url_features.get('query_length', 0) > 100:
            reasons.append("Long query parameters")
        
        if not reasons and score > 0.7:
            reasons.append("Multiple suspicious patterns detected by ML model")
        
        return reasons[:5]
    
    def _get_top_features(self, features: np.ndarray, feature_names: List[str]) -> List[Dict]:
        """Get top contributing features"""
        if self.model is None:
            return []
        
        importance = self.model.get_score(importance_type='gain')
        mapped = {}
        for k, v in importance.items():
            if k.startswith('f'):
                idx = int(k[1:])
                if idx < len(feature_names):
                    mapped[feature_names[idx]] = v
        
        sorted_features = sorted(mapped.items(), key=lambda x: x[1], reverse=True)
        
        return [
            {"feature": name, "importance": round(float(imp), 4)}
            for name, imp in sorted_features[:5]
        ]
    
    def predict(self, url: str, url_features: dict, 
                content_features: Optional[dict] = None) -> Dict:
        """
        Main prediction method
        """
        start_time = time.time()
        
        # Build feature vector
        url_vec = np.array([url_features.get(f, 0.0) for f in URL_FEATURE_NAMES])
        
        if content_features:
            content_vec = np.array([content_features.get(f, 0.0) for f in CONTENT_FEATURE_NAMES])
            full_features = np.concatenate([url_vec, content_vec])
            has_content = True
        else:
            full_features = np.concatenate([url_vec, np.zeros(12)])
            has_content = False
        
        # Scale
        scaled = self._scale_features(full_features)
        
        # Predict
        if self.model is not None:
            dmatrix = xgb.DMatrix(scaled.reshape(1, -1))
            ml_score = float(self.model.predict(dmatrix)[0])
        else:
            ml_score = self._heuristic_predict(url_features, content_features or {})
        
        # Rule-based override for obvious cases
        rule_score = 0.0
        u = url.lower()
        
        try:
            parsed = urlparse(u)
            hostname = parsed.hostname or ''
            domain_parts = hostname.split('.')
            domain = domain_parts[-2] if len(domain_parts) > 1 else domain_parts[0] if domain_parts else ''
        except:
            domain = ''
        
        # Homograph attacks
        for fake in HOMOGRAPH_BRANDS:
            if fake in domain:
                rule_score = 0.95
                break
        
        # Brand in domain + suspicious keywords
        if url_features.get('brand_in_subdomain', 0) == 1 and url_features.get('suspicious_keyword_count', 0) > 0:
            rule_score = max(rule_score, 0.85)
        
        # High entropy + keywords (homograph-like)
        if url_features.get('domain_entropy', 0) > 2.5 and url_features.get('suspicious_keyword_count', 0) > 0:
            rule_score = max(rule_score, 0.75)
        
        # Combine: use max of ML and rules
        final_score = max(ml_score, rule_score)
        
        # Determine risk level
        if final_score < 0.3:
            risk_level = "safe"
        elif final_score < 0.7:
            risk_level = "suspicious"
        else:
            risk_level = "dangerous"
        
        confidence = abs(final_score - 0.5) * 2
        
        inference_time = (time.time() - start_time) * 1000
        
        all_feature_names = URL_FEATURE_NAMES + CONTENT_FEATURE_NAMES
        
        return {
            "url": url,
            "phishing_score": round(final_score, 4),
            "risk_level": risk_level,
            "confidence": round(confidence, 4),
            "url_contribution": round(ml_score, 4),
            "content_contribution": round(ml_score, 4) if has_content else None,
            "top_features": self._get_top_features(scaled, all_feature_names),
            "reasons": self._generate_reasons(url, url_features, final_score),
            "model_version": self.model_version,
            "inference_time_ms": round(inference_time, 2)
        }
    
    def _heuristic_predict(self, url_features: dict, content_features: dict) -> float:
        """Fallback heuristic"""
        score = 0.0
        score += url_features.get('suspicious_tld', 0) * 0.3
        score += min(url_features.get('suspicious_keyword_count', 0) * 0.1, 0.3)
        score += url_features.get('brand_in_subdomain', 0) * 0.2
        score += url_features.get('has_ip', 0) * 0.15
        score += (1 - url_features.get('is_https', 1)) * 0.1
        score += min(url_features.get('domain_entropy', 0) / 10, 0.1)
        return min(score, 1.0)