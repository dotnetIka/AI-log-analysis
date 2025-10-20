from pydantic_settings import BaseSettings
from typing import Optional
import os


class Settings(BaseSettings):
    # OpenAI Configuration
    openai_api_key: str
    openai_model: str = "gpt-4"
    
    # Seq Configuration
    seq_url: str
    seq_api_key: Optional[str] = None
    
    # Application Configuration
    analysis_interval_minutes: int = 5
    log_level: str = "INFO"
    max_logs_per_analysis: int = 100
    
    # Security Analysis Configuration
    enable_cyberattack_detection: bool = True
    enable_anomaly_detection: bool = True
    confidence_threshold: float = 0.7
    
    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


# Global settings instance
settings = Settings()
