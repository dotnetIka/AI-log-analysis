from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Dict, Any, Optional
import structlog
from datetime import datetime
import asyncio

from config import settings
from seq_client import SeqClient
from log_analyzer import LogAnalyzer
from scheduler import AnalysisScheduler

# Configure structured logging
structlog.configure(
    processors=[
        structlog.stdlib.filter_by_level,
        structlog.stdlib.add_logger_name,
        structlog.stdlib.add_log_level,
        structlog.stdlib.PositionalArgumentsFormatter(),
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
        structlog.processors.UnicodeDecoder(),
        structlog.processors.JSONRenderer()
    ],
    context_class=dict,
    logger_factory=structlog.stdlib.LoggerFactory(),
    wrapper_class=structlog.stdlib.BoundLogger,
    cache_logger_on_first_use=True,
)

logger = structlog.get_logger()

# Initialize FastAPI app
app = FastAPI(
    title="AI-Powered Cybersecurity Log Analysis",
    description="A showcase project demonstrating AI/LLM usage in cybersecurity and software monitoring",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc"
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize components
seq_client = SeqClient()
log_analyzer = LogAnalyzer()
analysis_scheduler = AnalysisScheduler(seq_client, log_analyzer)

# Pydantic models for API responses
class ThreatDetection(BaseModel):
    threat_type: str
    severity: str
    description: str
    indicators: List[str]
    confidence: float

class AnomalyDetection(BaseModel):
    anomaly_type: str
    severity: str
    description: str
    indicators: List[str]
    anomaly_score: float

class AnalysisResult(BaseModel):
    analysis_timestamp: str
    logs_analyzed: int
    threats_detected: List[ThreatDetection]
    anomalies_detected: List[AnomalyDetection]
    risk_level: str
    anomaly_score: float
    summary: str
    recommendations: List[str]

class AnalysisRequest(BaseModel):
    minutes_back: Optional[int] = 5
    enable_cyberattack_detection: Optional[bool] = True
    enable_anomaly_detection: Optional[bool] = True

class HealthCheck(BaseModel):
    status: str
    timestamp: str
    version: str
    components: Dict[str, str]

# Global state for storing analysis results
latest_analysis_results: Optional[AnalysisResult] = None
analysis_history: List[AnalysisResult] = []

@app.on_event("startup")
async def startup_event():
    """Initialize the application on startup"""
    logger.info("Starting AI-Powered Cybersecurity Log Analysis API")
    
    # Start the scheduled analysis
    await analysis_scheduler.start()
    
    logger.info("Application startup completed")

@app.on_event("shutdown")
async def shutdown_event():
    """Cleanup on application shutdown"""
    logger.info("Shutting down application")
    await analysis_scheduler.stop()
    logger.info("Application shutdown completed")

@app.get("/", response_model=Dict[str, str])
async def root():
    """Root endpoint with basic information"""
    return {
        "message": "AI-Powered Cybersecurity Log Analysis API",
        "version": "1.0.0",
        "docs": "/docs",
        "health": "/health"
    }

@app.get("/health", response_model=HealthCheck)
async def health_check():
    """Health check endpoint"""
    try:
        # Test Seq connection
        seq_status = "healthy"
        try:
            await seq_client.get_recent_logs(minutes_back=1)
        except Exception as e:
            seq_status = f"unhealthy: {str(e)}"
        
        # Test OpenAI connection
        openai_status = "healthy"
        try:
            await log_analyzer.client.models.list()
        except Exception as e:
            openai_status = f"unhealthy: {str(e)}"
        
        return HealthCheck(
            status="healthy",
            timestamp=datetime.utcnow().isoformat(),
            version="1.0.0",
            components={
                "seq": seq_status,
                "openai": openai_status,
                "scheduler": "running" if analysis_scheduler.is_running else "stopped"
            }
        )
    except Exception as e:
        logger.error("Health check failed", error=str(e))
        raise HTTPException(status_code=500, detail=f"Health check failed: {str(e)}")

@app.post("/analyze", response_model=AnalysisResult)
async def analyze_logs(request: AnalysisRequest, background_tasks: BackgroundTasks):
    """Manually trigger log analysis"""
    try:
        logger.info("Manual analysis requested", request=request.dict())
        
        # Pull logs from Seq
        logs = await seq_client.get_recent_logs(minutes_back=request.minutes_back)
        
        if not logs:
            return AnalysisResult(
                analysis_timestamp=datetime.utcnow().isoformat(),
                logs_analyzed=0,
                threats_detected=[],
                anomalies_detected=[],
                risk_level="LOW",
                anomaly_score=0.0,
                summary="No logs found for analysis",
                recommendations=[]
            )
        
        # Perform analysis
        threats_result = {}
        anomalies_result = {}
        
        if request.enable_cyberattack_detection:
            threats_result = await log_analyzer.analyze_logs_for_cyberattacks(logs)
        
        if request.enable_anomaly_detection:
            anomalies_result = await log_analyzer.analyze_logs_for_anomalies(logs)
        
        # Combine results
        analysis_result = AnalysisResult(
            analysis_timestamp=datetime.utcnow().isoformat(),
            logs_analyzed=len(logs),
            threats_detected=[
                ThreatDetection(**threat) for threat in threats_result.get("threats_detected", [])
            ],
            anomalies_detected=[
                AnomalyDetection(**anomaly) for anomaly in anomalies_result.get("anomalies_detected", [])
            ],
            risk_level=threats_result.get("risk_level", "LOW"),
            anomaly_score=anomalies_result.get("anomaly_score", 0.0),
            summary=f"Threats: {threats_result.get('summary', 'N/A')}. Anomalies: {anomalies_result.get('summary', 'N/A')}",
            recommendations=threats_result.get("recommendations", []) + anomalies_result.get("recommendations", [])
        )
        
        # Store results
        global latest_analysis_results, analysis_history
        latest_analysis_results = analysis_result
        analysis_history.append(analysis_result)
        
        # Keep only last 100 analysis results
        if len(analysis_history) > 100:
            analysis_history = analysis_history[-100:]
        
        logger.info(
            "Analysis completed",
            threats_count=len(analysis_result.threats_detected),
            anomalies_count=len(analysis_result.anomalies_detected),
            risk_level=analysis_result.risk_level
        )
        
        return analysis_result
        
    except Exception as e:
        logger.error("Analysis failed", error=str(e))
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")

@app.get("/analysis/latest", response_model=AnalysisResult)
async def get_latest_analysis():
    """Get the latest analysis results"""
    if latest_analysis_results is None:
        raise HTTPException(status_code=404, detail="No analysis results available")
    
    return latest_analysis_results

@app.get("/analysis/history", response_model=List[AnalysisResult])
async def get_analysis_history(limit: int = 10):
    """Get analysis history"""
    return analysis_history[-limit:] if analysis_history else []

@app.get("/logs/recent")
async def get_recent_logs(minutes_back: int = 5, limit: int = 50):
    """Get recent logs from Seq"""
    try:
        logs = await seq_client.get_recent_logs(minutes_back=minutes_back)
        return {
            "logs": logs[:limit],
            "total_count": len(logs),
            "requested_limit": limit,
            "timestamp": datetime.utcnow().isoformat()
        }
    except Exception as e:
        logger.error("Failed to retrieve recent logs", error=str(e))
        raise HTTPException(status_code=500, detail=f"Failed to retrieve logs: {str(e)}")

@app.get("/logs/query")
async def query_logs(query: str, limit: int = 50):
    """Query logs using Seq query language"""
    try:
        logs = await seq_client.get_logs_by_query(query, count=limit)
        return {
            "logs": logs,
            "total_count": len(logs),
            "query": query,
            "timestamp": datetime.utcnow().isoformat()
        }
    except Exception as e:
        logger.error("Failed to query logs", error=str(e), query=query)
        raise HTTPException(status_code=500, detail=f"Failed to query logs: {str(e)}")

@app.post("/scheduler/start")
async def start_scheduler():
    """Start the scheduled analysis"""
    try:
        await analysis_scheduler.start()
        return {"message": "Scheduler started successfully"}
    except Exception as e:
        logger.error("Failed to start scheduler", error=str(e))
        raise HTTPException(status_code=500, detail=f"Failed to start scheduler: {str(e)}")

@app.post("/scheduler/stop")
async def stop_scheduler():
    """Stop the scheduled analysis"""
    try:
        await analysis_scheduler.stop()
        return {"message": "Scheduler stopped successfully"}
    except Exception as e:
        logger.error("Failed to stop scheduler", error=str(e))
        raise HTTPException(status_code=500, detail=f"Failed to stop scheduler: {str(e)}")

@app.get("/scheduler/status")
async def get_scheduler_status():
    """Get scheduler status"""
    return {
        "is_running": analysis_scheduler.is_running,
        "interval_minutes": settings.analysis_interval_minutes,
        "next_run": analysis_scheduler.get_next_run_time().isoformat() if analysis_scheduler.is_running else None
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level=settings.log_level.lower()
    )
