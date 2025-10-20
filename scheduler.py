import asyncio
import structlog
from datetime import datetime, timedelta
from typing import Optional
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.interval import IntervalTrigger

from config import settings
from seq_client import SeqClient
from log_analyzer import LogAnalyzer

logger = structlog.get_logger()


class AnalysisScheduler:
    """Scheduler for automated log analysis"""
    
    def __init__(self, seq_client: SeqClient, log_analyzer: LogAnalyzer):
        self.seq_client = seq_client
        self.log_analyzer = log_analyzer
        self.scheduler = AsyncIOScheduler()
        self.is_running = False
        self.job_id = "log_analysis_job"
    
    async def start(self):
        """Start the scheduled analysis"""
        if self.is_running:
            logger.warning("Scheduler is already running")
            return
        
        try:
            # Add the analysis job
            self.scheduler.add_job(
                self._run_analysis,
                trigger=IntervalTrigger(minutes=settings.analysis_interval_minutes),
                id=self.job_id,
                name="Automated Log Analysis",
                max_instances=1,
                coalesce=True
            )
            
            # Start the scheduler
            self.scheduler.start()
            self.is_running = True
            
            logger.info(
                "Analysis scheduler started",
                interval_minutes=settings.analysis_interval_minutes
            )
            
            # Run initial analysis
            await self._run_analysis()
            
        except Exception as e:
            logger.error("Failed to start scheduler", error=str(e))
            raise
    
    async def stop(self):
        """Stop the scheduled analysis"""
        if not self.is_running:
            logger.warning("Scheduler is not running")
            return
        
        try:
            self.scheduler.shutdown(wait=True)
            self.is_running = False
            
            logger.info("Analysis scheduler stopped")
            
        except Exception as e:
            logger.error("Failed to stop scheduler", error=str(e))
            raise
    
    async def _run_analysis(self):
        """Run the automated log analysis"""
        try:
            logger.info("Starting scheduled log analysis")
            
            # Pull recent logs
            logs = await self.seq_client.get_recent_logs(
                minutes_back=settings.analysis_interval_minutes
            )
            
            if not logs:
                logger.info("No logs found for scheduled analysis")
                return
            
            logger.info(
                "Retrieved logs for analysis",
                log_count=len(logs)
            )
            
            # Perform cyberattack analysis
            threats_result = {}
            if settings.enable_cyberattack_detection:
                threats_result = await self.log_analyzer.analyze_logs_for_cyberattacks(logs)
                
                # Log high-risk threats
                threats_detected = threats_result.get("threats_detected", [])
                high_risk_threats = [
                    t for t in threats_detected 
                    if t.get("severity") in ["HIGH", "CRITICAL"]
                ]
                
                if high_risk_threats:
                    logger.warning(
                        "High-risk threats detected",
                        threat_count=len(high_risk_threats),
                        threats=[t.get("threat_type") for t in high_risk_threats]
                    )
            
            # Perform anomaly analysis
            anomalies_result = {}
            if settings.enable_anomaly_detection:
                anomalies_result = await self.log_analyzer.analyze_logs_for_anomalies(logs)
                
                # Log high-score anomalies
                anomalies_detected = anomalies_result.get("anomalies_detected", [])
                high_score_anomalies = [
                    a for a in anomalies_detected 
                    if a.get("anomaly_score", 0) > settings.confidence_threshold
                ]
                
                if high_score_anomalies:
                    logger.warning(
                        "High-score anomalies detected",
                        anomaly_count=len(high_score_anomalies),
                        anomalies=[a.get("anomaly_type") for a in high_score_anomalies]
                    )
            
            # Store results for API access
            await self._store_analysis_results(
                logs, threats_result, anomalies_result
            )
            
            logger.info(
                "Scheduled analysis completed",
                threats_detected=len(threats_result.get("threats_detected", [])),
                anomalies_detected=len(anomalies_result.get("anomalies_detected", [])),
                risk_level=threats_result.get("risk_level", "UNKNOWN")
            )
            
        except Exception as e:
            logger.error("Scheduled analysis failed", error=str(e))
    
    async def _store_analysis_results(self, logs, threats_result, anomalies_result):
        """Store analysis results for API access"""
        try:
            from main import latest_analysis_results, analysis_history
            
            # Create analysis result
            analysis_result = {
                "analysis_timestamp": datetime.utcnow().isoformat(),
                "logs_analyzed": len(logs),
                "threats_detected": threats_result.get("threats_detected", []),
                "anomalies_detected": anomalies_result.get("anomalies_detected", []),
                "risk_level": threats_result.get("risk_level", "LOW"),
                "anomaly_score": anomalies_result.get("anomaly_score", 0.0),
                "summary": f"Threats: {threats_result.get('summary', 'N/A')}. Anomalies: {anomalies_result.get('summary', 'N/A')}",
                "recommendations": threats_result.get("recommendations", []) + anomalies_result.get("recommendations", [])
            }
            
            # Update global state
            latest_analysis_results = analysis_result
            analysis_history.append(analysis_result)
            
            # Keep only last 100 analysis results
            if len(analysis_history) > 100:
                analysis_history = analysis_history[-100:]
                
        except Exception as e:
            logger.error("Failed to store analysis results", error=str(e))
    
    def get_next_run_time(self) -> Optional[datetime]:
        """Get the next scheduled run time"""
        if not self.is_running:
            return None
        
        try:
            job = self.scheduler.get_job(self.job_id)
            if job:
                return job.next_run_time
        except Exception as e:
            logger.error("Failed to get next run time", error=str(e))
        
        return None
