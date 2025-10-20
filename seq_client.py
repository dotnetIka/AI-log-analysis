import httpx
import structlog
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta
from config import settings

logger = structlog.get_logger()


class SeqClient:
    """Client for pulling logs from Seq logging platform"""
    
    def __init__(self):
        self.base_url = settings.seq_url.rstrip('/')
        self.api_key = settings.seq_api_key
        self.headers = {}
        
        if self.api_key:
            self.headers['X-Seq-ApiKey'] = self.api_key
    
    async def get_recent_logs(self, minutes_back: int = 5) -> List[Dict[str, Any]]:
        """
        Pull recent logs from Seq
        
        Args:
            minutes_back: How many minutes back to pull logs from
            
        Returns:
            List of log entries
        """
        try:
            # Calculate time range
            end_time = datetime.utcnow()
            start_time = end_time - timedelta(minutes=minutes_back)
            
            # Format timestamps for Seq API
            start_iso = start_time.isoformat() + 'Z'
            end_iso = end_time.isoformat() + 'Z'
            
            # Build query URL
            query_url = f"{self.base_url}/api/events/raw"
            
            # Query parameters
            params = {
                'count': settings.max_logs_per_analysis,
                'from': start_iso,
                'to': end_iso,
                'render': 'true'
            }
            
            async with httpx.AsyncClient() as client:
                response = await client.get(
                    query_url,
                    headers=self.headers,
                    params=params,
                    timeout=30.0
                )
                response.raise_for_status()
                
                logs = response.json()
                logger.info(
                    "Retrieved logs from Seq",
                    count=len(logs),
                    time_range=f"{start_iso} to {end_iso}"
                )
                
                return logs
                
        except httpx.HTTPError as e:
            logger.error("Failed to retrieve logs from Seq", error=str(e))
            raise
        except Exception as e:
            logger.error("Unexpected error retrieving logs", error=str(e))
            raise
    
    async def get_logs_by_query(self, query: str, count: int = 100) -> List[Dict[str, Any]]:
        """
        Get logs using Seq's query language
        
        Args:
            query: Seq query string
            count: Maximum number of logs to return
            
        Returns:
            List of log entries
        """
        try:
            query_url = f"{self.base_url}/api/events/raw"
            
            params = {
                'count': count,
                'q': query,
                'render': 'true'
            }
            
            async with httpx.AsyncClient() as client:
                response = await client.get(
                    query_url,
                    headers=self.headers,
                    params=params,
                    timeout=30.0
                )
                response.raise_for_status()
                
                logs = response.json()
                logger.info(
                    "Retrieved logs by query from Seq",
                    query=query,
                    count=len(logs)
                )
                
                return logs
                
        except httpx.HTTPError as e:
            logger.error("Failed to retrieve logs by query from Seq", error=str(e), query=query)
            raise
        except Exception as e:
            logger.error("Unexpected error retrieving logs by query", error=str(e), query=query)
            raise
