from openai import AsyncOpenAI
import structlog
from typing import List, Dict, Any, Optional
from datetime import datetime
from config import settings

logger = structlog.get_logger()


class LogAnalyzer:
    """AI-powered log analysis using OpenAI for cybersecurity detection"""
    
    def __init__(self):
        self.client = AsyncOpenAI(api_key=settings.openai_api_key)
        self.model = settings.openai_model
    
    async def analyze_logs_for_cyberattacks(self, logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Analyze logs for potential cyberattacks using AI
        
        Args:
            logs: List of log entries to analyze
            
        Returns:
            Analysis results with threat detection
        """
        if not logs:
            return {
                "threats_detected": [],
                "risk_level": "LOW",
                "summary": "No logs to analyze",
                "analysis_timestamp": datetime.utcnow().isoformat()
            }
        
        try:
            # Prepare log data for analysis
            log_summary = self._prepare_log_summary(logs)
            
            # Create analysis prompt
            prompt = self._create_cyberattack_analysis_prompt(log_summary)
            
            # Get AI analysis
            response = await self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {
                        "role": "system",
                        "content": """You are a cybersecurity expert analyzing application logs for potential threats and attacks. 
                        Focus on identifying patterns that could indicate:
                        - Brute force attacks
                        - SQL injection attempts
                        - XSS attacks
                        - Unauthorized access attempts
                        - Suspicious network activity
                        - Data exfiltration patterns
                        - Privilege escalation attempts
                        - Malware indicators
                        
                        Provide a structured analysis with threat levels and specific indicators."""
                    },
                    {
                        "role": "user",
                        "content": prompt
                    }
                ],
                temperature=0.1,
                max_tokens=2000
            )
            
            analysis_result = response.choices[0].message.content
            
            # Parse and structure the response
            structured_analysis = self._parse_analysis_response(analysis_result, logs)
            
            logger.info(
                "Completed cyberattack analysis",
                threats_detected=len(structured_analysis.get("threats_detected", [])),
                risk_level=structured_analysis.get("risk_level", "UNKNOWN")
            )
            
            return structured_analysis
            
        except Exception as e:
            logger.error("Error in cyberattack analysis", error=str(e))
            return {
                "threats_detected": [],
                "risk_level": "ERROR",
                "summary": f"Analysis failed: {str(e)}",
                "analysis_timestamp": datetime.utcnow().isoformat()
            }
    
    async def analyze_logs_for_anomalies(self, logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Analyze logs for unusual patterns and anomalies
        
        Args:
            logs: List of log entries to analyze
            
        Returns:
            Analysis results with anomaly detection
        """
        if not logs:
            return {
                "anomalies_detected": [],
                "anomaly_score": 0.0,
                "summary": "No logs to analyze",
                "analysis_timestamp": datetime.utcnow().isoformat()
            }
        
        try:
            # Prepare log data for analysis
            log_summary = self._prepare_log_summary(logs)
            
            # Create analysis prompt
            prompt = self._create_anomaly_analysis_prompt(log_summary)
            
            # Get AI analysis
            response = await self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {
                        "role": "system",
                        "content": """You are a cybersecurity expert analyzing application logs for unusual patterns and anomalies.
                        Look for:
                        - Unusual login patterns
                        - Abnormal request volumes
                        - Unexpected error spikes
                        - Unusual geographic access patterns
                        - Irregular timing patterns
                        - Suspicious user behavior
                        - Unusual data access patterns
                        - Performance anomalies
                        
                        Provide anomaly scores (0-1) and specific indicators."""
                    },
                    {
                        "role": "user",
                        "content": prompt
                    }
                ],
                temperature=0.1,
                max_tokens=2000
            )
            
            analysis_result = response.choices[0].message.content
            
            # Parse and structure the response
            structured_analysis = self._parse_anomaly_response(analysis_result, logs)
            
            logger.info(
                "Completed anomaly analysis",
                anomalies_detected=len(structured_analysis.get("anomalies_detected", [])),
                anomaly_score=structured_analysis.get("anomaly_score", 0.0)
            )
            
            return structured_analysis
            
        except Exception as e:
            logger.error("Error in anomaly analysis", error=str(e))
            return {
                "anomalies_detected": [],
                "anomaly_score": 0.0,
                "summary": f"Analysis failed: {str(e)}",
                "analysis_timestamp": datetime.utcnow().isoformat()
            }
    
    def _prepare_log_summary(self, logs: List[Dict[str, Any]]) -> str:
        """Prepare a summary of logs for AI analysis"""
        if not logs:
            return "No logs available for analysis"
        
        # Extract key information from logs
        log_types = {}
        error_count = 0
        warning_count = 0
        info_count = 0
        
        for log in logs[:50]:  # Limit to first 50 logs for analysis
            level = log.get('Level', 'INFO').upper()
            message = log.get('MessageTemplate', log.get('Message', ''))
            
            if level not in log_types:
                log_types[level] = []
            
            log_types[level].append(message[:200])  # Truncate long messages
            
            if level == 'ERROR':
                error_count += 1
            elif level == 'WARNING':
                warning_count += 1
            else:
                info_count += 1
        
        # Build summary
        summary = f"Log Analysis Summary:\n"
        summary += f"Total logs analyzed: {len(logs)}\n"
        summary += f"Error logs: {error_count}\n"
        summary += f"Warning logs: {warning_count}\n"
        summary += f"Info logs: {info_count}\n\n"
        
        summary += "Sample log entries by level:\n"
        for level, messages in log_types.items():
            summary += f"\n{level} logs:\n"
            for i, message in enumerate(messages[:5]):  # Show max 5 per level
                summary += f"  {i+1}. {message}\n"
        
        return summary
    
    def _create_cyberattack_analysis_prompt(self, log_summary: str) -> str:
        """Create prompt for cyberattack analysis"""
        return f"""
Analyze the following application logs for potential cyberattacks and security threats:

{log_summary}

Please provide your analysis in the following JSON format:
{{
    "threats_detected": [
        {{
            "threat_type": "string",
            "severity": "LOW|MEDIUM|HIGH|CRITICAL",
            "description": "string",
            "indicators": ["string"],
            "confidence": 0.0-1.0
        }}
    ],
    "risk_level": "LOW|MEDIUM|HIGH|CRITICAL",
    "summary": "Overall assessment",
    "recommendations": ["string"]
}}

Focus on identifying actual security threats and attacks, not just errors or warnings.
"""
    
    def _create_anomaly_analysis_prompt(self, log_summary: str) -> str:
        """Create prompt for anomaly analysis"""
        return f"""
Analyze the following application logs for unusual patterns and anomalies:

{log_summary}

Please provide your analysis in the following JSON format:
{{
    "anomalies_detected": [
        {{
            "anomaly_type": "string",
            "severity": "LOW|MEDIUM|HIGH",
            "description": "string",
            "indicators": ["string"],
            "anomaly_score": 0.0-1.0
        }}
    ],
    "overall_anomaly_score": 0.0-1.0,
    "summary": "Overall assessment",
    "recommendations": ["string"]
}}

Focus on identifying unusual patterns that could indicate security issues or operational problems.
"""
    
    def _parse_analysis_response(self, response: str, logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Parse AI response and structure it"""
        try:
            import json
            # Try to extract JSON from response
            start_idx = response.find('{')
            end_idx = response.rfind('}') + 1
            
            if start_idx != -1 and end_idx != -1:
                json_str = response[start_idx:end_idx]
                parsed = json.loads(json_str)
                
                return {
                    "threats_detected": parsed.get("threats_detected", []),
                    "risk_level": parsed.get("risk_level", "UNKNOWN"),
                    "summary": parsed.get("summary", "Analysis completed"),
                    "recommendations": parsed.get("recommendations", []),
                    "analysis_timestamp": datetime.utcnow().isoformat(),
                    "raw_response": response
                }
        except Exception as e:
            logger.warning("Failed to parse AI response as JSON", error=str(e))
        
        # Fallback if JSON parsing fails
        return {
            "threats_detected": [],
            "risk_level": "UNKNOWN",
            "summary": response,
            "recommendations": [],
            "analysis_timestamp": datetime.utcnow().isoformat(),
            "raw_response": response
        }
    
    def _parse_anomaly_response(self, response: str, logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Parse AI response for anomaly analysis and structure it"""
        try:
            import json
            # Try to extract JSON from response
            start_idx = response.find('{')
            end_idx = response.rfind('}') + 1
            
            if start_idx != -1 and end_idx != -1:
                json_str = response[start_idx:end_idx]
                parsed = json.loads(json_str)
                
                return {
                    "anomalies_detected": parsed.get("anomalies_detected", []),
                    "anomaly_score": parsed.get("overall_anomaly_score", 0.0),
                    "summary": parsed.get("summary", "Analysis completed"),
                    "recommendations": parsed.get("recommendations", []),
                    "analysis_timestamp": datetime.utcnow().isoformat(),
                    "raw_response": response
                }
        except Exception as e:
            logger.warning("Failed to parse AI response as JSON", error=str(e))
        
        # Fallback if JSON parsing fails
        return {
            "anomalies_detected": [],
            "anomaly_score": 0.0,
            "summary": response,
            "recommendations": [],
            "analysis_timestamp": datetime.utcnow().isoformat(),
            "raw_response": response
        }
