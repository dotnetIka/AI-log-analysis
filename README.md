# AI-Powered Cybersecurity Log Analysis

A showcase project demonstrating the use of AI/LLMs in cybersecurity and software monitoring. This FastAPI application automatically pulls logs from Seq every 5 minutes and analyzes them using OpenAI's GPT models to detect cyberattacks and unusual patterns.

## 🚀 Features

- **Automated Log Analysis**: Pulls logs from Seq every 5 minutes
- **AI-Powered Threat Detection**: Uses OpenAI GPT models to identify cyberattacks
- **Anomaly Detection**: Detects unusual patterns and behaviors
- **RESTful API**: FastAPI-based API with comprehensive endpoints
- **Real-time Monitoring**: Continuous monitoring with configurable intervals
- **Structured Logging**: JSON-structured logs for better observability
- **Health Checks**: Built-in health monitoring for all components

## 🏗️ Architecture

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│      Seq        │    │   FastAPI App   │    │     OpenAI      │
│   (Log Source)  │◄───┤                 ├───►│   (AI Analysis) │
└─────────────────┘    └─────────────────┘    └─────────────────┘
                              │
                              ▼
                       ┌─────────────────┐
                       │   Scheduler     │
                       │ (Every 5 min)   │
                       └─────────────────┘
```

## 📋 Prerequisites

- Python 3.11+
- Seq logging platform (running and accessible)
- OpenAI API key
- Seq API key (optional but recommended)

## 🛠️ Installation

1. **Clone the repository**
   ```bash
   git clone <repository-url>
   cd AI-log-analysis
   ```

2. **Create virtual environment**
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Configure environment**
   ```bash
   cp env.example .env
   # Edit .env with your actual values
   ```

5. **Set up environment variables**
   ```bash
   # Required
   export OPENAI_API_KEY="your_openai_api_key"
   export SEQ_URL="http://your-seq-instance:5341"
   
   # Optional
   export SEQ_API_KEY="your_seq_api_key"
   export ANALYSIS_INTERVAL_MINUTES=5
   export LOG_LEVEL=INFO
   ```

## 🚀 Usage

### Start the Application

```bash
# Development mode with auto-reload
python main.py

# Or using uvicorn directly
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

### Access the API

- **API Documentation**: http://localhost:8000/docs
- **Alternative Docs**: http://localhost:8000/redoc
- **Health Check**: http://localhost:8000/health

## 📚 API Endpoints

### Core Endpoints

- `GET /` - Basic information about the API
- `GET /health` - Health check for all components
- `POST /analyze` - Manually trigger log analysis
- `GET /analysis/latest` - Get latest analysis results
- `GET /analysis/history` - Get analysis history

### Log Management

- `GET /logs/recent` - Get recent logs from Seq
- `GET /logs/query` - Query logs using Seq query language

### Scheduler Control

- `POST /scheduler/start` - Start automated analysis
- `POST /scheduler/stop` - Stop automated analysis
- `GET /scheduler/status` - Get scheduler status

## 🔧 Configuration

### Environment Variables

| Variable | Description | Default | Required |
|----------|-------------|---------|----------|
| `OPENAI_API_KEY` | OpenAI API key | - | Yes |
| `OPENAI_MODEL` | OpenAI model to use | `gpt-4` | No |
| `SEQ_URL` | Seq instance URL | - | Yes |
| `SEQ_API_KEY` | Seq API key | - | No |
| `ANALYSIS_INTERVAL_MINUTES` | Analysis interval | `5` | No |
| `LOG_LEVEL` | Logging level | `INFO` | No |
| `MAX_LOGS_PER_ANALYSIS` | Max logs per analysis | `100` | No |
| `ENABLE_CYBERATTACK_DETECTION` | Enable threat detection | `true` | No |
| `ENABLE_ANOMALY_DETECTION` | Enable anomaly detection | `true` | No |
| `CONFIDENCE_THRESHOLD` | Confidence threshold | `0.7` | No |

## 🔍 Analysis Types

### Cyberattack Detection

The AI analyzes logs for potential security threats including:

- **Brute Force Attacks**: Multiple failed login attempts
- **SQL Injection**: Suspicious database queries
- **XSS Attacks**: Cross-site scripting attempts
- **Unauthorized Access**: Suspicious access patterns
- **Network Attacks**: Unusual network activity
- **Data Exfiltration**: Suspicious data access patterns
- **Privilege Escalation**: Unusual permission changes
- **Malware Indicators**: Suspicious file operations

### Anomaly Detection

The AI identifies unusual patterns including:

- **Login Patterns**: Unusual login times or locations
- **Request Volumes**: Abnormal traffic spikes
- **Error Patterns**: Unexpected error increases
- **Geographic Patterns**: Unusual access locations
- **Timing Patterns**: Irregular access times
- **User Behavior**: Suspicious user activities
- **Data Access**: Unusual data access patterns
- **Performance**: System performance anomalies

## 📊 Example API Usage

### Manual Analysis

```bash
curl -X POST "http://localhost:8000/analyze" \
     -H "Content-Type: application/json" \
     -d '{
       "minutes_back": 10,
       "enable_cyberattack_detection": true,
       "enable_anomaly_detection": true
     }'
```

### Get Latest Results

```bash
curl "http://localhost:8000/analysis/latest"
```

### Query Specific Logs

```bash
curl "http://localhost:8000/logs/query?query=@Level='Error'&limit=20"
```

## 🏥 Health Monitoring

The application includes comprehensive health checks:

```bash
curl "http://localhost:8000/health"
```

Response includes status of:
- Seq connection
- OpenAI API connection
- Scheduler status

## 📝 Logging

The application uses structured JSON logging with the following levels:

- **INFO**: General application flow
- **WARNING**: Potential issues or high-risk detections
- **ERROR**: Errors and failures
- **DEBUG**: Detailed debugging information

## 🔒 Security Considerations

- Store API keys securely using environment variables
- Use HTTPS in production
- Implement proper authentication/authorization
- Monitor API usage and costs
- Regularly update dependencies
- Review AI analysis results for false positives

## 🚨 Alerting

The application logs high-risk threats and anomalies. Consider integrating with:

- **Email notifications**: For critical threats
- **Slack/Teams**: For team notifications
- **SIEM systems**: For enterprise integration
- **Monitoring tools**: For operational alerts

## 🧪 Testing

### Test Seq Connection

```bash
curl "http://localhost:8000/logs/recent?minutes_back=1&limit=5"
```

### Test OpenAI Integration

```bash
curl -X POST "http://localhost:8000/analyze" \
     -H "Content-Type: application/json" \
     -d '{"minutes_back": 1}'
```

## 🐛 Troubleshooting

### Common Issues

1. **Seq Connection Failed**
   - Verify Seq URL and port
   - Check network connectivity
   - Verify API key if required

2. **OpenAI API Errors**
   - Verify API key is valid
   - Check API quota and billing
   - Verify model availability

3. **No Logs Found**
   - Check Seq has recent logs
   - Verify time range settings
   - Check Seq query filters

4. **Scheduler Not Running**
   - Check application logs
   - Verify scheduler status endpoint
   - Restart application if needed

### Debug Mode

Enable debug logging:

```bash
export LOG_LEVEL=DEBUG
python main.py
```

## 📈 Performance

- **Analysis Interval**: Configurable (default 5 minutes)
- **Log Limit**: Configurable per analysis (default 100)
- **Concurrent Analysis**: Single instance to avoid conflicts
- **Memory Usage**: Optimized for continuous operation

## 🔄 Deployment

### Docker Deployment

#### Option 1: Docker Compose (Recommended)

The easiest way to run the complete stack with Seq included:

```bash
# Set your OpenAI API key
export OPENAI_API_KEY="your_openai_api_key"

# Start both Seq and the AI analysis application
docker-compose up -d

# Check status
docker-compose ps

# View logs
docker-compose logs -f ai-log-analysis
```

This will start:
- **Seq**: Available at http://localhost:5341
- **AI Analysis API**: Available at http://localhost:8000

#### Option 2: Manual Docker

```dockerfile
FROM python:3.11-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .
EXPOSE 8000

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
```

### Production Considerations

- Use production WSGI server (Gunicorn)
- Implement proper logging aggregation
- Set up monitoring and alerting
- Use environment-specific configurations
- Implement backup and recovery procedures

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🙏 Acknowledgments

- OpenAI for providing powerful AI models
- Seq for structured logging capabilities
- FastAPI for the excellent web framework
- The cybersecurity community for threat intelligence

## 📞 Support

For issues and questions:

1. Check the troubleshooting section
2. Review application logs
3. Test individual components
4. Create an issue with detailed information

---

**Note**: This is a showcase project demonstrating AI/LLM capabilities in cybersecurity. Always validate AI analysis results and implement proper security measures in production environments.
