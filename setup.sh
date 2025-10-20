#!/bin/bash

# AI-Powered Cybersecurity Log Analysis - Setup Script

echo "🚀 Setting up AI-Powered Cybersecurity Log Analysis..."

# Check if Python 3.11+ is installed
python_version=$(python3 --version 2>&1 | awk '{print $2}' | cut -d. -f1,2)
required_version="3.11"

if [ "$(printf '%s\n' "$required_version" "$python_version" | sort -V | head -n1)" != "$required_version" ]; then
    echo "❌ Python 3.11+ is required. Current version: $python_version"
    exit 1
fi

echo "✅ Python version check passed: $python_version"

# Create virtual environment
echo "📦 Creating virtual environment..."
python3 -m venv venv

# Activate virtual environment
echo "🔧 Activating virtual environment..."
source venv/bin/activate

# Upgrade pip
echo "⬆️ Upgrading pip..."
pip install --upgrade pip

# Install dependencies
echo "📚 Installing dependencies..."
pip install -r requirements.txt

# Create .env file if it doesn't exist
if [ ! -f .env ]; then
    echo "⚙️ Creating .env file from template..."
    cp env.example .env
    echo "📝 Please edit .env file with your actual configuration values"
else
    echo "✅ .env file already exists"
fi

echo ""
echo "🎉 Setup completed successfully!"
echo ""
echo "Next steps:"
echo "1. Edit .env file with your configuration:"
echo "   - OPENAI_API_KEY: Your OpenAI API key"
echo "   - SEQ_URL: Your Seq instance URL"
echo "   - SEQ_API_KEY: Your Seq API key (optional)"
echo ""
echo "2. Start the application:"
echo "   source venv/bin/activate"
echo "   python main.py"
echo ""
echo "3. Access the API documentation:"
echo "   http://localhost:8000/docs"
echo ""
echo "4. Check health status:"
echo "   curl http://localhost:8000/health"
echo ""
echo "Happy analyzing! 🔍"
