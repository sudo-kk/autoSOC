FROM python:3.9-slim

WORKDIR /app

# Install dependencies
COPY requirements.txt .
# If requirements.txt is missing, we install manually based on imports
# But let's assume user might not have it, so we install generic logic
RUN pip install fastapi uvicorn google-generativeai

# Copy code
COPY . .

# Create logs directory
RUN mkdir -p logs

EXPOSE 8000

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
