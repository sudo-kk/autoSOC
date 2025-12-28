FROM python:3.10-slim

WORKDIR /app

# Install Flask
RUN pip install flask

COPY . .

# Expose port
EXPOSE 5000

# Run the application
CMD ["python", "server.py"]
