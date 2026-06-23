# Step 1: Use an official Python image from Docker Hub
FROM python:3.10-slim

# Step 2: Set the working directory to /app
WORKDIR /app

# Step 3: Install dependencies: nmap and git via apt-get
RUN apt-get update && apt-get install -y nmap git


# Step 6: Install Python dependencies using pip
COPY requirements.txt ./
COPY app.py ./
RUN pip install --no-cache-dir -r requirements.txt

# Step 7: Expose port 9090 to the host
EXPOSE 9090

# Step 8: Run the app.py file
CMD ["python", "app.py"]
