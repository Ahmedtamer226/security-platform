# The Red-only lab image: the vulnerable app and the OOB listener share it.
# Base already pulled for the lab (python:3.12-slim). Stdlib only, so no pip step.
FROM python:3.12-slim

WORKDIR /lab
COPY vulnapp/app.py vulnapp/app.py
COPY oob/listener.py oob/listener.py
COPY chatbot/app.py chatbot/app.py

# Drop privileges: neither service needs root, and both listen above 1024.
USER nobody

# The service to run is chosen by docker-compose (command:). Default to the app.
CMD ["python", "vulnapp/app.py"]
