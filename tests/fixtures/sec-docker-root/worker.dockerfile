FROM python:3.12-slim
USER app
RUN echo "installation"
USER root
CMD ["python", "worker.py"]
