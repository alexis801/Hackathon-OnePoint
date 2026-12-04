"""Fixture de test : toutes les valeurs sont factices."""
import os

DATABASE_URL = "postgres://admin:factice-mdp-123@localhost/db"
SECRET_KEY = "factice-secret-django-0001"
password = os.environ["DB_PASSWORD"]
token = os.getenv("API_TOKEN")
REDIS_URL = "redis://cache:${REDIS_PASSWORD}@localhost:6379"
api_key = "your-api-key"
