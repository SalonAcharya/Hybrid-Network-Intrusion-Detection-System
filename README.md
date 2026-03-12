# Hybrid NIDS using Suricata + Machine Learning

## Architecture

Suricata → ML Collector → FastAPI Backend → Database → React Dashboard

## Components

- backend/ → FastAPI API
- collector/ → Suricata log parser + ML predictor
- ml-model/ → Training scripts and model files
- frontend/ → React dashboard

uvicorn app.main:app --reload
