"""Prometheus metrics, exposed at /api/v1/metrics/prometheus."""

from prometheus_client import Counter, Gauge, Histogram

EVENTS_INGESTED = Counter("sentinel_events_total", "Events by result", ["source_type", "result"])
INGEST_SECONDS = Histogram("sentinel_ingest_seconds", "Time to store one batch")
JOB_SECONDS = Histogram("sentinel_pipeline_job_seconds", "Detection and correlation per batch")
JOBS = Counter("sentinel_pipeline_jobs_total", "Pipeline jobs by result", ["result"])
QUEUE_DEPTH = Gauge("sentinel_pipeline_queue_depth", "Jobs waiting")
RULE_SECONDS = Histogram("sentinel_rule_seconds", "Evaluation time per rule", ["rule_id"])
RULE_HITS = Counter("sentinel_rule_hits_total", "Hits per rule", ["rule_id", "result"])
HTTP_SECONDS = Histogram("sentinel_http_seconds", "API latency", ["method", "route", "status"])
LLM_CALLS = Counter("sentinel_llm_calls_total", "LLM calls by result", ["result"])
