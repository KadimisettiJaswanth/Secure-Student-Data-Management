"""Runs the API for the load test with the evaluation's pinned clock (weekday 11:00 campus
time), so latency results don't depend on the hour the test runs at. Evaluation only.

    python -m evaluation.serve --port 8010
"""
import argparse

import uvicorn

from evaluation import common

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8010)
    args = parser.parse_args()
    common.pin_working_hours()
    from app.main import app

    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="warning", access_log=False)
