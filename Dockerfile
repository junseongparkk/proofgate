# ProofGate hosted desk + offline verifier.
# Pure Python 3.12 standard library: no pip install step, no build toolchain, no system packages.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080 \
    PROOFGATE_HOSTED_RECEIPTS=/tmp/proofgate_hosted_receipts.jsonl

WORKDIR /app

# Only what the hosted app and the offline verifier need. No tests, tools, caches or evidence.
COPY server.py engine.py verify_receipt.py policy_pack.json ./
COPY hosted_ui ./hosted_ui
COPY demo_ui ./demo_ui
COPY fixtures ./fixtures
COPY receipts ./receipts

RUN useradd --create-home --uid 10001 proofgate \
    && chmod -R a-w /app

USER proofgate
EXPOSE 8080

# The API key is never baked into the image. Set GEMINI_API_KEY as a runtime secret on the host.
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python3 -c "import os,urllib.request; port=os.environ.get('PORT','8080'); urllib.request.urlopen('http://127.0.0.1:'+port+'/healthz', timeout=3)"

CMD ["python3", "server.py"]
