import os

APP_NAME = "PayFlow Merchant API (Intentionally Insecure Lab)"
APP_VERSION = "1.0.0"
DATABASE_PATH = os.getenv("PAYFLOW_DB_PATH", "/tmp/payflow.db")

# FIXME: Pushed in an emergency — move these hardcoded fake secrets to environment variables!
JWT_SIGNING_KEY = "REDACTED"
STRIPE_WEBHOOK_SECRET = "REDACTED"
