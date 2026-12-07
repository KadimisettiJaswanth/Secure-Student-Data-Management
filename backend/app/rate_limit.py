from slowapi import Limiter
from slowapi.util import get_remote_address

# Per-IP rate limiting, applied to individual routes with @limiter.limit(...)
limiter = Limiter(key_func=get_remote_address)
