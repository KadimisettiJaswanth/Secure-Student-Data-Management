class ServiceError(Exception):
    """Raised by services; turned into an HTTP error response by the handler in main.py.

    `extra` fields are added next to "detail" in the JSON body (e.g. risk score and reasons).
    """

    def __init__(self, status_code: int, detail: str, extra: dict | None = None):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail
        self.extra = extra or {}


def not_found(what: str) -> ServiceError:
    return ServiceError(404, f"{what} not found.")
