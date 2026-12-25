"""Read a pinned source file; the caller checks its size and digest."""
from __future__ import annotations

import time
import urllib.error
import urllib.request

ATTEMPTS = 5


def read(url: str, limit: int) -> bytes:
    """At most LIMIT bytes of URL. A server that is busy (5xx, 429) or a
    connection that breaks gets four more tries; any other answer is final."""
    for attempt in range(ATTEMPTS):
        try:
            with urllib.request.urlopen(url, timeout=45) as response:
                return response.read(limit)
        except urllib.error.HTTPError as error:
            if error.code < 500 and error.code != 429 or attempt == ATTEMPTS - 1:
                raise
        except OSError:
            if attempt == ATTEMPTS - 1:
                raise
        time.sleep(3 * 2 ** attempt)
    raise AssertionError("unreachable")
