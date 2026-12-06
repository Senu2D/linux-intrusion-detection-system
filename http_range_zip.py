"""Read selected parts of a large public ZIP through verified HTTP byte ranges."""

import io
import time
import urllib.request
from collections import OrderedDict
from http.client import HTTPException


class HTTPRangeFile(io.RawIOBase):
    """Provide ZIP's seek/read interface with a small cache and an explicit transfer budget."""

    def __init__(self, url: str, size: int, budget: int = 64 * 1024 * 1024):
        super().__init__()
        if size <= 0 or budget <= 0:
            raise ValueError("archive size and transfer budget must be positive")
        self.url = url
        self.size = size
        self.budget = budget
        self.position = 0
        self.block_size = 512 * 1024
        self.cache = OrderedDict()
        self.bytes_fetched = 0
        self.requests_completed = 0

    def seekable(self):
        return True

    def readable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=io.SEEK_SET):
        if whence == io.SEEK_SET:
            position = offset
        elif whence == io.SEEK_CUR:
            position = self.position + offset
        elif whence == io.SEEK_END:
            position = self.size + offset
        else:
            raise ValueError("unsupported seek origin")
        if position < 0:
            raise ValueError("cannot seek before the archive")
        self.position = position
        return position

    def block(self, index: int) -> bytes:
        if index in self.cache:
            self.cache.move_to_end(index)
            return self.cache[index]
        first = index * self.block_size
        last = min(first + self.block_size, self.size) - 1
        if self.bytes_fetched + last - first + 1 > self.budget:
            raise ValueError("bounded archive transfer budget exhausted")
        request = urllib.request.Request(
            self.url, headers={"Range": f"bytes={first}-{last}",
                               "User-Agent": "Linux-IDS-research-audit/1.0"}
        )
        for attempt in range(3):
            try:
                with urllib.request.urlopen(request, timeout=30) as response:
                    expected = f"bytes {first}-{last}/{self.size}"
                    if response.status != 206 or response.headers.get("Content-Range") != expected:
                        raise ValueError("server did not provide the requested archive range")
                    data = response.read(last - first + 2)
                if len(data) != last - first + 1:
                    raise ValueError("incomplete archive range")
                break
            except (OSError, HTTPException):
                if attempt == 2:
                    raise
                time.sleep(0.5)
        self.bytes_fetched += len(data)
        self.requests_completed += 1
        self.cache[index] = data
        if len(self.cache) > 8:
            self.cache.popitem(last=False)
        return data

    def read(self, size=-1):
        remaining = max(0, self.size - self.position)
        amount = remaining if size is None or size < 0 else min(size, remaining)
        if amount > 16 * 1024 * 1024:
            raise ValueError("read a large ZIP member incrementally")
        pieces = []
        while amount:
            index, offset = divmod(self.position, self.block_size)
            data = self.block(index)
            piece = data[offset:offset + amount]
            pieces.append(piece)
            self.position += len(piece)
            amount -= len(piece)
        return b"".join(pieces)
