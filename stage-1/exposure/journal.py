"""The durable record of every state change: an append-only file of JSON lines.

Each line is one record. A record is written and flushed to disk (fsync) before the response
it backs is sent, so a hard kill never loses an answered request (spec §2). A torn last line,
left by a kill in the middle of a write, was never answered and is dropped on load.

A reset or an import replaces the whole file atomically: the new content is written to a
temporary file, synced, and renamed over the old one.
"""
from __future__ import annotations

import json
import os


def encode(record: dict) -> bytes:
    """One record as a line of compact JSON."""
    return (json.dumps(record, separators=(",", ":"), ensure_ascii=False) + "\n").encode()


class Journal:
    """The journal file in `directory`."""

    def __init__(self, directory: str):
        self.directory = directory
        self.path = os.path.join(directory, "journal.jsonl")
        os.makedirs(directory, exist_ok=True)
        self.handle = None

    def load(self) -> list[dict]:
        """Every complete record, oldest first; drops a torn tail from the file."""
        records, good = [], 0
        if os.path.exists(self.path):
            with open(self.path, "rb") as handle:
                data = handle.read()
            for line in data.splitlines(keepends=True):
                if not line.endswith(b"\n"):
                    break
                try:
                    records.append(json.loads(line))
                except ValueError:
                    break
                good += len(line)
            if good != len(data):
                with open(self.path, "r+b") as handle:
                    handle.truncate(good)
                    handle.flush()
                    os.fsync(handle.fileno())
        self.handle = open(self.path, "ab")  # pylint: disable=consider-using-with
        return records

    def append(self, record: dict) -> None:
        """Write one record durably."""
        self.handle.write(encode(record))
        self.handle.flush()
        os.fsync(self.handle.fileno())

    def replace(self, records: list[dict]) -> None:
        """Replace the whole journal with `records`, atomically and durably."""
        temporary = self.path + ".tmp"
        with open(temporary, "wb") as handle:
            for record in records:
                handle.write(encode(record))
            handle.flush()
            os.fsync(handle.fileno())
        if self.handle is not None:
            self.handle.close()
        os.replace(temporary, self.path)
        self._sync_directory()
        self.handle = open(self.path, "ab")  # pylint: disable=consider-using-with

    def _sync_directory(self) -> None:
        try:
            descriptor = os.open(self.directory, os.O_RDONLY)
        except OSError:
            return          # not possible on every platform; the rename is still atomic
        try:
            os.fsync(descriptor)
        except OSError:
            pass
        finally:
            os.close(descriptor)

    def close(self) -> None:
        """Close the file."""
        if self.handle is not None:
            self.handle.close()
            self.handle = None
