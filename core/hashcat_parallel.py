import os
import sys
from pathlib import Path

HASHCAT_PATH = Path(__file__).parent / "hashcat_modules"

if str(HASHCAT_PATH) not in sys.path:
    sys.path.insert(0, str(HASHCAT_PATH))

import hcmp


def extract_project_esalts(esalts_buf, algorithm):
    return [{"algorithm": algorithm}]


class HashcatParallelEngine:

    def __init__(self, algorithm, processes=None):

        self.algorithm = algorithm.strip().lower()

        if processes is None:
            processes = min(os.cpu_count() or 1, 4)

        if not isinstance(processes, int) or processes < 1:
            raise ValueError("Processes must be a positive integer.")

        self.ctx = {
            "module_name": "project_hash_adapter",
            "parallelism": processes,
            "salts_buf": bytes(572),
            "esalts_buf": bytes(2056),
            "st_salts_buf": bytes(572),
            "st_esalts_buf": bytes(2056)
        }

        self.initialized = False

    def start(self):

        if self.initialized:
            raise RuntimeError("Engine is already initialized.")

        hcmp.init(
            self.ctx,
            lambda buffer: extract_project_esalts(
                buffer, self.algorithm
            )
        )

        self.initialized = True

    def hash_batch(self, passwords):

        if not self.initialized:
            raise RuntimeError("Engine is not initialized.")

        password_bytes = [
            password.encode("utf-8")
            for password in passwords
        ]

        return hcmp.handle_queue(
            self.ctx,
            password_bytes,
            salt_id=0,
            is_selftest=False
        )

    def close(self):

        if self.initialized:
            try:
                hcmp.term(self.ctx)
            finally:
                self.initialized = False