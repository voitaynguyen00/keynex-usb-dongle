class MockTransport:
    """Scripted transport: list of (expected_capdu, response_data, sw)."""
    name = "mock"

    def __init__(self, script):
        self.script = list(script)
        self.sent = []

    def transmit(self, capdu: bytes):
        assert self.script, f"unexpected APDU: {capdu.hex()}"
        expected, resp, sw = self.script.pop(0)
        assert capdu == expected, (
            f"APDU mismatch:\n  got      {capdu.hex()}\n  expected {expected.hex()}")
        self.sent.append(capdu)
        return resp, sw

    def close(self):
        pass
