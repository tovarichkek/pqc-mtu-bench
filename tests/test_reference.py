import json
from pathlib import Path
import shutil
import subprocess

import pytest

from pqcbench.kdf import confirmation_tag, derive_keys
from pqcbench.modes import MODES


def test_reference_wire_sizes_and_key_derivation():
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is not installed")
    version = subprocess.check_output([node, "--version"], text=True).strip()
    if tuple(map(int, version[1:].split("."))) < (24, 22, 3):
        pytest.skip("the reference requires Node.js 24.22.3 or newer")

    script = Path(__file__).resolve().parents[1] / "scripts" / "reference-bench.cjs"
    probe = """
        const assert = require('node:assert/strict');
        const { deriveKeys, modes, protocol } = require(process.argv[1]);
        const result = modes.map(mode => {
            const exchange = protocol(mode);
            const client = exchange.hello();
            const server = exchange.server(client.message);
            const [key, tag] = exchange.finish(client, server.message);
            assert.deepEqual(exchange.confirm(server, tag), key);
            const damaged = Buffer.from(tag);
            damaged[0] ^= 1;
            assert.throws(() => exchange.confirm(server, damaged), /confirmation failed/);
            return [mode.name, [client.message.length, server.message.length, tag.length]];
        });
        const keys = deriveKeys('x25519+ml-kem-768', Buffer.alloc(64, 7),
                                Buffer.from('M1'), Buffer.from('M2'));
        console.log(JSON.stringify({ sizes: Object.fromEntries(result),
                                     keys: keys.map(key => key.toString('hex')) }));
    """
    observed = json.loads(subprocess.check_output([node, "-e", probe, str(script)], text=True))
    assert observed["sizes"] == {mode.name: list(mode.message_sizes) for mode in MODES}
    key, confirm_key, transcript = derive_keys("x25519+ml-kem-768", bytes([7]) * 64, b"M1", b"M2")
    assert observed["keys"] == [key.hex(), confirmation_tag(confirm_key, transcript).hex()]
