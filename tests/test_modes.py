from importlib.util import find_spec

import pytest

from pqcbench.modes import MODE_NAMES, make_mode
from pqcbench.oqs_backend import load_oqs


def test_configuration_sizes():
    expected = {
        "x25519": (32, 32, 32),
        "ml-kem-768": (1184, 1088, 32),
        "x25519+ml-kem-768": (1216, 1120, 32),
        "ml-kem-512": (800, 768, 32),
        "x25519+ml-kem-512": (832, 800, 32),
        "ml-kem-1024": (1568, 1568, 32),
        "x25519+ml-kem-1024": (1600, 1600, 32),
    }
    assert tuple(expected) == MODE_NAMES
    assert {name: make_mode(name).message_sizes for name in MODE_NAMES} == expected
    with pytest.raises(ValueError, match="unknown mode"):
        make_mode("kyber-512")


def check_exchange(name):
    mode = make_mode(name)
    client, hello = mode.client_hello()
    server, reply = mode.server_flight(hello)
    client_key, confirmation = mode.client_finish(client, reply)
    assert len(client_key) == 32
    assert mode.server_finish(server, confirmation) == client_key
    assert tuple(map(len, (hello, reply, confirmation))) == mode.message_sizes
    changed = bytes([confirmation[0] ^ 1]) + confirmation[1:]
    with pytest.raises(ValueError, match="confirmation failed"):
        mode.server_finish(server, changed)
    with pytest.raises(ValueError, match="expected 32 bytes"):
        mode.server_finish(server, confirmation[:-1])
    assert mode.handshake()[0] != hello


def test_x25519_exchange():
    check_exchange("x25519")


def test_wrong_first_and_second_message_lengths():
    mode = make_mode("x25519")
    client, hello = mode.client_hello()
    with pytest.raises(ValueError, match="M1"):
        mode.server_flight(hello[:-1])
    with pytest.raises(ValueError, match="M2"):
        mode.client_finish(client, b"")


def test_confirmation_from_a_different_handshake_is_rejected():
    mode = make_mode("x25519")
    _, hello = mode.client_hello()
    server, _ = mode.server_flight(hello)
    _, _, another_confirmation = mode.handshake()
    with pytest.raises(ValueError, match="confirmation failed"):
        mode.server_finish(server, another_confirmation)


@pytest.fixture(scope="module")
def native_oqs():
    if find_spec("oqs") is None:
        pytest.skip("liboqs-python is not installed")
    return load_oqs()


@pytest.mark.oqs
@pytest.mark.parametrize("name", [name for name in MODE_NAMES if name != "x25519"])
def test_native_oqs_exchange(native_oqs, name):
    check_exchange(name)


@pytest.mark.oqs
def test_native_oqs_ciphertext_implicit_rejection(native_oqs):
    mode = make_mode("ml-kem-768")
    client, hello = mode.client_hello()
    server, reply = mode.server_flight(hello)
    tampered = bytes([reply[0] ^ 1]) + reply[1:]
    _, confirmation = mode.client_finish(client, tampered)
    with pytest.raises(ValueError, match="confirmation failed"):
        mode.server_finish(server, confirmation)
