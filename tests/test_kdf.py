from pqcbench.kdf import confirmation_tag, derive_keys


def test_derivation_is_deterministic_and_separates_keys():
    args = ("hybrid", b"x" * 32 + b"k" * 32, b"hello", b"reply")
    session, confirmation, transcript = derive_keys(*args)
    assert len(session) == len(confirmation) == len(transcript) == 32
    assert session != confirmation
    assert derive_keys(*args) == (session, confirmation, transcript)
    assert len(confirmation_tag(confirmation, transcript)) == 32


def test_derivation_binds_both_secrets_mode_and_messages():
    base = derive_keys("hybrid", b"x" * 32 + b"k" * 32, b"hello", b"reply")
    assert base != derive_keys("hybrid", b"a" * 32 + b"k" * 32, b"hello", b"reply")
    assert base != derive_keys("hybrid", b"x" * 32 + b"b" * 32, b"hello", b"reply")
    assert base != derive_keys("other", b"x" * 32 + b"k" * 32, b"hello", b"reply")
    assert base != derive_keys("hybrid", b"x" * 32 + b"k" * 32, b"Hello", b"reply")
    assert base != derive_keys("hybrid", b"x" * 32 + b"k" * 32, b"hello", b"Reply")


def test_transcript_has_unambiguous_message_boundaries():
    assert derive_keys("test", b"x" * 32, b"a", b"bc") != derive_keys("test", b"x" * 32, b"ab", b"c")
