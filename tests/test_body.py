"""Bounded decoding of response bodies."""

from __future__ import annotations

import gzip
import zlib

import pytest

from lodge_egress._body import ACCEPT_ENCODING, BodyDecodeError, BoundedDecoder

TEXT = b"the quick brown fox jumps over the lazy dog " * 20


def _deflate_raw(data: bytes) -> bytes:
    packer = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    return packer.compress(data) + packer.flush()


def _decode_all(decoder: BoundedDecoder, payload: bytes, room: int, step: int) -> bytes:
    out = b""
    for start in range(0, len(payload), step):
        decoded, more = decoder.feed(payload[start : start + step], room - len(out))
        out += decoded
        assert not more
    return out


@pytest.mark.parametrize(
    ("coding", "payload"),
    [
        (None, TEXT),
        ("identity", TEXT),
        ("gzip", gzip.compress(TEXT)),
        ("x-gzip", gzip.compress(TEXT)),
        (" GZip ", gzip.compress(TEXT)),
        ("deflate", zlib.compress(TEXT)),
        ("deflate", _deflate_raw(TEXT)),
    ],
)
def test_each_offered_encoding_decodes_in_pieces(coding: str | None, payload: bytes) -> None:
    assert _decode_all(BoundedDecoder(coding), payload, len(TEXT), 7) == TEXT


@pytest.mark.parametrize("coding", [None, "gzip", "deflate"])
def test_exactly_full_is_not_truncated_and_one_more_byte_is(coding: str | None) -> None:
    packed = {None: TEXT, "gzip": gzip.compress(TEXT), "deflate": zlib.compress(TEXT)}[coding]
    assert BoundedDecoder(coding).feed(packed, len(TEXT)) == (TEXT, False)
    assert BoundedDecoder(coding).feed(packed, len(TEXT) - 1) == (TEXT[:-1], True)


def test_no_room_left_still_detects_more_output() -> None:
    # zlib reads max_length=0 as "no limit", so zero room must not become that.
    decoded, more = BoundedDecoder("gzip").feed(gzip.compress(TEXT), 0)
    assert (decoded, more) == (b"", True)


def test_a_bomb_never_expands_past_the_room() -> None:
    bomb = gzip.compress(b"\0" * (32 * 1024 * 1024), compresslevel=9)
    decoded, more = BoundedDecoder("gzip").feed(bomb, 4096)
    assert (len(decoded), more) == (4096, True)


@pytest.mark.parametrize("coding", ["br", "zstd", "compress", "gzip, deflate", "gzip, gzip"])
def test_encodings_that_were_not_offered_are_refused(coding: str) -> None:
    with pytest.raises(BodyDecodeError, match=f"Content-Encoding {coding!r}"):
        BoundedDecoder(coding)


def test_only_bounded_encodings_are_offered() -> None:
    assert ACCEPT_ENCODING == "gzip, deflate"


def test_corrupt_gzip_is_refused() -> None:
    with pytest.raises(BodyDecodeError, match="gzip response body is corrupt"):
        BoundedDecoder("gzip").feed(b"definitely not gzip", 100)


def test_deflate_corrupt_after_its_first_good_bytes_is_refused() -> None:
    # A valid zlib header settles the format. The next byte opens a block of
    # the reserved type 3, which no deflate stream may contain.
    decoder = BoundedDecoder("deflate")
    assert decoder.feed(zlib.compress(TEXT)[:2], 10_000) == (b"", False)
    with pytest.raises(BodyDecodeError, match="deflate response body is corrupt"):
        decoder.feed(b"\xff" * 64, 10_000)


def test_deflate_that_is_neither_zlib_nor_raw_is_refused() -> None:
    with pytest.raises(BodyDecodeError, match="deflate response body is corrupt"):
        BoundedDecoder("deflate").feed(b"\xff" * 64, 100)


def test_a_negative_room_is_refused_rather_than_read_as_no_limit() -> None:
    # zlib reads max_length 0 as "no limit", which room -1 would ask for.
    with pytest.raises(ValueError, match="room must be zero or more"):
        BoundedDecoder("gzip").feed(gzip.compress(b"\0" * 1_000_000), -1)


@pytest.mark.parametrize("step", [1, 7, 10_000])
def test_every_gzip_member_is_decoded(step: int) -> None:
    payload = gzip.compress(b"first member ") + gzip.compress(b"second member")
    decoder = BoundedDecoder("gzip")

    assert _decode_all(decoder, payload, 1_000, step) == b"first member second member"
    decoder.finish()


def test_gzip_members_share_one_room() -> None:
    payload = gzip.compress(b"a" * 60) + gzip.compress(b"b" * 60)

    decoded, more = BoundedDecoder("gzip").feed(payload, 100)

    assert (decoded, more) == (b"a" * 60 + b"b" * 40, True)


def test_zero_padding_after_gzip_is_ignored() -> None:
    decoder = BoundedDecoder("gzip")

    assert _decode_all(decoder, gzip.compress(TEXT) + b"\0" * 64, 10_000, 5) == TEXT
    decoder.finish()


def test_data_after_a_gzip_member_that_is_not_gzip_is_refused() -> None:
    with pytest.raises(BodyDecodeError, match="corrupt"):
        BoundedDecoder("gzip").feed(gzip.compress(TEXT) + b"trailing junk", 10_000)


@pytest.mark.parametrize("payload", [zlib.compress(TEXT), _deflate_raw(TEXT)])
def test_data_after_a_deflate_stream_is_refused(payload: bytes) -> None:
    with pytest.raises(BodyDecodeError, match="data after its end"):
        BoundedDecoder("deflate").feed(payload + b"more", 10_000)


@pytest.mark.parametrize(
    ("coding", "payload"),
    [("gzip", gzip.compress(TEXT)), ("deflate", zlib.compress(TEXT))],
)
def test_a_stream_cut_short_is_refused_at_the_end(coding: str, payload: bytes) -> None:
    decoder = BoundedDecoder(coding)
    decoder.feed(payload[:30], 10_000)

    with pytest.raises(BodyDecodeError, match="ends before its stream does"):
        decoder.finish()


@pytest.mark.parametrize("coding", [None, "gzip", "deflate"])
def test_an_empty_body_finishes_cleanly(coding: str | None) -> None:
    # A HEAD or 204 response may say gzip and carry no bytes at all.
    BoundedDecoder(coding).finish()
