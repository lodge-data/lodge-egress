"""Reading a response body without letting its encoding outgrow the cap.

The cap on a body has to apply to the bytes the caller receives, which for a
compressed response are the decoded bytes. An HTTP client decodes each chunk
it reads with no limit on the output, so a few kilobytes of gzip can expand to
gigabytes in a single call before any cap is checked. This module reads the
raw bytes and decodes them itself, asking zlib for at most what still fits.

Only the encodings zlib can decode within a limit are ever offered to a
server: ``gzip`` and ``deflate``. A server that answers with anything else
(``br``, ``zstd``, or several encodings stacked) is refused instead of decoded.

A compressed body must also be whole. A gzip body may hold several members,
which are all decoded, and may end in zero padding. Anything else after the
end of the stream, or a stream that stops before its end, is refused rather
than returned as if it were the complete body.
"""

from __future__ import annotations

import zlib
from typing import Final

#: The ``Accept-Encoding`` every egress request carries.
ACCEPT_ENCODING: Final = "gzip, deflate"

_GZIP_WBITS: Final = zlib.MAX_WBITS | 16
_ZLIB_WBITS: Final = zlib.MAX_WBITS
_RAW_DEFLATE_WBITS: Final = -zlib.MAX_WBITS


class BodyDecodeError(ValueError):
    """The body used an encoding that was not offered, or did not decode."""


class BoundedDecoder:
    """Decode one response body, never producing more than the room left.

    ``feed`` returns the decoded bytes that fit and whether the body had more.
    Once it reports more, the caller stops reading: the body is truncated.
    Otherwise the caller calls ``finish`` after the last chunk, which refuses
    a compressed body that stopped before its end.
    """

    def __init__(self, content_encoding: str | None) -> None:
        coding = (content_encoding or "identity").strip().lower()
        self._coding = "gzip" if coding == "x-gzip" else coding
        if self._coding not in {"identity", "gzip", "deflate"}:
            raise BodyDecodeError(
                f"the response used Content-Encoding {content_encoding!r}, which was not "
                f"offered ({ACCEPT_ENCODING}) and cannot be decoded within the size limit"
            )
        self._inflater = self._new_inflater()
        # deflate is sent both zlib-wrapped and raw in the wild. Until the
        # first bytes decode, a failure means "try raw" rather than "corrupt".
        self._deflate_undecided = self._coding == "deflate"
        # Whether compressed bytes arrived since the last stream ended.
        self._open = False

    def _new_inflater(self) -> zlib._Decompress:
        return zlib.decompressobj(_GZIP_WBITS if self._coding == "gzip" else _ZLIB_WBITS)

    def feed(self, data: bytes, room: int) -> tuple[bytes, bool]:
        """The decoded bytes of ``data`` that fit in ``room``, and whether more remained."""
        if room < 0:
            raise ValueError(f"room must be zero or more, not {room}")
        if self._coding == "identity":
            return data[:room], len(data) > room
        # One byte past the room tells "exactly full" apart from "overflowed".
        # It also keeps max_length above zero, which zlib reads as "no limit".
        decoded = self._inflate_all(data, room + 1)
        return decoded[:room], len(decoded) > room

    def finish(self) -> None:
        """Refuse a compressed body whose last stream never reached its end."""
        if self._open:
            raise BodyDecodeError(f"the {self._coding} response body ends before its stream does")

    def _inflate_all(self, data: bytes, limit: int) -> bytes:
        """Decode ``data`` across stream boundaries, at most ``limit`` bytes."""
        out = bytearray()
        while data and len(out) < limit:
            data = (
                self._after_stream(data)
                if self._inflater.eof
                else self._inflate_into(out, data, limit)
            )
        return bytes(out)

    def _inflate_into(self, out: bytearray, data: bytes, limit: int) -> bytes:
        """Decode ``data`` of the current stream into ``out``, keeping ``out``
        within ``limit``. Returns the bytes after the stream's end, if it ended."""
        self._open = True
        out += self._inflate(data, limit - len(out))
        self._open = not self._inflater.eof
        return self._inflater.unused_data if self._inflater.eof else b""

    def _after_stream(self, data: bytes) -> bytes:
        """What follows a finished stream: another gzip member, zero padding, or an error."""
        if self._coding != "gzip":
            raise BodyDecodeError("the deflate response body has data after its end")
        rest = data.lstrip(b"\x00")
        self._inflater = self._new_inflater() if rest else self._inflater
        return rest

    def _inflate(self, data: bytes, limit: int) -> bytes:
        try:
            decoded = self._inflater.decompress(data, limit)
        except zlib.error as error:
            if not self._deflate_undecided:
                raise BodyDecodeError(f"the {self._coding} response body is corrupt") from error
            self._deflate_undecided = False
            self._inflater = zlib.decompressobj(_RAW_DEFLATE_WBITS)
            return self._inflate(data, limit)
        self._deflate_undecided = False
        return decoded
