"""Offline pure-Python QR code SVG generator matching official AmneziaVPN protocol.

Official AmneziaVPN scanner expects (from amnezia-client client/core/utils/qrCodeUtils.cpp):
- For vpn:// / full configs: series of QR codes where each frame is Base64URL (no padding) of
  QDataStream BigEndian: int16(1984) + uint8(chunksCount) + uint8(chunkIndex) + uint32(partLen) + partBytes
  with chunkSize = 850 bytes of raw qCompress(json) bytes.
- For plain WireGuard/AmneziaWG .conf: single plain QR code with raw .conf text.
"""

from __future__ import annotations

import base64
import io
import math
import struct

import segno

AMNEZIA_QR_MAGIC = 1984
AMNEZIA_QR_CHUNK_SIZE = 850


def make_qr_svg(text: str, scale: int = 5, border: int = 3) -> str:
    """Encode text as a crisp standalone SVG QR code suitable for dark UIs and phone cameras."""
    data = (text or "").strip()
    if not data:
        raise ValueError("Пустой текст для генерации QR-кода")
    qr = segno.make(data, error="l", boost_error=False)
    buf = io.BytesIO()
    qr.save(
        buf,
        kind="svg",
        scale=scale,
        border=border,
        dark="#000000",
        light="#ffffff",
        xmldecl=False,
        omitsize=True,
    )
    return buf.getvalue().decode("utf-8")


def encode_amnezia_qr_chunks(
    compressed_data: bytes,
    chunk_size: int = AMNEZIA_QR_CHUNK_SIZE,
) -> list[str]:
    """Pack raw qCompress bytes into official AmneziaVPN QR frame payload strings."""
    if not compressed_data:
        raise ValueError("Пустые данные для генерации QR-серии AmneziaVPN")
    if chunk_size <= 0:
        raise ValueError("Некорректный размер чанка QR")

    chunks_count = math.ceil(len(compressed_data) / chunk_size)
    if chunks_count > 255:
        raise ValueError("Слишком большой конфиг для QR-серии AmneziaVPN")

    payloads: list[str] = []
    for idx in range(chunks_count):
        part = compressed_data[idx * chunk_size : (idx + 1) * chunk_size]
        # Qt QDataStream default is BigEndian; QByteArray is written as uint32 length + bytes
        frame = struct.pack(">hBBI", AMNEZIA_QR_MAGIC, chunks_count, idx, len(part)) + part
        payloads.append(base64.urlsafe_b64encode(frame).decode("ascii").rstrip("="))
    return payloads


def make_amnezia_qr_svgs_from_compressed(
    compressed_data: bytes,
    scale: int = 4,
    border: int = 3,
) -> list[str]:
    """Generate SVG QR frames from raw qCompress bytes."""
    return [make_qr_svg(chunk, scale=scale, border=border) for chunk in encode_amnezia_qr_chunks(compressed_data)]


def make_amnezia_qr_svgs_from_vpn_uri(
    vpn_uri: str,
    scale: int = 4,
    border: int = 3,
) -> list[str]:
    """Decode vpn:// URI to raw qCompress bytes and generate official AmneziaVPN QR SVG frames."""
    text = (vpn_uri or "").strip()
    if not text.startswith("vpn://"):
        raise ValueError("Ожидается ссылка, начинающаяся с vpn://")
    b64_part = text[6:].strip()
    padded = b64_part + "=" * ((-len(b64_part)) % 4)
    compressed_data = base64.urlsafe_b64decode(padded)
    return make_amnezia_qr_svgs_from_compressed(compressed_data, scale=scale, border=border)
