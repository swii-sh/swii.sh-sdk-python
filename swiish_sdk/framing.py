import struct
import msgpack
from typing import Dict, Optional

MAX_HEADER_BYTES = 1024 * 1024
MAX_DATA_BYTES = 16 * 1024 * 1024


class Frame:
    def __init__(self, metadata: Optional[Dict[str, str]] = None, data: bytes = b""):
        self.metadata = metadata or {}
        self.data = data

    def __repr__(self):
        return f"Frame(metadata={self.metadata}, data_len={len(self.data)})"


async def read_frame(reader) -> Frame:
    # 1. Read header length (4 bytes, little endian)
    len_buf = await reader.readexactly(4)
    header_len = struct.unpack("<I", len_buf)[0]
    if header_len > MAX_HEADER_BYTES:
        raise ValueError(f"Frame header too large: {header_len}")

    # 2. Read msgpack header data
    header_data = await reader.readexactly(header_len)
    header_dict = msgpack.unpackb(header_data)
    
    # Extract metadata map. Go maps map msgpack key "metadata"
    metadata = header_dict.get("metadata", {})

    # 3. Read data length (4 bytes, little endian)
    len_buf = await reader.readexactly(4)
    data_len = struct.unpack("<I", len_buf)[0]
    if data_len > MAX_DATA_BYTES:
        raise ValueError(f"Frame payload too large: {data_len}")

    # 4. Read data payload
    data = await reader.readexactly(data_len)

    return Frame(metadata=metadata, data=data)


async def write_frame(writer, frame: Frame) -> None:
    # 1. Msgpack encode header structure: {"metadata": {...}}
    header_dict = {"metadata": frame.metadata}
    header_data = msgpack.packb(header_dict)

    # 2. Write header length + header data
    writer.write(struct.pack("<I", len(header_data)))
    writer.write(header_data)

    # 3. Write data length + data payload
    writer.write(struct.pack("<I", len(frame.data)))
    writer.write(frame.data)
    
    await writer.drain()
