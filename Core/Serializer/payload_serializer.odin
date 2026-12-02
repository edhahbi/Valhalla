package Serializer

import "../Protocol"
import "../Memory"

serialize_message :: proc(message: ^Protocol.ValhallaMessage, buffer: ^Memory.Buffer) -> bool {
    metadata_length := len(message.metadata)
    payload_length := len(message.payload)
    if u64(metadata_length) > u64(Protocol.DEFAULT_FRAME_LIMITS.max_metadata_size) ||
       u64(payload_length) > Protocol.DEFAULT_FRAME_LIMITS.max_payload_size {
        return false
    }

    frame_header := message.header
    frame_header.metadata_length = u32(metadata_length)
    frame_header.payload_length = u64(payload_length)
    if Protocol.validate_header(frame_header, Protocol.DEFAULT_FRAME_LIMITS) != .None ||
       !Protocol.validate_metadata(frame_header.type, message.metadata, frame_header.payload_length) {
        return false
    }

    frame_length := Protocol.VALHALLA_HEADER_SIZE + metadata_length + payload_length
    if len(buffer.data) < frame_length {
        return false
    }

    encoded_header: [Protocol.VALHALLA_HEADER_SIZE]u8
    if !Protocol.encode_header(frame_header, encoded_header[:]) {
        return false
    }

    Memory.buffer_reset(buffer)
    return Memory.buffer_write(buffer, encoded_header[:]) &&
           Memory.buffer_write(buffer, message.metadata) &&
           Memory.buffer_write(buffer, message.payload)
}