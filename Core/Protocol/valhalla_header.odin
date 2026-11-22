package Protocol

import "core:encoding/uuid"

ValhallaMagic :: enum u8{
    VLT
}

ValhallaVersion :: enum u8{
    VLT1 = 1
}

ValhallaHeader :: struct {
    magic: ValhallaMagic,
    version: ValhallaVersion,
    type: ValhallaMessageType,
    request_id : uuid.Identifier,
    payload_length: u32,
}

MAGIC :: 0x564F4C54 // VOLT
VERSION :: 1