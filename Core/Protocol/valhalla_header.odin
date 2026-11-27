package Protocol

import "core:encoding/uuid"

ValhallaHeader :: struct {
    magic: u32,
    version: u8,
    type: ValhallaMessageType,
    payload_length: u32,
}

MAGIC :: 0x564F4C54 // VOLT
VERSION :: 1
VALHALLA_HEADER_SIZE :: 11