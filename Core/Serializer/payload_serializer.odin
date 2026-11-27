package Serializer 

import "core:encoding/endian"
import "../Protocol"
import "../Memory"

// TODO : Serialize the request payload 
serialize_payload :: proc(message : ^Protocol.ValhallaMessage ,payload: ^Memory.Buffer) -> (ok: bool){
    switch message.header.type{
        case .PING:
            break
        case .PONG:
            break
        case .ERROR:
            break
    }

    return true
}

serialize_message :: proc(message: ^Protocol.ValhallaMessage, buffer: ^Memory.Buffer) -> bool {
    if message.header.payload_length != 0 || len(buffer.data) < Protocol.VALHALLA_HEADER_SIZE {
        return false
    }

    header: [Protocol.VALHALLA_HEADER_SIZE]u8
    endian.put_u32(header[0:4], .Big, message.header.magic)
    header[4] = message.header.version
    endian.put_u16(header[5:7], .Big, u16(message.header.type))
    endian.put_u32(header[7:Protocol.VALHALLA_HEADER_SIZE], .Big, message.header.payload_length)

    Memory.buffer_reset(buffer)
    return Memory.buffer_write(buffer, header[:])
}