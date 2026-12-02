package Memory
Buffer :: struct {
    id : Maybe(u32),
    data : []u8,
    read_position : u32,
    write_position : u32,
}


buffer_create :: proc(size: u32) -> Buffer{
    data,err := make([]u8,size)
    return Buffer{
        nil,
        data,
        0,
        0
    }
}  

buffer_destroy :: proc(buffer: ^Buffer){
    if buffer.id == nil{
        panic("cannot destory a buffer pool buffer")
    }
    delete(buffer.data)
}

buffer_available :: proc(buffer: ^Buffer) -> []u8 {
    if buffer.read_position >= buffer.write_position {
        return buffer.data[:0]
    }
    return buffer.data[buffer.read_position:buffer.write_position]
}

buffer_write :: proc(buffer: ^Buffer, data: []u8) -> bool {
    if len(data) > len(buffer.data) - int(buffer.write_position) {
        return false
    }

    for byte, index in data {
        buffer.data[int(buffer.write_position) + index] = byte
    }
    buffer.write_position += u32(len(data))
    return true
}

buffer_advance_read :: proc(buffer: ^Buffer, count: u32) {
    if count <= buffer.write_position - buffer.read_position {
        buffer.read_position += count
    }
}

buffer_compact :: proc(buffer: ^Buffer) {
    unread_length := buffer.write_position - buffer.read_position
    for index in 0..<unread_length {
        buffer.data[index] = buffer.data[int(buffer.read_position) + int(index)]
    }
    buffer.read_position = 0
    buffer.write_position = unread_length
}

buffer_reset :: proc(buffer : ^Buffer) {
    buffer.read_position = 0
    buffer.write_position = 0
}