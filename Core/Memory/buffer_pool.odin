package Memory

BUFFER_SIZE :: 4096 
BUFFER_COUNT :: 1024 


// free_ids contains u32 so 0 = this buffer is free , x this buffer is owned by x
// so a connection can only get the buffer it already owns 

BufferPool :: struct {
    bfs : [][]u8,
    free_ids : []bool,  
    free_count : u32,
    buffer_count : u32,
    buffer_size : u32
}

buffer_pool_create :: proc(buffer_count:u32 = BUFFER_COUNT, buffer_size:u32 = BUFFER_SIZE) -> BufferPool{
    bp := BufferPool{
        bfs = make([][]u8, buffer_count),
        free_ids = make([]bool, buffer_count),
        free_count = buffer_count,
        buffer_count = buffer_count,
        buffer_size = buffer_size
    }

    for bf_idx in 0..<buffer_count {
        bp.bfs[bf_idx] = make([]u8, buffer_size)
        bp.free_ids[bf_idx] = true
    }

    for &id_state in bp.free_ids{
        id_state = true
    }

    return bp;
}

buffer_pool_destroy :: proc(bp: ^BufferPool) {
    for &buffer in bp.bfs {
        delete(buffer)
    }
    delete(bp.bfs)
    delete(bp.free_ids)
    bp.free_count = 0
}

buffer_pool_acquire :: proc(bp : ^BufferPool) -> (
    Buffer,
    BufferPoolError){

    if bp.free_count == 0{
        return {},.FullBufferPool
    }

    for id_state, id_idx in bp.free_ids {
        if id_state {
            bf_id := u32(id_idx)
            bp.free_ids[id_idx] = false
            bp.free_count -= 1

            buffer := Buffer{
                id = bf_id,
                data = bp.bfs[bf_id][:],
                read_position = 0,
                write_position = 0,
            }
            return buffer ,.None
        }
    }

    return {}, .FullBufferPool
}

// caviate a connection can release a buffer it doesn't own 
buffer_pool_release :: proc(bp: ^BufferPool, bf_id : Maybe(u32)){
    
    id : u32
    switch v in bf_id {
        case nil :
            return 
        case u32 :
            id = v
    }

    assert(id < bp.buffer_count)

    if !bp.free_ids[id]{
        for &b in bp.bfs[id]{
            b = 0
        }
        bp.free_ids[id] = true
        bp.free_count += 1
    }

}