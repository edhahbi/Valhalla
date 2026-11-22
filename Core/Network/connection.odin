package Network

import "core:nbio"
import "../Memory"
import "../Parser"

ConnectionState :: enum {
    Active,
    Closing,
    Closed,
}

Connection :: struct {
    socket : nbio.TCP_Socket,
    op_counter : u16,
    buffer : Memory.Buffer,
    parser : Parser.ValhallaParser,
    state : ConnectionState,

}

create_connection :: proc(socket : nbio.TCP_Socket, buffer_pool : ^Memory.BufferPool) -> (Connection, Memory.BufferPoolError) {
    buffer, err := Memory.buffer_pool_acquire(buffer_pool)

    if err != nil{ 
        return {},err
    }

    parser := Parser.create_vault_parser(&buffer)

    return Connection{
        socket,
        0,
        buffer,
        parser,
        .Active
    }, nil
}

destroy_connection :: proc(
    conn : ^Connection,
    server : ^ValhallaServer){
    
    nbio.close(conn.socket)
    Memory.buffer_pool_release(&server.buffer_pool,conn.buffer.id)
    Parser.parser_destroy(&conn.parser)
    conn.state = .Closed
}

close_connection :: proc(conn : ^Connection){
    conn.state = .Closing
}