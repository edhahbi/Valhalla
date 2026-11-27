package Network

import "core:nbio"
import "../Memory"
import "../Parser"

ConnectionState :: enum {
    Active,
    Closing,
    Closed,
}

ValhallaConnection :: struct {
    socket : nbio.TCP_Socket,
    op_counter : u16,
    request_buffer : Memory.Buffer,
    response_buffer : Memory.Buffer,
    parser : Parser.ValhallaParser,
    state : ConnectionState,

}

create_connection :: proc(socket : nbio.TCP_Socket, buffer_pool : ^Memory.BufferPool) -> (ValhallaConnection, Memory.BufferPoolError) {
    request_buffer, err := Memory.buffer_pool_acquire(buffer_pool)

    if err != nil{ 
        return {},err
    }

    response_buffer, response_err := Memory.buffer_pool_acquire(buffer_pool)
    if response_err != nil {
        Memory.buffer_pool_release(buffer_pool, request_buffer.id)
        return {}, response_err
    }

    parser := Parser.create_vault_parser(&request_buffer)

    return ValhallaConnection{
        socket,
        0,
        request_buffer,
        response_buffer,
        parser,
        .Active,
    }, nil
}

destroy_connection :: proc(
    conn : ^ValhallaConnection,
    server : ^ValhallaServer){
    
    nbio.close(conn.socket)
    Memory.buffer_pool_release(&server.buffer_pool, conn.request_buffer.id)
    Memory.buffer_pool_release(&server.buffer_pool, conn.response_buffer.id)
    Parser.parser_destroy(&conn.parser)
    conn.state = .Closed
}

close_connection :: proc(conn : ^ValhallaConnection){
    conn.state = .Closing
}