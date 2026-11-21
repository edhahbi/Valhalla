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
    parser : Parser.IncrementalParser,
    state : ConnectionState,

}

destroy_connection :: proc(
    conn : ^Connection,
    server : ^HttpServer){
    
    nbio.close(conn.socket)
    Memory.buffer_pool_release(&server.buffer_pool,conn.buffer.id)
    Parser.parser_destroy(&conn.parser)
    conn.state = .Closed
}

close_connection :: proc(conn : ^Connection){
    conn.state = .Closing
}