package Network

import "core:nbio"

submit_recv :: proc(connection : ^Connection ,server : ^HttpServer){

    if connection.state != .Active{
        return 
    }

    connection.op_counter += 1

    buffer := &connection.buffer

    nbio.recv_poly(
        connection.socket,
        {buffer.data[buffer.write_position:]},
        CallbackCtx{server,connection},
        on_recv)
}

submit_send :: proc(connection : ^Connection ,server : ^HttpServer){
    if connection.state != .Active{
        return 
    }

    connection.op_counter += 1

    buffer := &connection.buffer    
    nbio.send_poly(
        connection.socket,
        {buffer.data[buffer.read_position:buffer.write_position]},
        CallbackCtx{server,connection},
        on_send
    )
}
