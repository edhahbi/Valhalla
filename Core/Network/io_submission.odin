package Network

import "core:nbio"
import "../Network"

// TODO : handle connection closing 

submit_recv :: proc(connection : ^ValhallaConnection ,server : ^ValhallaServer){

    if connection.state != .Active{
        return 
    }
    
    connection.op_counter += 1

    buffer := &connection.request_buffer

    nbio.recv_poly(
        connection.socket,
        {buffer.data[buffer.write_position:]},
        CallbackCtx{server,connection},
        on_recv)
}

submit_send :: proc(connection : ^ValhallaConnection ,server : ^ValhallaServer){

    if connection.state != .Active{
        return 
    }

    connection.op_counter += 1

    buffer := &connection.response_buffer
    nbio.send_poly(
        connection.socket,
        {buffer.data[buffer.read_position:buffer.write_position]},
        CallbackCtx{server,connection},
        on_send,
        all = false,
    )
}
