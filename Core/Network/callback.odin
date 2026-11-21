package Network

import "../Memory"
import "core:nbio"
import "core:container/xar"

CallbackCtx :: struct {
    server : ^HttpServer,
    connection : ^Connection,
}

on_accept :: proc(op:^nbio.Operation, server: ^HttpServer){
    
    if op.accept.err != nil{
        return
    }

    // keep accepting new requests 
    nbio.accept_poly(server.listner, server, on_accept)

    // create a connection and assign a connection to it 

    conn_buffer , buffer_err := Memory.buffer_pool_acquire(&server.buffer_pool)

    if buffer_err != nil{
        // couldn't allocate memory for the connection
        return 
    }
    
    connection, err := xar.push_back_elem_and_get_ptr(
        &server.connections,
        Connection {
            socket = op.accept.client,
            state = .Active,
            buffer = conn_buffer,
            op_counter = 0
            }
        )
    
    if err != nil{
        return 
    }

    submit_recv(connection,server)
}

on_recv :: proc(op:^nbio.Operation, ctx: CallbackCtx){

    if op.recv.err != nil || op.recv.received == 0{
        close_connection(ctx.connection)
        return
    }

    if ctx.connection.state != .Active{
        destroy_connection(ctx.connection,ctx.server)
        return 
    }

    // TODO : handeling the written bytes

    ctx.connection.op_counter -= 1

    buffer := &ctx.connection.buffer

    submit_send(ctx.connection,ctx.server)
}

on_send :: proc(op:^nbio.Operation, ctx: CallbackCtx){

    if op.send.err != nil{
        close_connection(ctx.connection)
        return
    }

    if ctx.connection.state != .Active{
        destroy_connection(ctx.connection, ctx.server)
        return 
    }

    ctx.connection.op_counter -= 1

    // TODO : sending the written bytes 
    
    submit_recv(ctx.connection,ctx.server)
}