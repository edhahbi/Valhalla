package Network

import "core:mem"
import "core:log"
import "core:nbio"
import "core:container/xar"

import "../Memory"

ValhallaServer :: struct {
    listner : nbio.TCP_Socket,
    connections : xar.Freelist_Array(ValhallaConnection, 64),
    buffer_pool : Memory.BufferPool
}

create_server :: proc (ip_addr: nbio.IP4_Address = nbio.IP4_Loopback, port: int, allocator :mem.Allocator = context.allocator) -> (ValhallaServer,nbio.Network_Error) {
    server : ValhallaServer
    
    // creating the listeing endpoint
    endpoint := nbio.Endpoint{address = ip_addr, port= 8080}
    listner, err := nbio.listen_tcp(endpoint)

    if err != nil{
        log.log(log.Level.Error, err)
        return {},err
    }

    log.log(log.Level.Info, "vault server listening on ", endpoint.address, ":",endpoint.port)
    
    server.listner = listner

    // creating the buffer pool 
    server.buffer_pool = Memory.buffer_pool_create()
    return server, nil
}


listen_server :: proc(server : ^ValhallaServer) -> nbio.General_Error{
    err := nbio.acquire_thread_event_loop()
    defer nbio.release_thread_event_loop()

    if err != nil{
        return err
    }

    nbio.accept_poly(server.listner, server, on_accept)
    return nil
}

destroy_server :: proc(server: ^ValhallaServer){
    it := xar.iterator(&server.connections)
    
    for conn, idx in xar.iterate_by_ptr(&it){
        destroy_connection(conn,server)
    }    

    Memory.buffer_pool_destroy(&server.buffer_pool)
}