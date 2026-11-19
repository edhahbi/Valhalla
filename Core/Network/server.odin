package Network

import "core:net"
import "core:log"

HttpServer :: struct {
    endpoint : net.Endpoint,
    listen_socket : net.TCP_Socket,
}

create_server :: proc () -> HttpServer {
    endpoint := net.Endpoint{address = net.IP4_Loopback, port= 8080}
    listner, err := net.listen_tcp(endpoint)
    if err != nil{
        log.log(log.Level.Error, err)
    }

    log.log(log.Level.Info, "listening on ", endpoint.address, ":",endpoint.port)
    return HttpServer{endpoint,listner}
}

destroy_server :: proc(server : ^HttpServer){
    net.close(server.listen_socket)
}

listen_server :: proc(server : ^HttpServer){
    for {
        client, source, accept_err := net.accept_tcp(server.listen_socket)
        if accept_err != nil {
            log.log(log.Level.Warning , "accept failed: ", accept_err)
        }
        log.log(log.Level.Info, "client connected", source)

        handle_client_server(server,client)
    }
}

handle_client_server :: proc(server : ^HttpServer, client : net.TCP_Socket) {
    defer net.close(client)

    buffer : [1024]byte
    for {
        n, err := net.recv_tcp(client,buffer[:])
        // client closed connection
        if err != nil || n == 0{
            return 
        }

        sent := 0
        for sent < n{
            written, send_err := net.send_tcp(client,buffer[sent:n])
            if send_err != nil{
                return
            }
            sent += written
        }
    }
}