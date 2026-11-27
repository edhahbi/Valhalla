package odin_http 
import "Core/Network"
import "core:nbio"

main :: proc() {
    ip_addr := nbio.IP4_Any;
    port := 9050;
    server := Network.create_server(ip_addr, port)
    defer Network.destroy_server(&server)
    Network.listen_server(&server)
}