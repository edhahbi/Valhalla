package odin_http 
import "Core/Network"

main :: proc() {
    server := Network.sever_create()
    defer Network.sever_destroy(&server)

    Network.server_listen(&server)
}