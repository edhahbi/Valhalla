package odin_http 
import "Core/Network"

main :: proc() {
    server := Network.create_server()
    defer Network.destroy_server(&server)

    Network.listen_server(&server)
}