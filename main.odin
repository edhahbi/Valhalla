package odin_http 

import "Core/Network"
import "core:log"
import "core:nbio"
import "core:os"

main :: proc() {
	ip_addr := nbio.IP4_Loopback
	port := 9050
	root_directory, root_found := os.lookup_env_alloc("VAULT_ROOT", context.allocator)
	if !root_found || len(root_directory) == 0 {
		log.log(.Error, "VAULT_ROOT must be set to an existing directory")
		return
	}

	server, err := Network.create_server(ip_addr, port, root_directory)
	if Network.server_error_occurred(err) {
		log.log(.Error, "couldn't create server: ", err)
		return
	}
	defer Network.destroy_server(&server)

	listen_err := Network.listen_server(&server)
	if listen_err != nil {
		log.log(.Error, "server event loop failed: ", listen_err)
	}
}