package Network

import "core:container/xar"
import "core:log"
import "core:mem"
import "core:nbio"
import "core:os"

import "../Memory"
import "../Security"

ValhallaServerError :: struct {
	invalid_port: bool,
	invalid_root: bool,
	event_loop_error: nbio.General_Error,
	network_error: nbio.Network_Error,
	tls_error: Security.TLS_Error,
}

ValhallaServer :: struct {
	listener: nbio.TCP_Socket,
	root_directory: string,
	allocator: mem.Allocator,
	connections: xar.Freelist_Array(ValhallaConnection, 6),
	buffer_pool: Memory.BufferPool,
	tls_context: Security.TLS_Server_Context,
	accept_operation: ^nbio.Operation,
	loop_acquired: bool,
	started: bool,
}

create_server :: proc(
	ip_addr: nbio.IP4_Address = nbio.IP4_Loopback,
	port: int,
	root_directory: string,
	tls_config: Security.TLS_Server_Config,
	allocator: mem.Allocator = context.allocator,
) -> (server: ValhallaServer, err: ValhallaServerError) {
	if port < 0 || port > 65535 {
		return {}, ValhallaServerError{invalid_port = true}
	}

	absolute_root, root_err := os.get_absolute_path(root_directory, allocator)
	if root_err != nil {
		return {}, ValhallaServerError{invalid_root = true}
	}
	root_info, root_stat_err := os.stat_do_not_follow_links(absolute_root, allocator)
	if root_stat_err != nil {
		delete(absolute_root, allocator)
		return {}, ValhallaServerError{invalid_root = true}
	}
	root_is_directory := root_info.type == .Directory
	os.file_info_delete(root_info, allocator)
	if !root_is_directory {
		delete(absolute_root, allocator)
		return {}, ValhallaServerError{invalid_root = true}
	}

	tls_context, tls_err := Security.create_tls_server_context(tls_config)
	if tls_err != .None {
		delete(absolute_root, allocator)
		return {}, ValhallaServerError{tls_error = tls_err}
	}

	loop_err := nbio.acquire_thread_event_loop()
	if loop_err != nil {
		Security.destroy_tls_server_context(&tls_context)
		delete(absolute_root, allocator)
		return {}, ValhallaServerError{event_loop_error = loop_err}
	}

	endpoint := nbio.Endpoint{address = ip_addr, port = port}
	listener, listen_err := nbio.listen_tcp(endpoint)
	if listen_err != nil {
		nbio.release_thread_event_loop()
		Security.destroy_tls_server_context(&tls_context)
		delete(absolute_root, allocator)
		return {}, ValhallaServerError{network_error = listen_err}
	}

	xar.freelist_init(&server.connections, allocator)
	server.listener = listener
	server.root_directory = absolute_root
	server.allocator = allocator
	server.buffer_pool = Memory.buffer_pool_create()
	server.tls_context = tls_context
	server.loop_acquired = true
	log.log(log.Level.Info, "Vault server listening on ", endpoint.address, ":", endpoint.port)
	return server, {}
}

server_error_occurred :: proc(err: ValhallaServerError) -> bool {
	return err.invalid_port || err.invalid_root || err.event_loop_error != nil ||
	       err.network_error != nil || err.tls_error != .None
}

listen_server :: proc(server: ^ValhallaServer) -> nbio.General_Error {
	if !server.loop_acquired || server.started {
		return .Unsupported
	}

	server.started = true
	server.accept_operation = nbio.accept_poly(server.listener, server, on_accept)
	err := nbio.run()
	server.started = false
	return err
}

destroy_server :: proc(server: ^ValhallaServer) {
	if !server.loop_acquired {
		return
	}

	if server.accept_operation != nil {
		nbio.remove(server.accept_operation)
		server.accept_operation = nil
	}

	it := xar.iterator(&server.connections)
	for conn, idx in xar.iterate_by_ptr(&it) {
		if !xar.freelist_is_freed(&server.connections, idx) {
			destroy_connection(conn, server)
		}
	}
	xar.freelist_destroy(&server.connections)
	Memory.buffer_pool_destroy(&server.buffer_pool)
	Security.destroy_tls_server_context(&server.tls_context)
	delete(server.root_directory, server.allocator)
	server.root_directory = ""

	nbio.close(server.listener)
	if err := nbio.run(); err != nil {
		log.log(log.Level.Error, "couldn't finish closing the server listener: ", err)
	}
	nbio.release_thread_event_loop()
	server.loop_acquired = false
}
