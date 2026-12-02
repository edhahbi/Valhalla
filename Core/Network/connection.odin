package Network

import "core:nbio"
import "core:container/xar"
import "../Memory"
import "../Parser"
import "../Transfer"

ConnectionState :: enum {
    Active,
    Closing,
    Closed,
}

ValhallaConnection :: struct {
	socket: nbio.TCP_Socket,
	op_counter: u16,
	request_buffer: Memory.Buffer,
	response_buffer: Memory.Buffer,
	parser: Parser.ValhallaParser,
	transfer: Transfer.State,
	state: ConnectionState,
	index: int,
	operation: ^nbio.Operation,
}

destroy_connection :: proc(conn: ^ValhallaConnection, server: ^ValhallaServer) {
	if conn.operation != nil {
		nbio.remove(conn.operation)
		conn.operation = nil
	}
	conn.op_counter = 0
	Transfer.cleanup(&conn.transfer, true)
	nbio.close(conn.socket)
	Memory.buffer_pool_release(&server.buffer_pool, conn.request_buffer.id)
	Memory.buffer_pool_release(&server.buffer_pool, conn.response_buffer.id)
	Parser.parser_destroy(&conn.parser)
	conn.state = .Closed
}

close_connection :: proc(conn: ^ValhallaConnection, server: ^ValhallaServer) {
	if conn.state == .Closed {
		return
	}
	conn.state = .Closing
	if conn.op_counter == 0 {
		index := conn.index
		destroy_connection(conn, server)
		if index >= 0 {
			xar.freelist_release(&server.connections, index)
		}
	}
}