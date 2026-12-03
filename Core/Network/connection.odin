package Network

import "core:nbio"
import "core:container/xar"
import "../Memory"
import "../Parser"
import "../Handler"
import "../Security"

ConnectionState :: enum {
    Active,
    Closing,
    Closed,
}

TLS_Send_Action :: enum {
	None,
	Handshake,
	Read_Continue,
	Protocol_Write_Continue,
	Protocol_Response,
}

ValhallaConnection :: struct {
	socket: nbio.TCP_Socket,
	op_counter: u16,
	request_buffer: Memory.Buffer,
	response_buffer: Memory.Buffer,
	parser: Parser.ValhallaParser,
	transfer: Handler.State,
	state: ConnectionState,
	index: int,
	operation: ^nbio.Operation,
	tls: Security.TLS_Session,
	tls_input_buffer: Memory.Buffer,
	tls_output_buffer: Memory.Buffer,
	tls_send_action: TLS_Send_Action,
}

destroy_connection :: proc(conn: ^ValhallaConnection, server: ^ValhallaServer) {
	if conn.operation != nil {
		nbio.remove(conn.operation)
		conn.operation = nil
	}
	conn.op_counter = 0
	Handler.cleanup(&conn.transfer, true)
	Security.destroy_tls_session(&conn.tls)
	nbio.close(conn.socket)
	Memory.buffer_pool_release(&server.buffer_pool, conn.request_buffer.id)
	Memory.buffer_pool_release(&server.buffer_pool, conn.response_buffer.id)
	delete(conn.tls_input_buffer.data)
	delete(conn.tls_output_buffer.data)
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