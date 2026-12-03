package Tests

import "../Core/Memory"
import "../Core/Network"
import "../Core/Security"

import "core:net"
import "core:nbio"
import "core:os"
import "core:testing"

@(test)
test_receive_progress_accepts_partial_data_and_rejects_overflow :: proc(t: ^testing.T) {
	buffer := Memory.buffer_create(5)
	defer delete(buffer.data)

	testing.expect(t, Network.append_received_bytes(&buffer, 2))
	testing.expect_value(t, buffer.write_position, u32(2))
	testing.expect(t, Network.append_received_bytes(&buffer, 3))
	testing.expect_value(t, buffer.write_position, u32(5))
	testing.expect(t, !Network.append_received_bytes(&buffer, 1))
	testing.expect(t, !Network.append_received_bytes(&buffer, 0))
	testing.expect_value(t, buffer.write_position, u32(5))
}

@(test)
test_send_progress_resubmits_remaining_bytes_until_complete :: proc(t: ^testing.T) {
	buffer := Memory.buffer_create(6)
	defer delete(buffer.data)
	message := []u8{'a', 'b', 'c', 'd', 'e', 'f'}
	testing.expect(t, Memory.buffer_write(&buffer, message))

	complete, ok := Network.advance_sent_bytes(&buffer, 2)
	testing.expect(t, ok)
	testing.expect(t, !complete)
	testing.expect_value(t, string(Memory.buffer_available(&buffer)), "cdef")

	complete, ok = Network.advance_sent_bytes(&buffer, 1)
	testing.expect(t, ok)
	testing.expect(t, !complete)
	testing.expect_value(t, string(Memory.buffer_available(&buffer)), "def")

	complete, ok = Network.advance_sent_bytes(&buffer, 3)
	testing.expect(t, ok)
	testing.expect(t, complete)
	testing.expect_value(t, len(Memory.buffer_available(&buffer)), 0)
}

@(test)
test_send_progress_rejects_zero_and_excess_bytes :: proc(t: ^testing.T) {
	buffer := Memory.buffer_create(3)
	defer delete(buffer.data)
	testing.expect(t, Memory.buffer_write(&buffer, []u8{1, 2, 3}))

	complete, ok := Network.advance_sent_bytes(&buffer, 0)
	testing.expect(t, !ok)
	testing.expect(t, !complete)
	complete, ok = Network.advance_sent_bytes(&buffer, 4)
	testing.expect(t, !ok)
	testing.expect(t, !complete)
	testing.expect_value(t, buffer.read_position, u32(0))
}

@(test)
test_server_binds_the_requested_ephemeral_port :: proc(t: ^testing.T) {
	probe, probe_err := net.listen_tcp({address = nbio.IP4_Loopback, port = 0})
	testing.expect(t, probe_err == nil)
	if probe_err != nil {
		return
	}
	requested_endpoint, endpoint_err := net.bound_endpoint(probe)
	net.close(probe)
	testing.expect(t, endpoint_err == nil)
	if endpoint_err != nil {
		return
	}

	root_directory, root_err := os.temp_directory(context.allocator)
	testing.expect(t, root_err == nil)
	if root_err != nil {
		return
	}
	server, err := Network.create_server(
		nbio.IP4_Loopback,
		requested_endpoint.port,
		root_directory,
		Security.TLS_Server_Config{
			certificate_path = "Tests/testdata/tls-cert.pem",
			private_key_path = "Tests/testdata/tls-key.pem",
		},
	)
	delete(root_directory, context.allocator)
	testing.expect(t, !Network.server_error_occurred(err))
	if Network.server_error_occurred(err) {
		return
	}
	defer Network.destroy_server(&server)

	endpoint, bound_err := net.bound_endpoint(server.listener)
	testing.expect(t, bound_err == nil)
	if bound_err == nil {
		testing.expect_value(t, endpoint.port, requested_endpoint.port)
	}
}

@(test)
test_listen_rejects_an_uninitialized_server :: proc(t: ^testing.T) {
	server: Network.ValhallaServer
	testing.expect_value(t, Network.listen_server(&server), nbio.General_Error.Unsupported)
}
