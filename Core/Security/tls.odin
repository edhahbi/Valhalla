package Security

import "core:c"
import "core:mem"
import "core:net"
import "core:strings"

foreign import tls_shim {
	"../../build/tls_shim.o",
	"system:ssl",
	"system:crypto",
}
foreign tls_shim {
	vh_tls_server_context_create :: proc(certificate_path, private_key_path: cstring, error: ^c.int) -> rawptr ---
	vh_tls_server_context_free :: proc(ctx: rawptr) ---
	vh_tls_server_session_create :: proc(ctx: rawptr, error: ^c.int) -> rawptr ---
	vh_tls_client_session_create :: proc(
		socket: c.intptr_t,
		server_name, trusted_ca_path: cstring,
		error: ^c.int,
	) -> rawptr ---
	vh_tls_server_session_free :: proc(session: rawptr) ---
	vh_tls_client_session_free :: proc(session: rawptr) ---
	vh_tls_session_feed :: proc(session: rawptr, data: rawptr, length: c.int) -> c.int ---
	vh_tls_server_handshake :: proc(session: rawptr) -> c.int ---
	vh_tls_server_session_read :: proc(
		session: rawptr,
		buffer: rawptr,
		length: c.int,
		step: ^c.int,
	) -> c.int ---
	vh_tls_server_session_write :: proc(
		session: rawptr,
		buffer: rawptr,
		length: c.int,
		step: ^c.int,
	) -> c.int ---
	vh_tls_client_session_read :: proc(session: rawptr, buffer: rawptr, length: c.int) -> c.int ---
	vh_tls_client_session_write :: proc(session: rawptr, buffer: rawptr, length: c.int) -> c.int ---
	vh_tls_session_pending_ciphertext :: proc(session: rawptr) -> c.int ---
	vh_tls_session_pending_plaintext :: proc(session: rawptr) -> c.int ---
	vh_tls_session_drain_ciphertext :: proc(session: rawptr, buffer: rawptr, length: c.int) -> c.int ---
}

TLS_Server_Config :: struct {
	certificate_path: string,
	private_key_path: string,
}

TLS_Server_Context :: struct {
	handle: rawptr,
}

TLS_Session :: struct {
	handle: rawptr,
	handshaked: bool,
}

TLS_Client_Session :: struct {
	handle: rawptr,
}

TLS_Step :: enum {
	Progress,
	Need_Input,
	Need_Output,
	Complete,
	Closed,
	Failed,
}

TLS_Error :: enum {
	None,
	Invalid_Config,
	OpenSSL_Failure,
	Certificate_Load_Failure,
	Private_Key_Load_Failure,
	Private_Key_Mismatch,
	Trust_Store_Failure,
	Socket_Attach_Failure,
	Hostname_Verification_Failure,
	Certificate_Verification_Failure,
	Handshake_Failure,
	IO_Failure,
}

create_tls_server_context :: proc(config: TLS_Server_Config) -> (ctx: TLS_Server_Context, err: TLS_Error) {
	certificate_path, certificate_err := strings.clone_to_cstring(
		config.certificate_path,
		context.temp_allocator,
	)
	if certificate_err != nil {
		return {}, .Invalid_Config
	}
	private_key_path, private_key_err := strings.clone_to_cstring(
		config.private_key_path,
		context.temp_allocator,
	)
	if private_key_err != nil {
		return {}, .Invalid_Config
	}

	error_code: c.int
	handle := vh_tls_server_context_create(certificate_path, private_key_path, &error_code)
	if handle == nil {
		return {}, TLS_Error(error_code)
	}
	return TLS_Server_Context{handle = handle}, .None
}

destroy_tls_server_context :: proc(ctx: ^TLS_Server_Context) {
	if ctx.handle != nil {
		vh_tls_server_context_free(ctx.handle)
		ctx.handle = nil
	}
}

create_tls_server_session :: proc(ctx: ^TLS_Server_Context) -> (session: TLS_Session, err: TLS_Error) {
	error_code: c.int
	handle := vh_tls_server_session_create(ctx.handle, &error_code)
	if handle == nil {
		return {}, TLS_Error(error_code)
	}
	return TLS_Session{handle = handle}, .None
}

create_tls_client_session :: proc(
	socket: net.TCP_Socket,
	server_name: string,
	trusted_ca_path: string = "",
) -> (session: TLS_Client_Session, err: TLS_Error) {
	host_name, host_name_err := strings.clone_to_cstring(server_name, context.temp_allocator)
	if host_name_err != nil {
		return {}, .Invalid_Config
	}
	ca_path, ca_path_err := strings.clone_to_cstring(trusted_ca_path, context.temp_allocator)
	if ca_path_err != nil {
		return {}, .Invalid_Config
	}

	error_code: c.int
	handle := vh_tls_client_session_create(
		c.intptr_t(int(socket)),
		host_name,
		ca_path,
		&error_code,
	)
	if handle == nil {
		return {}, TLS_Error(error_code)
	}
	return TLS_Client_Session{handle = handle}, .None
}

destroy_tls_client_session :: proc(session: ^TLS_Client_Session) {
	if session.handle != nil {
		vh_tls_client_session_free(session.handle)
		session.handle = nil
	}
}

tls_client_read :: proc(session: ^TLS_Client_Session, buffer: []u8) -> (read: int, err: TLS_Error) {
	if session.handle == nil || len(buffer) == 0 {
		return 0, .Invalid_Config
	}
	result := vh_tls_client_session_read(session.handle, raw_data(buffer), c.int(len(buffer)))
	if result <= 0 {
		return 0, .IO_Failure
	}
	return int(result), .None
}

tls_client_write :: proc(session: ^TLS_Client_Session, buffer: []u8) -> (written: int, err: TLS_Error) {
	if session.handle == nil || len(buffer) == 0 {
		return 0, .Invalid_Config
	}
	result := vh_tls_client_session_write(session.handle, raw_data(buffer), c.int(len(buffer)))
	if result <= 0 {
		return 0, .IO_Failure
	}
	return int(result), .None
}

destroy_tls_session :: proc(session: ^TLS_Session) {
	if session.handle != nil {
		vh_tls_server_session_free(session.handle)
		session.handle = nil
		session.handshaked = false
	}
}

tls_feed_ciphertext :: proc(session: ^TLS_Session, data: []u8) -> bool {
	return session.handle != nil &&
	       len(data) > 0 &&
	       vh_tls_session_feed(session.handle, raw_data(data), c.int(len(data))) == 1
}

tls_handshake :: proc(session: ^TLS_Session) -> TLS_Step {
	if session.handle == nil {
		return .Failed
	}
	if session.handshaked {
		return .Complete
	}

	step := TLS_Step(vh_tls_server_handshake(session.handle))
	if step == .Complete {
		session.handshaked = true
	}
	return step
}

tls_read_plaintext :: proc(session: ^TLS_Session, buffer: []u8) -> (read: int, step: TLS_Step) {
	if session.handle == nil || !session.handshaked || len(buffer) == 0 {
		return 0, .Failed
	}
	step_code: c.int
	result := vh_tls_server_session_read(
		session.handle,
		raw_data(buffer),
		c.int(len(buffer)),
		&step_code,
	)
	return int(result), TLS_Step(step_code)
}

tls_write_plaintext :: proc(session: ^TLS_Session, buffer: []u8) -> (written: int, step: TLS_Step) {
	if session.handle == nil || !session.handshaked || len(buffer) == 0 {
		return 0, .Failed
	}
	step_code: c.int
	result := vh_tls_server_session_write(
		session.handle,
		raw_data(buffer),
		c.int(len(buffer)),
		&step_code,
	)
	return int(result), TLS_Step(step_code)
}

tls_pending_ciphertext :: proc(session: ^TLS_Session) -> int {
	if session.handle == nil {
		return 0
	}
	return int(vh_tls_session_pending_ciphertext(session.handle))
}

tls_pending_plaintext :: proc(session: ^TLS_Session) -> int {
	if session.handle == nil || !session.handshaked {
		return 0
	}
	return int(vh_tls_session_pending_plaintext(session.handle))
}

tls_drain_ciphertext :: proc(session: ^TLS_Session, buffer: []u8) -> int {
	if session.handle == nil || len(buffer) == 0 {
		return 0
	}
	return int(vh_tls_session_drain_ciphertext(
		session.handle,
		raw_data(buffer),
		c.int(len(buffer)),
	))
}
