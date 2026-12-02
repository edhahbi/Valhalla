package Network

import "core:encoding/json"
import "core:fmt"
import "core:log"
import "core:mem"
import "core:os"
import "core:path/filepath"
import "core:time"

import "../Protocol"

Client_Upload_Request_Metadata :: struct {
	path: string,
	size: i64,
	overwrite: bool,
}

Client_Upload_Accepted_Metadata :: struct {
	transfer_id: string,
	chunk_size: u64,
}

Client_Transfer_Data_Metadata :: struct {
	transfer_id: string,
	offset: i64,
	length: i64,
}

Client_Upload_Complete_Metadata :: struct {
	transfer_id: string,
	size: i64,
}

Client_Upload_Result_Metadata :: struct {
	transfer_id: string,
	success: bool,
	path: string,
	message: string,
}

Client_Download_Request_Metadata :: struct {
	path: string,
}

Client_Download_Accepted_Metadata :: struct {
	transfer_id: string,
	path: string,
	size: i64,
	chunk_size: u64,
}

Client_Download_Complete_Metadata :: struct {
	transfer_id: string,
	size: i64,
}

client_upload_file :: proc(
	client: ^ValhallaClient,
	remote_path: string,
	local_path: string,
) -> ValhallaClientError {
	if !client.connected {
		return ValhallaClientError{code = .NotConnected}
	}

	info, stat_err := os.stat_do_not_follow_links(local_path, client.allocator)
	if stat_err != nil {
		return ValhallaClientError{code = .FileFailed}
	}
	is_regular_file := info.type == .Regular
	file_size := info.size
	os.file_info_delete(info, client.allocator)
	if !is_regular_file || file_size < 0 {
		return ValhallaClientError{code = .FileFailed}
	}

	file, open_err := os.open(local_path, {.Read})
	if open_err != nil {
		return ValhallaClientError{code = .FileFailed}
	}
	defer {
		if file != nil && os.close(file) != nil {
			log.log(.Error, "couldn't close a local upload file")
		}
	}

	request_metadata, marshal_err := json.marshal(
		Client_Upload_Request_Metadata{
			path = remote_path,
			size = file_size,
			overwrite = false,
		},
		json.Marshal_Options{spec = .JSON},
		client.allocator,
	)
	if marshal_err != nil {
		return ValhallaClientError{code = .AllocationFailed}
	}
	request_id, send_err := client_send_request(
		client,
		.UPLOAD_REQUEST,
		request_metadata,
	)
	delete(request_metadata, client.allocator)
	if client_error_occurred(send_err) {
		return send_err
	}

	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(&arena)
	defer mem.dynamic_arena_destroy(&arena)
	arena_allocator := mem.dynamic_arena_allocator(&arena)

	response, receive_err := client_receive_message(client)
	if client_error_occurred(receive_err) {
		return receive_err
	}
	if response.header.request_id != request_id || response.header.type != .UPLOAD_ACCEPTED {
		is_error_response := response.header.request_id == request_id &&
		                    response.header.type == .ERROR
		destroy_client_message(client, &response)
		if !is_error_response {
			close_client(client)
		}
		return ValhallaClientError{code = .InvalidMessage}
	}
	accepted: Client_Upload_Accepted_Metadata
	accepted_err := json.unmarshal(
		response.metadata,
		&accepted,
		.JSON,
		arena_allocator,
	)
	destroy_client_message(client, &response)
	if accepted_err != nil || len(accepted.transfer_id) == 0 ||
	   accepted.chunk_size == 0 ||
	   accepted.chunk_size > Protocol.DEFAULT_FRAME_LIMITS.max_payload_size ||
	   accepted.chunk_size > u64(max(int)) {
		close_client(client)
		return ValhallaClientError{code = .InvalidMessage}
	}

	chunk, allocation_err := make([]u8, int(accepted.chunk_size), client.allocator)
	if allocation_err != nil {
		close_client(client)
		return ValhallaClientError{code = .AllocationFailed}
	}
	defer delete(chunk, client.allocator)

	offset: i64 = 0
	for offset < file_size {
		chunk_length := int(min(accepted.chunk_size, u64(file_size - offset)))
		payload := chunk[:chunk_length]
		read, read_err := os.read_at(file, payload, offset)
		if read_err != nil || read != chunk_length {
			close_client(client)
			return ValhallaClientError{code = .FileFailed}
		}

		data_metadata, data_marshal_err := json.marshal(
			Client_Transfer_Data_Metadata{
				transfer_id = accepted.transfer_id,
				offset = offset,
				length = i64(chunk_length),
			},
			json.Marshal_Options{spec = .JSON},
			client.allocator,
		)
		if data_marshal_err != nil {
			close_client(client)
			return ValhallaClientError{code = .AllocationFailed}
		}
		_, data_send_err := client_send_request(client, .UPLOAD_DATA, data_metadata, payload)
		delete(data_metadata, client.allocator)
		if client_error_occurred(data_send_err) {
			return data_send_err
		}
		offset += i64(chunk_length)
	}

	complete_metadata, complete_marshal_err := json.marshal(
		Client_Upload_Complete_Metadata{
			transfer_id = accepted.transfer_id,
			size = file_size,
		},
		json.Marshal_Options{spec = .JSON},
		client.allocator,
	)
	if complete_marshal_err != nil {
		close_client(client)
		return ValhallaClientError{code = .AllocationFailed}
	}
	complete_request_id, complete_send_err := client_send_request(
		client,
		.UPLOAD_COMPLETE,
		complete_metadata,
	)
	delete(complete_metadata, client.allocator)
	if client_error_occurred(complete_send_err) {
		return complete_send_err
	}

	result_message, result_receive_err := client_receive_message(client)
	if client_error_occurred(result_receive_err) {
		return result_receive_err
	}
	if result_message.header.request_id != complete_request_id ||
	   result_message.header.type != .UPLOAD_RESULT {
		is_error_response := result_message.header.request_id == complete_request_id &&
		                    result_message.header.type == .ERROR
		destroy_client_message(client, &result_message)
		if !is_error_response {
			close_client(client)
		}
		return ValhallaClientError{code = .InvalidMessage}
	}
	result: Client_Upload_Result_Metadata
	result_err := json.unmarshal(
		result_message.metadata,
		&result,
		.JSON,
		arena_allocator,
	)
	destroy_client_message(client, &result_message)
	if result_err != nil || result.transfer_id != accepted.transfer_id ||
	   !result.success || result.path != remote_path {
		close_client(client)
		return ValhallaClientError{code = .InvalidMessage}
	}

	if os.close(file) != nil {
		file = nil
		return ValhallaClientError{code = .FileFailed}
	}
	file = nil
	return {}
}

client_download_file :: proc(
	client: ^ValhallaClient,
	remote_path: string,
	local_path: string,
) -> ValhallaClientError {
	if !client.connected {
		return ValhallaClientError{code = .NotConnected}
	}

	request_metadata, marshal_err := json.marshal(
		Client_Download_Request_Metadata{path = remote_path},
		json.Marshal_Options{spec = .JSON},
		client.allocator,
	)
	if marshal_err != nil {
		return ValhallaClientError{code = .AllocationFailed}
	}
	request_id, send_err := client_send_request(
		client,
		.DOWNLOAD_REQUEST,
		request_metadata,
	)
	delete(request_metadata, client.allocator)
	if client_error_occurred(send_err) {
		return send_err
	}

	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(&arena)
	defer mem.dynamic_arena_destroy(&arena)
	arena_allocator := mem.dynamic_arena_allocator(&arena)

	response, receive_err := client_receive_message(client)
	if client_error_occurred(receive_err) {
		return receive_err
	}
	if response.header.request_id != request_id ||
	   response.header.type != .DOWNLOAD_ACCEPTED {
		is_error_response := response.header.request_id == request_id &&
		                    response.header.type == .ERROR
		destroy_client_message(client, &response)
		if !is_error_response {
			close_client(client)
		}
		return ValhallaClientError{code = .InvalidMessage}
	}
	accepted: Client_Download_Accepted_Metadata
	accepted_err := json.unmarshal(
		response.metadata,
		&accepted,
		.JSON,
		arena_allocator,
	)
	destroy_client_message(client, &response)
	if accepted_err != nil || len(accepted.transfer_id) == 0 ||
	   accepted.path != remote_path || accepted.size < 0 ||
	   accepted.chunk_size == 0 ||
	   accepted.chunk_size > Protocol.DEFAULT_FRAME_LIMITS.max_payload_size ||
	   accepted.chunk_size > u64(max(int)) {
		close_client(client)
		return ValhallaClientError{code = .InvalidMessage}
	}

	temporary_path, file, temp_err := create_client_temporary_file(local_path, request_id)
	if temp_err != nil {
		close_client(client)
		return ValhallaClientError{code = .FileFailed}
	}
	defer {
		if file != nil && os.close(file) != nil {
			log.log(.Error, "couldn't close a temporary download file")
		}
		if len(temporary_path) > 0 {
			if os.remove(temporary_path) != nil {
				log.log(.Error, "couldn't remove a temporary download file")
			}
			delete(temporary_path, context.allocator)
		}
	}

	offset: i64 = 0
	for {
		message, message_err := client_receive_message(client)
		if client_error_occurred(message_err) {
			return message_err
		}
		if message.header.request_id != request_id {
			destroy_client_message(client, &message)
			close_client(client)
			return ValhallaClientError{code = .InvalidMessage}
		}

		#partial switch message.header.type {
		case .DOWNLOAD_DATA:
			data: Client_Transfer_Data_Metadata
			data_err := json.unmarshal(
				message.metadata,
				&data,
				.JSON,
				arena_allocator,
			)
			if data_err != nil || data.transfer_id != accepted.transfer_id ||
			   data.offset != offset || data.length <= 0 ||
			   data.length != i64(len(message.payload)) ||
			   data.length > i64(accepted.chunk_size) ||
			   data.length > accepted.size - offset {
				destroy_client_message(client, &message)
				close_client(client)
				return ValhallaClientError{code = .InvalidMessage}
			}
			written, write_err := os.write_at(file, message.payload, offset)
			destroy_client_message(client, &message)
			if write_err != nil || written != int(data.length) {
				close_client(client)
				return ValhallaClientError{code = .FileFailed}
			}
			offset += data.length

		case .DOWNLOAD_COMPLETE:
			complete: Client_Download_Complete_Metadata
			complete_err := json.unmarshal(
				message.metadata,
				&complete,
				.JSON,
				arena_allocator,
			)
			destroy_client_message(client, &message)
			if complete_err != nil || complete.transfer_id != accepted.transfer_id ||
			   complete.size != accepted.size || offset != accepted.size {
				close_client(client)
				return ValhallaClientError{code = .InvalidMessage}
			}
			flush_err := os.flush(file)
			close_err := os.close(file)
			file = nil
			if flush_err != nil || close_err != nil {
				close_client(client)
				return ValhallaClientError{code = .FileFailed}
			}
			if os.link(temporary_path, local_path) != nil {
				return ValhallaClientError{code = .FileFailed}
			}
			return {}

		case:
			destroy_client_message(client, &message)
			close_client(client)
			return ValhallaClientError{code = .InvalidMessage}
		}
	}
}

create_client_temporary_file :: proc(
	destination: string,
	request_id: u64,
) -> (path: string, file: ^os.File, err: os.Error) {
	directory := client_parent_path(destination)
	for attempt in 0..<8 {
		name := fmt.tprintf(
			".vault-download-%d-%d-%d",
			request_id,
			time.time_to_unix_nano(time.now()),
			attempt,
		)
		candidate, join_err := filepath.join({directory, name})
		if join_err != nil {
			return "", nil, os.General_Error.Invalid_Path
		}
		file, open_err := os.open(candidate, {.Read, .Write, .Create, .Excl})
		if open_err == nil {
			return candidate, file, nil
		}
		delete(candidate, context.allocator)
	}
	return "", nil, os.General_Error.Exist
}

client_parent_path :: proc(path: string) -> string {
	for index := len(path) - 1; index >= 0; index -= 1 {
		if path[index] == '/' {
			if index == 0 {
				return path[:1]
			}
			return path[:index]
		}
	}
	return "."
}
