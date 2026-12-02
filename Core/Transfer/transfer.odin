package Transfer

import "core:encoding/json"
import "core:fmt"
import "core:log"
import "core:os"
import "core:path/filepath"
import "base:runtime"
import "core:strings"
import "core:time"

import "../Filesystem"
import "../Handler"
import "../Memory"
import "../Protocol"
import "../Serializer"

CHUNK_SIZE :: 3500

Kind :: enum {
	None,
	Download,
	Upload,
}

State :: struct {
	kind: Kind,
	file: ^os.File,
	transfer_id: string,
	path: string,
	destination_path: string,
	temporary_path: string,
	expected_size: i64,
	offset: i64,
	request_id: u64,
	chunk_size: u64,
	last_message_type: Protocol.ValhallaMessageType,
}

DownloadRequestMetadata :: struct {
	path: string,
}

DownloadAcceptedMetadata :: struct {
	transfer_id: string,
	path: string,
	size: i64,
	chunk_size: u64,
}

DownloadDataMetadata :: struct {
	transfer_id: string,
	offset: i64,
	length: i64,
}

DownloadCompleteMetadata :: struct {
	transfer_id: string,
	size: i64,
}

UploadRequestMetadata :: struct {
	path: string,
	size: i64,
	overwrite: bool,
}

UploadAcceptedMetadata :: struct {
	transfer_id: string,
	chunk_size: u64,
}

UploadDataMetadata :: struct {
	transfer_id: string,
	offset: i64,
	length: i64,
}

UploadCompleteMetadata :: struct {
	transfer_id: string,
	size: i64,
}

UploadResultMetadata :: struct {
	transfer_id: string,
	success: bool,
	path: string,
	message: string,
}

handle_download_request :: proc(
	ctx: ^Protocol.ValhallaMessageContext,
	root_directory: string,
	state: ^State,
) -> Maybe(Protocol.ValhallaErrorType) {
	if state.kind != .None {
		return .OPERATION_CONFLICT
	}

	request: DownloadRequestMetadata
	defer delete(request.path, context.allocator)
	if json.unmarshal(ctx.req.metadata, &request, .JSON) != nil {
		return .INVALID_PAYLOAD
	}

	path, path_err := Filesystem.resolve_existing_path(root_directory, request.path)
	if path_err != .None {
		return Handler.storage_error_to_protocol(path_err)
	}
	defer delete(path, context.allocator)

	info, stat_err := os.stat_do_not_follow_links(path, context.allocator)
	if stat_err != nil {
		return Handler.storage_error_to_protocol(Filesystem.error_from_os(stat_err))
	}
	is_regular_file := info.type == .Regular
	size := info.size
	os.file_info_delete(info, context.allocator)
	if !is_regular_file {
		return .INVALID_REQUEST
	}

	file, open_err := os.open(path, {.Read})
	if open_err != nil {
		return Handler.storage_error_to_protocol(Filesystem.error_from_os(open_err))
	}

	transfer_id, id_err := make_transfer_id(ctx.req.header.request_id)
	if id_err != nil {
		os.close(file)
		return .STORAGE_ERROR
	}
	state^ = State{
		kind = .Download,
		file = file,
		transfer_id = transfer_id,
		expected_size = size,
		request_id = ctx.req.header.request_id,
		chunk_size = CHUNK_SIZE,
		last_message_type = .DOWNLOAD_ACCEPTED,
	}

	response_err := Handler.set_response_metadata(ctx, .DOWNLOAD_ACCEPTED, DownloadAcceptedMetadata{
		transfer_id = state.transfer_id,
		path = request.path,
		size = size,
		chunk_size = state.chunk_size,
	})
	if response_err != nil {
		cleanup(state, false)
		return response_err
	}
	return nil
}

handle_upload_request :: proc(
	ctx: ^Protocol.ValhallaMessageContext,
	root_directory: string,
	state: ^State,
) -> Maybe(Protocol.ValhallaErrorType) {
	if state.kind != .None {
		return .OPERATION_CONFLICT
	}

	request: UploadRequestMetadata
	defer delete(request.path, context.allocator)
	if json.unmarshal(ctx.req.metadata, &request, .JSON) != nil {
		return .INVALID_PAYLOAD
	}
	if request.overwrite {
		return .PERMISSION_DENIED
	}

	destination, path_err := Filesystem.resolve_new_path(root_directory, request.path)
	if path_err != .None {
		return Handler.storage_error_to_protocol(path_err)
	}
	defer delete(destination, context.allocator)

	parent_directory := parent_path(destination)
	temporary_path, file, temp_err := create_temporary_file(parent_directory, ctx.req.header.request_id)
	if temp_err != nil {
		return .STORAGE_ERROR
	}

	transfer_id, id_err := make_transfer_id(ctx.req.header.request_id)
	if id_err != nil {
		os.close(file)
		os.remove(temporary_path)
		delete(temporary_path, context.allocator)
		return .STORAGE_ERROR
	}
	stored_destination, destination_clone_err := strings.clone(destination, context.allocator)
	if destination_clone_err != nil {
		os.close(file)
		os.remove(temporary_path)
		delete(temporary_path, context.allocator)
		delete(transfer_id, context.allocator)
		return .STORAGE_ERROR
	}
	stored_path, path_clone_err := strings.clone(request.path, context.allocator)
	if path_clone_err != nil {
		os.close(file)
		os.remove(temporary_path)
		delete(temporary_path, context.allocator)
		delete(transfer_id, context.allocator)
		delete(stored_destination, context.allocator)
		return .STORAGE_ERROR
	}

	state^ = State{
		kind = .Upload,
		file = file,
		transfer_id = transfer_id,
		path = stored_path,
		destination_path = stored_destination,
		temporary_path = temporary_path,
		expected_size = request.size,
		request_id = ctx.req.header.request_id,
		chunk_size = CHUNK_SIZE,
		last_message_type = .UPLOAD_ACCEPTED,
	}
	response_err := Handler.set_response_metadata(ctx, .UPLOAD_ACCEPTED, UploadAcceptedMetadata{
		transfer_id = state.transfer_id,
		chunk_size = state.chunk_size,
	})
	if response_err != nil {
		cleanup(state, true)
		return response_err
	}
	return nil
}

handle_upload_data :: proc(
	ctx: ^Protocol.ValhallaMessageContext,
	state: ^State,
) -> Maybe(Protocol.ValhallaErrorType) {
	request: UploadDataMetadata
	defer delete(request.transfer_id, context.allocator)
	if json.unmarshal(ctx.req.metadata, &request, .JSON) != nil {
		return abort_upload(state, .INVALID_PAYLOAD)
	}
	if state.kind != .Upload ||
	   request.transfer_id != state.transfer_id ||
	   request.offset != state.offset ||
	   request.length < 0 ||
	   request.length != i64(len(ctx.req.payload)) ||
	   request.length > state.expected_size - state.offset {
		return abort_upload(state, .INVALID_OFFSET)
	}

	if len(ctx.req.payload) > 0 {
		written, write_err := os.write_at(state.file, ctx.req.payload, state.offset)
		if write_err != nil || written != len(ctx.req.payload) {
			return abort_upload(state, .STORAGE_ERROR)
		}
	}
	state.offset += request.length
	return nil
}

handle_upload_complete :: proc(
	ctx: ^Protocol.ValhallaMessageContext,
	root_directory: string,
	state: ^State,
) -> Maybe(Protocol.ValhallaErrorType) {
	request: UploadCompleteMetadata
	defer delete(request.transfer_id, context.allocator)
	if json.unmarshal(ctx.req.metadata, &request, .JSON) != nil {
		return abort_upload(state, .INVALID_PAYLOAD)
	}
	if state.kind != .Upload ||
	   request.transfer_id != state.transfer_id ||
	   request.size != state.expected_size ||
	   state.offset != state.expected_size {
		return abort_upload(state, .INVALID_OFFSET)
	}

	destination, path_err := Filesystem.resolve_new_path(root_directory, state.path)
	if path_err != .None {
		return abort_upload(state, Handler.storage_error_to_protocol(path_err))
	}
	defer delete(destination, context.allocator)
	if destination != state.destination_path {
		return abort_upload(state, .PERMISSION_DENIED)
	}

	if os.flush(state.file) != nil {
		return abort_upload(state, .STORAGE_ERROR)
	}
	if os.close(state.file) != nil {
		state.file = nil
		return abort_upload(state, .STORAGE_ERROR)
	}
	state.file = nil
	response_metadata, marshal_err := json.marshal(
		UploadResultMetadata{
			transfer_id = state.transfer_id,
			success = true,
			path = state.path,
			message = "",
		},
		json.Marshal_Options{spec = .JSON},
	)
	if marshal_err != nil {
		return abort_upload(state, .STORAGE_ERROR)
	}
	if fs_err := os.link(state.temporary_path, state.destination_path); fs_err != nil {
		delete(response_metadata, context.allocator)
		return abort_upload(state, Handler.storage_error_to_protocol(Filesystem.error_from_os(fs_err)))
	}
	ctx.resp.header = Protocol.ValhallaHeader{
		magic = Protocol.MAGIC,
		version = Protocol.VERSION,
		type = .UPLOAD_RESULT,
		request_id = ctx.req.header.request_id,
	}
	ctx.resp.metadata = transmute([]u8)response_metadata
	ctx.resp.payload = nil
	ctx.response_metadata_owned = true
	cleanup(state, true)
	return nil
}

prepare_next_download_response :: proc(state: ^State, response_buffer: ^Memory.Buffer) -> bool {
	if state.kind != .Download || state.file == nil {
		return false
	}

	ctx: Protocol.ValhallaMessageContext
	ctx.req.header.request_id = state.request_id
	transfer_allocator := runtime.heap_allocator()
	payload: []u8
	if state.offset < state.expected_size {
		chunk_length := min(i64(state.chunk_size), state.expected_size - state.offset)
		if Handler.set_response_metadata(&ctx, .DOWNLOAD_DATA, DownloadDataMetadata{
			transfer_id = state.transfer_id,
			offset = state.offset,
			length = chunk_length,
		}) != nil {
			return false
		}

		payload = make([]u8, int(chunk_length), transfer_allocator)
		read, read_err := os.read_at(state.file, payload, state.offset)
		if read_err != nil || read != len(payload) {
			delete(payload, transfer_allocator)
			release_response_metadata(&ctx)
			return false
		}
		ctx.resp.payload = payload
		state.last_message_type = .DOWNLOAD_DATA
		state.offset += chunk_length
	} else {
		if Handler.set_response_metadata(&ctx, .DOWNLOAD_COMPLETE, DownloadCompleteMetadata{
			transfer_id = state.transfer_id,
			size = state.expected_size,
		}) != nil {
			return false
		}
		state.last_message_type = .DOWNLOAD_COMPLETE
	}

	ok := Serializer.serialize_message(&ctx.resp, response_buffer)
	if payload != nil {
		delete(payload, transfer_allocator)
	}
	release_response_metadata(&ctx)
	return ok
}

release_response_metadata :: proc(ctx: ^Protocol.ValhallaMessageContext) {
	if !ctx.response_metadata_owned {
		return
	}
	delete(ctx.resp.metadata, context.allocator)
	ctx.resp.metadata = nil
	ctx.response_metadata_owned = false
}

cleanup :: proc(state: ^State, remove_temporary_file: bool) {
	if state.file != nil {
		if os.close(state.file) != nil {
			log.log(.Error, "couldn't close a transfer file")
		}
		state.file = nil
	}
	if remove_temporary_file && len(state.temporary_path) > 0 {
		if os.remove(state.temporary_path) != nil {
			log.log(.Error, "couldn't remove an incomplete upload temporary file")
		}
	}
	delete(state.transfer_id, context.allocator)
	delete(state.path, context.allocator)
	delete(state.destination_path, context.allocator)
	delete(state.temporary_path, context.allocator)
	state^ = {}
}

abort_upload :: proc(
	state: ^State,
	err: Maybe(Protocol.ValhallaErrorType),
) -> Maybe(Protocol.ValhallaErrorType) {
	cleanup(state, true)
	return err
}

make_transfer_id :: proc(request_id: u64) -> (id: string, err: runtime.Allocator_Error) {
	value := fmt.tprintf("t-%d-%d", request_id, time.time_to_unix_nano(time.now()))
	return strings.clone(value, context.allocator)
}

create_temporary_file :: proc(
	directory: string,
	request_id: u64,
) -> (path: string, file: ^os.File, err: os.Error) {
	for attempt in 0..<8 {
		name := fmt.tprintf(
			".vault-upload-%d-%d-%d",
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

parent_path :: proc(path: string) -> string {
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
