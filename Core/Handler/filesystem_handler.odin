package Handler

import "core:encoding/json"
import "core:fmt"
import "core:os"
import "core:slice"
import "core:strconv"
import "core:time"

import "../Filesystem"
import "../Memory"
import "../Protocol"

ListRequestMetadata :: struct {
	path: string,
	include_hidden: bool,
	cursor: string,
}

StatRequestMetadata :: struct {
	path: string,
}

ListEntryMetadata :: struct {
	name: string,
	kind: string,
	size: i64,
	modified_unix_ms: i64,
}

ListResponseMetadata :: struct {
	path: string,
	entries: []ListEntryMetadata,
	next_cursor: Maybe(string),
}

LIST_RESPONSE_METADATA_LIMIT :: int(Memory.BUFFER_SIZE) - Protocol.VALHALLA_HEADER_SIZE
LIST_PAGE_ENTRY_LIMIT :: 128

StatResponseMetadata :: struct {
	path: string,
	kind: string,
	size: i64,
	modified_unix_ms: i64,
}

handle_list_request :: proc(
	ctx: ^Protocol.ValhallaMessageContext,
	root_directory: string,
) -> Maybe(Protocol.ValhallaErrorType) {
	request: ListRequestMetadata
	defer {
		delete(request.path, context.allocator)
		delete(request.cursor, context.allocator)
	}
	if json.unmarshal(ctx.req.metadata, &request, .JSON) != nil {
		return .INVALID_PAYLOAD
	}

	cursor := 0
	if len(request.cursor) > 0 {
		parsed_cursor, cursor_ok := strconv.parse_int(request.cursor, 10)
		if !cursor_ok || parsed_cursor < 0 {
			return .INVALID_REQUEST
		}
		cursor = parsed_cursor
	}

	path, path_err := Filesystem.resolve_existing_path(root_directory, request.path)
	if path_err != .None {
		return storage_error_to_protocol(path_err)
	}
	defer delete(path, context.allocator)

	info, stat_err := os.stat_do_not_follow_links(path, context.allocator)
	if stat_err != nil {
		return .STORAGE_ERROR
	}
	is_directory := info.type == .Directory
	os.file_info_delete(info, context.allocator)
	if !is_directory {
		return .NOTFOUND
	}

	file_infos, list_err := os.read_directory_by_path(path, 0, context.allocator)
	if list_err != nil {
		return .STORAGE_ERROR
	}
	defer os.file_info_slice_delete(file_infos, context.allocator)

	entries := make([dynamic]ListEntryMetadata, 0, len(file_infos), context.allocator)
	defer delete(entries)
	for info in file_infos {
		if !request.include_hidden && len(info.name) > 0 && info.name[0] == '.' {
			continue
		}

		kind: string
		#partial switch info.type {
		case .Regular:
			kind = "file"
		case .Directory:
			kind = "directory"
		case:
			continue
		}

		size := max(info.size, 0)
		modified_unix_ms := time.time_to_unix_nano(info.modification_time) / 1_000_000
		append(&entries, ListEntryMetadata{
			name = info.name,
			kind = kind,
			size = size,
			modified_unix_ms = modified_unix_ms,
		})
	}

	slice.sort_by_key(entries[:], list_entry_name)
	if cursor > len(entries) {
		return .INVALID_REQUEST
	}

	page_entries: [LIST_PAGE_ENTRY_LIMIT]ListEntryMetadata
	page_entry_count := 0
	next_cursor: Maybe(string) = nil
	for index := cursor; index < len(entries); index += 1 {
		if page_entry_count == len(page_entries) {
			next_cursor = fmt.tprintf("%d", index)
			break
		}

		candidate_cursor: Maybe(string) = nil
		if index + 1 < len(entries) {
			candidate_cursor = fmt.tprintf("%d", index + 1)
		}
		page_entries[page_entry_count] = entries[index]
		candidate_response := ListResponseMetadata{
			path = request.path,
			entries = page_entries[:page_entry_count + 1],
			next_cursor = candidate_cursor,
		}
		candidate_metadata, marshal_err := json.marshal(
			candidate_response,
			json.Marshal_Options{spec = .JSON},
			context.allocator,
		)
		if marshal_err != nil {
			return .STORAGE_ERROR
		}
		fits_response_buffer := len(candidate_metadata) <= LIST_RESPONSE_METADATA_LIMIT
		delete(candidate_metadata, context.allocator)
		if !fits_response_buffer {
			if page_entry_count == 0 {
				return .RESSOURCE_LIMIT_EXCEEDED
			}
			next_cursor = fmt.tprintf("%d", index)
			break
		}
		page_entry_count += 1
		next_cursor = candidate_cursor
	}

	response := ListResponseMetadata{
		path = request.path,
		entries = page_entries[:page_entry_count],
		next_cursor = next_cursor,
	}
	return set_response_metadata(ctx, .LIST_RESPONSE, response)
}

list_entry_name :: proc(entry: ListEntryMetadata) -> string {
	return entry.name
}

handle_stat_request :: proc(
	ctx: ^Protocol.ValhallaMessageContext,
	root_directory: string,
) -> Maybe(Protocol.ValhallaErrorType) {
	request: StatRequestMetadata
	defer delete(request.path, context.allocator)
	if json.unmarshal(ctx.req.metadata, &request, .JSON) != nil {
		return .INVALID_PAYLOAD
	}

	path, path_err := Filesystem.resolve_existing_path(root_directory, request.path)
	if path_err != .None {
		return storage_error_to_protocol(path_err)
	}
	defer delete(path, context.allocator)

	info, stat_err := os.stat_do_not_follow_links(path, context.allocator)
	if stat_err != nil {
		return .STORAGE_ERROR
	}
	defer os.file_info_delete(info, context.allocator)

	kind: string
	#partial switch info.type {
	case .Regular:
		kind = "file"
	case .Directory:
		kind = "directory"
	case:
		return .NOTFOUND
	}

	response := StatResponseMetadata{
		path = request.path,
		kind = kind,
		size = max(info.size, 0),
		modified_unix_ms = time.time_to_unix_nano(info.modification_time) / 1_000_000,
	}
	return set_response_metadata(ctx, .STAT_RESPONSE, response)
}

storage_error_to_protocol :: proc(err: Filesystem.StorageError) -> Maybe(Protocol.ValhallaErrorType) {
	switch err {
	case .InvalidPath:
		return .INVALID_REQUEST
	case .NotFound:
		return .NOTFOUND
	case .Forbidden:
		return .PERMISSION_DENIED
	case .AlreadyExists:
		return .ALREADY_EXISTS
	case .NotDirectory, .NotFile, .IoFailure:
		return .STORAGE_ERROR
	case .None:
		return nil
	}
	return .STORAGE_ERROR
}

set_response_metadata :: proc(
	ctx: ^Protocol.ValhallaMessageContext,
	message_type: Protocol.ValhallaMessageType,
	value: any,
) -> Maybe(Protocol.ValhallaErrorType) {
	data, marshal_err := json.marshal(value, json.Marshal_Options{spec = .JSON})
	if marshal_err != nil {
		return .STORAGE_ERROR
	}

	ctx.resp.header = Protocol.ValhallaHeader{
		magic = Protocol.MAGIC,
		version = Protocol.VERSION,
		type = message_type,
		request_id = ctx.req.header.request_id,
	}
	ctx.resp.metadata = transmute([]u8)data
	ctx.resp.payload = nil
	ctx.response_metadata_owned = true
	return nil
}

ErrorResponseMetadata :: struct {
	code: string,
	message: string,
	related_request_id: u64,
}

set_error_response :: proc(
	ctx: ^Protocol.ValhallaMessageContext,
	err: Maybe(Protocol.ValhallaErrorType),
) -> bool {
	code, message: string
	#partial switch error in err {
	case Protocol.ValhallaErrorType:
		#partial switch error {
		case .INVALID_REQUEST:
			code, message = "INVALID_REQUEST", "The request is invalid."
		case .INVALID_PAYLOAD:
			code, message = "INVALID_PAYLOAD", "The request metadata or payload is invalid."
		case .PERMISSION_DENIED:
			code, message = "PERMISSION_DENIED", "The requested path is not permitted."
		case .NOTFOUND:
			code, message = "NOT_FOUND", "The requested path was not found."
		case .ALREADY_EXISTS:
			code, message = "ALREADY_EXISTS", "The destination already exists."
		case .INVALID_OFFSET:
			code, message = "INVALID_OFFSET", "The transfer offset is invalid."
		case .OPERATION_CONFLICT:
			code, message = "OPERATION_CONFLICT", "The requested operation conflicts with current state."
		case .RESSOURCE_LIMIT_EXCEEDED:
			code, message = "RESOURCE_LIMIT_EXCEEDED", "The response exceeds the available message buffer."
		case:
			code, message = "STORAGE_ERROR", "The storage operation failed."
		}
	case:
		return false
	}

	data, marshal_err := json.marshal(
		ErrorResponseMetadata{
			code = code,
			message = message,
			related_request_id = ctx.req.header.request_id,
		},
		json.Marshal_Options{spec = .JSON},
	)
	if marshal_err != nil {
		return false
	}

	ctx.resp.header = Protocol.ValhallaHeader{
		magic = Protocol.MAGIC,
		version = Protocol.VERSION,
		type = .ERROR,
		request_id = ctx.req.header.request_id,
	}
	ctx.resp.metadata = transmute([]u8)data
	ctx.resp.payload = nil
	ctx.response_metadata_owned = true
	return true
}
