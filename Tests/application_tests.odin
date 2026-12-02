package Tests

import "../Core/Filesystem"
import "../Core/Handler"
import "../Core/Protocol"
import "../Core/Memory"
import "../Core/Transfer"

import "core:encoding/json"
import "core:fmt"
import "core:mem"
import "core:os"
import "core:path/filepath"
import "core:strconv"
import "core:strings"
import "core:testing"
import "core:time"

create_test_root :: proc(t: ^testing.T) -> string {
	temp_directory, temp_err := os.temp_directory(context.allocator)
	testing.expect(t, temp_err == nil)
	if temp_err != nil {
		return ""
	}

	name := fmt.tprintf("vault-operations-tests-%d", time.time_to_unix_nano(time.now()))
	root, join_err := filepath.join({temp_directory, name})
	testing.expect(t, join_err == nil)
	delete(temp_directory, context.allocator)
	if join_err != nil {
		return ""
	}
	testing.expect(t, os.make_directory(root) == nil)
	return root
}

join_test_path :: proc(t: ^testing.T, root, name: string) -> string {
	path, err := filepath.join({root, name})
	testing.expect(t, err == nil)
	return path
}

expect_protocol_error :: proc(
	t: ^testing.T,
	actual: Maybe(Protocol.ValhallaErrorType),
	expected: Protocol.ValhallaErrorType,
) {
	switch value in actual {
	case nil:
		testing.expect(t, false)
	case Protocol.ValhallaErrorType:
		testing.expect_value(t, value, expected)
	}
}

@(test)
test_list_request_returns_visible_entries_and_metadata :: proc(t: ^testing.T) {
	root := create_test_root(t)
	if len(root) == 0 {
		return
	}
	defer os.remove_all(root)
	defer delete(root, context.allocator)

	file_path := join_test_path(t, root, "visible.txt")
	hidden_path := join_test_path(t, root, ".hidden")
	defer delete(file_path, context.allocator)
	defer delete(hidden_path, context.allocator)
	testing.expect(t, os.write_entire_file_from_string(file_path, "hello") == nil)
	testing.expect(t, os.write_entire_file_from_string(hidden_path, "secret") == nil)

	ctx: Protocol.ValhallaMessageContext
	ctx.req.header.request_id = 42
	list_metadata := `{"path":"","include_hidden":false}`
	ctx.req.metadata = transmute([]u8)list_metadata
	err := Handler.handle_list_request(&ctx, root)
	defer delete(ctx.resp.metadata, context.allocator)
	testing.expect(t, err == nil)
	testing.expect_value(t, ctx.resp.header.type, Protocol.ValhallaMessageType.LIST_RESPONSE)
	testing.expect_value(t, ctx.resp.header.request_id, u64(42))

	response: Handler.ListResponseMetadata
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(&arena)
	defer mem.dynamic_arena_destroy(&arena)
	unmarshal_err := json.unmarshal(
		ctx.resp.metadata,
		&response,
		.JSON,
		mem.dynamic_arena_allocator(&arena),
	)
	testing.expect(t, unmarshal_err == nil)
	if unmarshal_err == nil {
		testing.expect_value(t, response.path, "")
		testing.expect_value(t, len(response.entries), 1)
		testing.expect_value(t, response.entries[0].name, "visible.txt")
		testing.expect_value(t, response.entries[0].kind, "file")
		testing.expect_value(t, response.entries[0].size, i64(5))
		testing.expect(t, response.next_cursor == nil)
	}
}

@(test)
test_list_request_paginates_within_server_response_buffer :: proc(t: ^testing.T) {
	root := create_test_root(t)
	if len(root) == 0 {
		return
	}
	defer os.remove_all(root)
	defer delete(root, context.allocator)

	for index in 0..<120 {
		name := fmt.tprintf("entry-%03d.txt", index)
		file_path := join_test_path(t, root, name)
		testing.expect(t, os.write_entire_file_from_string(file_path, "x") == nil)
		delete(file_path, context.allocator)
	}

	cursor := ""
	total_entries := 0
	page_count := 0
	for {
		request_metadata := fmt.tprintf(
			`{{"path":"","include_hidden":false,"cursor":"%s"}}`,
			cursor,
		)
		ctx: Protocol.ValhallaMessageContext
		ctx.req.metadata = transmute([]u8)request_metadata
		err := Handler.handle_list_request(&ctx, root)
		testing.expect(t, err == nil)
		if err != nil {
			if len(ctx.resp.metadata) > 0 {
				delete(ctx.resp.metadata, context.allocator)
			}
			return
		}
		testing.expect(
			t,
			len(ctx.resp.metadata) <= int(Memory.BUFFER_SIZE) - Protocol.VALHALLA_HEADER_SIZE,
		)

		response: Handler.ListResponseMetadata
		arena: mem.Dynamic_Arena
		mem.dynamic_arena_init(&arena)
		unmarshal_err := json.unmarshal(
			ctx.resp.metadata,
			&response,
			.JSON,
			mem.dynamic_arena_allocator(&arena),
		)
		testing.expect(t, unmarshal_err == nil)
		if unmarshal_err != nil {
			mem.dynamic_arena_destroy(&arena)
			delete(ctx.resp.metadata, context.allocator)
			return
		}

		total_entries += len(response.entries)
		next_cursor_index := -1
		switch next_cursor in response.next_cursor {
		case string:
			parsed_cursor, parsed_ok := strconv.parse_int(next_cursor, 10)
			testing.expect(t, parsed_ok)
			if parsed_ok {
				next_cursor_index = parsed_cursor
			}
		case:
		}
		mem.dynamic_arena_destroy(&arena)
		delete(ctx.resp.metadata, context.allocator)
		ctx.resp.metadata = nil
		page_count += 1

		if next_cursor_index < 0 {
			break
		}
		cursor = fmt.tprintf("%d", next_cursor_index)
	}

	testing.expect_value(t, total_entries, 120)
	testing.expect(t, page_count > 1)
}

@(test)
test_stat_request_reports_file_metadata :: proc(t: ^testing.T) {
	root := create_test_root(t)
	if len(root) == 0 {
		return
	}
	defer os.remove_all(root)
	defer delete(root, context.allocator)

	file_path := join_test_path(t, root, "document.txt")
	defer delete(file_path, context.allocator)
	testing.expect(t, os.write_entire_file_from_string(file_path, "content") == nil)

	ctx: Protocol.ValhallaMessageContext
	ctx.req.header.request_id = 7
	stat_metadata := `{"path":"document.txt"}`
	ctx.req.metadata = transmute([]u8)stat_metadata
	err := Handler.handle_stat_request(&ctx, root)
	defer delete(ctx.resp.metadata, context.allocator)
	testing.expect(t, err == nil)
	testing.expect_value(t, ctx.resp.header.type, Protocol.ValhallaMessageType.STAT_RESPONSE)

	response: Handler.StatResponseMetadata
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(&arena)
	defer mem.dynamic_arena_destroy(&arena)
	unmarshal_err := json.unmarshal(
		ctx.resp.metadata,
		&response,
		.JSON,
		mem.dynamic_arena_allocator(&arena),
	)
	testing.expect(t, unmarshal_err == nil)
	if unmarshal_err == nil {
		testing.expect_value(t, response.path, "document.txt")
		testing.expect_value(t, response.kind, "file")
		testing.expect_value(t, response.size, i64(7))
		testing.expect(t, response.modified_unix_ms >= 0)
	}
}

@(test)
test_path_resolution_rejects_traversal_and_symlinks :: proc(t: ^testing.T) {
	root := create_test_root(t)
	if len(root) == 0 {
		return
	}
	defer os.remove_all(root)
	defer delete(root, context.allocator)

	file_path := join_test_path(t, root, "target.txt")
	link_path := join_test_path(t, root, "link.txt")
	directory_link_path := join_test_path(t, root, "directory-link")
	defer delete(file_path, context.allocator)
	defer delete(link_path, context.allocator)
	defer delete(directory_link_path, context.allocator)
	testing.expect(t, os.write_entire_file_from_string(file_path, "data") == nil)
	testing.expect(t, os.symlink(file_path, link_path) == nil)
	testing.expect(t, os.symlink(root, directory_link_path) == nil)

	_, traversal_err := Filesystem.resolve_existing_path(root, "../outside")
	testing.expect_value(t, traversal_err, Filesystem.StorageError.InvalidPath)

	_, symlink_err := Filesystem.resolve_existing_path(root, "link.txt")
	testing.expect_value(t, symlink_err, Filesystem.StorageError.Forbidden)

	_, intermediate_symlink_err := Filesystem.resolve_existing_path(
		root,
		"directory-link/target.txt",
	)
	testing.expect_value(t, intermediate_symlink_err, Filesystem.StorageError.Forbidden)

	_, missing_err := Filesystem.resolve_existing_path(root, "missing.txt")
	testing.expect_value(t, missing_err, Filesystem.StorageError.NotFound)
}

@(test)
test_create_directory_rejects_existing_destination :: proc(t: ^testing.T) {
	root := create_test_root(t)
	if len(root) == 0 {
		return
	}
	defer os.remove_all(root)
	defer delete(root, context.allocator)

	ctx: Protocol.ValhallaMessageContext
	metadata := `{"path":"created"}`
	ctx.req.metadata = transmute([]u8)metadata
	err := Handler.handle_create_directory_request(&ctx, root)
	defer delete(ctx.resp.metadata, context.allocator)
	testing.expect(t, err == nil)
	testing.expect_value(t, ctx.resp.header.type, Protocol.ValhallaMessageType.CREATE_DIR_RESPONSE)

	second_ctx: Protocol.ValhallaMessageContext
	second_ctx.req.metadata = transmute([]u8)metadata
	second_err := Handler.handle_create_directory_request(&second_ctx, root)
	expect_protocol_error(t, second_err, .ALREADY_EXISTS)
}

@(test)
test_delete_denies_recursive_removal_and_removes_empty_files :: proc(t: ^testing.T) {
	root := create_test_root(t)
	if len(root) == 0 {
		return
	}
	defer os.remove_all(root)
	defer delete(root, context.allocator)

	file_path := join_test_path(t, root, "remove.txt")
	defer delete(file_path, context.allocator)
	testing.expect(t, os.write_entire_file_from_string(file_path, "x") == nil)

	ctx: Protocol.ValhallaMessageContext
	file_metadata := `{"path":"remove.txt","recursive":false}`
	ctx.req.metadata = transmute([]u8)file_metadata
	err := Handler.handle_delete_request(&ctx, root)
	defer delete(ctx.resp.metadata, context.allocator)
	testing.expect(t, err == nil)
	_, missing_err := Filesystem.resolve_existing_path(root, "remove.txt")
	testing.expect_value(t, missing_err, Filesystem.StorageError.NotFound)

	recursive_ctx: Protocol.ValhallaMessageContext
	recursive_metadata := `{"path":"subdir","recursive":true}`
	recursive_ctx.req.metadata = transmute([]u8)recursive_metadata
	recursive_err := Handler.handle_delete_request(&recursive_ctx, root)
	expect_protocol_error(t, recursive_err, .PERMISSION_DENIED)

	root_ctx: Protocol.ValhallaMessageContext
	root_metadata := `{"path":".","recursive":false}`
	root_ctx.req.metadata = transmute([]u8)root_metadata
	root_err := Handler.handle_delete_request(&root_ctx, root)
	expect_protocol_error(t, root_err, .PERMISSION_DENIED)
}

@(test)
test_rename_rejects_existing_destination_and_moves_files :: proc(t: ^testing.T) {
	root := create_test_root(t)
	if len(root) == 0 {
		return
	}
	defer os.remove_all(root)
	defer delete(root, context.allocator)

	source_path := join_test_path(t, root, "source.txt")
	destination_path := join_test_path(t, root, "destination.txt")
	defer delete(source_path, context.allocator)
	defer delete(destination_path, context.allocator)
	testing.expect(t, os.write_entire_file_from_string(source_path, "source") == nil)
	testing.expect(t, os.write_entire_file_from_string(destination_path, "existing") == nil)

	collision_ctx: Protocol.ValhallaMessageContext
	collision_metadata := `{"source_path":"source.txt","destination_path":"destination.txt"}`
	collision_ctx.req.metadata = transmute([]u8)collision_metadata
	collision_err := Handler.handle_rename_request(&collision_ctx, root)
	expect_protocol_error(t, collision_err, .ALREADY_EXISTS)

	testing.expect(t, os.remove(destination_path) == nil)
	rename_ctx: Protocol.ValhallaMessageContext
	rename_metadata := `{"source_path":"source.txt","destination_path":"destination.txt"}`
	rename_ctx.req.metadata = transmute([]u8)rename_metadata
	rename_err := Handler.handle_rename_request(&rename_ctx, root)
	defer delete(rename_ctx.resp.metadata, context.allocator)
	testing.expect(t, rename_err == nil)
	testing.expect_value(t, rename_ctx.resp.header.type, Protocol.ValhallaMessageType.RENAME_RESPONSE)
	_, source_err := Filesystem.resolve_existing_path(root, "source.txt")
	resolved_destination, destination_err := Filesystem.resolve_existing_path(root, "destination.txt")
	defer delete(resolved_destination, context.allocator)
	testing.expect_value(t, source_err, Filesystem.StorageError.NotFound)
	testing.expect(t, destination_err == .None)
}

@(test)
test_download_streams_bounded_chunks_then_completes :: proc(t: ^testing.T) {
	root := create_test_root(t)
	if len(root) == 0 {
		return
	}
	defer os.remove_all(root)
	defer delete(root, context.allocator)

	file_path := join_test_path(t, root, "download.bin")
	defer delete(file_path, context.allocator)
	payload := make([]u8, Transfer.CHUNK_SIZE + 17, context.allocator)
	defer delete(payload)
	for &byte, index in payload {
		byte = u8(index % 251)
	}
	testing.expect(t, os.write_entire_file_from_bytes(file_path, payload) == nil)

	ctx: Protocol.ValhallaMessageContext
	ctx.req.header.request_id = 91
	request_metadata := `{"path":"download.bin"}`
	ctx.req.metadata = transmute([]u8)request_metadata
	transfer_state: Transfer.State
	err := Transfer.handle_download_request(&ctx, root, &transfer_state)
	defer delete(ctx.resp.metadata, context.allocator)
	testing.expect(t, err == nil)
	testing.expect_value(t, ctx.resp.header.type, Protocol.ValhallaMessageType.DOWNLOAD_ACCEPTED)

	response_buffer := Memory.buffer_create(4096)
	defer delete(response_buffer.data)
	chunk_count := 0
	expected_offset := 0
	for _ in 0..<3 {
		testing.expect(t, Transfer.prepare_next_download_response(&transfer_state, &response_buffer))
		header, status, header_err := Protocol.decode_header(Memory.buffer_available(&response_buffer))
		testing.expect_value(t, status, Protocol.ValhallaHeaderDecodeStatus.Complete)
		testing.expect_value(t, header_err, Protocol.ValhallaHeaderError.None)
		testing.expect_value(t, header.request_id, u64(91))
		#partial switch header.type {
		case .DOWNLOAD_DATA:
			testing.expect(t, header.payload_length > 0)
			testing.expect(t, header.payload_length <= Transfer.CHUNK_SIZE)
			payload_start := Protocol.VALHALLA_HEADER_SIZE + int(header.metadata_length)
			for index in 0..<int(header.payload_length) {
				testing.expect_value(
					t,
					response_buffer.data[payload_start + index],
					payload[expected_offset + index],
				)
			}
			chunk_count += 1
			expected_offset += int(header.payload_length)
		case .DOWNLOAD_COMPLETE:
			testing.expect_value(t, chunk_count, 2)
		case:
			testing.expect(t, false)
		}
		Memory.buffer_reset(&response_buffer)
	}
	testing.expect_value(t, transfer_state.last_message_type, Protocol.ValhallaMessageType.DOWNLOAD_COMPLETE)
	Transfer.cleanup(&transfer_state, false)
}

@(test)
test_upload_publishes_only_after_all_sequential_chunks :: proc(t: ^testing.T) {
	root := create_test_root(t)
	if len(root) == 0 {
		return
	}
	defer os.remove_all(root)
	defer delete(root, context.allocator)

	payload := make([]u8, Transfer.CHUNK_SIZE + 5, context.allocator)
	defer delete(payload)
	for &byte, index in payload {
		byte = u8(index % 239)
	}
	transfer_state: Transfer.State

	upload_ctx: Protocol.ValhallaMessageContext
	upload_ctx.req.header.request_id = 92
	upload_metadata := `{"path":"uploaded.bin","size":3505,"overwrite":false}`
	upload_ctx.req.metadata = transmute([]u8)upload_metadata
	upload_err := Transfer.handle_upload_request(&upload_ctx, root, &transfer_state)
	defer delete(upload_ctx.resp.metadata, context.allocator)
	testing.expect(t, upload_err == nil)
	if upload_err != nil {
		return
	}
	testing.expect_value(t, upload_ctx.resp.header.type, Protocol.ValhallaMessageType.UPLOAD_ACCEPTED)
	_, unpublished_err := Filesystem.resolve_existing_path(root, "uploaded.bin")
	testing.expect_value(t, unpublished_err, Filesystem.StorageError.NotFound)

	offset := 0
	for offset < len(payload) {
		chunk_length := min(Transfer.CHUNK_SIZE, len(payload) - offset)
		data_ctx: Protocol.ValhallaMessageContext
		data_metadata := fmt.tprintf(
			`{{"transfer_id":"%s","offset":%d,"length":%d}}`,
			transfer_state.transfer_id,
			offset,
			chunk_length,
		)
		data_ctx.req.metadata = transmute([]u8)data_metadata
		data_ctx.req.payload = payload[offset:offset + chunk_length]
		data_err := Transfer.handle_upload_data(&data_ctx, &transfer_state)
		testing.expect(t, data_err == nil)
		offset += chunk_length
	}

	complete_ctx: Protocol.ValhallaMessageContext
	complete_metadata := fmt.tprintf(
		`{{"transfer_id":"%s","size":%d}}`,
		transfer_state.transfer_id,
		len(payload),
	)
	complete_ctx.req.metadata = transmute([]u8)complete_metadata
	complete_err := Transfer.handle_upload_complete(&complete_ctx, root, &transfer_state)
	defer delete(complete_ctx.resp.metadata, context.allocator)
	testing.expect(t, complete_err == nil)
	testing.expect_value(t, complete_ctx.resp.header.type, Protocol.ValhallaMessageType.UPLOAD_RESULT)
	testing.expect(t, Protocol.validate_metadata(.UPLOAD_RESULT, complete_ctx.resp.metadata, 0))
	testing.expect_value(t, transfer_state.kind, Transfer.Kind.None)

	uploaded_path := join_test_path(t, root, "uploaded.bin")
	defer delete(uploaded_path, context.allocator)
	actual, read_err := os.read_entire_file_from_path(uploaded_path, context.allocator)
	defer delete(actual, context.allocator)
	testing.expect(t, read_err == nil)
	if read_err == nil {
		testing.expect(t, len(actual) == len(payload))
		for actual_byte, index in actual {
			testing.expect_value(t, actual_byte, payload[index])
		}
	}
}

@(test)
test_upload_disconnect_cleanup_removes_temporary_file :: proc(t: ^testing.T) {
	root := create_test_root(t)
	if len(root) == 0 {
		return
	}
	defer os.remove_all(root)
	defer delete(root, context.allocator)

	transfer_state: Transfer.State
	ctx: Protocol.ValhallaMessageContext
	metadata := `{"path":"abandoned.bin","size":12,"overwrite":false}`
	ctx.req.metadata = transmute([]u8)metadata
	err := Transfer.handle_upload_request(&ctx, root, &transfer_state)
	defer delete(ctx.resp.metadata, context.allocator)
	testing.expect(t, err == nil)
	temporary_path, clone_err := strings.clone(transfer_state.temporary_path, context.allocator)
	testing.expect(t, clone_err == nil)

	Transfer.cleanup(&transfer_state, true)
	testing.expect_value(t, transfer_state.kind, Transfer.Kind.None)
	_, stat_err := os.stat_do_not_follow_links(temporary_path, context.allocator)
	testing.expect(t, stat_err != nil)
	delete(temporary_path, context.allocator)
}