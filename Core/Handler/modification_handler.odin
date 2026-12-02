package Handler

import "core:encoding/json"
import "core:os"

import "../Filesystem"
import "../Protocol"

CreateDirectoryRequestMetadata :: struct {
	path: string,
}

DeleteRequestMetadata :: struct {
	path: string,
	recursive: bool,
}

RenameRequestMetadata :: struct {
	source_path: string,
	destination_path: string,
}

OperationResponseMetadata :: struct {
	success: bool,
	path: string,
}

RenameResponseMetadata :: struct {
	success: bool,
	source_path: string,
	destination_path: string,
}

handle_create_directory_request :: proc(
	ctx: ^Protocol.ValhallaMessageContext,
	root_directory: string,
) -> Maybe(Protocol.ValhallaErrorType) {
	request: CreateDirectoryRequestMetadata
	defer delete(request.path, context.allocator)
	if json.unmarshal(ctx.req.metadata, &request, .JSON) != nil {
		return .INVALID_PAYLOAD
	}

	path, path_err := Filesystem.resolve_new_path(root_directory, request.path)
	if path_err != .None {
		return storage_error_to_protocol(path_err)
	}
	defer delete(path, context.allocator)

	if fs_err := os.make_directory(path); fs_err != nil {
		return storage_error_to_protocol(Filesystem.error_from_os(fs_err))
	}
	return set_response_metadata(ctx, .CREATE_DIR_RESPONSE, OperationResponseMetadata{
		success = true,
		path = request.path,
	})
}

handle_delete_request :: proc(
	ctx: ^Protocol.ValhallaMessageContext,
	root_directory: string,
) -> Maybe(Protocol.ValhallaErrorType) {
	request: DeleteRequestMetadata
	defer delete(request.path, context.allocator)
	if json.unmarshal(ctx.req.metadata, &request, .JSON) != nil {
		return .INVALID_PAYLOAD
	}
	if request.path == "" || request.recursive {
		return .PERMISSION_DENIED
	}

	path, path_err := Filesystem.resolve_existing_path(root_directory, request.path)
	if path_err != .None {
		return storage_error_to_protocol(path_err)
	}
	defer delete(path, context.allocator)
	if path == root_directory {
		return .PERMISSION_DENIED
	}

	if fs_err := os.remove(path); fs_err != nil {
		return storage_error_to_protocol(Filesystem.error_from_os(fs_err))
	}
	return set_response_metadata(ctx, .DELETE_RESPONSE, OperationResponseMetadata{
		success = true,
		path = request.path,
	})
}

handle_rename_request :: proc(
	ctx: ^Protocol.ValhallaMessageContext,
	root_directory: string,
) -> Maybe(Protocol.ValhallaErrorType) {
	request: RenameRequestMetadata
	defer delete(request.source_path, context.allocator)
	defer delete(request.destination_path, context.allocator)
	if json.unmarshal(ctx.req.metadata, &request, .JSON) != nil {
		return .INVALID_PAYLOAD
	}

	source, source_err := Filesystem.resolve_existing_path(root_directory, request.source_path)
	if source_err != .None {
		return storage_error_to_protocol(source_err)
	}
	defer delete(source, context.allocator)
	if source == root_directory {
		return .PERMISSION_DENIED
	}

	destination, destination_err := Filesystem.resolve_new_path(root_directory, request.destination_path)
	if destination_err != .None {
		return storage_error_to_protocol(destination_err)
	}
	defer delete(destination, context.allocator)

	if fs_err := os.rename(source, destination); fs_err != nil {
		return storage_error_to_protocol(Filesystem.error_from_os(fs_err))
	}
	return set_response_metadata(ctx, .RENAME_RESPONSE, RenameResponseMetadata{
		success = true,
		source_path = request.source_path,
		destination_path = request.destination_path,
	})
}
