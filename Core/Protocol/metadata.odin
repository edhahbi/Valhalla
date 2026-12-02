package Protocol

import "core:encoding/json"

validate_metadata :: proc(
	message_type: ValhallaMessageType,
	metadata: []u8,
	payload_length: u64,
) -> bool {
	if len(metadata) == 0 {
		return false
	}

	// Parsing rather than only validating also lets Odin reject duplicate keys.
	value, parse_err := json.parse_bytes(metadata, .JSON, true)
	if parse_err != .None {
		return false
	}
	defer json.destroy_value(value)

	#partial switch object in value {
	case json.Object:
		return validate_metadata_object(message_type, object, payload_length)
	case:
		return false
	}
	return false
}

validate_metadata_object :: proc(
	message_type: ValhallaMessageType,
	object: json.Object,
	payload_length: u64,
) -> bool {
	if message_type != .DOWNLOAD_DATA &&
	   message_type != .UPLOAD_DATA &&
	   payload_length != 0 {
		return false
	}

	switch message_type {
	case .AUTH_REQUEST:
		return has_string(object, "username") && has_string(object, "credential")
	case .AUTH_RESPONSE:
		return has_bool(object, "success") &&
		       has_string(object, "session_id") &&
		       optional_string(object, "message")
	case .LOGOUT_REQUEST, .PING, .PONG:
		return len(object) == 0
	case .LOGOUT_RESPONSE:
		return has_bool(object, "success")

	case .LIST_REQUEST:
		return has_string(object, "path") &&
		       has_bool(object, "include_hidden") &&
		       optional_string(object, "cursor")
	case .LIST_RESPONSE:
		return has_string(object, "path") &&
		       valid_entries(object) &&
		       valid_cursor(object)
	case .STAT_REQUEST:
		return has_string(object, "path")
	case .STAT_RESPONSE:
		return has_string(object, "path") &&
		       has_kind(object, "kind") &&
		       has_nonnegative_integer(object, "size") &&
		       has_nonnegative_integer(object, "modified_unix_ms")

	case .DOWNLOAD_REQUEST:
		return has_string(object, "path")
	case .DOWNLOAD_ACCEPTED:
		return has_string(object, "transfer_id") &&
		       has_string(object, "path") &&
		       has_nonnegative_integer(object, "size") &&
		       has_positive_integer(object, "chunk_size")
	case .DOWNLOAD_DATA, .UPLOAD_DATA:
		return has_string(object, "transfer_id") &&
		       has_nonnegative_integer(object, "offset") &&
		       has_integer_equal_to(object, "length", payload_length)
	case .DOWNLOAD_COMPLETE, .UPLOAD_COMPLETE:
		return has_string(object, "transfer_id") &&
		       has_nonnegative_integer(object, "size")
	case .UPLOAD_REQUEST:
		return has_string(object, "path") &&
		       has_nonnegative_integer(object, "size") &&
		       has_bool(object, "overwrite")
	case .UPLOAD_ACCEPTED:
		return has_string(object, "transfer_id") &&
		       has_positive_integer(object, "chunk_size")
	case .UPLOAD_RESULT:
		return has_string(object, "transfer_id") &&
		       has_bool(object, "success") &&
		       has_string(object, "path") &&
		       optional_string(object, "message")

	case .CREATE_DIR_REQUEST, .DELETE_REQUEST:
		return has_string(object, "path") &&
		       (message_type != .DELETE_REQUEST || has_bool(object, "recursive"))
	case .CREATE_DIR_RESPONSE, .DELETE_RESPONSE:
		return has_bool(object, "success") && has_string(object, "path")
	case .RENAME_REQUEST:
		return has_string(object, "source_path") &&
		       has_string(object, "destination_path")
	case .RENAME_RESPONSE:
		return has_bool(object, "success") &&
		       has_string(object, "source_path") &&
		       has_string(object, "destination_path")

	case .ERROR:
		return has_string(object, "code") &&
		       has_string(object, "message") &&
		       has_nonnegative_integer(object, "related_request_id")
	}
	return false
}

has_string :: proc(object: json.Object, key: string) -> bool {
	value, exists := object[key]
	if !exists {
		return false
	}
	#partial switch item in value {
	case json.String:
		return true
	case:
		return false
	}
	return false
}

has_bool :: proc(object: json.Object, key: string) -> bool {
	value, exists := object[key]
	if !exists {
		return false
	}
	#partial switch item in value {
	case json.Boolean:
		return true
	case:
		return false
	}
	return false
}

has_nonnegative_integer :: proc(object: json.Object, key: string) -> bool {
	value, exists := object[key]
	if !exists {
		return false
	}
	#partial switch item in value {
	case json.Integer:
		return item >= 0
	case:
		return false
	}
	return false
}

has_positive_integer :: proc(object: json.Object, key: string) -> bool {
	value, exists := object[key]
	if !exists {
		return false
	}
	#partial switch item in value {
	case json.Integer:
		return item > 0
	case:
		return false
	}
	return false
}

has_integer_equal_to :: proc(object: json.Object, key: string, expected: u64) -> bool {
	value, exists := object[key]
	if !exists {
		return false
	}
	#partial switch item in value {
	case json.Integer:
		return item >= 0 && u64(item) == expected
	case:
		return false
	}
	return false
}

has_kind :: proc(object: json.Object, key: string) -> bool {
	value, exists := object[key]
	if !exists {
		return false
	}
	#partial switch item in value {
	case json.String:
		return item == "file" || item == "directory"
	case:
		return false
	}
	return false
}

optional_string :: proc(object: json.Object, key: string) -> bool {
	value, exists := object[key]
	if !exists {
		return true
	}
	#partial switch item in value {
	case json.String:
		return true
	case:
		return false
	}
	return false
}

valid_cursor :: proc(object: json.Object) -> bool {
	value, exists := object["next_cursor"]
	if !exists {
		return false
	}
	#partial switch item in value {
	case json.Null, json.String:
		return true
	case:
		return false
	}
	return false
}

valid_entries :: proc(object: json.Object) -> bool {
	value, exists := object["entries"]
	if !exists {
		return false
	}
	#partial switch entries in value {
	case json.Array:
		for entry_value in entries {
			#partial switch item in entry_value {
			case json.Object:
				if !has_string(item, "name") ||
				   !has_kind(item, "kind") ||
				   !has_nonnegative_integer(item, "size") ||
				   !has_nonnegative_integer(item, "modified_unix_ms") {
					return false
				}
			case:
				return false
			}
		}
		return true
	case:
		return false
	}
	return false
}
