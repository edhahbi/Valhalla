package Filesystem

import "core:os"
import "core:path/filepath"

StorageError :: enum {
	None,
	InvalidPath,
	NotFound,
	Forbidden,
	NotDirectory,
	NotFile,
	AlreadyExists,
	IoFailure,
}

resolve_existing_path :: proc(root, relative_path: string) -> (path: string, err: StorageError) {
	if os.is_absolute_path(relative_path) || has_invalid_path_component(relative_path) {
		return "", .InvalidPath
	}

	resolved_path, join_err := filepath.join({root, relative_path})
	if join_err != nil {
		return "", .IoFailure
	}

	current := root
	current_owned := false
	start := 0
	for index in 0..=len(relative_path) {
		if index < len(relative_path) && relative_path[index] != '/' {
			continue
		}

		component := relative_path[start:index]
		start = index + 1
		if component == "" || component == "." {
			continue
		}

		next, join_err := filepath.join({current, component})
		if join_err != nil {
			if current_owned {
				delete(current, context.allocator)
			}
			delete(resolved_path, context.allocator)
			return "", .IoFailure
		}
		if current_owned {
			delete(current, context.allocator)
		}
		current = next
		current_owned = true
		info, stat_err := os.stat_do_not_follow_links(current, context.allocator)
		if stat_err != nil {
			delete(current, context.allocator)
			delete(resolved_path, context.allocator)
			return "", error_from_os(stat_err)
		}
		is_symlink := info.type == .Symlink
		os.file_info_delete(info, context.allocator)
		if is_symlink {
			delete(current, context.allocator)
			delete(resolved_path, context.allocator)
			return "", .Forbidden
		}
	}

	if current_owned {
		delete(current, context.allocator)
	}
	return resolved_path, .None
}

has_invalid_path_component :: proc(path: string) -> bool {
	if len(path) == 0 {
		return false
	}

	if path[0] == '/' || path[0] == '\\' {
		return true
	}

	start := 0
	for index in 0..=len(path) {
		if index < len(path) && path[index] != '/' {
			if path[index] == 0 || path[index] == ':' || path[index] == '\\' {
				return true
			}
			continue
		}

		component := path[start:index]
		if component == ".." {
			return true
		}
		start = index + 1
	}
	return false
}

resolve_new_path :: proc(root, relative_path: string) -> (path: string, err: StorageError) {
	if os.is_absolute_path(relative_path) || has_invalid_path_component(relative_path) {
		return "", .InvalidPath
	}
	if len(relative_path) == 0 || relative_path[len(relative_path) - 1] == '/' {
		return "", .InvalidPath
	}

	last_separator := -1
	for index in 0..<len(relative_path) {
		if relative_path[index] == '/' {
			last_separator = index
		}
	}
	parent_path := ""
	name := relative_path
	if last_separator >= 0 {
		parent_path = relative_path[:last_separator]
		name = relative_path[last_separator + 1:]
	}
	if name == "" || name == "." || name == ".." {
		return "", .InvalidPath
	}

	parent, parent_err := resolve_existing_path(root, parent_path)
	if parent_err != .None {
		return "", parent_err
	}
	defer delete(parent, context.allocator)

	resolved_path, join_err := filepath.join({parent, name})
	if join_err != nil {
		return "", .IoFailure
	}
	info, stat_err := os.stat_do_not_follow_links(resolved_path, context.allocator)
	if stat_err == nil {
		os.file_info_delete(info, context.allocator)
		delete(resolved_path, context.allocator)
		return "", .AlreadyExists
	}
	if error_from_os(stat_err) != .NotFound {
		delete(resolved_path, context.allocator)
		return "", error_from_os(stat_err)
	}
	return resolved_path, .None
}

error_from_os :: proc(err: os.Error) -> StorageError {
	#partial switch value in err {
	case os.General_Error:
		#partial switch value {
		case .Exist:
			return .AlreadyExists
		case .Not_Exist:
			return .NotFound
		case:
			return .IoFailure
		}
	case:
		return .IoFailure
	}
}
