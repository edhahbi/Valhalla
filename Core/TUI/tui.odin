package TUI

import "../Network"
import "../Protocol"
import "../Security"

import "core:encoding/json"
import "core:fmt"
import "core:mem"
import "core:nbio"
import "core:net"
import "core:os"
import "core:strconv"
import "core:strings"

MAX_INPUT_LENGTH :: 4096
DEFAULT_PORT :: 9050

List_Request_Metadata :: struct {
	path: string,
	include_hidden: bool,
	cursor: string,
}

List_Response_Entry :: struct {
	name: string,
	kind: string,
	size: i64,
	modified_unix_ms: i64,
}

List_Response_Metadata :: struct {
	path: string,
	entries: []List_Response_Entry,
	next_cursor: Maybe(string),
}

Path_Request_Metadata :: struct {
	path: string,
}

Delete_Request_Metadata :: struct {
	path: string,
	recursive: bool,
}

Rename_Request_Metadata :: struct {
	source_path: string,
	destination_path: string,
}

Ping_Request_Metadata :: struct {}

run :: proc() {
	for {
		fmt.println()
		fmt.println("==================================")
		fmt.println("        Valhalla Vault TUI")
		fmt.println("==================================")
		fmt.println("1. Start server")
		fmt.println("2. Connect client")
		fmt.println("3. Exit")
		fmt.print("Select an option: ")

		choice, ok := read_line()
		if !ok {
			return
		}
		option := strings.trim_left_space(strings.trim_right_space(choice))
		switch option {
		case "1":
			start_server()
		case "2":
			connect_client()
		case "3":
			free_line(choice)
			return
		case:
			fmt.println("Choose 1, 2, or 3.")
		}
		free_line(choice)
	}
}

start_server :: proc() {
	root_default, root_found := os.lookup_env_alloc("VAULT_ROOT", context.allocator)
	root_default_owned := root_found && len(root_default) > 0
	if !root_default_owned {
		if len(root_default) > 0 {
			delete(root_default, context.allocator)
		}
		root_default = "."
	}
	fmt.print("Server root directory [", root_default, "]: ")
	root_input, ok := read_line()
	if !ok {
		if root_default_owned {
			delete(root_default, context.allocator)
		}
		return
	}
	root_directory := string(root_input)
	if len(root_directory) == 0 {
		root_directory = root_default
	}

	fmt.print("Server bind IPv4 address [127.0.0.1]: ")
	address_input, address_input_ok := read_line()
	if !address_input_ok {
		free_line(root_input)
		if root_default_owned {
			delete(root_default, context.allocator)
		}
		return
	}
	address_text := strings.trim_left_space(strings.trim_right_space(address_input))
	bind_address := nbio.IP4_Loopback
	if len(address_text) == 0 {
		address_text = "127.0.0.1"
	} else {
		parsed_address, parsed_ok := net.parse_ip4_address(address_text)
		if !parsed_ok {
			fmt.println("Enter a valid IPv4 address.")
			free_line(root_input)
			free_line(address_input)
			if root_default_owned {
				delete(root_default, context.allocator)
			}
			return
		}
		bind_address = parsed_address
	}

	fmt.print("Server port [", DEFAULT_PORT, "]: ")
	port_input, port_input_ok := read_line()
	if !port_input_ok {
		free_line(root_input)
		free_line(address_input)
		if root_default_owned {
			delete(root_default, context.allocator)
		}
		return
	}
	port := DEFAULT_PORT
	if len(port_input) > 0 {
		parsed_port, parsed_ok := strconv.parse_int(port_input)
		if !parsed_ok || parsed_port < 1 || parsed_port > 65535 {
			fmt.println("Port must be a number from 1 to 65535.")
			free_line(root_input)
			free_line(address_input)
			free_line(port_input)
			if root_default_owned {
				delete(root_default, context.allocator)
			}
			return
		}
		port = parsed_port
	}

	fmt.print("TLS certificate chain PEM path: ")
	certificate_input, certificate_ok := read_line()
	if !certificate_ok {
		free_line(root_input)
		free_line(address_input)
		free_line(port_input)
		if root_default_owned {
			delete(root_default, context.allocator)
		}
		return
	}
	certificate_path := strings.trim_left_space(strings.trim_right_space(certificate_input))

	fmt.print("TLS private key PEM path: ")
	private_key_input, private_key_ok := read_line()
	if !private_key_ok {
		free_line(root_input)
		free_line(address_input)
		free_line(port_input)
		free_line(certificate_input)
		if root_default_owned {
			delete(root_default, context.allocator)
		}
		return
	}
	private_key_path := strings.trim_left_space(strings.trim_right_space(private_key_input))
	if len(certificate_path) == 0 || len(private_key_path) == 0 {
		fmt.println("TLS certificate and private key paths are required.")
		free_line(root_input)
		free_line(address_input)
		free_line(port_input)
		free_line(certificate_input)
		free_line(private_key_input)
		if root_default_owned {
			delete(root_default, context.allocator)
		}
		return
	}

	server, server_err := Network.create_server(
		bind_address,
		port,
		root_directory,
		Security.TLS_Server_Config{
			certificate_path = certificate_path,
			private_key_path = private_key_path,
		},
	)
	free_line(root_input)
	free_line(port_input)
	free_line(certificate_input)
	free_line(private_key_input)
	if root_default_owned {
		delete(root_default, context.allocator)
	}
	if Network.server_error_occurred(server_err) {
		fmt.println("Could not start server: ", server_err)
		free_line(address_input)
		return
	}
	defer Network.destroy_server(&server)

	fmt.printfln("Serving %s on %s:%d", server.root_directory, address_text, port)
	if bind_address[0] == 127 {
		fmt.println("Loopback only; authentication is not enabled.")
	} else {
		fmt.println("This address may be reachable to other hosts; authentication is not enabled.")
	}
	fmt.println("Press Ctrl+C to stop the server.")
	free_line(address_input)
	if listen_err := Network.listen_server(&server); listen_err != nil {
		fmt.println("Server event loop failed: ", listen_err)
	}
}

connect_client :: proc() {
	fmt.print("Server IPv4 address [127.0.0.1]: ")
	address_input, ok := read_line()
	if !ok {
		return
	}
	address_text := strings.trim_left_space(strings.trim_right_space(address_input))
	if len(address_text) == 0 {
		address_text = "127.0.0.1"
	}
	address, address_ok := net.parse_ip4_address(address_text)
	if !address_ok {
		fmt.println("Enter a valid IPv4 address.")
		free_line(address_input)
		return
	}

	fmt.print("Server port [", DEFAULT_PORT, "]: ")
	port_input, port_input_ok := read_line()
	if !port_input_ok {
		free_line(address_input)
		return
	}
	port := DEFAULT_PORT
	if len(port_input) > 0 {
		parsed_port, parsed_ok := strconv.parse_int(port_input)
		if !parsed_ok || parsed_port < 1 || parsed_port > 65535 {
			fmt.println("Port must be a number from 1 to 65535.")
			free_line(address_input)
			free_line(port_input)
			return
		}
		port = parsed_port
	}
	fmt.print("TLS certificate hostname: ")
	server_name_input, server_name_ok := read_line()
	if !server_name_ok {
		free_line(address_input)
		free_line(port_input)
		return
	}
	server_name := strings.trim_left_space(strings.trim_right_space(server_name_input))
	if len(server_name) == 0 {
		fmt.println("A certificate hostname is required.")
		free_line(address_input)
		free_line(port_input)
		free_line(server_name_input)
		return
	}
	fmt.print("Trusted CA PEM path [system trust store]: ")
	ca_path_input, ca_path_ok := read_line()
	if !ca_path_ok {
		free_line(address_input)
		free_line(port_input)
		free_line(server_name_input)
		return
	}
	ca_path := strings.trim_left_space(strings.trim_right_space(ca_path_input))
	client, connect_err := Network.create_tls_client(net.Endpoint{
		address = address,
		port = port,
	}, server_name, ca_path)
	if Network.client_error_occurred(connect_err) {
		fmt.println("Could not connect: ", connect_err)
		free_line(address_input)
		free_line(port_input)
		free_line(server_name_input)
		free_line(ca_path_input)
		return
	}
	defer Network.destroy_client(&client)

	fmt.println("Connected to ", address_text, ":", port)
	free_line(address_input)
	free_line(port_input)
	free_line(server_name_input)
	free_line(ca_path_input)
	response, request_ok := send_metadata_request(&client, .PING, Ping_Request_Metadata{})
	if !request_ok {
		return
	}
	is_pong := response.header.type == .PONG
	show_response(&client, &response)
	if !is_pong {
		fmt.println("The server did not respond with PONG; check that it is a Valhalla server.")
		Network.destroy_client_message(&client, &response)
		return
	}
	client_menu(&client)
}

client_menu :: proc(client: ^Network.ValhallaClient) {
	for client.connected {
		fmt.println()
		fmt.println("Client actions")
		fmt.println("1. Ping")
		fmt.println("2. List directory")
		fmt.println("3. Stat path")
		fmt.println("4. Create directory")
		fmt.println("5. Delete file or empty directory")
		fmt.println("6. Rename path")
		fmt.println("7. Download file")
		fmt.println("8. Upload file")
		fmt.println("9. Disconnect")
		fmt.print("Select an option: ")

		choice, ok := read_line()
		if !ok {
			return
		}
		option := strings.trim_left_space(strings.trim_right_space(choice))
		switch option {
		case "1":
			response, request_ok := send_metadata_request(client, .PING, Ping_Request_Metadata{})
			if request_ok {
				show_response(client, &response)
			}
		case "2":
			path, path_ok := prompt_path("Directory path (blank for root)")
			if path_ok {
				list_directory_incrementally(client, path)
				free_line(path)
			}
		case "3":
			path, path_ok := prompt_path("Path to inspect")
			if path_ok {
				response, request_ok := send_metadata_request(
					client,
					.STAT_REQUEST,
					Path_Request_Metadata{path = path},
				)
				if request_ok {
					show_response(client, &response)
				}
				free_line(path)
			}
		case "4":
			path, path_ok := prompt_path("Directory to create")
			if path_ok {
				response, request_ok := send_metadata_request(
					client,
					.CREATE_DIR_REQUEST,
					Path_Request_Metadata{path = path},
				)
				if request_ok {
					show_response(client, &response)
				}
				free_line(path)
			}
		case "5":
			path, path_ok := prompt_path("File or empty directory to delete")
			if path_ok {
				fmt.print("Delete ", path, "? (y/N): ")
				confirmation, confirmation_ok := read_line()
				if confirmation_ok {
					confirmed := strings.trim_left_space(
						strings.trim_right_space(confirmation),
					)
					if confirmed == "y" || confirmed == "Y" {
						response, request_ok := send_metadata_request(
							client,
							.DELETE_REQUEST,
							Delete_Request_Metadata{path = path, recursive = false},
						)
						if request_ok {
							show_response(client, &response)
						}
					}
					free_line(confirmation)
				}
				free_line(path)
			}
		case "6":
			source_path, source_ok := prompt_path("Path to rename")
			if source_ok {
				destination_path, destination_ok := prompt_path("New path")
				if destination_ok {
					response, request_ok := send_metadata_request(
						client,
						.RENAME_REQUEST,
						Rename_Request_Metadata{
							source_path = source_path,
							destination_path = destination_path,
						},
					)
					if request_ok {
						show_response(client, &response)
					}
					free_line(destination_path)
				}
				free_line(source_path)
			}
		case "7":
			remote_path, remote_ok := prompt_path("Remote file path")
			if remote_ok {
				local_path, local_ok := prompt_path("Local destination path")
				if local_ok {
					transfer_err := Network.client_download_file(client, remote_path, local_path)
					if Network.client_error_occurred(transfer_err) {
						fmt.println("Download failed: ", transfer_err)
					} else {
						fmt.println("Downloaded ", remote_path, " to ", local_path)
					}
					free_line(local_path)
				}
				free_line(remote_path)
			}
		case "8":
			local_path, local_ok := prompt_path("Local file path to upload")
			if local_ok {
				remote_path, remote_ok := prompt_path("Remote destination path")
				if remote_ok {
					transfer_err := Network.client_upload_file(client, remote_path, local_path)
					if Network.client_error_occurred(transfer_err) {
						fmt.println("Upload failed: ", transfer_err)
					} else {
						fmt.println("Uploaded ", local_path, " to ", remote_path)
					}
					free_line(remote_path)
				}
				free_line(local_path)
			}
		case "9":
			fmt.println("Disconnected.")
			free_line(choice)
			return
		case:
			fmt.println("Choose an option from 1 to 9.")
		}
		free_line(choice)
	}
}

list_directory_incrementally :: proc(client: ^Network.ValhallaClient, path: string) {
	cursor_buffer: [32]u8
	cursor := ""
	cursor_offset := 0
	total_entries := 0
	for {
		response, request_ok := send_metadata_request(
			client,
			.LIST_REQUEST,
			List_Request_Metadata{
				path = path,
				include_hidden = false,
				cursor = cursor,
			},
		)
		if !request_ok {
			return
		}
		if response.header.type != .LIST_RESPONSE {
			show_response(client, &response)
			return
		}

		arena: mem.Dynamic_Arena
		mem.dynamic_arena_init(&arena)
		page: List_Response_Metadata
		unmarshal_err := json.unmarshal(
			response.metadata,
			&page,
			.JSON,
			mem.dynamic_arena_allocator(&arena),
		)
		if unmarshal_err != nil {
			fmt.println("Could not parse LIST_RESPONSE: ", unmarshal_err)
			mem.dynamic_arena_destroy(&arena)
			Network.destroy_client_message(client, &response)
			return
		}

		for entry in page.entries {
			fmt.printfln(
				"%s\t%s\t%d bytes\tmodified %d",
				entry.name,
				entry.kind,
				entry.size,
				entry.modified_unix_ms,
			)
		}
		total_entries += len(page.entries)

		has_next_page := false
		next_cursor_length := 0
		switch next_cursor in page.next_cursor {
		case string:
			parsed_cursor, parsed_ok := strconv.parse_int(next_cursor, 10)
			if !parsed_ok || parsed_cursor <= cursor_offset || len(next_cursor) >= len(cursor_buffer) {
				fmt.println("Server returned an invalid listing cursor.")
				mem.dynamic_arena_destroy(&arena)
				Network.destroy_client_message(client, &response)
				return
			}
			next_cursor_length = len(next_cursor)
			cursor_offset = parsed_cursor
			copy(cursor_buffer[:next_cursor_length], transmute([]u8)next_cursor)
			has_next_page = true
		case:
		}

		mem.dynamic_arena_destroy(&arena)
		Network.destroy_client_message(client, &response)
		if !has_next_page {
			fmt.printfln("Listed %d entries.", total_entries)
			return
		}
		cursor = string(cursor_buffer[:next_cursor_length])
	}
}

prompt_path :: proc(prompt: string) -> (path: string, ok: bool) {
	fmt.print(prompt, ": ")
	path, ok = read_line()
	return path, ok
}

send_metadata_request :: proc(
	client: ^Network.ValhallaClient,
	message_type: Protocol.ValhallaMessageType,
	metadata: any,
) -> (response: Protocol.ValhallaMessage, ok: bool) {
	encoded_metadata, marshal_err := json.marshal(
		metadata,
		json.Marshal_Options{spec = .JSON},
		context.allocator,
	)
	if marshal_err != nil {
		fmt.println("Could not encode request metadata: ", marshal_err)
		return {}, false
	}
	defer delete(encoded_metadata, context.allocator)

	request_err: Network.ValhallaClientError
	_, response, request_err = Network.client_request(client, message_type, encoded_metadata)
	if Network.client_error_occurred(request_err) {
		fmt.println("Request failed: ", request_err)
		return {}, false
	}
	return response, true
}

show_response :: proc(client: ^Network.ValhallaClient, response: ^Protocol.ValhallaMessage) {
	fmt.println("Response: ", response.header.type)
	fmt.println(string(response.metadata))
	Network.destroy_client_message(client, response)
}

read_line :: proc() -> (line: string, ok: bool) {
	buffer: [MAX_INPUT_LENGTH]u8
	length := 0
	for {
		variable: [1]u8
		read, read_err := os.read(os.stdin, variable[:])
		if read_err != nil || read == 0 {
			return "", false
		}
		character := variable[0]
		if character == '\n' {
			break
		}
		if character == '\r' {
			continue
		}
		if length == len(buffer) {
			fmt.println("Input exceeds the ", MAX_INPUT_LENGTH, "-byte limit.")
			return "", false
		}
		buffer[length] = character
		length += 1
	}

	line_bytes, alloc_err := make([]u8, length, context.allocator)
	if alloc_err != nil {
		fmt.println("Could not allocate input buffer.")
		return "", false
	}
	copy(line_bytes, buffer[:length])
	return string(line_bytes), true
}

free_line :: proc(line: string) {
	if len(line) > 0 {
		delete(transmute([]u8)line, context.allocator)
	}
}
