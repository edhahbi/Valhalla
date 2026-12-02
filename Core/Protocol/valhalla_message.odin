package Protocol

ValhallaMessageType :: enum u16 {
	// Session messages
	AUTH_REQUEST = 0x01,
	AUTH_RESPONSE,
	LOGOUT_REQUEST,
	LOGOUT_RESPONSE,

	// Metadata messages
	LIST_REQUEST = 0x10,
	LIST_RESPONSE,
	STAT_RESPONSE,
	STAT_REQUEST,

	// Transfer messages
	DOWNLOAD_REQUEST = 0x20,
	DOWNLOAD_ACCEPTED,
	DOWNLOAD_DATA,
	DOWNLOAD_COMPLETE,
	UPLOAD_REQUEST,
	UPLOAD_ACCEPTED,
	UPLOAD_DATA,
	UPLOAD_COMPLETE,
	UPLOAD_RESULT,

	// Modification messages
	CREATE_DIR_REQUEST = 0x30,
	CREATE_DIR_RESPONSE,
	DELETE_REQUEST,
	DELETE_RESPONSE,
	RENAME_REQUEST,
	RENAME_RESPONSE,

	// Control messages
	ERROR = 0xF0,
	PING,
	PONG,
}

ValhallaFrame :: struct {
	header: ValhallaHeader,
	metadata: []u8,
	payload: []u8,
}

ValhallaMessage :: ValhallaFrame

ValhallaMessageContext :: struct {
	req: ValhallaMessage,
	resp: ValhallaMessage,
	response_metadata_owned: bool,
}
