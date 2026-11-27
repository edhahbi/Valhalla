package Protocol

import "core:encoding/uuid"

ValhallaMessageType :: enum u16 {
    // Session messages 
    //AUTH_REQUEST = 0x01,
    //AUTH_RESPONSE ,
    //LOGOUT_REQUEST ,
    //LOGOUT_RESPONSE ,

    // MetaData messages 
    //LIST_REQUEST = 0x10,
    //LIST_RESPONSE,
    //STAT_RESPONSE,
    //STAT_REQUEST,

    // Transfer messages 
    //DOWNLOAD_REQUEST = 0x20,
    //DOWNLOAD_ACCEPTED,
    //DOWNLOAD_DATA,
    //DOWNLOAD_COMPLETE,
    //UPLOAD_REQUEST,
    //UPLOAD_ACCEPTED,
    //UPLOAD_DATA,
    //UPLOAD_COMPLETE,
    //UPLOAD_RESULT,

    // Modification messages 
    //CREATE_DIR_REQUEST = 0x30,
    //CREATE_DIR_RESPONSE,
    //DELETE_REQUEST,
    //DELETE_RESPONSE,
    //RENAME_REQUEST,
    //RENAME_RESPONSE,

    // Control messages 
    ERROR = 0xF0,
    PING,
    PONG
}

AuthRequest :: struct {
    username_length : u16,
    username : string,
    credential_type : u8,
    credential_length : u8,
    credential : []u8
}


AuthResponse :: struct {
    status : u8,
    session_id : Maybe(uuid.Identifier) // only on succes
}

LogOutRequest :: struct {
    session_id : uuid.Identifier
}

LogOutResponse :: struct {
    status : u8 //revoked or not
}

ValhallaMessage :: struct {
    header : ValhallaHeader,
    payload : Maybe(ValhallaMessagePayload)
}

ValhallaMessageContext :: struct {
    req : ValhallaMessage,
    resp : ValhallaMessage,
}

ValhallaMessagePayload :: union{
    AuthRequest,
    AuthResponse,
    LogOutRequest,
    LogOutResponse,
}
