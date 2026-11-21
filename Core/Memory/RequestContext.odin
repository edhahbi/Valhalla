package Memory 

import "core:time"
import "core:mem"
import "core:encoding/uuid"
import "../Protocol"

HttpRequestContext :: struct {
    request: Protocol.HttpRequest,
    response: Protocol.HttpResponse,
    allocator: mem.Allocator
}

create_http_request_context :: proc(
    ctx: ^HttpRequestContext,
    req: Protocol.HttpRequest,
    resp: Protocol.HttpResponse) {
    
}